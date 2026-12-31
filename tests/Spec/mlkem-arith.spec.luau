--!strict
-- The ML-KEM kernels reduce, compress and select with multiplications and bit operations,
-- never a division of a secret. These are the exact expressions and constants they use, so
-- this runs them interpreted and as native code over the ranges where tools/gen_mlkem.py
-- proves them exact. tools/tests/mlkem-source.spec.luau checks that the module uses no other
-- form.
local band, bor, rshift, arshift = bit32.band, bit32.bor, bit32.rshift, bit32.arshift

local Q = 3329
local QINV = 1 / Q
local ROUND = 6755399441055744
assert(ROUND == 1.5 * 2 ^ 52)

local function centered(x: number): number
	local r = x % Q
	return if r > 1664 then r - Q else r
end

local function reduce(x: number): number
	return x - (x * QINV + ROUND - ROUND) * Q
end

-- Exhaustive near zero, where every kernel input lies after its first step.
local checked = 0
for x = -2 ^ 21, 2 ^ 21 do
	local r = reduce(x)
	assert(r == centered(x), `reduce({x}) = {r}`)
	checked += 1
end

-- Every residue class near its boundaries, at magnitudes up to the 2^50 limit.
-- xorshift32 in bit32, so that every step is exact.
local seed = 12345
local function next32(): number
	seed = bit32.bxor(seed, bit32.lshift(seed, 13))
	seed = bit32.bxor(seed, bit32.rshift(seed, 17))
	seed = bit32.bxor(seed, bit32.lshift(seed, 5))
	return seed
end
local multiples = { 1, 2, 3, 1000, 2 ^ 20, 2 ^ 30, math.floor((2 ^ 50 - 1665) / Q) }
for _ = 1, 2000 do
	table.insert(multiples, (next32() * 2 ^ 19 + next32() % 2 ^ 19) % math.floor((2 ^ 50 - 1665) / Q))
end
for _, k in multiples do
	for _, r in { -1665, -1664, -1663, -2, -1, 0, 1, 2, 1663, 1664, 1665 } do
		for _, sign in { 1, -1 } do
			local x = sign * (k * Q + r)
			assert(math.abs(x) < 2 ^ 50)
			assert(reduce(x) == centered(x), `reduce({x})`)
			checked += 1
		end
	end
end

-- Canonical residues for ByteEncode_12: add q to a negative centered value.
for r = -1664, 1664 do
	local c = r + band(arshift(r, 31), Q)
	assert(c == r % Q)
end

-- Compress_d(x) = round(2^d x / q) mod 2^d, for every d the standard uses.
for _, d in { 1, 4, 5, 10, 11 } do
	local scale = 2 ^ d / Q
	assert(scale == 2 ^ d * QINV)
	local mask = 2 ^ d - 1
	local function compress(x: number): number
		return band(x * scale + ROUND - ROUND, mask)
	end
	local function expected(x: number): number
		-- 2^(d + 1) x + q is odd, so the quotient by 2q is never whole and // is exact here.
		return ((2 ^ (d + 1) * x + Q) // (2 * Q)) % 2 ^ d
	end
	for x = -2 ^ 18, 2 ^ 18 do
		assert(compress(x) == expected(x), `Compress_{d}({x})`)
		checked += 1
	end
	for _ = 1, 20000 do
		local limit = 2 ^ (50 - d)
		local x = (next32() * 2 ^ 20 + next32() % 2 ^ 20) % limit
		for _, value in { x, -x, limit - 1, 1 - limit } do
			local wide = 2 ^ (d + 1) * value + Q
			-- Beyond 2^53 the expected value needs the residue first.
			local reference = ((2 ^ (d + 1) * (value % Q) + Q) // (2 * Q)) % 2 ^ d
			assert(math.abs(wide) > 2 ^ 53 or reference == expected(value))
			assert(compress(value) == reference, `Compress_{d}({value})`)
			checked += 1
		end
	end
	-- Decompress_d(y) = round(q y / 2^d), with ties rounding up, for every y below 2^d.
	if d > 1 then
		for y = 0, mask do
			local got = rshift(Q * y + 2 ^ (d - 1), d)
			assert(got == (2 * Q * y + 2 ^ d) // 2 ^ (d + 1) and got < Q)
		end
	end
end

-- Decompress_1 gives 1,665 for a set bit.
assert((2 * Q + 2) // 4 == 1665)

-- The constant-time choice in decapsulation: 1 when the ciphertexts differ, else 0.
for _, difference in { 0, 1, 2, 255, 0xffff, 0x10000, 0x10001, 0x80000000, 0xffffffff, 0x7fff8000 } do
	local differs = rshift(bor(band(difference, 0xffff), rshift(difference, 16)) + 0xffff, 16)
	assert(differs == (if difference == 0 then 0 else 1))
end

-- Centered binomial sums by masks, against counting bits, for every input byte pattern.
for t = 0, 0xffff do
	local d = band(t, 0x5555) + band(rshift(t, 1), 0x5555)
	for i = 0, 3 do
		local function bit(n: number): number
			return band(rshift(t, n), 1)
		end
		local want = bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)
		assert(band(rshift(d, 4 * i), 3) - band(rshift(d, 4 * i + 2), 3) == want)
	end
end
for t = 0, 0xfff do
	local d = band(t, 0x249249) + band(rshift(t, 1), 0x249249) + band(rshift(t, 2), 0x249249)
	for i = 0, 1 do
		local function bit(n: number): number
			return band(rshift(t, n), 1)
		end
		local want = bit(6 * i) + bit(6 * i + 1) + bit(6 * i + 2) - bit(6 * i + 3) - bit(6 * i + 4) - bit(6 * i + 5)
		assert(band(rshift(d, 6 * i), 7) - band(rshift(d, 6 * i + 3), 7) == want)
	end
end

print(`mlkem arithmetic spec passed ({checked} values)`)

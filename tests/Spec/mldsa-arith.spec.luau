--!strict
-- The ML-DSA kernels reduce, decompose, round and select with multiplications and bit
-- operations, never dividing or taking a remainder of a secret. These are the exact
-- expressions and constants they use, run interpreted and as native code over the ranges
-- where tools/gen_mldsa.py proves them exact. tools/tests/mldsa-source.spec.luau checks
-- that src/MlDsa.luau uses no other form.
local band, bor, bxor, bnot, lshift, rshift, arshift =
	bit32.band, bit32.bor, bit32.bxor, bit32.bnot, bit32.lshift, bit32.rshift, bit32.arshift

local Q = 8380417
local HALF = 4190208
local QINV = 1 / Q
local ROUND = 6755399441055744
assert(HALF == (Q - 1) // 2 and ROUND == 1.5 * 2 ^ 52)

local function centered(x: number): number
	local r = x % Q
	return if r > HALF then r - Q else r
end

local function reduce(x: number): number
	return x - (x * QINV + ROUND - ROUND) * Q
end

local checked = 0

-- Exhaustive near zero, plus every residue boundary at 2,000 magnitudes up to 2^50.
for x = -2 ^ 19, 2 ^ 19 do
	assert(reduce(x) == centered(x), `reduce({x})`)
	checked += 1
end

local seed = 54321
local function next32(): number
	seed = bxor(seed, lshift(seed, 13))
	seed = bxor(seed, rshift(seed, 17))
	seed = bxor(seed, lshift(seed, 5))
	return seed
end

local maxMultiple = math.floor((2 ^ 50 - (HALF + 1)) / Q)
local multiples = { 1, 2, 3, 1000, 2 ^ 15, 2 ^ 20, math.floor(2 ^ 49 / Q), maxMultiple }
for _ = 1, 2000 do
	table.insert(multiples, (next32() * 2 ^ 19 + next32() % 2 ^ 19) % maxMultiple)
end
for _, k in multiples do
	for _, r in { -(HALF + 1), -HALF, -(HALF - 1), -2, -1, 0, 1, 2, HALF - 1, HALF, HALF + 1 } do
		for _, sign in { 1, -1 } do
			local x = sign * (k * Q + r)
			assert(math.abs(x) < 2 ^ 50)
			assert(reduce(x) == centered(x), `reduce({x})`)
			checked += 1
		end
	end
end

-- Exhaustive sweep over all 8,380,417 residues in [0, q):
--   1. canonical(centered) recovers r;
--   2. Power2Round (Algorithm 35): r = r1 * 2^13 + r0 with -4096 < r0 <= 4096;
--   3. Decompose (Algorithm 36) for both gamma2 = (q - 1) / 32 = 261888 and
--      gamma2 = (q - 1) / 88 = 95232, matching the integer specification on every residue.
for r = 0, Q - 1 do
	local c = if r > HALF then r - Q else r
	assert(c + band(arshift(c, 31), Q) == r)

	-- Power2Round, including keyPair's wrap of r == Q to 0.
	local t1 = rshift(r + 4095, 13)
	local t0 = r - lshift(t1, 13)
	assert(t1 * 8192 + t0 == r and t0 > -4096 and t0 <= 4096)

	-- Decompose for gamma2 = 261888 (2 * gamma2 = 523776, m = 16).
	local r1_32 = band(rshift(rshift(r + 127, 7) * 1025 + 2097152, 22), 15)
	local raw0_32 = r - r1_32 * 523776
	local r0_32 = raw0_32 - band(arshift(4190208 - raw0_32, 31), Q)
	assert((raw0_32 > 0 and raw0_32 <= HALF) == (r0_32 > 0))
	if r >= Q - 261888 then
		assert(r1_32 == 0 and r0_32 == r - Q and r0_32 >= -261888 and r0_32 < 0)
	else
		assert(r1_32 >= 0 and r1_32 < 16 and r == r1_32 * 523776 + r0_32)
		assert(r0_32 > -261888 and r0_32 <= 261888)
	end

	-- Decompose for gamma2 = 95232 (2 * gamma2 = 190464, m = 44).
	local q88 = rshift(rshift(r + 127, 7) * 11275 + 8388608, 24)
	local r1_88 = bxor(q88, band(arshift(43 - q88, 31), q88))
	local raw0_88 = r - r1_88 * 190464
	local r0_88 = raw0_88 - band(arshift(4190208 - raw0_88, 31), Q)
	assert((raw0_88 > 0 and raw0_88 <= HALF) == (r0_88 > 0))
	if r >= Q - 95232 then
		assert(r1_88 == 0 and r0_88 == r - Q and r0_88 >= -95232 and r0_88 < 0)
	else
		assert(r1_88 >= 0 and r1_88 < 44 and r == r1_88 * 190464 + r0_88)
		assert(r0_88 > -95232 and r0_88 <= 95232)
	end
end
checked += Q

-- Power2Round's canonical sum wrap when readf64(acc) + readf64(s2) == Q.
for sum = 0, Q + 4 do
	local t = sum - band(arshift(Q - 1 - sum, 31), Q)
	assert(t == sum % Q)
end

-- RejBoundedPoly for eta = 2: z mod 5 without division, in four byte lanes at once, for every
-- pair of accepted nibbles 0..14 in neighbouring lanes and in lanes two apart.
for z = 0, 14 do
	for y = 0, 14 do
		for _, lanes in { z + 256 * y + 65536 * z + 16777216 * y, z + 256 * z + 65536 * y + 16777216 * y } do
			local even = lanes
			even -= band(rshift(even * 13, 6), 0x03030303) * 5
			for shift = 0, 24, 8 do
				assert(band(rshift(even, shift), 255) == band(rshift(lanes, shift), 255) % 5)
			end
			checked += 4
		end
	end
end

-- Branchless infinity-norm check `rshift(bound - 1 - math.abs(x), 31)` around every ML-DSA bound.
for _, bound in { 131072 - 78, 524288 - 196, 524288 - 120, 95232 - 78, 261888 - 196, 95232, 261888 } do
	for _, x in { -HALF, -bound - 1, -bound, -(bound - 1), -1, 0, 1, bound - 1, bound, bound + 1, HALF } do
		local flag = rshift(bound - 1 - math.abs(x), 31)
		assert(flag == (if math.abs(x) >= bound then 1 else 0))
	end
end

-- Branchless secret-key range check `rshift(limit - value, 31)` for 3-bit and 4-bit fields.
for _, pair in { { 3, 4 }, { 4, 8 } } do
	local bits, limit = pair[1], pair[2]
	for v = 0, lshift(1, bits) - 1 do
		assert(rshift(limit - v, 31) == (if v > limit then 1 else 0))
	end
end

-- Compare the fused MakeHint test with independent integer decomposition.
-- Check both sides of every transition for every high part and parameter set.
for _, params in { { 95232, 78 }, { 261888, 196 }, { 261888, 120 } } do
	local gamma2, beta = params[1], params[2]
	local m = (Q - 1) // (2 * gamma2)
	local function high(x: number): number
		return (((x % Q) + gamma2 - 1) // (2 * gamma2)) % m
	end
	for top = 0, m - 1 do
		local base = top * 2 * gamma2
		for _, r0 in { -gamma2 + beta + 1, -1, 0, 1, gamma2 - beta - 1 } do
			for _, cs2 in { -beta, 0, beta } do
				assert(high(base + r0 + cs2) == top)
			end
		end
		for _, plus in
			{
				-2 * gamma2 + 1,
				-gamma2 - 1,
				-gamma2,
				-gamma2 + 1,
				-1,
				0,
				1,
				gamma2 - 1,
				gamma2,
				gamma2 + 1,
				2 * gamma2 - 1,
			}
		do
			local nonzero = rshift(-top, 31)
			local hint = bor(rshift(gamma2 - plus, 31), rshift(plus + gamma2 - nonzero, 31))
			assert((hint == 1) == (high(base + plus) ~= top))
		end
	end
end

-- Branchless SampleInBall against direct indexing: 256 signed two-bit fields in 16 words,
-- each step masking every word by shifting bit q of `sel` to bit 31 and back, as signing
-- does. 400 full challenges of weight 60 with random positions, and one where every j = i.
do
	for trial = 0, 400 do
		local words: { number } = table.create(16, 0)
		local direct: { [number]: number } = {}
		for p = 0, 255 do
			direct[p] = 0
		end
		for i = 196, 255 do
			local j = if trial == 0 then i else next32() % (i + 1)
			local sign = if band(next32(), 1) == 0 then 1 else -1
			direct[i] = direct[j]
			direct[j] = sign

			local signBits = band(sign, 3)
			local shift = lshift(band(j, 15), 1)
			local fieldMask = lshift(3, shift)
			local placed = lshift(signBits, shift)
			local sel = lshift(1, rshift(j, 4))
			local picked = 0
			for q = 0, 15 do
				local m = band(arshift(lshift(sel, 31 - q), 31), fieldMask)
				picked = bor(picked, band(words[q + 1], m))
				words[q + 1] = bxor(words[q + 1], band(bxor(words[q + 1], placed), m))
				checked += 1
			end
			picked = rshift(picked, shift)
			local d = i - j
			local same = 1 - rshift(bor(d, -d), 31)
			local value = picked + same * (signBits - picked)
			local iw, is = rshift(i, 4), lshift(band(i, 15), 1)
			words[iw + 1] = bor(band(words[iw + 1], bnot(lshift(3, is))), lshift(value, is))
		end
		for p = 0, 255 do
			local q, f = rshift(p, 4), band(p, 15)
			assert(bxor(band(rshift(words[q + 1], 2 * f), 3), 2) - 2 == direct[p], `challenge {trial} slot {p}`)
		end
	end
end

print(`mldsa arithmetic spec passed ({checked} values)`)

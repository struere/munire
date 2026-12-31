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

-- Exhaustive sweep over all 8,380,417 residues, centered as the transforms leave them:
--   1. adding q to a negative one gives the residue r in [0, q);
--   2. Power2Round (Algorithm 35): r = r1 * 2^13 + r0 with -4096 < r0 <= 4096;
--   3. Decompose (Algorithm 36) for both gamma2 = (q - 1) / 32 = 261888 and
--      gamma2 = (q - 1) / 88 = 95232, against the integer definition: the high part r1, and
--      4 r0 - (r1 ~= 0) for the low part r0, whose sign must also be that of r0.
local INV88 = (1 - 2 ^ -30) / 190464
local INV32 = (1 - 2 ^ -30) / 523776
for x = -HALF, HALF do
	local r = x + band(arshift(x, 31), Q)
	assert(r == (if x < 0 then x + Q else x))

	local t1 = rshift(r + 4095, 13)
	local t0 = r - lshift(t1, 13)
	assert(t1 * 8192 + t0 == r and t0 > -4096 and t0 <= 4096)

	-- gamma2 = 95232 (2 * gamma2 = 190464, m = 44).
	local low = r % 190464
	low = if low > 95232 then low - 190464 else low
	local high = (r - low) // 190464
	if high == 44 then
		high, low = 0, low - 1
	end
	local k = x * INV88 + ROUND - ROUND
	local n = bor(k, 0)
	assert(bor(n + band(arshift(n, 31), 44), 0) == high)
	local s = x * 4 - k * 761856 + band(rshift(n, 29), 4) - rshift(bor(n, -k), 31)
	assert(s == 4 * low - (if high ~= 0 then 1 else 0) and (s > 0) == (low > 0))

	-- gamma2 = 261888 (2 * gamma2 = 523776, m = 16).
	low = r % 523776
	low = if low > 261888 then low - 523776 else low
	high = (r - low) // 523776
	if high == 16 then
		high, low = 0, low - 1
	end
	k = x * INV32 + ROUND - ROUND
	n = bor(k, 0)
	assert(band(n, 15) == high)
	s = x * 4 - k * 2095104 + band(rshift(n, 29), 4) - rshift(bor(n, -k), 31)
	assert(s == 4 * low - (if high ~= 0 then 1 else 0) and (s > 0) == (low > 0))
end
checked += Q

-- Key generation adds s2, of magnitude at most 4, to a centered residue before Power2Round. The
-- sum stays strictly between -q and q, so adding q to a negative one still gives [0, q).
for s2 = -4, 4 do
	for _, x in { -HALF, -HALF + 1, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, HALF - 1, HALF } do
		local sum = x + s2
		assert(sum + band(arshift(sum, 31), Q) == sum % Q)
	end
end

-- Signing gets c * s1 and c * s2 from one transform, as v = c s1 + 1024 c s2. Every pair of
-- values within beta comes back exactly for each beta, and v is within (q - 1) / 2.
local ROUND4 = 4 * ROUND
for _, beta in { 78, 120, 196 } do
	for second = -beta, beta do
		for first = -beta, beta do
			local v = first + 1024 * second
			assert(math.abs(v) <= HALF)
			local four = v * 0.00390625 + ROUND4 - ROUND4
			assert(four == 4 * second and v - four * 256 == first)
			checked += 1
		end
	end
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

-- Branchless infinity-norm checks. `top - math.abs(x)` is negative as a 32-bit integer exactly
-- when |x| is above top, for the bounds on z, on z - y and on c * t0, and for the low parts held
-- as s = 4 r0 - (r1 ~= 0), where |r0| < gamma2 - beta becomes |s| <= 4 (gamma2 - beta) - 2.
for _, top in { 131072 - 78 - 1, 524288 - 196 - 1, 524288 - 120 - 1, 95232 - 1, 261888 - 1 } do
	for _, x in { -HALF, -top - 2, -top - 1, -top, -1, 0, 1, top, top + 1, top + 2, HALF } do
		assert(rshift(top - math.abs(x), 31) == (if math.abs(x) > top then 1 else 0))
	end
end
for _, params in { { 95232, 78 }, { 261888, 196 }, { 261888, 120 } } do
	local bound = params[1] - params[2]
	for nonzero = 0, 1 do
		for r0 = -params[1] - params[2], params[1] + params[2] do
			local flag = rshift(4 * bound - 2 - math.abs(4 * r0 - nonzero), 31)
			assert(flag == (if math.abs(r0) >= bound then 1 else 0))
		end
	end
end

-- Branchless secret-key range check on whole words: 3-bit fields above 4 and 4-bit fields above 8,
-- for every value in every field beside every value in the next.
for _, params in { { 3, 8, 0x249249, 4 }, { 4, 8, 0x11111111, 8 } } do
	local bits, count, mask, limit = params[1], params[2], params[3], params[4]
	for field = 0, count - 1 do
		for v = 0, lshift(1, 2 * bits) - 1 do
			local x = lshift(v, field * bits)
			local want = false
			for i = 0, count - 1 do
				want = want or band(rshift(x, i * bits), lshift(1, bits) - 1) > limit
			end
			local bad = if bits == 3
				then band(rshift(x, 2), bor(x, rshift(x, 1)), mask)
				else band(rshift(x, 3), bor(x, rshift(x, 1), rshift(x, 2)), mask)
			assert((bad ~= 0) == want)
		end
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
			local hint = rshift(4 * gamma2 - math.abs(4 * plus - nonzero), 31)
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

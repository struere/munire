--!strict

-- Differential test of Quartic25519 ([Z / pi]_4 over Z[i]) against Field.powRoot
-- (Z^((p - 1) / 4) mod p) and of Edwards25519.inPrimeOrderSubgroup against the
-- exponentiation reference Edwards25519.inPrimeOrderSubgroupRef.

local Ed25519 = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local Encoding = require("../../src/Encoding")
local Field = require("../../src/Field25519")
local Quartic = require("../../src/Quartic25519")

local function unhex(hex: string): buffer
	return assert(Encoding.unhex(hex))
end

local ONE = Field.one()
local ZERO = Field.element()
local SQRT_M1 = Field.decode(unhex("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"))
local NEG_ONE = Field.element()
Field.negate(NEG_ONE, ONE)
local NEG_I = Field.element()
Field.negate(NEG_I, SQRT_M1)
local D = Field.decode(unhex("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352"))
local BASE_Y = Field.decode(unhex("5866666666666666666666666666666666666666666666666666666666666666"))

local ROOTS = {
	Field.encode(ONE),
	Field.encode(SQRT_M1),
	Field.encode(NEG_ONE),
	Field.encode(NEG_I),
}

local function eq32(a: buffer, b: buffer): boolean
	for i = 0, 28, 4 do
		if buffer.readu32(a, i) ~= buffer.readu32(b, i) then
			return false
		end
	end
	return true
end

-- Reference k in {0, 1, 2, 3} with z^((p - 1) / 4) == SQRT_M1^k (mod p), or -1 if z == 0 (mod p).
local refPow = Field.element()
local refVal = Field.element()
local function expectedK(elem: buffer): number
	if Field.isZero(elem) then
		return -1
	end
	Field.powRoot(refPow, elem)
	-- powRoot returns z^((p - 5) / 8); square * z = z^((p - 1) / 4).
	Field.square(refVal, refPow)
	Field.mul(refVal, refVal, elem)
	local enc = Field.encode(refVal)
	for k = 0, 3 do
		if eq32(enc, ROOTS[k + 1]) then
			return k
		end
	end
	error("z^((p - 1) / 4) is not a fourth root of unity")
end

local function checkField(elem: buffer, label: string): number
	local exp = expectedK(elem)
	local gotF = Quartic.symbolField(elem)
	if gotF ~= -2 then
		assert(gotF == exp, `{label}: symbolField={gotF}, expected={exp}`)
	end
	local enc = Field.encode(elem)
	local gotB = Quartic.symbolBytes(enc)
	if gotB ~= -2 then
		assert(gotB == exp, `{label}: symbolBytes={gotB}, expected={exp}`)
	end
	return if gotF == -2 then 1 else 0
end

local function checkBytes(bytes: buffer, label: string): number
	local exp = expectedK(Field.decode(bytes))
	local gotB = Quartic.symbolBytes(bytes)
	if gotB ~= -2 then
		assert(gotB == exp, `{label}: symbolBytes={gotB}, expected={exp}`)
	end
	return if gotB == -2 then 1 else 0
end

local fallbacks = 0

-- 1. Zero, roots of unity, small integers, near p, and 2^255 boundary.
local SPECIAL_HEX = {
	"0000000000000000000000000000000000000000000000000000000000000000", -- 0
	"0100000000000000000000000000000000000000000000000000000000000000", -- 1
	"0200000000000000000000000000000000000000000000000000000000000000", -- 2
	"0300000000000000000000000000000000000000000000000000000000000000", -- 3 (triggers large q ~ pi/3)
	"0400000000000000000000000000000000000000000000000000000000000000", -- 4
	"0500000000000000000000000000000000000000000000000000000000000000", -- 5
	"0700000000000000000000000000000000000000000000000000000000000000", -- 7
	"0b00000000000000000000000000000000000000000000000000000000000000", -- 11
	"1300000000000000000000000000000000000000000000000000000000000000", -- 19
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p - 1
	"ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p - 2
	"eaffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p - 3
	"daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p - 19
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p (== 0 mod p)
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- p + 1
	"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- 2^255 - 1
}
for i, hex in SPECIAL_HEX do
	local bytes = unhex(hex)
	local exp = expectedK(Field.decode(bytes))
	local gotB = Quartic.symbolBytes(bytes)
	if gotB ~= -2 then
		assert(gotB == exp, `special[{i}] {hex}: symbolBytes={gotB}, expected={exp}`)
	else
		fallbacks += 1
	end
end
-- High-bit 256-bit inputs: Field.decode ignores bit 255, while symbolBytes reads all 256 bits.
-- 2^255 == 19 (mod p), 2p == 0 (mod p), 2^256 - 1 == 37 (mod p).
assert(
	Quartic.symbolBytes(unhex("0000000000000000000000000000000000000000000000000000000000000080"))
		== Quartic.symbolBytes(unhex("1300000000000000000000000000000000000000000000000000000000000000")),
	"2^255 must match 19 mod p"
)
assert(
	Quartic.symbolBytes(unhex("daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")) == -1,
	"2p must return -1"
)
assert(
	Quartic.symbolBytes(unhex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"))
		== Quartic.symbolBytes(unhex("2500000000000000000000000000000000000000000000000000000000000000")),
	"2^256 - 1 must match 37 mod p"
)
-- Ensure Z = 0, Z = p, and Z = 3 all match expectations (and Z = 3 must trigger guard -2).
assert(Quartic.symbolBytes(unhex(SPECIAL_HEX[1])) == -1, "0 must return -1")
assert(Quartic.symbolBytes(unhex(SPECIAL_HEX[14])) == -1, "p must return -1")
assert(Quartic.symbolField(ZERO) == -1, "ZERO element must return -1")
assert(Quartic.symbolBytes(unhex(SPECIAL_HEX[4])) == -2, "3 must trigger Q_MAX fallback guard")
assert(Quartic.symbolField(Field.decode(unhex(SPECIAL_HEX[4]))) == -2)
assert(fallbacks >= 1, "expected at least one guard fallback on adversarial small integer")

for k, r in ROOTS do
	local exp = expectedK(Field.decode(r))
	local got = Quartic.symbolBytes(r)
	assert(got == exp, `root {k} mismatch: got={got}, expected={exp}`)
end

-- Unreduced Field25519 zero (p, -p, 2p) and adversarial envelope values.
local pMinusOne = Field.decode(unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))
local unreducedZero = Field.element()
Field.add(unreducedZero, pMinusOne, ONE)
assert(Quartic.symbolField(unreducedZero) == -1, "unreduced p must return -1")
local negZero = Field.element()
Field.negate(negZero, unreducedZero)
assert(Quartic.symbolField(negZero) == -1, "unreduced -p must return -1")
local doubleZero = Field.element()
Field.add(doubleZero, unreducedZero, unreducedZero)
assert(Quartic.symbolField(doubleZero) == -1, "unreduced 2p must return -1")

-- Field25519 elements near the encoding envelope |elem[k]| <= 8 << WEIGHT[k+1] (tests c132 fold loop).
-- Decode the encoded canonical bytes before calling powRoot, since powRoot expects carried limbs.
local WEIGHT = { 0, 22, 43, 64, 85, 107, 128, 149, 170, 192, 213, 234, 255 }
for _, mult in { -8, -7, -4, -1, 1, 4, 7, 8 } do
	local elem = Field.element()
	for i = 0, 11 do
		local w = WEIGHT[i + 1]
		local width = WEIGHT[i + 2] - w
		local s = if (i + mult) % 2 == 0 then 1 else -1
		buffer.writef64(elem, 8 * i, s * mult * (2 ^ width - 1) * 2 ^ w)
	end
	local enc = Field.encode(elem)
	local exp = expectedK(Field.decode(enc))
	local gotF = Quartic.symbolField(elem)
	assert(gotF == -2 or gotF == exp, `envelope mult={mult}: symbolField={gotF}, expected={exp}`)
	local gotB = Quartic.symbolBytes(enc)
	assert(gotB == -2 or gotB == exp, `envelope mult={mult}: symbolBytes={gotB}, expected={exp}`)
end

-- 2. Powers of 2 and p - 2^k, plus near pi_A and pi_B (Gaussian-prime adversarial class).
for bit = 0, 254 do
	local bytes = buffer.create(32)
	buffer.writebits(bytes, bit, 1, 1)
	checkBytes(bytes, `2^{bit}`)
end
-- Adversarial Z = (r + s * SQRT_M1) mod p for small (r, s): produces tiny alpha mod pi and huge quotients!
local smallS = Field.element()
local smallR = Field.element()
for r = -4, 4 do
	for s = -4, 4 do
		if r == 0 and s == 0 then
			continue
		end
		Field.scale(smallR, ONE, r)
		Field.scale(smallS, SQRT_M1, s)
		Field.add(smallR, smallR, smallS)
		checkField(smallR, `small gaussian {r}+{s}i`)
	end
end
-- Near multiples of pi_A = 68651491678749784955913861047835464643 (0x10d174129b7df38273580a7103a7d583 LE).
local PI_A_LE = assert(Encoding.unhex("83d5a703710a587382f37d9b1274d11000000000000000000000000000000000"))
-- Check exact PI_A +/- delta and multiples of PI_A (with delta in -4..4).
local piA = Field.decode(PI_A_LE)
for mult = 1, 5 do
	local base = Field.element()
	Field.scale(base, piA, mult)
	for delta = -4, 4 do
		local cand = Field.element()
		Field.scale(cand, ONE, delta)
		Field.add(cand, cand, base)
		checkField(cand, `near {mult}*pi_A+{delta}`)
	end
end
-- Near 1 + k * SQRT_M1 and inputs forcing long Euclid chains (Fibonacci-like norms).
local tmp = Field.element()
for _, delta in { -2, -1, 0, 1, 2 } do
	Field.scale(tmp, ONE, delta)
	Field.add(tmp, tmp, SQRT_M1)
	checkField(tmp, `SQRT_M1+{delta}`)
end
-- Also check 1 + i and 1 - i explicitly (supplementary law stress test).
Field.add(tmp, ONE, SQRT_M1)
checkField(tmp, "1+i")
Field.sub(tmp, ONE, SQRT_M1)
checkField(tmp, "1-i")

-- 3. Differential on 100,000 pseudorandom field elements (fixed PRNG seed).
local state = 0x2545F491
local function nextWord(): number
	state = bit32.bxor(state, bit32.lshift(state, 13))
	state = bit32.bxor(state, bit32.rshift(state, 17))
	state = bit32.bxor(state, bit32.lshift(state, 5))
	return state
end

-- tools/check_quartic.py covers 25,000 more in the gate and 1,000,000 with --full.
local RANDOM_COUNT = 25000
local elem = Field.element()
buffer.copy(elem, 0, BASE_Y)
local counts = { 0, 0, 0, 0 }
local randFallbacks = 0
for i = 1, RANDOM_COUNT do
	Field.mul(elem, elem, D)
	Field.add(elem, elem, ONE)
	if i % 64 == 0 then
		-- Mix in fresh bits every 64 steps so the sequence covers the whole field uniformly.
		local mix = buffer.create(32)
		for off = 0, 28, 4 do
			buffer.writeu32(mix, off, nextWord())
		end
		buffer.writeu8(mix, 31, bit32.band(buffer.readu8(mix, 31), 0x7F))
		Field.add(elem, elem, Field.decode(mix))
	end
	local exp = expectedK(elem)
	local got = Quartic.symbolField(elem)
	if got == -2 then
		randFallbacks += 1
	else
		assert(got == exp, `random[{i}]: symbolField={got}, expected={exp}`)
		counts[got + 1] += 1
	end
	if i <= 2000 then
		local enc = Field.encode(elem)
		local gotB = Quartic.symbolBytes(enc)
		if gotB ~= -2 then
			assert(gotB == exp, `random[{i}]: symbolBytes={gotB}, expected={exp}`)
		end
	end
end
for k = 1, 4 do
	-- Each of the four classes should hold about a quarter of the samples.
	assert(counts[k] > RANDOM_COUNT * 0.23, `unexpected skew in quartic residue counts: {counts[k]}`)
end

-- 4. Subgroup predicate agreement: new vs powRoot ref vs L*A = O on all 8 torsion cosets,
--    small-order points, identity, generated keys, and random decodable inputs.
local function checkPoint(bytes: buffer, expected: boolean?): boolean?
	local point = Edwards.decode(bytes)
	if not point then
		return nil
	end
	local fast = Edwards.inPrimeOrderSubgroup(point)
	local ref = Edwards.inPrimeOrderSubgroupRef(point)
	local slow = Edwards.hasPrimeOrderByMultiplying(point)
	local label = Encoding.hex(bytes)
	assert(fast == ref, `{label}: fast={fast}, ref={ref}`)
	assert(fast == slow, `{label}: fast={fast}, L*A=O={slow}`)
	if expected ~= nil then
		assert(fast == expected, `{label}: expected {expected}`)
	end
	return fast
end

local COSETS: { { any } } = {
	{ "81fa9c4c1d135f859e10cde8409434970d3e00376c9c14883007b503b5650efd", 0 },
	{ "aa9854afbe448cb4db6e8630881f3b7139fabff253d00a6c3ed21e985ebc4490", 0 },
	{ "ddde8b7a477ebef6c5be99f4e551e3100baf69022b8ebc25d87d4c71e4339403", 1 },
	{ "205d86a2b37eb243824685bd1245a3b8be882970802f9b18bccbe789c689d7f5", 1 },
	{ "679fb56a0af86c1cb908cdeda9b083e300a9c7c03d07c9b8ea114d06965f4a68", 2 },
	{ "d6d831aab4af9314cbbea0fd6320212fe5a587257d61fb30ab6234d88e70cf78", 2 },
	{ "dec5cf2ae3daccd709d18c84207bf6f2b947e449ea9a13ce9a242bf02e026585", 3 },
	{ "0b2e7b3d892167719cef62e5e36c4adaaf3c3deb68bdcc58ddbdc4af32b4604e", 3 },
	{ "5603300af9a1a2eefb4523b8f64a77da493675afa338340ca21efa65f3e0f660", 4 },
	{ "1988196fa39d4995ff48fe3992b44881176b6b1e0acb48ed19964b044febe13c", 4 },
	{ "4c307d9db6a3ef8381fbba395c7bf47588ae41ec2841bcce63a7a76bfae89da4", 5 },
	{ "d4b9b8b8b21a202994a12c4281b189e743ac5b2a47f320fdc25962055c88cb2a", 5 },
	{ "5ca3d48e482bde2e8c616f5d7d8f9821345cf0bcf5375e22df32c81633694db7", 6 },
	{ "e91e40c01d36dcc00da8e72aba436994151b436cf449219f65e5bf9f7a1bfbfc", 6 },
	{ "1785e21aba8412fe826a2273c99df6679880b3733ee3587353a7a9fd70071462", 7 },
	{ "c74ad2168a4a22b19bec984be2c248d651b1a6b4e3006d088f2ff65423a15c90", 7 },
}
for _, case in COSETS do
	local pub = assert(Encoding.unhex(case[1]))
	checkPoint(pub, case[2] == 0)
	buffer.writeu8(pub, 31, bit32.bxor(buffer.readu8(pub, 31), 0x80))
	checkPoint(pub, case[2] == 0)
end
for _, hex in
	{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	}
do
	checkPoint(assert(Encoding.unhex(hex)), false)
end
for i = 1, 64 do
	local seed = buffer.create(32)
	buffer.writeu32(seed, 0, i)
	checkPoint(Ed25519.publicKey(seed), true)
end
for _ = 1, 500 do
	local bytes = buffer.create(32)
	for i = 0, 28, 4 do
		buffer.writeu32(bytes, i, nextWord())
	end
	checkPoint(bytes)
end

print(`quartic spec passed ({RANDOM_COUNT} random, {randFallbacks} random fallbacks)`)

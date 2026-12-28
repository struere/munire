--!strict

local Field = require("../../src/Field25519")
local Invert = require("../../src/Invert25519")

local WEIGHT = { 0, 22, 43, 64, 85, 107, 128, 149, 170, 192, 213, 234, 255 }
local P_BYTES = buffer.fromstring(
	"\xed\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f"
)

local function fromBytes(raw: buffer): buffer
	return Field.decode(raw)
end

local function makeRaw(fn: (i: number) -> number): buffer
	local b = buffer.create(32)
	for i = 0, 31 do
		buffer.writeu8(b, i, fn(i))
	end
	return b
end

local function addRawByte(raw: buffer, delta: number): buffer
	local out = buffer.create(32)
	local carry = delta
	for i = 0, 31 do
		local s = buffer.readu8(raw, i) + carry
		local byte = s % 256
		carry = (s - byte) // 256
		buffer.writeu8(out, i, byte)
	end
	return out
end

local function checkOutputBounds(label: string, out: buffer, offset: number)
	for i = 1, 12 do
		local v = math.abs(buffer.readf64(out, offset + (i - 1) * 8))
		local limit = 2 ^ (WEIGHT[i + 1] - 1) + (if i == 1 then 19 else 0)
		assert(v <= limit, `{label}: limb {i - 1} out of bound ({v} > {limit})`)
		local unit = 2 ^ WEIGHT[i]
		assert(v % unit == 0, `{label}: limb {i - 1} not aligned to 2^{WEIGHT[i]}`)
	end
end

-- Independent Fermat reference via the existing square-root chain.
-- 8 * ((p - 5) / 8) + 3 = p - 2.
local function reference(out: buffer, a: buffer)
	Field.powRoot(out, a)
	for _ = 1, 3 do
		Field.square(out, out)
	end
	local cube = Field.element()
	Field.square(cube, a)
	Field.mul(cube, cube, a)
	Field.mul(out, out, cube)
end

local function checkInvert(label: string, a: buffer, expectedZero: boolean?)
	local ref = Field.element()
	local got = Field.element()
	local prod = Field.element()
	reference(ref, a)
	Invert.invert(got, 0, a, 0)
	checkOutputBounds(label, got, 0)
	local refHex = buffer.tostring(Field.encode(ref))
	local gotHex = buffer.tostring(Field.encode(got))
	assert(gotHex == refHex, `{label}: mismatch against Fermat inversion`)
	if expectedZero or Field.isZero(a) then
		assert(Field.isZero(got), `{label}: expected invert = 0`)
	else
		Field.mul(prod, a, got)
		assert(
			buffer.tostring(Field.encode(prod)) == buffer.tostring(Field.encode(Field.one())),
			`{label}: a * a^-1 != 1`
		)
	end
end

-- Named edge cases: 0, 1, 2, 19, p-1, p-2, (p+1)/2.
checkInvert("0", Field.element(), true)
checkInvert("1", Field.one())
do
	local two = Field.element()
	Field.add(two, Field.one(), Field.one())
	checkInvert("2", two)

	local nineteen = Field.element()
	buffer.writef64(nineteen, 0, 19)
	checkInvert("19", nineteen)

	local pMinus1 = Field.element()
	Field.negate(pMinus1, Field.one())
	checkInvert("p-1", pMinus1)

	local pMinus2 = Field.element()
	Field.sub(pMinus2, pMinus1, Field.one())
	checkInvert("p-2", pMinus2)

	local half = Field.element()
	Field.invert(half, two)
	checkInvert("(p+1)/2", half)
end

-- Non-canonical inputs: p, p+1, p+2, 2^255-1, and raw negative limbs.
checkInvert("p (raw)", fromBytes(P_BYTES), true)
checkInvert("p+1 (raw)", fromBytes(addRawByte(P_BYTES, 1)))
checkInvert("p+2 (raw)", fromBytes(addRawByte(P_BYTES, 2)))
checkInvert(
	"2^255-1 (raw)",
	fromBytes(makeRaw(function(i)
		return if i == 31 then 0x7f else 0xff
	end))
)
do
	-- Explicit uncarried p and 2p representations.
	local uncarriedP = Field.element()
	buffer.writef64(uncarriedP, 0, -19)
	buffer.writef64(uncarriedP, 88, 2 ^ 255)
	checkInvert("p (uncarried)", uncarriedP, true)

	local uncarried2P = Field.element()
	buffer.writef64(uncarried2P, 0, -38)
	buffer.writef64(uncarried2P, 88, 2 ^ 256)
	checkInvert("2p (uncarried)", uncarried2P, true)

	local negP = Field.element()
	Field.negate(negP, uncarriedP)
	checkInvert("-p (uncarried)", negP, true)

	-- All limbs at exact positive and negative precondition bounds: |limb i| = 2^(WEIGHT[i+1] + 1).
	local maxPos = Field.element()
	local maxNeg = Field.element()
	local altBound = Field.element()
	for i = 1, 12 do
		local mag = 2 ^ (WEIGHT[i + 1] + 1)
		buffer.writef64(maxPos, (i - 1) * 8, mag)
		buffer.writef64(maxNeg, (i - 1) * 8, -mag)
		buffer.writef64(altBound, (i - 1) * 8, if i % 2 == 0 then mag else -mag)
	end
	checkInvert("bound all +", maxPos)
	checkInvert("bound all -", maxNeg)
	checkInvert("bound alternating", altBound)

	-- Negative balanced input representing -19.
	local neg19 = Field.element()
	buffer.writef64(neg19, 0, -19)
	checkInvert("-19", neg19)
end

-- All single powers of two 2^0 .. 2^254.
for bit = 0, 254 do
	local raw = buffer.create(32)
	buffer.writeu8(raw, bit // 8, bit32.lshift(1, bit % 8))
	checkInvert(`2^{bit}`, fromBytes(raw))
end

-- Aliasing (out == a) and non-zero buffer offsets.
do
	local buf = buffer.create(256)
	local sample = fromBytes(makeRaw(function(i)
		return (i * 53 + 7) % 256
	end))
	local ref = Field.element()
	reference(ref, sample)
	local refHex = buffer.tostring(Field.encode(ref))

	buffer.copy(buf, 32, sample, 0, 96)
	Invert.invert(buf, 32, buf, 32)
	local aliased = Field.element()
	buffer.copy(aliased, 0, buf, 32, 96)
	checkOutputBounds("aliased", buf, 32)
	assert(buffer.tostring(Field.encode(aliased)) == refHex, "out == a aliasing mismatch")

	buffer.copy(buf, 16, sample, 0, 96)
	Invert.invert(buf, 128, buf, 16)
	local offsetOut = Field.element()
	buffer.copy(offsetOut, 0, buf, 128, 96)
	checkOutputBounds("offset", buf, 128)
	assert(buffer.tostring(Field.encode(offsetOut)) == refHex, "non-zero offset mismatch")
end

-- 3000 pseudo-random values (including uncarried sums/differences).
do
	local seed = 0x13579bdf
	local function nextByte(): number
		seed = (seed * 1664525 + 1013904223) % 0x100000000
		return bit32.band(bit32.rshift(seed, 16), 0xff)
	end
	for trial = 1, 3000 do
		local raw = makeRaw(function()
			return nextByte()
		end)
		local a = fromBytes(raw)
		if trial % 4 == 0 then
			-- Uncarried signed input (well within precondition bound).
			local raw2 = makeRaw(function()
				return nextByte()
			end)
			Field.sub(a, a, fromBytes(raw2))
		end
		checkInvert(`rand {trial}`, a)
	end
end

print("invert spec passed")

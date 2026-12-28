--!strict

local Ed25519 = require("../../src/Ed25519")
local Encoding = require("../../src/Encoding")

local hex = Encoding.hex
local function unhex(text: string): buffer
	return assert(Encoding.unhex(text))
end

local L_BYTES = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
local ORDER: { number } = table.create(32)
for i = 1, 32 do
	ORDER[i] = buffer.readu8(L_BYTES, i - 1)
end

-- Independent base-256 reference matching the original Ed25519.luau algorithm.
local function refReduceDigits(digits: { number }): buffer
	for i = 64, 33, -1 do
		local high = digits[i] * 16
		local carry = 0
		for j = i - 32, i - 13 do
			local value = digits[j] + carry - high * ORDER[j - i + 33]
			carry = (value + 128) // 256
			digits[j] = value - carry * 256
		end
		digits[i - 12] += carry
		digits[i] = 0
	end
	local quotient = digits[32] // 16
	local carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - quotient * ORDER[j]
		carry = value // 256
		digits[j] = value - carry * 256
	end
	local out = buffer.create(32)
	local borrow = carry
	carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - borrow * ORDER[j]
		carry = value // 256
		buffer.writeu8(out, j - 1, value - carry * 256)
	end
	return out
end

local function refReduce(bytes: buffer): buffer
	local digits: { number } = table.create(64, 0)
	for i = 1, 64 do
		digits[i] = buffer.readu8(bytes, i - 1)
	end
	return refReduceDigits(digits)
end

local function refMultiplyAdd(a: buffer, b: buffer, c: buffer): buffer
	local digits: { number } = table.create(64, 0)
	for i = 0, 31 do
		digits[i + 1] += buffer.readu8(c, i)
		local digit = buffer.readu8(a, i)
		for j = 0, 31 do
			digits[i + j + 1] += digit * buffer.readu8(b, j)
		end
	end
	return refReduceDigits(digits)
end

local function isCanonical(scalar: buffer): boolean
	if buffer.len(scalar) ~= 32 then
		return false
	end
	for i = 32, 1, -1 do
		local byte = buffer.readu8(scalar, i - 1)
		if byte ~= ORDER[i] then
			return byte < ORDER[i]
		end
	end
	return false
end

local function pad64(a: buffer): buffer
	local out = buffer.create(64)
	buffer.copy(out, 0, a, 0, buffer.len(a))
	return out
end

local function addBytes(a: buffer, b: buffer, size: number): buffer
	local out = buffer.create(size)
	local carry = 0
	for i = 0, size - 1 do
		local av = if i < buffer.len(a) then buffer.readu8(a, i) else 0
		local bv = if i < buffer.len(b) then buffer.readu8(b, i) else 0
		local s = av + bv + carry
		buffer.writeu8(out, i, s % 256)
		carry = s // 256
	end
	return out
end

local function subBytes(a: buffer, b: buffer, size: number): buffer
	local out = buffer.create(size)
	local borrow = 0
	for i = 0, size - 1 do
		local av = if i < buffer.len(a) then buffer.readu8(a, i) else 0
		local bv = if i < buffer.len(b) then buffer.readu8(b, i) else 0
		local d = av - bv - borrow
		if d < 0 then
			d += 256
			borrow = 1
		else
			borrow = 0
		end
		buffer.writeu8(out, i, d)
	end
	return out
end

local function checkReduce(label: string, input: buffer, expectedHex: string?)
	local got = Ed25519.reduce(input)
	assert(isCanonical(got), `{label}: output not canonical`)
	local gotHex = hex(got)
	local refHex = hex(refReduce(input))
	assert(gotHex == refHex, `{label}: mismatch against reference ({gotHex} ~= {refHex})`)
	if expectedHex then
		assert(gotHex == expectedHex, `{label}: mismatch against Python vector ({gotHex} ~= {expectedHex})`)
	end
end

local function checkMulAdd(label: string, a: buffer, b: buffer, c: buffer, expectedHex: string?)
	local got = Ed25519.multiplyAdd(a, b, c)
	assert(isCanonical(got), `{label}: output not canonical`)
	local gotHex = hex(got)
	local refHex = hex(refMultiplyAdd(a, b, c))
	assert(gotHex == refHex, `{label}: mismatch against reference ({gotHex} ~= {refHex})`)
	if expectedHex then
		assert(gotHex == expectedHex, `{label}: mismatch against Python vector ({gotHex} ~= {expectedHex})`)
	end
end

-- Exact Python-verified boundary vectors.
local ZERO32 = buffer.create(32)
local ONE32 = buffer.create(32)
buffer.writeu8(ONE32, 0, 1)
local POW2_252 = buffer.create(32)
buffer.writeu8(POW2_252, 31, 0x10)
local POW2_252_M1 = subBytes(POW2_252, ONE32, 32)
local L_M1 = subBytes(L_BYTES, ONE32, 32)
local L_P1 = addBytes(L_BYTES, ONE32, 32)
local TWO_L = addBytes(L_BYTES, L_BYTES, 32)
local TWO_L_M1 = subBytes(TWO_L, ONE32, 32)
local POW2_253_M1 = buffer.create(32)
buffer.fill(POW2_253_M1, 0, 0xff, 31)
buffer.writeu8(POW2_253_M1, 31, 0x1f)
local MAX32 = buffer.create(32)
buffer.fill(MAX32, 0, 0xff)
local MAX64 = buffer.create(64)
buffer.fill(MAX64, 0, 0xff)
local POW2_512_M_L = subBytes(MAX64, L_M1, 64)
local POW2_512_M_L_M1 = subBytes(MAX64, L_BYTES, 64)
local POW2_512_M_L_P1 = addBytes(POW2_512_M_L, ONE32, 64)

checkReduce("0", pad64(ZERO32), "0000000000000000000000000000000000000000000000000000000000000000")
checkReduce("1", pad64(ONE32), "0100000000000000000000000000000000000000000000000000000000000000")
checkReduce("2^252-1", pad64(POW2_252_M1), "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0f")
checkReduce("2^252", pad64(POW2_252), "0000000000000000000000000000000000000000000000000000000000000010")
checkReduce("L-1", pad64(L_M1), "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
checkReduce("L", pad64(L_BYTES), "0000000000000000000000000000000000000000000000000000000000000000")
checkReduce("L+1", pad64(L_P1), "0100000000000000000000000000000000000000000000000000000000000000")
checkReduce("2L-1", pad64(TWO_L_M1), "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
checkReduce("2L", pad64(TWO_L), "0000000000000000000000000000000000000000000000000000000000000000")
checkReduce("2^253-1", pad64(POW2_253_M1), "122c0aa3e59ceda72963085d210621ebffffffffffffffffffffffffffffff0f")
checkReduce("2^256-1", pad64(MAX32), "1c95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f")
checkReduce("2^512-1", MAX64, "000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903")
checkReduce("2^512-L", POW2_512_M_L, "010f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903")
checkReduce("2^512-L-1", POW2_512_M_L_M1, "000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903")
checkReduce("2^512-L+1", POW2_512_M_L_P1, "020f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903")

checkMulAdd("max*max+max", MAX32, MAX32, MAX32, "d14df91389432c25ad60ff9791b9fd1d67bef517d273ecce3d9a307c1b419903")

-- All single powers of two 2^0 .. 2^511.
for bit = 0, 511 do
	local b = buffer.create(64)
	buffer.writeu8(b, bit // 8, bit32.lshift(1, bit % 8))
	checkReduce(`2^{bit}`, b)
end

-- All combinations of 32-byte edge values for multiplyAdd.
local EDGES: { { name: string, buf: buffer } } = {
	{ name = "0", buf = ZERO32 },
	{ name = "1", buf = ONE32 },
	{ name = "2^252-1", buf = POW2_252_M1 },
	{ name = "2^252", buf = POW2_252 },
	{ name = "L-1", buf = L_M1 },
	{ name = "L", buf = L_BYTES },
	{ name = "L+1", buf = L_P1 },
	{ name = "2^253-1", buf = POW2_253_M1 },
	{ name = "2^256-1", buf = MAX32 },
}
for _, ea in EDGES do
	for _, eb in EDGES do
		for _, ec in EDGES do
			checkMulAdd(`{ea.name}*{eb.name}+{ec.name}`, ea.buf, eb.buf, ec.buf)
		end
	end
end

-- Deterministic pseudo-random inputs exercising full 256-bit and 512-bit ranges,
-- plus limb-boundary patterns (0x00, 0xff, alternating 21-bit sign patterns).
do
	local seed = 0x2468ace1
	local function nextByte(): number
		seed = (seed * 1664525 + 1013904223) % 0x100000000
		return bit32.band(bit32.rshift(seed, 16), 0xff)
	end
	local function randBuf(size: number): buffer
		local b = buffer.create(size)
		for i = 0, size - 1 do
			buffer.writeu8(b, i, nextByte())
		end
		return b
	end

	for trial = 1, 500 do
		checkReduce(`rand reduce {trial}`, randBuf(64))
		local a, b, c = randBuf(32), randBuf(32), randBuf(32)
		checkMulAdd(`rand mulAdd {trial}`, a, b, c)
		if trial <= 50 then
			assert(hex(Ed25519.multiplyAdd(a, b, c)) == hex(Ed25519.multiplyAdd(b, a, c)), `commutativity {trial}`)
		end
	end

	-- Inputs near L and multiples of 2^21 boundaries (specifically targeting q = -1, borrow = -1).
	local high = buffer.create(64)
	for trial = 1, 200 do
		buffer.fill(high, 0, 0)
		-- Place random values in the high half (forcing negative intermediate carries during fold).
		for i = 32, 63 do
			buffer.writeu8(high, i, if i % 3 == 0 then 0xff else nextByte())
		end
		-- Low half near 2^252 - L_LOW.
		for i = 0, 31 do
			buffer.writeu8(high, i, if i < 16 then nextByte() else 0xff)
		end
		buffer.writeu8(high, 31, 0x0f)
		checkReduce(`boundary reduce {trial}`, high)
	end

	-- Check k*L - 1, k*L, k*L + 1 for k = 1..64 (crossing 2^256 at k = 16).
	local acc = pad64(L_BYTES)
	for k = 1, 64 do
		checkReduce(`{k}*L`, acc, "0000000000000000000000000000000000000000000000000000000000000000")
		checkReduce(
			`{k}*L-1`,
			subBytes(acc, ONE32, 64),
			"ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
		)
		checkReduce(
			`{k}*L+1`,
			addBytes(acc, ONE32, 64),
			"0100000000000000000000000000000000000000000000000000000000000000"
		)
		acc = addBytes(acc, L_BYTES, 64)
	end
end

print("scalar spec passed")

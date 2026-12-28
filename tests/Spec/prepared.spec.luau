--!strict

-- Compare the public comb with the signed-digit path at both ends of the
-- reduced scalar range. Zero and L-1 exercise the extra order addition.
local Ed = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local public = Ed.publicKey(buffer.create(32))
local point = assert(Edwards.decode(public))
local prepared = assert(Ed.prepare(public))
local scalars: { buffer } = {}
for i = 0, 2 do
	local scalar = buffer.create(32)
	buffer.writeu8(scalar, 0, i)
	table.insert(scalars, scalar)
	local high = buffer.fromstring(buffer.tostring(Edwards.ORDER))
	buffer.writeu8(high, 0, buffer.readu8(high, 0) - 1 - i)
	table.insert(scalars, high)
end
for _, response in scalars do
	for _, challenge in scalars do
		local expected = assert(Edwards.subtractMultiple(response, challenge, point))
		local actual = Edwards.subtractMultipleWithComb(response, challenge, prepared.comb)
		assert(buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)))
	end
end

-- The width-eight public base table must cover both signs of all 64 odd
-- magnitudes. Shift by seven to straddle byte boundaries. Digits above 127
-- carry into the next window. Compare with the full-scan fixed-base path.
local zero = buffer.create(32)
for digit = 1, 255, 2 do
	local scalar = buffer.create(32)
	buffer.writebits(scalar, 7, 8, digit)
	local expected = Edwards.encode(Edwards.multiplyBase(scalar))
	local joint = assert(Edwards.subtractMultiple(scalar, zero, point))
	local comb = Edwards.subtractMultipleWithComb(scalar, zero, prepared.comb)
	assert(buffer.tostring(Edwards.encode(joint)) == buffer.tostring(expected), `joint digit {digit}`)
	assert(buffer.tostring(Edwards.encode(comb)) == buffer.tostring(expected), `prepared digit {digit}`)
end

-- Exercise every entry in every table, including the boundaries between
-- tables in the shared batch inversion. Odd inputs avoid recoding by L.
-- Keep the top tooth fixed and cycle all patterns of the lower teeth.
local function pattern(digit: number, teeth: number, stride: number): buffer
	local scalar = buffer.create(32)
	buffer.writeu8(scalar, 0, 1)
	for tooth = 0, teeth - 2 do
		if bit32.extract(digit, tooth, 1) == 1 then
			for bit = 1, stride do
				buffer.writebits(scalar, tooth * stride + bit, 1, 1)
			end
		end
	end
	return scalar
end

for digit = 0, 15 do
	local scalar = pattern(digit, 5, 52)
	local expected = assert(Edwards.subtractMultiple(scalar, zero, point))
	local actual = Edwards.multiplyBase(scalar)
	assert(buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)), `fixed entry {digit}`)
end

for digit = 0, 127 do
	local scalar = pattern(digit, 8, 32)
	local expected = assert(Edwards.subtractMultiple(scalar, scalar, point))
	local actual = Edwards.subtractMultipleWithComb(scalar, scalar, prepared.comb)
	assert(
		buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)),
		`prepared entry {digit}`
	)
end

-- Interleave independent public keys and use one buffer for two arguments.
local E = require("../../src").ed25519
local seed1, seed2 = buffer.create(32), buffer.fromstring(string.rep("b", 32))
local a, b = assert(E.prepare(public)), assert(E.prepare(E.publicKey(seed2)))
local message = buffer.create(65536)
local sig1, sig2 = E.sign(seed1, message), E.sign(seed2, message)
local original = buffer.tostring(sig1)
for _ = 1, 3 do
	assert(a(message, sig1) and b(message, sig2))
	assert(not b(message, sig1) and not a(message, sig2))
	assert(not a(sig1, sig1))
	assert(buffer.tostring(sig1) == original)
end
print("prepared verification spec passed")

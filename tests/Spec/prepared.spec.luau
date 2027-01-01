--!strict

-- Compare the public comb with the signed-digit path at both ends of the
-- reduced scalar range. Zero and L-1 exercise the extra order addition.
local Ed = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local public = Ed.publicKey(buffer.create(32))
local point = assert(Edwards.decode(public))
local prepared = assert(Ed.prepare(public))

-- The comb is built by the first verification after a signature has verified. Until then
-- the prepared key checks signatures as `verify` does, and failures do not build it.
do
	local message = buffer.fromstring("comb")
	local signature = Ed.sign(buffer.create(32), message)
	local wrong = buffer.fromstring(buffer.tostring(signature))
	buffer.writeu8(wrong, 0, bit32.bxor(buffer.readu8(wrong, 0), 1))
	assert(prepared.comb == nil and prepared.point ~= nil)
	assert(not Ed.verifyPrepared(prepared, message, wrong))
	assert(not Ed.verifyPrepared(prepared, message, wrong))
	assert(prepared.comb == nil and not prepared.verified)
	assert(Ed.verifyPrepared(prepared, message, signature))
	assert(prepared.comb == nil and prepared.verified)
	for _, invalid in { buffer.create(63), buffer.fromstring(string.rep("\255", 64)) } do
		assert(not Ed.verifyPrepared(prepared, message, invalid))
		assert(prepared.comb == nil and prepared.point ~= nil and prepared.verified)
	end
	assert(not Ed.verifyPrepared(prepared, message, wrong))
	assert(prepared.comb ~= nil and prepared.point == nil)
	assert(buffer.len(assert(prepared.comb)) == 72 * 1024)
	assert(Ed.verifyPrepared(prepared, message, signature))
	assert(not Ed.verifyPrepared(prepared, message, wrong))
end
local comb = assert(prepared.comb)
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
		local actual = Edwards.subtractMultipleWithComb(response, challenge, comb)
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
	local comb = Edwards.subtractMultipleWithComb(scalar, zero, comb)
	assert(buffer.tostring(Edwards.encode(joint)) == buffer.tostring(expected), `joint digit {digit}`)
	assert(buffer.tostring(Edwards.encode(comb)) == buffer.tostring(expected), `prepared digit {digit}`)
end

-- Exercise every entry in every table, including the boundaries between
-- tables in the shared batch inversion. The prepared comb starts at bit 1
-- of an odd input. The fixed-base comb starts at bit 5 of an input congruent
-- to 2 modulo 4 with the top two bits clear, so neither path adds or subtracts L.
-- Keep the top tooth fixed and cycle all patterns of the lower teeth.
local function pattern(digit: number, teeth: number, stride: number, start: number): buffer
	local scalar = buffer.create(32)
	buffer.writeu8(scalar, 0, if start == 5 then 2 else 1)
	for tooth = 0, teeth - 2 do
		if bit32.extract(digit, tooth, 1) == 1 then
			for bit = start, start + stride - 1 do
				buffer.writebits(scalar, tooth * stride + bit, 1, 1)
			end
		end
	end
	return scalar
end

for digit = 0, 15 do
	-- Keep the old 52-bit patterns as additional recoding cases.
	for _, scalar in { pattern(digit, 5, 50, 5), pattern(digit, 5, 52, 1) } do
		local expected = assert(Edwards.subtractMultiple(scalar, zero, point))
		local actual = Edwards.multiplyBase(scalar)
		assert(
			buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)),
			`fixed entry {digit}`
		)
	end
end

for digit = 0, 127 do
	local scalar = pattern(digit, 8, 32, 1)
	local expected = assert(Edwards.subtractMultiple(scalar, scalar, point))
	local actual = Edwards.subtractMultipleWithComb(scalar, scalar, comb)
	assert(
		buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)),
		`prepared entry {digit}`
	)
end

-- The first-call path and the comb path agree with `verify` on every single-byte change to
-- a signature and its message, and on signatures whose R or S is out of policy. A verifier
-- marked as having verified a signature is also the state left by an interrupted build.
do
	local seed = buffer.fromstring(string.rep("m", 32))
	local key = Ed.publicKey(seed)
	local combed = assert(Ed.prepare(key))
	combed.verified = true
	local message = buffer.fromstring("first call and comb")
	local signature = Ed.sign(seed, message)
	local function check(data: buffer, candidate: buffer, label: string)
		local expected = Ed.verify(key, data, candidate)
		assert(Ed.verifyPrepared(assert(Ed.prepare(key)), data, candidate) == expected, `first call {label}`)
		assert(Ed.verifyPrepared(combed, data, candidate) == expected, `comb {label}`)
	end
	check(message, signature, "valid")
	assert(combed.comb ~= nil)
	for index = 0, 63 do
		for _, flip in { 0x01, 0x80 } do
			local mutated = buffer.fromstring(buffer.tostring(signature))
			buffer.writeu8(mutated, index, bit32.bxor(buffer.readu8(mutated, index), flip))
			check(message, mutated, `signature byte {index} ^ {flip}`)
		end
	end
	for index = 0, buffer.len(message) - 1 do
		local mutated = buffer.fromstring(buffer.tostring(message))
		buffer.writeu8(mutated, index, bit32.bxor(buffer.readu8(mutated, index), 1))
		check(mutated, signature, `message byte {index}`)
	end
	-- R replaced by the encodings of the identity and a point of order four, and S + L.
	local identity = buffer.fromstring(buffer.tostring(signature))
	buffer.fill(identity, 0, 0, 32)
	buffer.writeu8(identity, 0, 1)
	check(message, identity, "identity R")
	local small = buffer.fromstring(buffer.tostring(signature))
	buffer.fill(small, 0, 0, 32)
	check(message, small, "order-four R")
	local over = buffer.fromstring(buffer.tostring(signature))
	local carry = 0
	for index = 0, 31 do
		local sum = buffer.readu8(over, 32 + index) + buffer.readu8(Edwards.ORDER, index) + carry
		buffer.writeu8(over, 32 + index, sum % 256)
		carry = sum // 256
	end
	check(message, over, "S + L")
	assert(Ed.verifyPrepared(combed, message, signature))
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

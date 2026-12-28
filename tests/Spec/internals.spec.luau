--!strict
-- Values that the public API cannot reach on purpose, or could only reach by breaking the
-- algorithm it belongs to.

local ChaCha20Poly1305 = require("../../src/ChaCha20Poly1305")
local Edwards25519 = require("../../src/Edwards25519")
local Encoding = require("../../src/Encoding")
local Field25519 = require("../../src/Field25519")

local hex = Encoding.hex
local function unhex(text: string): buffer
	return assert(Encoding.unhex(text))
end

-- RFC 8439 appendix A.3, except the two vectors that end in a partial block. Numbers 5 to 11
-- target partial reductions near 2^130 - 5.
local POLY1305: { { string } } = {
	{
		"1",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		"00000000000000000000000000000000",
	},
	{
		"5",
		"0200000000000000000000000000000000000000000000000000000000000000",
		"ffffffffffffffffffffffffffffffff",
		"03000000000000000000000000000000",
	},
	{
		"6",
		"02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
		"02000000000000000000000000000000",
		"03000000000000000000000000000000",
	},
	{
		"7",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
		"05000000000000000000000000000000",
	},
	{
		"8",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
		"00000000000000000000000000000000",
	},
	{
		"9",
		"0200000000000000000000000000000000000000000000000000000000000000",
		"fdffffffffffffffffffffffffffffff",
		"faffffffffffffffffffffffffffffff",
	},
	{
		"10",
		"0100000000000000040000000000000000000000000000000000000000000000",
		"e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000",
		"14000000000000005500000000000000",
	},
	{
		"11",
		"0100000000000000040000000000000000000000000000000000000000000000",
		"e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
		"13000000000000000000000000000000",
	},
}
for _, vector in POLY1305 do
	local tag = ChaCha20Poly1305.poly1305(unhex(vector[2]), unhex(vector[3]))
	assert(hex(tag) == vector[4], `RFC 8439 A.3 vector {vector[1]}`)
end

-- Every value around p = 2^255 - 19 encodes as its remainder.
local function little(low: number, high: number): buffer
	local bytes = buffer.create(32)
	buffer.fill(bytes, 0, high)
	buffer.writeu8(bytes, 0, low)
	buffer.writeu8(bytes, 31, bit32.band(high, 0x7f))
	return bytes
end
for offset = -3, 18 do
	local decoded = Field25519.decode(little(0xed + offset, 0xff))
	local expected = if offset < 0 then little(0xed + offset, 0xff) else little(offset, 0)
	assert(hex(Field25519.encode(decoded)) == hex(expected), `field value p + {offset}`)
	assert(Field25519.isZero(decoded) == (offset == 0), `p + {offset} is zero only at p`)
end

-- Decoding leaves p as 0, so only a sum can hand p itself to `encode`: 2^254 + (2^254 - 19).
for offset = -3, 18 do
	local half = buffer.create(32)
	buffer.writeu8(half, 31, 0x40)
	local other = little(0xed + offset, 0xff)
	buffer.writeu8(other, 31, 0x3f)
	local sum = Field25519.element()
	Field25519.add(sum, Field25519.decode(half), Field25519.decode(other))
	local expected = if offset < 0 then little(0xed + offset, 0xff) else little(offset, 0)
	assert(hex(Field25519.encode(sum)) == hex(expected), `field sum p + {offset}`)

	-- Its negative needs both passes of `encode`: the first one leaves -offset.
	Field25519.negate(sum, sum)
	expected = if offset > 0 then little(0xed - offset, 0xff) else little(-offset, 0)
	assert(hex(Field25519.encode(sum)) == hex(expected), `field value -p - {offset}`)
end

-- A single set bit anywhere is enough to make a value nonzero.
for bit = 0, 254 do
	local bytes = buffer.create(32)
	buffer.writebits(bytes, bit, 1, 1)
	assert(not Field25519.isZero(Field25519.decode(bytes)), `2^{bit} is not zero`)
end

-- A public key must be the canonical encoding of a point. No signature can probe this, since
-- nobody knows a private key for these.
for offset = 0, 18 do
	for _, sign in { 0, 0x80 } do
		local bytes = little(0xed + offset, 0xff)
		buffer.writeu8(bytes, 31, 0x7f + sign)
		assert(Edwards25519.decode(bytes) == nil, `non-canonical y = p + {offset}`)
	end
end
-- x = 0 has no negative.
assert(Edwards25519.decode(unhex("01" .. string.rep("00", 30) .. "80")) == nil, "negative zero, y = 1")
assert(Edwards25519.decode(unhex("ec" .. string.rep("ff", 31))) == nil, "negative zero, y = -1")
assert(Edwards25519.decode(unhex("01" .. string.rep("00", 31))) ~= nil, "the identity itself decodes")
-- y = 2 is not on the curve.
assert(Edwards25519.decode(unhex("02" .. string.rep("00", 31))) == nil, "a point off the curve")

-- Exercise every signed comb position against the independent Montgomery ladder.
-- Its clamping fixes bits 0..2 and 254..255, so also check the full-width
-- recoding via k B = (k mod L) B below.
do
	local nine = buffer.create(32)
	buffer.writeu8(nine, 0, 9)
	local X = require("../../src/X25519")
	for bit = 3, 253 do
		local key = buffer.create(32)
		buffer.writebits(key, bit, 1, 1)
		local before = buffer.tostring(key)
		local expected = assert(X.sharedSecret(key, nine))
		assert(hex(X.publicKey(key)) == hex(expected), `comb bit {bit}`)
		assert(buffer.tostring(key) == before, "comb mutated input")
	end
	local Ed = require("../../src/Ed25519")
	for _, fill in { 0, 1, 85, 170, 254, 255 } do
		local wide = buffer.create(64)
		buffer.fill(wide, 0, fill, 32)
		local reduced = Ed.reduce(wide)
		local key = buffer.create(32)
		buffer.copy(key, 0, wide, 0, 32)
		local actual = Edwards25519.encode(Edwards25519.multiplyBase(key))
		local expected = Edwards25519.encode(Edwards25519.multiplyBase(reduced))
		assert(hex(actual) == hex(expected), `full-width comb {fill}`)
	end
end

-- Paired encoding must match independent inversions, including the identity
-- in either position, identical inputs, and carries beyond bit 255.
do
	local zero, one, high = buffer.create(32), buffer.create(32), buffer.create(32)
	buffer.writeu8(one, 0, 1)
	buffer.fill(high, 0, 255)
	buffer.writeu8(high, 0, 254)
	local scalars = { zero, one, Edwards25519.ORDER, high }
	for _, a in scalars do
		for _, b in scalars do
			local originalA, originalB = hex(a), hex(b)
			local left, right = Edwards25519.encodeBasePair(a, b)
			assert(hex(left) == hex(Edwards25519.encode(Edwards25519.multiplyBase(a))))
			assert(hex(right) == hex(Edwards25519.encode(Edwards25519.multiplyBase(b))))
			assert(hex(a) == originalA and hex(b) == originalB)
			assert(left ~= right and left ~= a and right ~= b)
		end
	end
end

-- Returned coordinates own their buffers even when another product is in flight.
do
	local scalar = buffer.create(32)
	buffer.writeu8(scalar, 0, 1)
	local first = Edwards25519.multiplyBase(scalar)
	local expected = hex(Edwards25519.encode(first))
	buffer.writeu8(scalar, 0, 2)
	local second = Edwards25519.multiplyBase(scalar)
	assert(hex(Edwards25519.encode(second)) ~= expected)
	Edwards25519.wipePoint(second)
	local zero = string.rep("\0", 96)
	for _, coordinate in { second.x, second.y, second.z } do
		assert(buffer.tostring(coordinate) == zero)
	end
	assert(hex(Edwards25519.encode(first)) == expected)
	Edwards25519.wipePoint(first)
end

print("internals spec passed")

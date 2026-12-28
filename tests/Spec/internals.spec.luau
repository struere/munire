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

-- Signed, uncarried multiples of p straddle the encoder's quotient boundary.
-- The low limb changes the borrow without changing the estimate from the top pair.
for multiple = -8, 8 do
	for offset = -3, 3 do
		local value = Field25519.element()
		buffer.writef64(value, 0, offset - 19 * multiple)
		buffer.writef64(value, 88, multiple * 2 ^ 255)
		local expected = if offset < 0 then little(0xed + offset, 0xff) else little(offset, 0)
		assert(hex(Field25519.encode(value)) == hex(expected), `field value {multiple} p + {offset}`)
	end
end

-- Cover each bit on both sides of the paired-limb and output-word boundaries.
for bit = 0, 254 do
	local bytes = buffer.create(32)
	buffer.writebits(bytes, bit, 1, 1)
	assert(hex(Field25519.encode(Field25519.decode(bytes))) == hex(bytes), `field bit {bit}`)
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

	-- Its negative exercises a borrow across the full width.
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

-- ChaCha20Poly1305.WORK must be zero after every call, including reduced-round AEADs,
-- raw stream XOR with partial blocks, truncated inputs, and failed openings.
do
	local key = buffer.create(32)
	local nonce = buffer.create(12)
	local aad = buffer.fromstring("header-1234567890")
	for i = 0, 31 do
		buffer.writeu8(key, i, (i * 13 + 7) % 256)
	end
	for i = 0, 11 do
		buffer.writeu8(nonce, i, (i * 29 + 3) % 256)
	end
	local shortPt = buffer.create(19)
	local longPt = buffer.create(300)
	for i = 0, buffer.len(longPt) - 1 do
		buffer.writeu8(longPt, i, i % 251)
	end
	assert(ChaCha20Poly1305.workIsZero(), "WORK initially zero")
	for _, pair in
		{
			{ name = "chacha8poly1305", seal = ChaCha20Poly1305.seal8, open = ChaCha20Poly1305.open8 },
			{ name = "chacha12poly1305", seal = ChaCha20Poly1305.seal12, open = ChaCha20Poly1305.open12 },
			{ name = "chacha20poly1305", seal = ChaCha20Poly1305.seal, open = ChaCha20Poly1305.open },
		}
	do
		for _, pt in { buffer.create(0), shortPt, longPt } do
			local sealed = pair.seal(key, nonce, pt, aad)
			assert(ChaCha20Poly1305.workIsZero(), `WORK zero after {pair.name}.seal len={buffer.len(pt)}`)
			assert(pair.open(key, nonce, sealed, aad) ~= nil)
			assert(ChaCha20Poly1305.workIsZero(), `WORK zero after {pair.name}.open ok len={buffer.len(pt)}`)
			buffer.writeu8(sealed, buffer.len(sealed) - 1, bit32.bxor(buffer.readu8(sealed, buffer.len(sealed) - 1), 1))
			assert(pair.open(key, nonce, sealed, aad) == nil)
			assert(ChaCha20Poly1305.workIsZero(), `WORK zero after {pair.name}.open fail len={buffer.len(pt)}`)
		end
		assert(pair.open(key, nonce, buffer.create(5), aad) == nil)
		assert(ChaCha20Poly1305.workIsZero(), `WORK zero after {pair.name}.open truncated`)
	end
	for _, pair in
		{
			{ name = "chacha8", xor = ChaCha20Poly1305.xor8 },
			{ name = "chacha12", xor = ChaCha20Poly1305.xor12 },
			{ name = "chacha20", xor = ChaCha20Poly1305.xor20 },
		}
	do
		for _, len in { 0, 1, 63, 64, 65, 300 } do
			pair.xor(key, nonce, buffer.create(len), 0)
			assert(ChaCha20Poly1305.workIsZero(), `WORK zero after {pair.name}.xor len={len}`)
		end
	end
end

print("internals spec passed")

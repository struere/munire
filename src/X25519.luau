--!strict
--!native
--!optimize 2

-- X25519 key agreement (RFC 7748).

local Edwards = require("./Edwards25519")
local Field = require("./Field25519")

local KEY_SIZE = 32
local A24 = 121665

local element, one = Field.element, Field.one
local add, sub, mul, square = Field.add, Field.sub, Field.mul, Field.square
local conditionalSwap = Field.conditionalSwap

local function clamp(privateKey: buffer): buffer
	local scalar = buffer.create(KEY_SIZE)
	buffer.copy(scalar, 0, privateKey)
	buffer.writebits(scalar, 0, 3, 0)
	buffer.writebits(scalar, 254, 2, 1)
	return scalar
end

-- Derives the 32-byte public key for a 32-byte private key. Multiplying the base point on
-- edwards25519 and mapping the result gives the same u as the ladder, several times faster.
local function publicKey(privateKey: buffer): buffer
	local scalar = clamp(privateKey)
	-- A clamped scalar is a multiple of 8 below 8 L, so this is never the identity.
	local point = Edwards.multiplyBase(scalar)
	local public = Edwards.toMontgomery(point)
	buffer.fill(scalar, 0, 0)
	Edwards.wipePoint(point)
	Edwards.wipe()
	return public
end

-- The RFC 7748 Montgomery ladder.
local function ladder(scalar: buffer, peer: buffer): buffer
	local x1 = Field.decode(peer)
	local x2, z2 = one(), element()
	local x3, z3 = Field.decode(peer), one()
	local a, b, c, d, e = element(), element(), element(), element(), element()
	local previous = 0
	for i = 254, 0, -1 do
		local bit = buffer.readbits(scalar, i, 1)
		local swap = bit32.bxor(previous, bit)
		conditionalSwap(swap, x2, x3)
		conditionalSwap(swap, z2, z3)
		previous = bit

		add(a, x2, z2)
		sub(b, x2, z2)
		add(c, x3, z3)
		sub(d, x3, z3)
		mul(d, d, a)
		mul(c, c, b)
		square(a, a)
		square(b, b)
		sub(e, a, b)
		add(x3, d, c)
		square(x3, x3)
		sub(z3, d, c)
		square(z3, z3)
		mul(z3, z3, x1)
		mul(x2, a, b)
		Field.scale(z2, e, A24)
		add(z2, z2, a)
		mul(z2, z2, e)
	end
	conditionalSwap(previous, x2, x3)
	conditionalSwap(previous, z2, z3)

	Field.invert(z2, z2)
	mul(x2, x2, z2)
	local shared = Field.encode(x2)
	for _, secret in { x2, z2, x3, z3, a, b, c, d, e } do
		buffer.fill(secret, 0, 0)
	end
	return shared
end

-- Returns the 32-byte shared secret, or nil when it is all zero because `peer` has small
-- order.
local function sharedSecret(privateKey: buffer, peer: buffer): buffer?
	local scalar = clamp(privateKey)
	local secret = ladder(scalar, peer)
	buffer.fill(scalar, 0, 0)

	local bits = 0
	for offset = 0, KEY_SIZE - 4, 4 do
		bits = bit32.bor(bits, buffer.readu32(secret, offset))
	end
	return if bits == 0 then nil else secret
end

return table.freeze({
	publicKey = publicKey,
	sharedSecret = sharedSecret,
})

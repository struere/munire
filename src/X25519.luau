--!strict
--!native
--!optimize 2

-- X25519 key agreement (RFC 7748).

local Edwards = require("./Edwards25519")
local Field = require("./Field25519")

local KEY_SIZE = 32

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
	local x2, z2 = Field.element(), Field.element()
	Field.ladder(scalar, Field.decode(peer), x2, z2)
	Field.invert(z2, z2)
	Field.mul(x2, x2, z2)
	local shared = Field.encode(x2)
	buffer.fill(x2, 0, 0)
	buffer.fill(z2, 0, 0)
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

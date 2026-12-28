--!strict

-- Authenticated encryption that needs no nonce from the caller.
--
--   sealed  = version (1) || nonce (24) || ciphertext || tag (16)
--   keys    = HKDF-Expand-SHA512(key, "munire encrypt v1", 64), split in half
--   nonce   = HMAC-SHA256(keys[2], len(aad) || len(plaintext) || aad || plaintext || salt),
--             cut to 24 bytes, with both lengths as 64-bit little-endian integers
--   the rest is XChaCha20-Poly1305(keys[1], nonce, plaintext, aad)
--
-- The nonce is a pseudorandom function of everything encrypted, so two different messages
-- never share one in practice, whatever the salt is. The salt only hides that a message was
-- repeated. It should be unique, but nothing else depends on it.

local ChaCha20Poly1305 = require("./ChaCha20Poly1305")
local Hmac = require("./Hmac")

local VERSION = 1
local NONCE_SIZE = 24
local HEADER_SIZE = 1 + NONCE_SIZE
local OVERHEAD = HEADER_SIZE + 16

-- The first block of HKDF-Expand is the MAC of the label and a counter byte of 1.
local LABEL = buffer.fromstring("munire encrypt v1\1")

-- Returns the cipher key, then the nonce key.
local function deriveKeys(key: buffer): buffer
	return Hmac.sha512(key, LABEL)
end

local function slice(source: buffer, offset: number, length: number): buffer
	local out = buffer.create(length)
	buffer.copy(out, 0, source, offset, length)
	return out
end

local function seal(key: buffer, plaintext: buffer, aad: buffer, salt: buffer): buffer
	local keys = deriveKeys(key)
	local nonceKey = slice(keys, 32, 32)
	-- Buffers are far smaller than 2^32 bytes, so the high length words stay zero.
	local lengths = buffer.create(16)
	buffer.writeu32(lengths, 0, buffer.len(aad))
	buffer.writeu32(lengths, 8, buffer.len(plaintext))
	local digest = Hmac.sha256Parts(nonceKey, { lengths, aad, plaintext, salt })

	local sealed = buffer.create(OVERHEAD + buffer.len(plaintext))
	buffer.writeu8(sealed, 0, VERSION)
	buffer.copy(sealed, 1, digest, 0, NONCE_SIZE)
	-- The cipher uses the first 32 bytes of both `keys` and, as its nonce, 24 of `digest`.
	ChaCha20Poly1305.xsealTo(keys, digest, plaintext, aad, sealed, HEADER_SIZE)
	for _, secret in { keys, nonceKey, digest } do
		buffer.fill(secret, 0, 0)
	end
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic.
local function open(key: buffer, sealed: buffer, aad: buffer): buffer?
	if buffer.len(sealed) < OVERHEAD or buffer.readu8(sealed, 0) ~= VERSION then
		return nil
	end
	local keys = deriveKeys(key)
	local plaintext = ChaCha20Poly1305.xopenFrom(keys, sealed, 1, sealed, HEADER_SIZE, aad)
	buffer.fill(keys, 0, 0)
	return plaintext
end

return table.freeze({ seal = seal, open = open })

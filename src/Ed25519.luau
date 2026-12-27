--!strict
--!native
--!optimize 2

-- Pure Ed25519 signatures (RFC 8032, section 5.1).

local Edwards = require("./Edwards25519")
local Sha512 = require("./Sha512")

local KEY_SIZE = 32
local SIGNATURE_SIZE = 64

-- The group order L as base-256 digits, least significant first.
local ORDER: { number } = table.create(KEY_SIZE)
for i = 1, KEY_SIZE do
	ORDER[i] = buffer.readu8(Edwards.ORDER, i - 1)
end

-- Reduces 64 little-endian base-256 digits modulo L into 32 bytes, clearing `digits`.
-- Digits may exceed a byte. Uses 2^252 = 2^252 - L (mod L) to clear one digit at a time.
local function reduce(digits: { number }): buffer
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

	-- Digits now lie in [-128, 127], so what remains above the quotient is less than
	-- 0.97 * 2^252 and the subtraction below lands in [-L, L).
	local quotient = digits[32] // 16
	local carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - quotient * ORDER[j]
		carry = value // 256
		digits[j] = value - carry * 256
	end

	-- The carry is -1 if the subtraction went below zero, in which case L is added back.
	local out = buffer.create(KEY_SIZE)
	local borrow = carry
	carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - borrow * ORDER[j]
		carry = value // 256
		buffer.writeu8(out, j - 1, value - carry * 256)
		digits[j] = 0
	end
	return out
end

-- SHA-512 of the concatenated parts, as a scalar modulo L.
local function hashToScalar(a: buffer, b: buffer, c: buffer?): buffer
	local hasher = Sha512.new()
	hasher:update(a)
	hasher:update(b)
	if c then
		hasher:update(c)
	end
	local digest = Sha512.finish(hasher)
	local digits: { number } = table.create(64, 0)
	for i = 1, 64 do
		digits[i] = buffer.readu8(digest, i - 1)
	end
	buffer.fill(digest, 0, 0)
	return reduce(digits)
end

-- (a b + c) modulo L.
local function multiplyAdd(a: buffer, b: buffer, c: buffer): buffer
	local digits: { number } = table.create(64, 0)
	for i = 0, 31 do
		digits[i + 1] += buffer.readu8(c, i)
		local digit = buffer.readu8(a, i)
		for j = 0, 31 do
			digits[i + j + 1] += digit * buffer.readu8(b, j)
		end
	end
	return reduce(digits)
end

local function isReducedScalar(scalar: buffer): boolean
	for i = KEY_SIZE, 1, -1 do
		local byte = buffer.readu8(scalar, i - 1)
		if byte ~= ORDER[i] then
			return byte < ORDER[i]
		end
	end
	return false
end

local function slice(source: buffer, offset: number): buffer
	local out = buffer.create(KEY_SIZE)
	buffer.copy(out, 0, source, offset, KEY_SIZE)
	return out
end

-- Returns the clamped secret scalar and the nonce prefix.
local function expandSeed(seed: buffer): (buffer, buffer)
	local digest = Sha512.hash(seed)
	buffer.writebits(digest, 0, 3, 0)
	buffer.writebits(digest, 254, 2, 1)
	local secret, prefix = slice(digest, 0), slice(digest, KEY_SIZE)
	buffer.fill(digest, 0, 0)
	return secret, prefix
end

-- Encodes a secret multiple of the base point and wipes what it leaves behind.
local function encodeMultiple(scalar: buffer): buffer
	local point = Edwards.multiplyBase(scalar)
	local bytes = Edwards.encode(point)
	Edwards.wipePoint(point)
	Edwards.wipe()
	return bytes
end

-- Derives the 32-byte public key for a 32-byte secret seed.
local function publicKey(seed: buffer): buffer
	local secret, prefix = expandSeed(seed)
	local public = encodeMultiple(secret)
	buffer.fill(secret, 0, 0)
	buffer.fill(prefix, 0, 0)
	return public
end

-- Returns the 64-byte deterministic signature of `message`. The public key is derived from
-- the seed on every call, so a mismatched key can never leak the secret scalar.
local function sign(seed: buffer, message: buffer): buffer
	local secret, prefix = expandSeed(seed)
	local public = encodeMultiple(secret)
	local nonce = hashToScalar(prefix, message)
	local commitment = encodeMultiple(nonce)
	local challenge = hashToScalar(commitment, public, message)

	local signature = buffer.create(SIGNATURE_SIZE)
	buffer.copy(signature, 0, commitment)
	buffer.copy(signature, KEY_SIZE, multiplyAdd(challenge, secret, nonce))
	buffer.fill(secret, 0, 0)
	buffer.fill(prefix, 0, 0)
	buffer.fill(nonce, 0, 0)
	return signature
end

-- Checks a signature. A key or signature of the wrong length yields false.
--
-- Stricter than RFC 8032 requires: the public key A and commitment R must be canonical
-- encodings of points of order exactly L, and the equation S B = R + k A is checked without
-- multiplying by the cofactor.
local function verify(public: buffer, message: buffer, signature: buffer): boolean
	if buffer.len(public) ~= KEY_SIZE or buffer.len(signature) ~= SIGNATURE_SIZE then
		return false
	end
	local commitment, response = slice(signature, 0), slice(signature, KEY_SIZE)
	if not isReducedScalar(response) then
		return false
	end
	local point = Edwards.decode(public)
	if not point then
		return false
	end
	local expected = Edwards.subtractMultiple(response, hashToScalar(commitment, public, message), point)
	if not expected then
		return false
	end

	-- `expected` has order dividing L. Only the identity among those encodes as 1, and
	-- comparing encodings rejects every non-canonical R.
	local bytes = Edwards.encode(expected)
	local difference, isIdentity = 0, true
	for offset = 0, KEY_SIZE - 4, 4 do
		local word = buffer.readu32(bytes, offset)
		difference = bit32.bor(difference, bit32.bxor(word, buffer.readu32(commitment, offset)))
		isIdentity = isIdentity and word == (if offset == 0 then 1 else 0)
	end
	return difference == 0 and not isIdentity
end

return table.freeze({
	publicKey = publicKey,
	sign = sign,
	verify = verify,
})

--!strict
--!native
--!optimize 2
local Sha256 = require("@self/Sha256")
local Sha512 = require("@self/Sha512")
local Blake2s = require("@self/Blake2s")
local Blake3 = require("@self/Blake3")
local ChaCha20Poly1305 = require("@self/ChaCha20Poly1305")
local Curve25519 = require("@self/Curve25519")
local Ed25519 = require("@self/Ed25519")
local AesGcm = require("@self/AesGcm")
local Native = require("@self/Native")
local Encoding = table.clone(require("@self/Encoding"))
Encoding.base64 = Native.base64 or Encoding.base64
local hash256 = Native.sha256 or Sha256.hash
local hash3 = Native.blake3 or Blake3.hash
local Checksum = require("@self/Checksum")

export type Bytes = string | buffer
export type Hasher = Sha256.Hasher
export type Sha512Hasher = Sha512.Hasher
export type Blake3Hasher = Blake3.Hasher
export type Blake2sHasher = Blake2s.Hasher

local function bytes(value: Bytes): buffer
	return if type(value) == "string" then buffer.fromstring(value) else value
end

local function sha256(message: Bytes): buffer
	return hash256(bytes(message))
end

local function sha512(message: Bytes): buffer
	return Sha512.hash(bytes(message))
end

local function blake2s(message: Bytes): buffer
	return Blake2s.hash(bytes(message))
end

local function blake3(message: Bytes): buffer
	return hash3(bytes(message))
end

local function hashParts(wide: boolean, pad: buffer, data: buffer, info: buffer?, counter: buffer?): buffer
	if wide then
		local state = Sha512.new()
		state:update(pad)
		state:update(data)
		return state:digest()
	end
	local state = Sha256.new()
	state:update(pad)
	state:update(data)
	if info and counter then
		state:update(info)
		state:update(counter)
	end
	return state:digest()
end

-- RFC 2104. Stream the message separately to avoid allocating a padded copy.
local function mac(wide: boolean, key: Bytes, message: Bytes, info: buffer?, counter: buffer?): buffer
	local blockSize = if wide then 128 else 64
	local material = bytes(key)
	if buffer.len(material) > blockSize then
		material = if wide then Sha512.hash(material) else Sha256.hash(material)
	end
	local pad = buffer.create(blockSize)
	buffer.copy(pad, 0, material)
	for offset = 0, blockSize - 4, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), 0x36363636))
	end
	local inner = hashParts(wide, pad, bytes(message), info, counter)
	-- Convert ipad to opad in place (0x36 xor 0x5c).
	for offset = 0, blockSize - 4, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), 0x6a6a6a6a))
	end
	return hashParts(wide, pad, inner, nil, nil)
end

local function hmacSha256(key: Bytes, message: Bytes): buffer
	return mac(false, key, message, nil, nil)
end

local function hmacSha512(key: Bytes, message: Bytes): buffer
	return mac(true, key, message, nil, nil)
end

-- RFC 5869 extract then expand. Stream info separately for every block.
local function hkdfSha256(ikm: Bytes, salt: Bytes, info: Bytes, length: number): buffer
	assert(length >= 0 and length <= 255 * 32 and length % 1 == 0, "HKDF length must be an integer from 0 to 8160")
	local prk = hmacSha256(salt, ikm)
	local context = bytes(info)
	local output = buffer.create(length)
	local previous = buffer.create(0)
	local counter = buffer.create(1)
	for offset = 0, length - 1, 32 do
		buffer.writeu8(counter, 0, offset // 32 + 1)
		previous = mac(false, prk, previous, context, counter)
		buffer.copy(output, offset, previous, 0, math.min(32, length - offset))
	end
	return output
end

local function matches(expected: buffer, tag: buffer): boolean
	-- Always inspect every word of a full tag. Luau gives no timing guarantee.
	local difference = 0
	for offset = 0, buffer.len(expected) - 4, 4 do
		difference = bit32.bor(difference, bit32.bxor(buffer.readu32(expected, offset), buffer.readu32(tag, offset)))
	end
	return difference == 0
end

local function verifyHmacSha256(key: Bytes, message: Bytes, tag: buffer): boolean
	return buffer.len(tag) == 32 and matches(hmacSha256(key, message), tag)
end

local function verifyHmacSha512(key: Bytes, message: Bytes, tag: buffer): boolean
	return buffer.len(tag) == 64 and matches(hmacSha512(key, message), tag)
end

return table.freeze({
	blake3 = blake3,
	newBlake3 = Blake3.new,
	chacha20poly1305 = ChaCha20Poly1305,
	aesgcm = AesGcm,
	ed25519 = Ed25519,
	x25519 = table.freeze({
		publicKey = Curve25519.publicKey,
		sharedSecret = Curve25519.sharedSecret,
	}),
	hmacSha512 = hmacSha512,
	verifyHmacSha512 = verifyHmacSha512,
	sha256 = sha256,
	newSha256 = Sha256.new,
	hmacSha256 = hmacSha256,
	verifyHmacSha256 = verifyHmacSha256,
	encoding = table.freeze(Encoding),
	sha512 = sha512,
	newSha512 = Sha512.new,
	blake2s = blake2s,
	newBlake2s = Blake2s.new,
	hkdfSha256 = hkdfSha256,
	checksum = Checksum,
})

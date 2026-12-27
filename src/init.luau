--!strict
--!native
--!optimize 2
local Sha256 = require("@self/Sha256")
local Sha512 = require("@self/Sha512")
local Blake2s = require("@self/Blake2s")
local Native = require("@self/Native")
local Encoding = table.clone(require("@self/Encoding"))
Encoding.base64 = Native.base64 or Encoding.base64
local hash256 = Native.sha256 or Sha256.hash
local Checksum = require("@self/Checksum")

export type Bytes = string | buffer
export type Hasher = Sha256.Hasher
export type Sha512Hasher = Sha512.Hasher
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

-- RFC 2104. Stream the message separately to avoid allocating a padded copy.
local function mac(key: Bytes, message: Bytes, info: buffer?, counter: buffer?): buffer
	local material = bytes(key)
	if buffer.len(material) > 64 then
		material = Sha256.hash(material)
	end
	local pad = buffer.create(64)
	buffer.copy(pad, 0, material)
	for offset = 0, 60, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), 0x36363636))
	end
	local inner = Sha256.new()
	inner:update(pad)
	inner:update(bytes(message))
	if info and counter then
		inner:update(info)
		inner:update(counter)
	end

	-- Convert ipad to opad in place (0x36 xor 0x5c).
	for offset = 0, 60, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), 0x6a6a6a6a))
	end
	local outer = Sha256.new()
	outer:update(pad)
	outer:update(inner:digest())
	return outer:digest()
end

local function hmacSha256(key: Bytes, message: Bytes): buffer
	return mac(key, message, nil, nil)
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
		previous = mac(prk, previous, context, counter)
		buffer.copy(output, offset, previous, 0, math.min(32, length - offset))
	end
	return output
end

local function verifyHmacSha256(key: Bytes, message: Bytes, tag: buffer): boolean
	if buffer.len(tag) ~= 32 then
		return false
	end
	local expected = hmacSha256(key, message)
	-- Always inspect every word of a full tag. Luau gives no timing guarantee.
	local difference = 0
	for offset = 0, 28, 4 do
		difference = bit32.bor(difference, bit32.bxor(buffer.readu32(expected, offset), buffer.readu32(tag, offset)))
	end
	return difference == 0
end

return table.freeze({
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

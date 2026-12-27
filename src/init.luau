--!strict
--!native
--!optimize 2
local Sha256 = require("@self/Sha256")
local Encoding = require("@self/Encoding")
local Checksum = require("@self/Checksum")

export type Bytes = string | buffer
export type Hasher = Sha256.Hasher

local function bytes(value: Bytes): buffer
	return if type(value) == "string" then buffer.fromstring(value) else value
end

local function sha256(message: Bytes): buffer
	return Sha256.hash(bytes(message))
end

-- RFC 2104. Stream the message separately to avoid allocating a padded copy.
local function hmacSha256(key: Bytes, message: Bytes): buffer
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

	-- Convert ipad to opad in place (0x36 xor 0x5c).
	for offset = 0, 60, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), 0x6a6a6a6a))
	end
	local outer = Sha256.new()
	outer:update(pad)
	outer:update(inner:digest())
	return outer:digest()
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
	encoding = Encoding,
	checksum = Checksum,
})

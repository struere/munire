--!strict
--!native
--!optimize 2

-- HMAC (RFC 2104) with SHA-256 and SHA-512, and HKDF-SHA256 (RFC 5869).
-- Messages are lists of parts, authenticated as if joined, so nothing is concatenated.

local Sha256 = require("./Sha256")
local Sha512 = require("./Sha512")

local HKDF_LIMIT = 255 * 32

local function xorPad(pad: buffer, mask: number)
	for offset = 0, buffer.len(pad) - 4, 4 do
		buffer.writeu32(pad, offset, bit32.bxor(buffer.readu32(pad, offset), mask))
	end
end

local function hashParts(wide: boolean, pad: buffer, parts: { buffer }): buffer
	if wide then
		local hasher = Sha512.new()
		hasher:update(pad)
		for _, part in parts do
			hasher:update(part)
		end
		return Sha512.finish(hasher)
	end
	local hasher = Sha256.new()
	hasher:update(pad)
	for _, part in parts do
		hasher:update(part)
	end
	return Sha256.finish(hasher)
end

local function mac(wide: boolean, key: buffer, parts: { buffer }): buffer
	local pad = buffer.create(if wide then 128 else 64)
	if buffer.len(key) > buffer.len(pad) then
		local digest = if wide then Sha512.hash(key) else Sha256.hash(key)
		buffer.copy(pad, 0, digest)
		buffer.fill(digest, 0, 0)
	else
		buffer.copy(pad, 0, key)
	end

	xorPad(pad, 0x36363636)
	local inner = hashParts(wide, pad, parts)
	-- Convert ipad to opad in place (0x36 xor 0x5c).
	xorPad(pad, 0x6a6a6a6a)
	local tag = hashParts(wide, pad, { inner })
	buffer.fill(pad, 0, 0)
	buffer.fill(inner, 0, 0)
	return tag
end

-- Returns the 32-byte HMAC-SHA256 tag of the joined parts.
local function sha256(key: buffer, parts: { buffer }): buffer
	return mac(false, key, parts)
end

-- Returns the 64-byte HMAC-SHA512 tag of the joined parts.
local function sha512(key: buffer, parts: { buffer }): buffer
	return mac(true, key, parts)
end

-- RFC 5869 extract then expand. `length` must be an integer from 0 to HKDF_LIMIT.
local function hkdfSha256(ikm: buffer, salt: buffer, info: buffer, length: number): buffer
	local extracted = sha256(salt, { ikm })
	local output = buffer.create(length)
	local previous = buffer.create(0)
	local counter = buffer.create(1)
	for offset = 0, length - 1, 32 do
		buffer.writeu8(counter, 0, offset // 32 + 1)
		local block = sha256(extracted, { previous, info, counter })
		buffer.fill(previous, 0, 0)
		previous = block
		buffer.copy(output, offset, block, 0, math.min(32, length - offset))
	end
	buffer.fill(previous, 0, 0)
	buffer.fill(extracted, 0, 0)
	return output
end

return table.freeze({
	HKDF_LIMIT = HKDF_LIMIT,
	sha256 = sha256,
	sha512 = sha512,
	hkdfSha256 = hkdfSha256,
})

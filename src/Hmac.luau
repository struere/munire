--!strict
--!native
--!optimize 2

-- HMAC (RFC 2104) with SHA-256 and SHA-512, and HKDF-SHA256 (RFC 5869).

local Sha256 = require("./Sha256")
local Sha512 = require("./Sha512")

local HKDF_LIMIT = 255 * 32

type Hash = {
	compress: (state: buffer, data: buffer, offset: number, blocks: number) -> (),
	reset: (state: buffer) -> (),
	finish: (state: buffer, data: buffer, offset: number, before: number) -> (),
	hash: (data: buffer) -> buffer,
}

-- Direct SHA-256 upvalues for HKDF so extract/expand skip the Hash table.
local sha256Compress = Sha256.compress
local sha256Reset = Sha256.reset
local sha256FinishRaw = Sha256.finishRaw
local sha256CompressPadded32 = Sha256.compressPadded32
local sha256CompressKey32 = Sha256.compressKey32
local sha256WipeTail = Sha256.wipeTail

-- The padded key. The HMAC and HKDF calls that use it never yield and leave it zero.
local PAD = buffer.create(128)

-- Extract and expand reuse the same state buffers. Calls never yield and wipe them
-- before returning. The expand input has exactly 32 + infoLength + 1 bytes.
local HKDF_INNER = buffer.create(32)
local HKDF_OUTER = buffer.create(32)
local HKDF_STATE = buffer.create(32)
local HKDF_WORK = buffer.create(32)
local HKDF_INPUT = buffer.create(0)

local function xorPad(size: number, mask: number)
	for offset = 0, size - 4, 4 do
		buffer.writeu32(PAD, offset, bit32.bxor(buffer.readu32(PAD, offset), mask))
	end
end

-- Sets both states to those after the key block that the inner and outer hash start with.
local function start(hash: Hash, blockSize: number, key: buffer, inner: buffer, outer: buffer)
	if buffer.len(key) > blockSize then
		local digest = hash.hash(key)
		buffer.copy(PAD, 0, digest)
		buffer.fill(digest, 0, 0)
	else
		buffer.copy(PAD, 0, key)
	end
	xorPad(blockSize, 0x36363636)
	hash.reset(inner)
	hash.compress(inner, PAD, 0, 1)
	-- Convert ipad to opad in place (0x36 xor 0x5c).
	xorPad(blockSize, 0x6a6a6a6a)
	hash.reset(outer)
	hash.compress(outer, PAD, 0, 1)
	buffer.fill(PAD, 0, 0)
end

-- SHA-256 extract start with direct upvalues. PAD is wiped once at the end of HKDF.
local function startExtract(salt: buffer)
	if buffer.len(salt) > 64 then
		-- Hash an oversized HMAC key before applying the pads. The native-word
		-- digest occupies HKDF_WORK until extract overwrites it with the PRK.
		sha256Reset(HKDF_WORK)
		sha256FinishRaw(HKDF_WORK, salt, 0, 0)
		sha256CompressKey32(HKDF_INNER, HKDF_WORK, 0x36363636)
		sha256CompressKey32(HKDF_OUTER, HKDF_WORK, 0x5c5c5c5c)
		return
	end
	-- The previous call left the bytes beyond the key zero.
	buffer.copy(PAD, 0, salt)
	xorPad(64, 0x36363636)
	sha256Reset(HKDF_INNER)
	sha256Compress(HKDF_INNER, PAD, 0, 1)
	xorPad(64, 0x6a6a6a6a)
	sha256Reset(HKDF_OUTER)
	sha256Compress(HKDF_OUTER, PAD, 0, 1)
end

local function mac(hash: Hash, blockSize: number, digestSize: number, key: buffer, message: buffer): buffer
	local inner, outer = buffer.create(digestSize), buffer.create(digestSize)
	start(hash, blockSize, key, inner, outer)
	hash.finish(inner, message, 0, blockSize)
	hash.finish(outer, inner, 0, blockSize)
	buffer.fill(inner, 0, 0)
	return outer
end

-- Returns the 32-byte HMAC-SHA256 tag of `message`.
local function sha256(key: buffer, message: buffer): buffer
	return mac(Sha256, 64, 32, key, message)
end

-- Returns the 64-byte HMAC-SHA512 tag of `message`.
local function sha512(key: buffer, message: buffer): buffer
	return mac(Sha512, 128, 64, key, message)
end

-- Returns the HMAC-SHA256 tag of the joined parts without joining them.
local function sha256Parts(key: buffer, parts: { buffer }): buffer
	local outer = buffer.create(32)
	local hasher = Sha256.new()
	start(Sha256, 64, key, hasher._state, outer)
	hasher._length = 64
	for _, part in parts do
		Sha256.absorb(hasher, part)
	end
	local inner = Sha256.close(hasher)
	Sha256.finish(outer, inner, 0, 64)
	buffer.fill(inner, 0, 0)
	return outer
end

-- Exact-length expand input for `info`. Reused when the next call needs the same size.
local function hkdfInput(infoLength: number): buffer
	local need = 32 + infoLength + 1
	if buffer.len(HKDF_INPUT) ~= need then
		HKDF_INPUT = buffer.create(need)
	end
	return HKDF_INPUT
end

-- RFC 5869 extract then expand. `length` must be an integer from 0 to HKDF_LIMIT.
local function hkdfSha256(ikm: buffer, salt: buffer, info: buffer, length: number): buffer
	local output = buffer.create(length)
	if length == 0 then
		return output
	end
	-- Acquire buffers before writing key material into scratch.
	local infoLength = buffer.len(info)
	local input = hkdfInput(infoLength)
	buffer.copy(input, 32, info)

	startExtract(salt)
	sha256FinishRaw(HKDF_INNER, ikm, 0, 64)
	sha256CompressPadded32(HKDF_OUTER, HKDF_INNER, HKDF_WORK, 0, false)
	sha256CompressKey32(HKDF_INNER, HKDF_WORK, 0x36363636)
	sha256CompressKey32(HKDF_OUTER, HKDF_WORK, 0x5c5c5c5c)

	-- T(1) hashes info || counter only. Every later block hashes the full scratch,
	-- including the previous 32-byte block copied from the output.
	local counterAt = 32 + infoLength
	local counter = 1
	for offset = 0, length - 1, 32 do
		local inputOffset = 32
		if offset > 0 then
			buffer.copy(input, 0, output, offset - 32, 32)
			inputOffset = 0
		end
		buffer.writeu8(input, counterAt, counter)
		counter += 1
		buffer.copy(HKDF_STATE, 0, HKDF_INNER)
		sha256FinishRaw(HKDF_STATE, input, inputOffset, 64)
		local remaining = length - offset
		if remaining >= 32 then
			sha256CompressPadded32(HKDF_OUTER, HKDF_STATE, output, offset, true)
		else
			sha256CompressPadded32(HKDF_OUTER, HKDF_STATE, HKDF_WORK, 0, true)
			buffer.copy(output, offset, HKDF_WORK, 0, remaining)
		end
	end

	buffer.fill(PAD, 0, 0, 64)
	sha256WipeTail()
	buffer.fill(HKDF_WORK, 0, 0)
	buffer.fill(HKDF_INNER, 0, 0)
	buffer.fill(HKDF_OUTER, 0, 0)
	buffer.fill(HKDF_STATE, 0, 0)
	buffer.fill(input, 0, 0)
	return output
end

return table.freeze({
	HKDF_LIMIT = HKDF_LIMIT,
	sha256 = sha256,
	sha512 = sha512,
	sha256Parts = sha256Parts,
	hkdfSha256 = hkdfSha256,
})

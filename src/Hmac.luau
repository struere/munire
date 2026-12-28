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

-- The padded key. Used only within `start`, which never yields and leaves it zero.
local PAD = buffer.create(128)

-- HKDF keeps these across blocks and calls. Extract uses its own scratch, so it cannot
-- clobber expand. Neither path yields, and both wipe before return. The expand input is
-- exact-length: Sha256.finish hashes buffer.len(data) - offset, so a reused scratch must
-- be that long and no longer.
local HKDF_INNER = buffer.create(32)
local HKDF_OUTER = buffer.create(32)
local HKDF_STATE = buffer.create(32)
local HKDF_PRK = buffer.create(32)
local EXTRACT_INNER = buffer.create(32)
local EXTRACT_OUTER = buffer.create(32)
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
		buffer.fill(HKDF_INPUT, 0, 0)
		HKDF_INPUT = buffer.create(need)
	end
	return HKDF_INPUT
end

-- RFC 5869 extract then expand. `length` must be an integer from 0 to HKDF_LIMIT.
local function hkdfSha256(ikm: buffer, salt: buffer, info: buffer, length: number): buffer
	-- Extract into scratch. sha256() would return a fresh buffer; the public HMAC
	-- functions still do. finish's contract is unchanged.
	start(Sha256, 64, salt, EXTRACT_INNER, EXTRACT_OUTER)
	Sha256.finish(EXTRACT_INNER, ikm, 0, 64)
	buffer.copy(HKDF_PRK, 0, EXTRACT_OUTER)
	Sha256.finish(HKDF_PRK, EXTRACT_INNER, 0, 64)
	buffer.fill(EXTRACT_INNER, 0, 0)
	buffer.fill(EXTRACT_OUTER, 0, 0)
	start(Sha256, 64, HKDF_PRK, HKDF_INNER, HKDF_OUTER)

	-- Each block is the MAC of the previous block, `info` and a counter. The first one has no
	-- previous block, so it starts 32 bytes later. The outer digest is written over that
	-- prefix, which is where the next block reads it. Inner and outer stay live across blocks.
	local output = buffer.create(length)
	if length > 0 then
		local infoLength = buffer.len(info)
		local input = hkdfInput(infoLength)
		if infoLength > 0 then
			buffer.copy(input, 32, info)
		end
		for offset = 0, length - 1, 32 do
			buffer.writeu8(input, 32 + infoLength, offset // 32 + 1)
			buffer.copy(HKDF_STATE, 0, HKDF_INNER)
			Sha256.finish(HKDF_STATE, input, if offset == 0 then 32 else 0, 64)
			buffer.copy(input, 0, HKDF_OUTER)
			Sha256.finish(input, HKDF_STATE, 0, 64)
			buffer.copy(output, offset, input, 0, math.min(32, length - offset))
		end
		buffer.fill(input, 0, 0)
	end
	buffer.fill(HKDF_PRK, 0, 0)
	buffer.fill(HKDF_INNER, 0, 0)
	buffer.fill(HKDF_OUTER, 0, 0)
	buffer.fill(HKDF_STATE, 0, 0)
	return output
end

return table.freeze({
	HKDF_LIMIT = HKDF_LIMIT,
	sha256 = sha256,
	sha512 = sha512,
	sha256Parts = sha256Parts,
	hkdfSha256 = hkdfSha256,
})

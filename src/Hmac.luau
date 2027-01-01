--!strict
--!native
--!optimize 2

-- HMAC (RFC 2104) with SHA-256, SHA-384 and SHA-512, HKDF-SHA256 and HKDF-SHA512 (RFC 5869),
-- and PBKDF2 (RFC 8018).

local Sha256 = require("./Sha256")
local Sha512 = require("./Sha512")

local HKDF_LIMIT = 255 * 32
local HKDF512_LIMIT = 255 * 64
local PBKDF2_MAX_ITERATIONS = 0x7fffffff
local PBKDF2_MAX_LENGTH = 0x40000000

type Hash = {
	compress: (state: buffer, data: buffer, offset: number, blocks: number) -> (),
	reset: (state: buffer) -> (),
	finish: (state: buffer, data: buffer, offset: number, before: number) -> (),
	hash: (data: buffer) -> buffer,
}

local bxor, byteswap = bit32.bxor, bit32.byteswap
local readu32, writeu32, writef64 = buffer.readu32, buffer.writeu32, buffer.writef64

-- Direct SHA-256 and SHA-512 upvalues so HKDF and PBKDF2 skip the Hash table.
local sha256Compress = Sha256.compress
local sha256Reset = Sha256.reset
local sha256FinishRaw = Sha256.finishRaw
local sha256WipeTail = Sha256.wipeTail
local sha512Compress = Sha512.compress
local sha512Finish = Sha512.finish

-- The padded key. The HMAC and HKDF calls that use it never yield and leave it zero, but one that
-- was stopped may not have, so each clears the whole block before copying a key there.
local PAD = buffer.create(128)

-- Extract and expand reuse the same state buffers. Calls never yield and wipe them
-- before returning. The expand input has exactly 32 + infoLength + 1 bytes.
local HKDF_INNER = buffer.create(32)
local HKDF_OUTER = buffer.create(32)
local HKDF_STATE = buffer.create(32)
local HKDF_WORK = buffer.create(32)
-- Constant SHA-256 padding suffix for a 32-byte digest after a 64-byte outer key block
-- (bitlen 768). Only bytes 0..31 hold secret data and are wiped before return.
local HKDF_PADDED = buffer.create(64)
buffer.writeu8(HKDF_PADDED, 32, 0x80)
writeu32(HKDF_PADDED, 60, byteswap(768))
local HKDF_INPUT = buffer.create(0)

-- PBKDF2 scratch buffers. Calls never yield and wipe all secret bytes before returning.
local PBKDF2_ACC256 = buffer.create(32)
local PBKDF2_SALT256 = buffer.create(32)
local PBKDF2_TAIL256 = buffer.create(68)

local PBKDF2_INNER512 = buffer.create(64)
local PBKDF2_OUTER512 = buffer.create(64)
local PBKDF2_SALT512 = buffer.create(64)
local PBKDF2_STATE512 = buffer.create(64)
local PBKDF2_WORK512 = buffer.create(64)
local PBKDF2_ACC512 = buffer.create(64)
-- Constant SHA-512 padding suffix for a 64-byte digest after a 128-byte key block
-- (bitlen 1536). Only bytes 0..63 hold secret data and are wiped before return.
local PBKDF2_PADDED512 = buffer.create(128)
buffer.writeu8(PBKDF2_PADDED512, 64, 0x80)
writeu32(PBKDF2_PADDED512, 124, byteswap(1536))
local PBKDF2_TAIL512 = buffer.create(132)
local EMPTY = buffer.create(0)

-- Clears the first 64 bytes of PAD, or all 128 for SHA-512. In native code these stores cost less
-- than a call to buffer.fill.
local function clearPad(blockSize: number)
	local p = PAD
	writef64(p, 0, 0)
	writef64(p, 8, 0)
	writef64(p, 16, 0)
	writef64(p, 24, 0)
	writef64(p, 32, 0)
	writef64(p, 40, 0)
	writef64(p, 48, 0)
	writef64(p, 56, 0)
	if blockSize > 64 then
		writef64(p, 64, 0)
		writef64(p, 72, 0)
		writef64(p, 80, 0)
		writef64(p, 88, 0)
		writef64(p, 96, 0)
		writef64(p, 104, 0)
		writef64(p, 112, 0)
		writef64(p, 120, 0)
	end
end

local function xorPad64(mask: number)
	local p = PAD
	writeu32(p, 0, bxor(readu32(p, 0), mask))
	writeu32(p, 4, bxor(readu32(p, 4), mask))
	writeu32(p, 8, bxor(readu32(p, 8), mask))
	writeu32(p, 12, bxor(readu32(p, 12), mask))
	writeu32(p, 16, bxor(readu32(p, 16), mask))
	writeu32(p, 20, bxor(readu32(p, 20), mask))
	writeu32(p, 24, bxor(readu32(p, 24), mask))
	writeu32(p, 28, bxor(readu32(p, 28), mask))
	writeu32(p, 32, bxor(readu32(p, 32), mask))
	writeu32(p, 36, bxor(readu32(p, 36), mask))
	writeu32(p, 40, bxor(readu32(p, 40), mask))
	writeu32(p, 44, bxor(readu32(p, 44), mask))
	writeu32(p, 48, bxor(readu32(p, 48), mask))
	writeu32(p, 52, bxor(readu32(p, 52), mask))
	writeu32(p, 56, bxor(readu32(p, 56), mask))
	writeu32(p, 60, bxor(readu32(p, 60), mask))
end

local function xorPad(blockSize: number, mask: number)
	xorPad64(mask)
	for offset = 64, blockSize - 4, 4 do
		writeu32(PAD, offset, bxor(readu32(PAD, offset), mask))
	end
end

-- Sets both states to those after the key block that the inner and outer hash start with.
local function start(hash: Hash, blockSize: number, key: buffer, inner: buffer, outer: buffer)
	clearPad(blockSize)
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
	clearPad(blockSize)
end

local function copy32(dst: buffer, src: buffer)
	writeu32(dst, 0, readu32(src, 0))
	writeu32(dst, 4, readu32(src, 4))
	writeu32(dst, 8, readu32(src, 8))
	writeu32(dst, 12, readu32(src, 12))
	writeu32(dst, 16, readu32(src, 16))
	writeu32(dst, 20, readu32(src, 20))
	writeu32(dst, 24, readu32(src, 24))
	writeu32(dst, 28, readu32(src, 28))
end

local function wipe32(b: buffer)
	writef64(b, 0, 0)
	writef64(b, 8, 0)
	writef64(b, 16, 0)
	writef64(b, 24, 0)
end

local function wipe64(b: buffer)
	writef64(b, 0, 0)
	writef64(b, 8, 0)
	writef64(b, 16, 0)
	writef64(b, 24, 0)
	writef64(b, 32, 0)
	writef64(b, 40, 0)
	writef64(b, 48, 0)
	writef64(b, 56, 0)
end

-- Starts inner/outer from a 32-byte native-word key without byteswapping twice.
local function startKey32(key: buffer)
	local p = PAD
	writeu32(p, 0, bxor(byteswap(readu32(key, 0)), 0x36363636))
	writeu32(p, 4, bxor(byteswap(readu32(key, 4)), 0x36363636))
	writeu32(p, 8, bxor(byteswap(readu32(key, 8)), 0x36363636))
	writeu32(p, 12, bxor(byteswap(readu32(key, 12)), 0x36363636))
	writeu32(p, 16, bxor(byteswap(readu32(key, 16)), 0x36363636))
	writeu32(p, 20, bxor(byteswap(readu32(key, 20)), 0x36363636))
	writeu32(p, 24, bxor(byteswap(readu32(key, 24)), 0x36363636))
	writeu32(p, 28, bxor(byteswap(readu32(key, 28)), 0x36363636))
	writeu32(p, 32, 0x36363636)
	writeu32(p, 36, 0x36363636)
	writeu32(p, 40, 0x36363636)
	writeu32(p, 44, 0x36363636)
	writeu32(p, 48, 0x36363636)
	writeu32(p, 52, 0x36363636)
	writeu32(p, 56, 0x36363636)
	writeu32(p, 60, 0x36363636)
	sha256Reset(HKDF_INNER)
	sha256Compress(HKDF_INNER, p, 0, 1)
	xorPad64(0x6a6a6a6a)
	sha256Reset(HKDF_OUTER)
	sha256Compress(HKDF_OUTER, p, 0, 1)
end

-- SHA-256 extract start with direct upvalues. PAD is wiped once at the end of HKDF.
local function startExtract(salt: buffer)
	if buffer.len(salt) > 64 then
		sha256Reset(HKDF_WORK)
		sha256FinishRaw(HKDF_WORK, salt, 0, 0)
		startKey32(HKDF_WORK)
		return
	end
	clearPad(64)
	buffer.copy(PAD, 0, salt)
	xorPad64(0x36363636)
	sha256Reset(HKDF_INNER)
	sha256Compress(HKDF_INNER, PAD, 0, 1)
	xorPad64(0x6a6a6a6a)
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

-- SHA-384 for `start`: SHA-512's compression from SHA-384's initial values. A key longer than
-- a block is hashed to 48 bytes, as RFC 2104 requires.
local SHA384: Hash = {
	compress = Sha512.compress,
	reset = Sha512.reset384,
	finish = Sha512.finish,
	hash = Sha512.hash384,
}

-- Returns the 48-byte HMAC-SHA384 tag of `message`. The inner digest is the first 48 bytes of
-- the inner state, and so is the tag.
local function sha384(key: buffer, message: buffer): buffer
	local inner, outer = buffer.create(64), buffer.create(64)
	start(SHA384, 128, key, inner, outer)
	Sha512.finish(inner, message, 0, 128)
	local digest = buffer.create(48)
	buffer.copy(digest, 0, inner, 0, 48)
	buffer.fill(inner, 0, 0)
	Sha512.finish(outer, digest, 0, 128)
	buffer.fill(digest, 0, 0)
	local tag = buffer.create(48)
	buffer.copy(tag, 0, outer, 0, 48)
	buffer.fill(outer, 0, 0)
	return tag
end

-- RFC 5869 with HMAC-SHA512. `length` must be an integer from 0 to HKDF512_LIMIT. The key
-- states of the pseudorandom key are set up once, then each block hashes T(i - 1), info and i.
local function hkdfSha512(ikm: buffer, salt: buffer, info: buffer, length: number): buffer
	local output = buffer.create(length)
	if length == 0 then
		return output
	end
	local prk = mac(Sha512, 128, 64, salt, ikm)
	local inner, outer = buffer.create(64), buffer.create(64)
	start(Sha512, 128, prk, inner, outer)
	buffer.fill(prk, 0, 0)
	local infoLength = buffer.len(info)
	-- T(i - 1) || info || i, where the first block starts after the empty T(0).
	local input = buffer.create(64 + infoLength + 1)
	buffer.copy(input, 64, info)
	local state, digest = buffer.create(64), buffer.create(64)
	local offset, block = 0, 1
	while offset < length do
		buffer.writeu8(input, 64 + infoLength, block)
		buffer.copy(state, 0, inner)
		Sha512.finish(state, input, if block == 1 then 64 else 0, 128)
		buffer.copy(digest, 0, state)
		buffer.copy(state, 0, outer)
		Sha512.finish(state, digest, 0, 128)
		buffer.copy(input, 0, state)
		local take = math.min(64, length - offset)
		buffer.copy(output, offset, state, 0, take)
		offset += take
		block += 1
	end
	buffer.fill(input, 0, 0)
	buffer.fill(state, 0, 0)
	buffer.fill(digest, 0, 0)
	buffer.fill(inner, 0, 0)
	buffer.fill(outer, 0, 0)
	return output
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

-- Outer HMAC-SHA256 of a 32-byte native-endian inner digest into `state`.
local function compressPadded32(state: buffer, innerState: buffer)
	local p = HKDF_PADDED
	writeu32(p, 0, byteswap(readu32(innerState, 0)))
	writeu32(p, 4, byteswap(readu32(innerState, 4)))
	writeu32(p, 8, byteswap(readu32(innerState, 8)))
	writeu32(p, 12, byteswap(readu32(innerState, 12)))
	writeu32(p, 16, byteswap(readu32(innerState, 16)))
	writeu32(p, 20, byteswap(readu32(innerState, 20)))
	writeu32(p, 24, byteswap(readu32(innerState, 24)))
	writeu32(p, 28, byteswap(readu32(innerState, 28)))
	sha256Compress(state, p, 0, 1)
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
	copy32(HKDF_WORK, HKDF_OUTER)
	compressPadded32(HKDF_WORK, HKDF_INNER)
	startKey32(HKDF_WORK)

	local counterAt = 32 + infoLength
	local inner = HKDF_INNER
	local outer = HKDF_OUTER
	local state = HKDF_STATE
	local work = HKDF_WORK
	local p = HKDF_PADDED

	-- T(1) hashes info || 0x01 only.
	buffer.writeu8(input, counterAt, 1)
	copy32(state, inner)
	sha256FinishRaw(state, input, 32, 64)
	copy32(work, outer)
	writeu32(p, 0, byteswap(readu32(state, 0)))
	writeu32(p, 4, byteswap(readu32(state, 4)))
	writeu32(p, 8, byteswap(readu32(state, 8)))
	writeu32(p, 12, byteswap(readu32(state, 12)))
	writeu32(p, 16, byteswap(readu32(state, 16)))
	writeu32(p, 20, byteswap(readu32(state, 20)))
	writeu32(p, 24, byteswap(readu32(state, 24)))
	writeu32(p, 28, byteswap(readu32(state, 28)))
	sha256Compress(work, p, 0, 1)

	-- Swap the 8 digest words directly into input[0..31] (for T(2)) and output.
	local w0, w1, w2, w3 =
		byteswap(readu32(work, 0)), byteswap(readu32(work, 4)), byteswap(readu32(work, 8)), byteswap(readu32(work, 12))
	local w4, w5, w6, w7 =
		byteswap(readu32(work, 16)),
		byteswap(readu32(work, 20)),
		byteswap(readu32(work, 24)),
		byteswap(readu32(work, 28))
	if length >= 32 then
		writeu32(output, 0, w0)
		writeu32(output, 4, w1)
		writeu32(output, 8, w2)
		writeu32(output, 12, w3)
		writeu32(output, 16, w4)
		writeu32(output, 20, w5)
		writeu32(output, 24, w6)
		writeu32(output, 28, w7)
		if length > 32 then
			writeu32(input, 0, w0)
			writeu32(input, 4, w1)
			writeu32(input, 8, w2)
			writeu32(input, 12, w3)
			writeu32(input, 16, w4)
			writeu32(input, 20, w5)
			writeu32(input, 24, w6)
			writeu32(input, 28, w7)
		end
	else
		writeu32(work, 0, w0)
		writeu32(work, 4, w1)
		writeu32(work, 8, w2)
		writeu32(work, 12, w3)
		writeu32(work, 16, w4)
		writeu32(work, 20, w5)
		writeu32(work, 24, w6)
		writeu32(work, 28, w7)
		buffer.copy(output, 0, work, 0, length)
	end

	-- T(2..N): full blocks write directly to output and next input prefix.
	local counter = 2
	for offset = 32, length - 1, 32 do
		buffer.writeu8(input, counterAt, counter)
		counter += 1
		copy32(state, inner)
		sha256FinishRaw(state, input, 0, 64)
		copy32(work, outer)
		writeu32(p, 0, byteswap(readu32(state, 0)))
		writeu32(p, 4, byteswap(readu32(state, 4)))
		writeu32(p, 8, byteswap(readu32(state, 8)))
		writeu32(p, 12, byteswap(readu32(state, 12)))
		writeu32(p, 16, byteswap(readu32(state, 16)))
		writeu32(p, 20, byteswap(readu32(state, 20)))
		writeu32(p, 24, byteswap(readu32(state, 24)))
		writeu32(p, 28, byteswap(readu32(state, 28)))
		sha256Compress(work, p, 0, 1)

		local remaining = length - offset
		local b0, b1, b2, b3 =
			byteswap(readu32(work, 0)),
			byteswap(readu32(work, 4)),
			byteswap(readu32(work, 8)),
			byteswap(readu32(work, 12))
		local b4, b5, b6, b7 =
			byteswap(readu32(work, 16)),
			byteswap(readu32(work, 20)),
			byteswap(readu32(work, 24)),
			byteswap(readu32(work, 28))
		if remaining >= 32 then
			writeu32(output, offset, b0)
			writeu32(output, offset + 4, b1)
			writeu32(output, offset + 8, b2)
			writeu32(output, offset + 12, b3)
			writeu32(output, offset + 16, b4)
			writeu32(output, offset + 20, b5)
			writeu32(output, offset + 24, b6)
			writeu32(output, offset + 28, b7)
			if remaining > 32 then
				writeu32(input, 0, b0)
				writeu32(input, 4, b1)
				writeu32(input, 8, b2)
				writeu32(input, 12, b3)
				writeu32(input, 16, b4)
				writeu32(input, 20, b5)
				writeu32(input, 24, b6)
				writeu32(input, 28, b7)
			end
		else
			writeu32(work, 0, b0)
			writeu32(work, 4, b1)
			writeu32(work, 8, b2)
			writeu32(work, 12, b3)
			writeu32(work, 16, b4)
			writeu32(work, 20, b5)
			writeu32(work, 24, b6)
			writeu32(work, 28, b7)
			buffer.copy(output, offset, work, 0, remaining)
		end
	end

	clearPad(64)
	wipe32(p)
	sha256WipeTail()
	wipe32(work)
	wipe32(inner)
	wipe32(outer)
	wipe32(state)
	buffer.fill(input, 0, 0)
	return output
end

-- RFC 8018 section 5.2 PBKDF2-HMAC-SHA256. `iterations` is 1..2^31-1, `length` is 1..2^30.
local function pbkdf2Sha256(password: buffer, salt: buffer, iterations: number, length: number): buffer
	local output = buffer.create(length)
	local inner = HKDF_INNER
	local outer = HKDF_OUTER
	local state = HKDF_STATE
	local work = HKDF_WORK
	local p = HKDF_PADDED
	local acc = PBKDF2_ACC256
	local saltState = PBKDF2_SALT256
	local tail = PBKDF2_TAIL256

	startExtract(password)

	local saltLen = buffer.len(salt)
	local saltRem = saltLen % 64
	local saltWhole = saltLen - saltRem
	copy32(saltState, inner)
	if saltWhole > 0 then
		sha256Compress(saltState, salt, 0, saltWhole // 64)
	end
	local tailStart = 64 - saltRem
	if saltRem > 0 then
		buffer.copy(tail, tailStart, salt, saltWhole, saltRem)
	end
	local saltBefore = 64 + saltWhole

	local blockIndex = 1
	for offset = 0, length - 1, 32 do
		writeu32(tail, 64, byteswap(blockIndex))
		blockIndex += 1
		copy32(state, saltState)
		sha256FinishRaw(state, tail, tailStart, saltBefore)
		copy32(work, outer)
		compressPadded32(work, state)

		local w = byteswap(readu32(work, 0))
		writeu32(p, 0, w)
		writeu32(acc, 0, w)
		w = byteswap(readu32(work, 4))
		writeu32(p, 4, w)
		writeu32(acc, 4, w)
		w = byteswap(readu32(work, 8))
		writeu32(p, 8, w)
		writeu32(acc, 8, w)
		w = byteswap(readu32(work, 12))
		writeu32(p, 12, w)
		writeu32(acc, 12, w)
		w = byteswap(readu32(work, 16))
		writeu32(p, 16, w)
		writeu32(acc, 16, w)
		w = byteswap(readu32(work, 20))
		writeu32(p, 20, w)
		writeu32(acc, 20, w)
		w = byteswap(readu32(work, 24))
		writeu32(p, 24, w)
		writeu32(acc, 24, w)
		w = byteswap(readu32(work, 28))
		writeu32(p, 28, w)
		writeu32(acc, 28, w)

		for _ = 2, iterations do
			copy32(state, inner)
			sha256Compress(state, p, 0, 1)
			writeu32(p, 0, byteswap(readu32(state, 0)))
			writeu32(p, 4, byteswap(readu32(state, 4)))
			writeu32(p, 8, byteswap(readu32(state, 8)))
			writeu32(p, 12, byteswap(readu32(state, 12)))
			writeu32(p, 16, byteswap(readu32(state, 16)))
			writeu32(p, 20, byteswap(readu32(state, 20)))
			writeu32(p, 24, byteswap(readu32(state, 24)))
			writeu32(p, 28, byteswap(readu32(state, 28)))
			copy32(work, outer)
			sha256Compress(work, p, 0, 1)

			w = byteswap(readu32(work, 0))
			writeu32(p, 0, w)
			writeu32(acc, 0, bxor(readu32(acc, 0), w))
			w = byteswap(readu32(work, 4))
			writeu32(p, 4, w)
			writeu32(acc, 4, bxor(readu32(acc, 4), w))
			w = byteswap(readu32(work, 8))
			writeu32(p, 8, w)
			writeu32(acc, 8, bxor(readu32(acc, 8), w))
			w = byteswap(readu32(work, 12))
			writeu32(p, 12, w)
			writeu32(acc, 12, bxor(readu32(acc, 12), w))
			w = byteswap(readu32(work, 16))
			writeu32(p, 16, w)
			writeu32(acc, 16, bxor(readu32(acc, 16), w))
			w = byteswap(readu32(work, 20))
			writeu32(p, 20, w)
			writeu32(acc, 20, bxor(readu32(acc, 20), w))
			w = byteswap(readu32(work, 24))
			writeu32(p, 24, w)
			writeu32(acc, 24, bxor(readu32(acc, 24), w))
			w = byteswap(readu32(work, 28))
			writeu32(p, 28, w)
			writeu32(acc, 28, bxor(readu32(acc, 28), w))
		end

		buffer.copy(output, offset, acc, 0, math.min(32, length - offset))
	end

	clearPad(64)
	wipe32(p)
	sha256WipeTail()
	wipe32(work)
	wipe32(inner)
	wipe32(outer)
	wipe32(state)
	wipe32(acc)
	wipe32(saltState)
	buffer.fill(tail, 0, 0)
	return output
end

-- RFC 8018 section 5.2 PBKDF2-HMAC-SHA512. `iterations` is 1..2^31-1, `length` is 1..2^30.
local function pbkdf2Sha512(password: buffer, salt: buffer, iterations: number, length: number): buffer
	local output = buffer.create(length)
	local inner = PBKDF2_INNER512
	local outer = PBKDF2_OUTER512
	local state = PBKDF2_STATE512
	local work = PBKDF2_WORK512
	local p = PBKDF2_PADDED512
	local acc = PBKDF2_ACC512
	local saltState = PBKDF2_SALT512
	local tail = PBKDF2_TAIL512

	start(Sha512, 128, password, inner, outer)

	local saltLen = buffer.len(salt)
	local saltRem = saltLen % 128
	local saltWhole = saltLen - saltRem
	buffer.copy(saltState, 0, inner, 0, 64)
	if saltWhole > 0 then
		sha512Compress(saltState, salt, 0, saltWhole // 128)
	end
	local tailStart = 128 - saltRem
	if saltRem > 0 then
		buffer.copy(tail, tailStart, salt, saltWhole, saltRem)
	end
	local saltBefore = 128 + saltWhole

	local blockIndex = 1
	for offset = 0, length - 1, 64 do
		writeu32(tail, 128, byteswap(blockIndex))
		blockIndex += 1
		buffer.copy(state, 0, saltState, 0, 64)
		sha512Finish(state, tail, tailStart, saltBefore)
		buffer.copy(p, 0, state, 0, 64)
		buffer.copy(work, 0, outer, 0, 64)
		sha512Compress(work, p, 0, 1)

		for k = 0, 60, 4 do
			local w = byteswap(readu32(work, k))
			writeu32(p, k, w)
			writeu32(acc, k, w)
		end

		for _ = 2, iterations do
			buffer.copy(state, 0, inner, 0, 64)
			sha512Compress(state, p, 0, 1)
			for k = 0, 60, 4 do
				writeu32(p, k, byteswap(readu32(state, k)))
			end
			buffer.copy(work, 0, outer, 0, 64)
			sha512Compress(work, p, 0, 1)
			for k = 0, 60, 4 do
				local w = byteswap(readu32(work, k))
				writeu32(p, k, w)
				writeu32(acc, k, bxor(readu32(acc, k), w))
			end
		end

		buffer.copy(output, offset, acc, 0, math.min(64, length - offset))
	end

	-- Wipe Sha512's internal scratch buffer after direct compress calls.
	sha512Finish(work, EMPTY, 0, 0)
	wipe64(p)
	wipe64(work)
	wipe64(inner)
	wipe64(outer)
	wipe64(state)
	wipe64(acc)
	wipe64(saltState)
	buffer.fill(tail, 0, 0)
	return output
end

return table.freeze({
	HKDF_LIMIT = HKDF_LIMIT,
	HKDF512_LIMIT = HKDF512_LIMIT,
	PBKDF2_MAX_ITERATIONS = PBKDF2_MAX_ITERATIONS,
	PBKDF2_MAX_LENGTH = PBKDF2_MAX_LENGTH,
	sha256 = sha256,
	sha384 = sha384,
	sha512 = sha512,
	sha256Parts = sha256Parts,
	hkdfSha256 = hkdfSha256,
	hkdfSha512 = hkdfSha512,
	pbkdf2Sha256 = pbkdf2Sha256,
	pbkdf2Sha512 = pbkdf2Sha512,
})

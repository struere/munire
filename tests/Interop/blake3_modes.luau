--!strict
-- Standalone BLAKE3 modes interop harness (no @lune imports).
-- Exercises blake3Xof, blake3Keyed, verifyBlake3Keyed, blake3DeriveKey,
-- newBlake3Keyed, and newBlake3DeriveKey against blake3_modes_kat_vectors.luau.
-- Verified by tests/Interop/blake3_modes.py against tests/Interop/blake3_modes_kat_vectors.json.

local Munire = require("../../src")
local vectors = require("./blake3_modes_kat_vectors")

local Encoding = Munire.encoding
local hex = Encoding.hex
local unhex = Encoding.unhex

local function asBytes(b: buffer, useBuffer: boolean): Munire.Bytes
	if useBuffer then
		return b
	end
	return buffer.tostring(b)
end

local function pattern(len: number): buffer
	local b = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(b, i, i % 251)
	end
	return b
end

local function binaryBytes(len: number, seed: number): buffer
	local b = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(b, i, (i * 173 + seed) % 256)
	end
	return b
end

local keyBuf = unhex(vectors.key)
local ctxBuf = unhex(vectors.context)
local outLen = vectors.officialOutLen

-- 1. Official BLAKE3 test vectors (default XOF, keyed_hash, verify, derive_key).
for i, inputLen in vectors.officialInputLens do
	local useBuf = (i % 2 == 1)
	local input = asBytes(pattern(inputLen), useBuf)
	local key = asBytes(keyBuf, useBuf)
	local ctx = asBytes(ctxBuf, useBuf)

	print(`official:xof:{inputLen}|{hex(Munire.blake3Xof(input, outLen))}`)
	local keyedFull = Munire.blake3Keyed(key, input, outLen)
	print(`official:keyed131:{inputLen}|{hex(keyedFull)}`)
	local keyed32 = Munire.blake3Keyed(key, input)
	print(`official:keyed32:{inputLen}|{hex(keyed32)}`)
	local ok = Munire.verifyBlake3Keyed(key, input, asBytes(keyed32, not useBuf))
	print(`official:verify32:{inputLen}|{if ok then "true" else "false"}`)
	print(`official:derive131:{inputLen}|{hex(Munire.blake3DeriveKey(ctx, input, outLen))}`)
	print(`official:derive32:{inputLen}|{hex(Munire.blake3DeriveKey(ctx, input))}`)
end

-- 2. Extra output-length cases across all three modes.
for i, case in vectors.lengthCases do
	local useBuf = (i % 2 == 1)
	local input = asBytes(pattern(case.inputLen), useBuf)
	local out: buffer
	if case.mode == "hash" then
		out = Munire.blake3Xof(input, case.outLen)
	elseif case.mode == "keyed_hash" then
		out = Munire.blake3Keyed(asBytes(keyBuf, useBuf), input, case.outLen)
	elseif case.mode == "derive_key" then
		out = Munire.blake3DeriveKey(asBytes(ctxBuf, useBuf), input, case.outLen)
	else
		error(`unknown mode: {case.mode}`)
	end
	print(`length:{case.mode}:{case.inputLen}:{case.outLen}|{hex(out)}`)
end

-- 3. Context-length and non-ASCII UTF-8 context cases.
for i, case in vectors.contextCases do
	local useBuf = (i % 2 == 1)
	local ctx = asBytes(unhex(case.context), useBuf)
	local mat = asBytes(binaryBytes(case.materialLen, 0x19), not useBuf)
	local out = Munire.blake3DeriveKey(ctx, mat, case.outLen)
	print(`context:{case.name}|{hex(out)}`)
end

-- 4. Streaming split-point cases for newBlake3Keyed and newBlake3DeriveKey.
for i, case in vectors.splitCases do
	local useBuf = (i % 2 == 1)
	local total = 0
	for _, sz in case.splits do
		total += sz
	end
	local input = pattern(total)
	local hasher: Munire.Hasher
	if case.mode == "keyed" then
		hasher = Munire.newBlake3Keyed(asBytes(unhex(case.key), useBuf))
	elseif case.mode == "derive" then
		hasher = Munire.newBlake3DeriveKey(asBytes(unhex(case.context), useBuf))
	else
		error(`unknown split mode: {case.mode}`)
	end
	local off = 0
	for _, sz in case.splits do
		local slice = buffer.create(sz)
		if sz > 0 then
			buffer.copy(slice, 0, input, off, sz)
		end
		hasher:update(asBytes(slice, useBuf))
		off += sz
	end
	print(`split:{case.name}|{hex(hasher:digest())}`)
end

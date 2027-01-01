--!strict
--!native
--!optimize 2

-- BLAKE3 hashing, keyed hashing and key derivation over buffers.

local Input = require("./Input")

local BLOCK_SIZE = 64
local CHUNK_BLOCKS = 16
local CHUNK_SIZE = 1024
local DIGEST_SIZE = 32
-- Chaining values held for completed subtrees; enough for 2^64 bytes.
local MAX_DEPTH = 54

local CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
local KEYED_HASH, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 16, 32, 64

local bor, bxor, rrotate = bit32.bor, bit32.bxor, bit32.rrotate
local readu32, writeu32, writeu8 = buffer.readu32, buffer.writeu32, buffer.writeu8
local readf64, writef64 = buffer.readf64, buffer.writef64

-- stylua: ignore
local IV: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

local IV_BUFFER = buffer.create(DIGEST_SIZE)
for i, word in IV do
	writeu32(IV_BUFFER, (i - 1) * 4, word)
end

-- Working space of `compress`, which never yields, writes all it reads first and leaves it
-- zero: the block, then the counter, block length and flags, then the chaining value. Having
-- everything at constant offsets of one buffer frees registers for the state. The last eight
-- bytes stay unused, so that a write there does no harm.
local SCRATCH = buffer.create(120)
local BARRIER = buffer.len(SCRATCH) - 1

-- Compresses `blocks` consecutive blocks of `data` from `offset`, starting with the chaining
-- value `cv`, and writes the resulting one to `out` at `outOffset`. The first block gets
-- `flags`, intermediate blocks keep its mode bits, and the last of several gets `lastFlags`.
local function compress(
	cv: buffer,
	data: buffer,
	offset: number,
	blocks: number,
	counter: number,
	blockLength: number,
	flags: number,
	lastFlags: number,
	out: buffer,
	outOffset: number
)
	local m, barrier = SCRATCH, BARRIER
	writeu32(m, 64, counter % 0x100000000)
	writeu32(m, 68, counter // 0x100000000)
	writeu32(m, 72, blockLength)
	writeu32(m, 76, flags)
	writef64(m, 80, readf64(cv, 0))
	writef64(m, 88, readf64(cv, 8))
	writef64(m, 96, readf64(cv, 16))
	writef64(m, 104, readf64(cv, 24))

	local last = offset + (blocks - 1) * BLOCK_SIZE
	for at = offset, last, BLOCK_SIZE do
		if at == last and blocks > 1 then
			writeu32(m, 76, lastFlags)
		end
		writef64(m, 0, readf64(data, at))
		writef64(m, 8, readf64(data, at + 8))
		writef64(m, 16, readf64(data, at + 16))
		writef64(m, 24, readf64(data, at + 24))
		writef64(m, 32, readf64(data, at + 32))
		writef64(m, 40, readf64(data, at + 40))
		writef64(m, 48, readf64(data, at + 48))
		writef64(m, 56, readf64(data, at + 56))
		writeu8(m, barrier, 0)

		local v0, v1, v2, v3 = readu32(m, 80), readu32(m, 84), readu32(m, 88), readu32(m, 92)
		local v4, v5, v6, v7 = readu32(m, 96), readu32(m, 100), readu32(m, 104), readu32(m, 108)
		local v8, v9, v10, v11 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local v12, v13, v14, v15 = readu32(m, 64), readu32(m, 68), readu32(m, 72), readu32(m, 76)

		-- BEGIN GENERATED: tools/gen_arx.py
		v0 = bor(bor(v0 + readu32(m, 0), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 4), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 8), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 12), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 16), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 20), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 24), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 28), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 32), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 36), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 40), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 44), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 48), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 52), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 56), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 60), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 8), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 24), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 12), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 40), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 28), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 0), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 16), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 52), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 4), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 44), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 48), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 20), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 36), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 56), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 60), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 32), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 12), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 16), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 40), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 48), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 52), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 8), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 28), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 56), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 24), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 20), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 36), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 0), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 44), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 60), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 32), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 4), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 40), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 28), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 48), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 36), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 56), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 12), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 52), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 60), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 16), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 0), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 44), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 8), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 20), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 32), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 4), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 24), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 48), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 52), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 36), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 44), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 60), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 40), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 56), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 32), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 28), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 8), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 20), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 12), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 0), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 4), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 24), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 16), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 36), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 56), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 44), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 20), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 32), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 48), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 60), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 4), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 52), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 12), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 0), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 40), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 8), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 24), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 16), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 28), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)

		writeu8(m, barrier, 0)
		v0 = bor(bor(v0 + readu32(m, 44), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = bor(bor(v0 + readu32(m, 60), 0) + v4, 0)
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = bor(bor(v1 + readu32(m, 20), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = bor(bor(v1 + readu32(m, 0), 0) + v5, 0)
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = bor(bor(v2 + readu32(m, 4), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = bor(bor(v2 + readu32(m, 36), 0) + v6, 0)
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = bor(bor(v3 + readu32(m, 32), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = bor(bor(v3 + readu32(m, 24), 0) + v7, 0)
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = rrotate(bxor(v7, v11), 7)
		v0 = bor(bor(v0 + readu32(m, 56), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = bor(bor(v0 + readu32(m, 40), 0) + v5, 0)
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = bor(bor(v1 + readu32(m, 8), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = bor(bor(v1 + readu32(m, 48), 0) + v6, 0)
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = bor(bor(v2 + readu32(m, 12), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = bor(bor(v2 + readu32(m, 16), 0) + v7, 0)
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = bor(bor(v3 + readu32(m, 28), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = bor(bor(v3 + readu32(m, 52), 0) + v4, 0)
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = rrotate(bxor(v4, v9), 7)
		-- END GENERATED

		writeu32(m, 80, bxor(v0, v8))
		writeu32(m, 84, bxor(v1, v9))
		writeu32(m, 88, bxor(v2, v10))
		writeu32(m, 92, bxor(v3, v11))
		writeu32(m, 96, bxor(v4, v12))
		writeu32(m, 100, bxor(v5, v13))
		writeu32(m, 104, bxor(v6, v14))
		writeu32(m, 108, bxor(v7, v15))
		writeu32(m, 76, bit32.band(readu32(m, 76), 0x70))
	end

	writef64(out, outOffset, readf64(m, 80))
	writef64(out, outOffset + 8, readf64(m, 88))
	writef64(out, outOffset + 16, readf64(m, 96))
	writef64(out, outOffset + 24, readf64(m, 104))
	writef64(m, 0, 0)
	writef64(m, 8, 0)
	writef64(m, 16, 0)
	writef64(m, 24, 0)
	writef64(m, 32, 0)
	writef64(m, 40, 0)
	writef64(m, 48, 0)
	writef64(m, 56, 0)
	writef64(m, 64, 0)
	writef64(m, 72, 0)
	writef64(m, 80, 0)
	writef64(m, 88, 0)
	writef64(m, 96, 0)
	writef64(m, 104, 0)
end

-- Compresses whole chunk number `index`, once more input is known to follow it, and puts its
-- chaining value on `stack`, which holds `depth` others. Returns the new depth.
local function pushChunk(
	stack: buffer,
	depth: number,
	data: buffer,
	offset: number,
	index: number,
	key: buffer,
	mode: number
): number
	compress(
		key,
		data,
		offset,
		CHUNK_BLOCKS,
		index,
		BLOCK_SIZE,
		mode + CHUNK_START,
		mode + CHUNK_END,
		stack,
		depth * DIGEST_SIZE
	)
	return depth + 1
end

-- Each trailing zero bit of the chunk count completes one subtree. Its two halves are next to
-- each other on the stack, just as in a parent block. Returns the new depth.
local function merge(stack: buffer, depth: number, chunks: number, key: buffer, mode: number): number
	while chunks % 2 == 0 do
		depth -= 1
		local at = (depth - 1) * DIGEST_SIZE
		compress(key, stack, at, 1, 0, BLOCK_SIZE, mode + PARENT, 0, stack, at)
		chunks //= 2
	end
	return depth
end

-- Byte offsets of the message words in each of the seven rounds, for extended output.
local SCHEDULE = buffer.create(7 * 16)
do
	local permutation = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 }
	for i = 0, 15 do
		writeu8(SCHEDULE, i, 4 * i)
	end
	for at = 16, 96, 16 do
		for i, word in permutation do
			writeu8(SCHEDULE, at + i - 1, buffer.readu8(SCHEDULE, at - 16 + word))
		end
	end
end

-- Four fixed state offsets per mix, in column order followed by diagonal order.
local STATE_OFFSETS = buffer.create(8 * 4)
for mix = 0, 7 do
	local column, step = mix % 4, mix // 4
	for row = 0, 3 do
		writeu8(STATE_OFFSETS, mix * 4 + row, row * 16 + (column + step * row) % 4 * 4)
	end
end

-- Only extended output needs the second half of the state. Run the same root block
-- for every output counter. Even the longest Luau buffer needs only the low word.
local function extend(cv: buffer, block: buffer, blockLength: number, flags: number, out: buffer, v: buffer)
	local offsets, schedule = STATE_OFFSETS, SCHEDULE
	local length = buffer.len(out)
	for at = 0, length - 1, BLOCK_SIZE do
		buffer.copy(v, 0, cv)
		buffer.copy(v, 32, IV_BUFFER, 0, 16)
		writeu32(v, 48, at // BLOCK_SIZE)
		writeu32(v, 52, 0)
		writeu32(v, 56, blockLength)
		writeu32(v, 60, flags)
		for pair = 0, 110, 2 do
			local positions = readu32(offsets, bit32.band(pair * 2, 31))
			local i, j = bit32.band(positions, 255), bit32.extract(positions, 8, 8)
			local k, l = bit32.extract(positions, 16, 8), bit32.rshift(positions, 24)
			local a, b, c, d = readu32(v, i), readu32(v, j), readu32(v, k), readu32(v, l)
			a = bor(a + b + readu32(block, buffer.readu8(schedule, pair)), 0)
			d = rrotate(bxor(d, a), 16)
			c = bor(c + d, 0)
			b = rrotate(bxor(b, c), 12)
			a = bor(a + b + readu32(block, buffer.readu8(schedule, pair + 1)), 0)
			d = rrotate(bxor(d, a), 8)
			c = bor(c + d, 0)
			b = rrotate(bxor(b, c), 7)
			writeu32(v, i, a)
			writeu32(v, j, b)
			writeu32(v, k, c)
			writeu32(v, l, d)
		end
		for i = 0, 28, 4 do
			local high = readu32(v, i + 32)
			writeu32(v, i, bxor(readu32(v, i), high))
			writeu32(v, i + 32, bxor(high, readu32(cv, i)))
		end
		buffer.copy(out, at, v, 0, math.min(BLOCK_SIZE, length - at))
	end
	buffer.fill(v, 0, 0)
end

-- Close the tree, keeping the final node uncompressed until the output step. `parent` is the
-- caller's 64 bytes for parent nodes, which this clears on return, and may be `block`.
local function root(
	stack: buffer,
	depth: number,
	cv: buffer,
	block: buffer,
	counter: number,
	blockLength: number,
	flags: number,
	out: buffer,
	key: buffer,
	mode: number,
	parent: buffer,
	extended: buffer?
)
	if depth > 0 then
		compress(cv, block, 0, 1, counter, blockLength, flags, 0, parent, DIGEST_SIZE)
		for level = depth - 1, 1, -1 do
			buffer.copy(parent, 0, stack, level * DIGEST_SIZE, DIGEST_SIZE)
			compress(key, parent, 0, 1, 0, BLOCK_SIZE, mode + PARENT, 0, parent, DIGEST_SIZE)
		end
		buffer.copy(parent, 0, stack, 0, DIGEST_SIZE)
		cv, block, blockLength, flags = key, parent, BLOCK_SIZE, mode + PARENT
	end
	if buffer.len(out) == DIGEST_SIZE then
		compress(cv, block, 0, 1, 0, blockLength, flags + ROOT, 0, out, 0)
	elseif buffer.len(out) < DIGEST_SIZE then
		-- compress reads the entire input before writing, so the digest can reuse it.
		compress(cv, block, 0, 1, 0, blockLength, flags + ROOT, 0, parent, 0)
		buffer.copy(out, 0, parent, 0, buffer.len(out))
	else
		extend(cv, block, blockLength, flags + ROOT, out, extended :: buffer)
	end
	-- This may hold message bytes, chaining values or the untruncated digest.
	buffer.fill(parent, 0, 0)
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_key: buffer?, -- nil selects the IV without exposing the shared buffer.
	_mode: number,
	_cv: buffer, -- Chaining value of the current chunk.
	_pending: buffer, -- Input bytes of the current chunk not yet compressed, zero padded.
	_pendingLength: number, -- At most BLOCK_SIZE; a full block waits in case it is the last.
	_blocks: number, -- Blocks compressed in the current chunk.
	_chunk: number, -- Index of the current chunk.
	_stack: buffer, -- Chaining values of completed subtrees, largest first.
	_depth: number,
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs `data`. A buffer is not retained or modified.
function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	local data = Input.bytes(message, "Hasher:update", "data")
	local size = buffer.len(data)
	local cv, pending, stack = self._cv, self._pending, self._stack
	local mode = self._mode
	local key = if mode == 0 then IV_BUFFER else self._key :: buffer
	local offset = 0

	while offset < size do
		-- The final block needs a flag, so only compress once more input follows it.
		if self._pendingLength == BLOCK_SIZE then
			local blocks = self._blocks
			local flags =
				bor(mode, if blocks == 0 then CHUNK_START else 0, if blocks == CHUNK_BLOCKS - 1 then CHUNK_END else 0)
			compress(cv, pending, 0, 1, self._chunk, BLOCK_SIZE, flags, 0, cv, 0)
			buffer.fill(pending, 0, 0)
			self._pendingLength = 0
			self._blocks = blocks + 1
			if self._blocks == CHUNK_BLOCKS then
				buffer.copy(stack, self._depth * DIGEST_SIZE, cv)
				self._chunk += 1
				self._depth = merge(stack, self._depth + 1, self._chunk, key, mode)
				self._blocks = 0
				buffer.copy(cv, 0, key)
			end
		end

		-- Compress directly from the input as long as more of it follows.
		if self._pendingLength == 0 then
			while self._blocks == 0 and size - offset > CHUNK_SIZE do
				local depth = pushChunk(stack, self._depth, data, offset, self._chunk, key, mode)
				self._chunk += 1
				self._depth = merge(stack, depth, self._chunk, key, mode)
				offset += CHUNK_SIZE
			end
			local blocks = math.min(CHUNK_BLOCKS - 1 - self._blocks, (size - offset - 1) // BLOCK_SIZE)
			if blocks > 0 then
				local flags = if self._blocks == 0 then mode + CHUNK_START else mode
				compress(cv, data, offset, blocks, self._chunk, BLOCK_SIZE, flags, mode, cv, 0)
				self._blocks += blocks
				offset += blocks * BLOCK_SIZE
			end
		end

		local count = math.min(BLOCK_SIZE - self._pendingLength, size - offset)
		buffer.copy(pending, self._pendingLength, data, offset, count)
		self._pendingLength += count
		offset += count
	end
end

-- Returns the 32-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local out = buffer.create(DIGEST_SIZE)
	local flags = self._mode + (if self._blocks == 0 then CHUNK_START + CHUNK_END else CHUNK_END)
	if self._depth == 0 then
		compress(self._cv, self._pending, 0, 1, 0, self._pendingLength, flags + ROOT, 0, out, 0)
		return out
	end
	root(
		self._stack,
		self._depth,
		self._cv,
		self._pending,
		self._chunk,
		self._pendingLength,
		flags,
		out,
		if self._mode == 0 then IV_BUFFER else self._key :: buffer,
		self._mode,
		buffer.create(BLOCK_SIZE),
		nil
	)
	return out
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Blake3 = {}

function Blake3.new(): Hasher
	local cv = buffer.create(DIGEST_SIZE)
	buffer.copy(cv, 0, IV_BUFFER)
	return setmetatable({
		_mode = 0,
		_cv = cv,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_blocks = 0,
		_chunk = 0,
		_stack = buffer.create(MAX_DEPTH * DIGEST_SIZE),
		_depth = 0,
	}, Hasher)
end

local function hashBytes(data: buffer, key: buffer, mode: number, size: number): buffer
	local length = buffer.len(data)
	local out = buffer.create(size)
	-- Reserve the last chunk and its last block, and allocate everything before the
	-- first compression puts key-dependent chaining values on the stack.
	local chunk = if length > CHUNK_SIZE then (length - 1) // CHUNK_SIZE else 0
	local offset = chunk * CHUNK_SIZE
	local blocks = if length > 0 then (length - offset - 1) // BLOCK_SIZE else 0
	local remaining = length - offset - blocks * BLOCK_SIZE
	local direct = chunk == 0 and remaining == BLOCK_SIZE and size == DIGEST_SIZE
	local block = if direct then data else buffer.create(BLOCK_SIZE)
	local intermediate = if blocks > 0 and size ~= DIGEST_SIZE then buffer.create(DIGEST_SIZE) else out
	local extended = if size > DIGEST_SIZE then buffer.create(BLOCK_SIZE) else nil
	-- Every chunk but the last is whole. A message of one chunk needs no stack.
	local stack, depth = out, 0
	if chunk > 0 then
		-- The most values that ever wait is one for each bit of the chunk count. Making room for
		-- the longest message instead took over a quarter of the time at 1,025 bytes.
		stack = buffer.create((32 - bit32.countlz(chunk)) * DIGEST_SIZE)
		for index = 0, chunk - 1 do
			depth = pushChunk(stack, depth, data, index * CHUNK_SIZE, index, key, mode)
			depth = merge(stack, depth, index + 1, key, mode)
		end
	end

	local cv, flags = key, mode + CHUNK_START
	if blocks > 0 then
		compress(cv, data, offset, blocks, chunk, BLOCK_SIZE, flags, mode, intermediate, 0)
		cv, flags = intermediate, mode
		offset += blocks * BLOCK_SIZE
	end
	if direct then
		compress(cv, data, offset, 1, 0, remaining, bor(flags, CHUNK_END, ROOT), 0, out, 0)
		return out
	end
	buffer.copy(block, 0, data, offset, remaining)
	root(stack, depth, cv, block, chunk, remaining, bor(flags, CHUNK_END), out, key, mode, block, extended)
	if mode ~= 0 then
		-- Chaining values depend on the key or the key material.
		if cv ~= key and cv ~= out then
			buffer.fill(cv, 0, 0)
		end
		if stack ~= out then
			buffer.fill(stack, 0, 0)
		end
	end
	return out
end

-- Keep the one-block default digest on the direct path.
function Blake3.hash(data: buffer): buffer
	local length = buffer.len(data)
	if length <= BLOCK_SIZE then
		local out = buffer.create(DIGEST_SIZE)
		local block = data
		if length < BLOCK_SIZE then
			block = buffer.create(BLOCK_SIZE)
			buffer.copy(block, 0, data)
		end
		compress(IV_BUFFER, block, 0, 1, 0, length, CHUNK_START + CHUNK_END + ROOT, 0, out, 0)
		return out
	end
	return hashBytes(data, IV_BUFFER, 0, DIGEST_SIZE)
end

function Blake3.xof(data: buffer, length: number): buffer
	return hashBytes(data, IV_BUFFER, 0, length)
end

function Blake3.keyed(key: buffer, data: buffer, length: number): buffer
	return hashBytes(data, key, KEYED_HASH, length)
end

function Blake3.deriveKey(context: buffer, material: buffer, length: number): buffer
	local key = hashBytes(context, IV_BUFFER, DERIVE_KEY_CONTEXT, DIGEST_SIZE)
	return hashBytes(material, key, DERIVE_KEY_MATERIAL, length)
end

local function newHasher(key: buffer, mode: number): Hasher
	local hasher = Blake3.new()
	if mode == KEYED_HASH then
		local copy = buffer.create(DIGEST_SIZE)
		buffer.copy(copy, 0, key)
		key = copy
	end
	hasher._key = key
	hasher._mode = mode
	buffer.copy(hasher._cv, 0, key)
	return hasher
end

function Blake3.newKeyed(key: buffer): Hasher
	return newHasher(key, KEYED_HASH)
end

function Blake3.newDeriveKey(context: buffer): Hasher
	return newHasher(hashBytes(context, IV_BUFFER, DERIVE_KEY_CONTEXT, DIGEST_SIZE), DERIVE_KEY_MATERIAL)
end

return table.freeze(Blake3)

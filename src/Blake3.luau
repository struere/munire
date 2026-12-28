--!strict
--!native
--!optimize 2

-- Unkeyed BLAKE3-256 over buffers, with incremental hashing.

local Input = require("./Input")

local BLOCK_SIZE = 64
local CHUNK_BLOCKS = 16
local CHUNK_SIZE = 1024
local DIGEST_SIZE = 32
-- Chaining values held for completed subtrees; enough for 2^64 bytes.
local MAX_DEPTH = 54

local CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8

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

-- Working space of `compress`, which never yields and leaves it zero: the block, then the
-- counter, block length and flags, then the chaining value. Having everything at constant
-- offsets of one buffer frees registers for the state. The last eight bytes stay unused, so
-- that a write there does no harm.
local SCRATCH = buffer.create(120)
local BARRIER = buffer.len(SCRATCH) - 1

-- Compresses `blocks` consecutive blocks of `data` from `offset`, starting with the chaining
-- value `cv`, and writes the resulting one to `out` at `outOffset`. Only the first block gets
-- `flags`, and only the last of several gets `lastFlags`.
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
		writeu32(m, 76, 0)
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
local function pushChunk(stack: buffer, depth: number, data: buffer, offset: number, index: number): number
	compress(
		IV_BUFFER,
		data,
		offset,
		CHUNK_BLOCKS,
		index,
		BLOCK_SIZE,
		CHUNK_START,
		CHUNK_END,
		stack,
		depth * DIGEST_SIZE
	)
	return depth + 1
end

-- Each trailing zero bit of the chunk count completes one subtree. Its two halves are next to
-- each other on the stack, just as in a parent block. Returns the new depth.
local function merge(stack: buffer, depth: number, chunks: number): number
	while chunks % 2 == 0 do
		depth -= 1
		local at = (depth - 1) * DIGEST_SIZE
		compress(IV_BUFFER, stack, at, 1, 0, BLOCK_SIZE, PARENT, 0, stack, at)
		chunks //= 2
	end
	return depth
end

-- Closes the tree into `out`. The last block of the last chunk is the first `blockLength`
-- bytes of `block`, zero padded, with the other arguments for its compression.
local function root(
	stack: buffer,
	depth: number,
	cv: buffer,
	block: buffer,
	counter: number,
	blockLength: number,
	flags: number,
	out: buffer
)
	if depth == 0 then
		compress(cv, block, 0, 1, counter, blockLength, bor(flags, ROOT), 0, out, 0)
		return
	end
	local parent = buffer.create(BLOCK_SIZE)
	compress(cv, block, 0, 1, counter, blockLength, flags, 0, parent, DIGEST_SIZE)
	for level = depth - 1, 0, -1 do
		buffer.copy(parent, 0, stack, level * DIGEST_SIZE, DIGEST_SIZE)
		if level > 0 then
			compress(IV_BUFFER, parent, 0, 1, 0, BLOCK_SIZE, PARENT, 0, parent, DIGEST_SIZE)
		else
			compress(IV_BUFFER, parent, 0, 1, 0, BLOCK_SIZE, bor(PARENT, ROOT), 0, out, 0)
		end
	end
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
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
	local offset = 0

	while offset < size do
		-- The final block needs a flag, so only compress once more input follows it.
		if self._pendingLength == BLOCK_SIZE then
			local blocks = self._blocks
			local flags =
				bor(if blocks == 0 then CHUNK_START else 0, if blocks == CHUNK_BLOCKS - 1 then CHUNK_END else 0)
			compress(cv, pending, 0, 1, self._chunk, BLOCK_SIZE, flags, 0, cv, 0)
			buffer.fill(pending, 0, 0)
			self._pendingLength = 0
			self._blocks = blocks + 1
			if self._blocks == CHUNK_BLOCKS then
				buffer.copy(stack, self._depth * DIGEST_SIZE, cv)
				self._chunk += 1
				self._depth = merge(stack, self._depth + 1, self._chunk)
				self._blocks = 0
				buffer.copy(cv, 0, IV_BUFFER)
			end
		end

		-- Compress directly from the input as long as more of it follows.
		if self._pendingLength == 0 then
			while self._blocks == 0 and size - offset > CHUNK_SIZE do
				local depth = pushChunk(stack, self._depth, data, offset, self._chunk)
				self._chunk += 1
				self._depth = merge(stack, depth, self._chunk)
				offset += CHUNK_SIZE
			end
			local blocks = math.min(CHUNK_BLOCKS - 1 - self._blocks, (size - offset - 1) // BLOCK_SIZE)
			if blocks > 0 then
				local flags = if self._blocks == 0 then CHUNK_START else 0
				compress(cv, data, offset, blocks, self._chunk, BLOCK_SIZE, flags, 0, cv, 0)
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
	local flags = if self._blocks == 0 then CHUNK_START + CHUNK_END else CHUNK_END
	root(self._stack, self._depth, self._cv, self._pending, self._chunk, self._pendingLength, flags, out)
	return out
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Blake3 = {}

-- Creates an empty incremental hasher.
function Blake3.new(): Hasher
	local cv = buffer.create(DIGEST_SIZE)
	buffer.copy(cv, 0, IV_BUFFER)
	return setmetatable({
		_cv = cv,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_blocks = 0,
		_chunk = 0,
		_stack = buffer.create(MAX_DEPTH * DIGEST_SIZE),
		_depth = 0,
	}, Hasher)
end

-- Hashes `data` in one call, returning the 32-byte digest.
function Blake3.hash(data: buffer): buffer
	local length = buffer.len(data)
	local out = buffer.create(DIGEST_SIZE)
	if length <= BLOCK_SIZE then
		local block = data
		if length < BLOCK_SIZE then
			block = buffer.create(BLOCK_SIZE)
			buffer.copy(block, 0, data)
		end
		compress(IV_BUFFER, block, 0, 1, 0, length, CHUNK_START + CHUNK_END + ROOT, 0, out, 0)
		return out
	end

	-- Every chunk but the last is whole. A message of one chunk needs no stack.
	local stack, depth, chunk = out, 0, 0
	if length > CHUNK_SIZE then
		stack = buffer.create(MAX_DEPTH * DIGEST_SIZE)
		for index = 0, (length - 1) // CHUNK_SIZE - 1 do
			depth = pushChunk(stack, depth, data, index * CHUNK_SIZE, index)
			chunk = index + 1
			depth = merge(stack, depth, chunk)
		end
	end

	-- The same goes for the blocks of the last chunk.
	local offset = chunk * CHUNK_SIZE
	local blocks = (length - offset - 1) // BLOCK_SIZE
	local cv, flags = IV_BUFFER, CHUNK_START
	if blocks > 0 then
		compress(cv, data, offset, blocks, chunk, BLOCK_SIZE, flags, 0, out, 0)
		cv, flags = out, 0
		offset += blocks * BLOCK_SIZE
	end
	local remaining = length - offset
	if depth == 0 and remaining == BLOCK_SIZE then
		compress(cv, data, offset, 1, 0, remaining, bor(flags, CHUNK_END, ROOT), 0, out, 0)
		return out
	end
	local block = buffer.create(BLOCK_SIZE)
	buffer.copy(block, 0, data, offset, remaining)
	root(stack, depth, cv, block, chunk, remaining, bor(flags, CHUNK_END), out)
	return out
end

return table.freeze(Blake3)

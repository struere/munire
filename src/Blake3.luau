--!strict
--!native
--!optimize 2

-- Unkeyed BLAKE3-256 over buffers, with incremental hashing.

local Input = require("./Input")

local BLOCK_SIZE = 64
local CHUNK_BLOCKS = 16
local DIGEST_SIZE = 32
-- Chaining values held for completed subtrees; enough for 2^64 bytes.
local MAX_DEPTH = 54

local CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8

local bor, bxor, rrotate = bit32.bor, bit32.bxor, bit32.rrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- stylua: ignore
local IV: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

local IV_BUFFER = buffer.create(DIGEST_SIZE)
for i, word in IV do
	writeu32(IV_BUFFER, (i - 1) * 4, word)
end

-- Compresses the block of `data` at `offset` with the chaining value `cv`, and
-- writes the resulting chaining value to the start of `out`, which may be `cv`.
local function compress(
	cv: buffer,
	data: buffer,
	offset: number,
	counter: number,
	blockLength: number,
	flags: number,
	out: buffer
)
	local v0, v1, v2, v3 = readu32(cv, 0), readu32(cv, 4), readu32(cv, 8), readu32(cv, 12)
	local v4, v5, v6, v7 = readu32(cv, 16), readu32(cv, 20), readu32(cv, 24), readu32(cv, 28)
	local v8, v9, v10, v11 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
	local v12, v13 = counter % 0x100000000, counter // 0x100000000
	local v14, v15 = blockLength, flags

	-- BEGIN GENERATED: tools/gen_arx.py
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 4), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 8), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 12), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 16), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 20), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 24), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 28), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 32), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 36), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 40), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 44), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 48), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 52), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 56), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 60), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 8), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 24), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 12), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 40), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 28), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 16), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 52), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 4), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 44), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 48), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 20), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 36), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 56), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 60), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 32), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 12), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 16), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 40), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 48), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 52), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 8), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 28), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 56), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 24), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 20), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 36), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 44), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 60), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 32), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 4), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 40), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 28), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 48), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 36), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 56), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 12), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 52), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 60), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 16), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 44), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 8), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 20), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 32), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 4), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 24), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 48), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 52), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 36), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 44), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 60), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 40), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 56), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 32), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 28), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 8), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 20), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 12), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 4), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 24), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 16), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 36), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 56), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 44), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 20), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 32), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 48), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 60), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 4), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 52), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 12), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 40), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 8), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 24), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 16), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 28), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)

	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 44), 0)
	v12 = rrotate(bxor(v12, v0), 16)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 12)
	v0 = bor(bor(v0 + v4, 0) + readu32(data, offset + 60), 0)
	v12 = rrotate(bxor(v12, v0), 8)
	v8 = bor(v8 + v12, 0)
	v4 = rrotate(bxor(v4, v8), 7)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset + 20), 0)
	v13 = rrotate(bxor(v13, v1), 16)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 12)
	v1 = bor(bor(v1 + v5, 0) + readu32(data, offset), 0)
	v13 = rrotate(bxor(v13, v1), 8)
	v9 = bor(v9 + v13, 0)
	v5 = rrotate(bxor(v5, v9), 7)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 4), 0)
	v14 = rrotate(bxor(v14, v2), 16)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 12)
	v2 = bor(bor(v2 + v6, 0) + readu32(data, offset + 36), 0)
	v14 = rrotate(bxor(v14, v2), 8)
	v10 = bor(v10 + v14, 0)
	v6 = rrotate(bxor(v6, v10), 7)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 32), 0)
	v15 = rrotate(bxor(v15, v3), 16)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 12)
	v3 = bor(bor(v3 + v7, 0) + readu32(data, offset + 24), 0)
	v15 = rrotate(bxor(v15, v3), 8)
	v11 = bor(v11 + v15, 0)
	v7 = rrotate(bxor(v7, v11), 7)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 56), 0)
	v15 = rrotate(bxor(v15, v0), 16)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 12)
	v0 = bor(bor(v0 + v5, 0) + readu32(data, offset + 40), 0)
	v15 = rrotate(bxor(v15, v0), 8)
	v10 = bor(v10 + v15, 0)
	v5 = rrotate(bxor(v5, v10), 7)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 8), 0)
	v12 = rrotate(bxor(v12, v1), 16)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 12)
	v1 = bor(bor(v1 + v6, 0) + readu32(data, offset + 48), 0)
	v12 = rrotate(bxor(v12, v1), 8)
	v11 = bor(v11 + v12, 0)
	v6 = rrotate(bxor(v6, v11), 7)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 12), 0)
	v13 = rrotate(bxor(v13, v2), 16)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 12)
	v2 = bor(bor(v2 + v7, 0) + readu32(data, offset + 16), 0)
	v13 = rrotate(bxor(v13, v2), 8)
	v8 = bor(v8 + v13, 0)
	v7 = rrotate(bxor(v7, v8), 7)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 28), 0)
	v14 = rrotate(bxor(v14, v3), 16)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 12)
	v3 = bor(bor(v3 + v4, 0) + readu32(data, offset + 52), 0)
	v14 = rrotate(bxor(v14, v3), 8)
	v9 = bor(v9 + v14, 0)
	v4 = rrotate(bxor(v4, v9), 7)
	-- END GENERATED

	writeu32(out, 0, bxor(v0, v8))
	writeu32(out, 4, bxor(v1, v9))
	writeu32(out, 8, bxor(v2, v10))
	writeu32(out, 12, bxor(v3, v11))
	writeu32(out, 16, bxor(v4, v12))
	writeu32(out, 20, bxor(v5, v13))
	writeu32(out, 24, bxor(v6, v14))
	writeu32(out, 28, bxor(v7, v15))
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_cv: buffer, -- Chaining value of the current chunk.
	_pending: buffer, -- Input bytes of the current chunk not yet compressed.
	_pendingLength: number, -- At most BLOCK_SIZE; a full block waits in case it is the last.
	_blocks: number, -- Blocks compressed in the current chunk.
	_chunk: number, -- Index of the current chunk.
	_stack: buffer, -- Chaining values of completed subtrees, largest first.
	_depth: number,
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Closes the current, full chunk once more input is known to follow it.
local function finishChunk(self: Hasher)
	local cv, stack = self._cv, self._stack
	local depth = self._depth
	-- The pending block is spent once compressed, so it doubles as the parent block.
	local parent = self._pending
	compress(cv, parent, 0, self._chunk, BLOCK_SIZE, CHUNK_END, cv)

	-- Each trailing zero bit of the chunk count completes one subtree.
	local total = self._chunk + 1
	while total % 2 == 0 do
		depth -= 1
		buffer.copy(parent, 0, stack, depth * DIGEST_SIZE, DIGEST_SIZE)
		buffer.copy(parent, DIGEST_SIZE, cv)
		compress(IV_BUFFER, parent, 0, 0, BLOCK_SIZE, PARENT, cv)
		total //= 2
	end

	buffer.copy(stack, depth * DIGEST_SIZE, cv)
	self._depth = depth + 1
	self._chunk += 1
	self._blocks = 0
	self._pendingLength = 0
	buffer.copy(cv, 0, IV_BUFFER)
end

-- Absorbs `data`. A buffer is not retained or modified.
function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	local data = Input.bytes(message, "Hasher:update", "data")
	local size = buffer.len(data)
	local offset = 0

	while offset < size do
		-- The final block needs a flag, so only compress once more input follows it.
		if self._pendingLength == BLOCK_SIZE then
			if self._blocks == CHUNK_BLOCKS - 1 then
				finishChunk(self)
			else
				local flags = if self._blocks == 0 then CHUNK_START else 0
				compress(self._cv, self._pending, 0, self._chunk, BLOCK_SIZE, flags, self._cv)
				self._blocks += 1
				self._pendingLength = 0
			end
		end

		-- Compress directly from the input while the block cannot be the chunk's last.
		if self._pendingLength == 0 then
			while self._blocks < CHUNK_BLOCKS - 1 and size - offset > BLOCK_SIZE do
				local flags = if self._blocks == 0 then CHUNK_START else 0
				compress(self._cv, data, offset, self._chunk, BLOCK_SIZE, flags, self._cv)
				self._blocks += 1
				offset += BLOCK_SIZE
			end
		end

		local count = math.min(BLOCK_SIZE - self._pendingLength, size - offset)
		buffer.copy(self._pending, self._pendingLength, data, offset, count)
		self._pendingLength += count
		offset += count
	end
end

-- Returns the 32-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local block = buffer.create(BLOCK_SIZE)
	buffer.copy(block, 0, self._pending, 0, self._pendingLength)

	-- The node that may become the root: initially the current chunk's last block.
	local cv = self._cv
	local counter = self._chunk
	local blockLength = self._pendingLength
	local flags = bor(CHUNK_END, if self._blocks == 0 then CHUNK_START else 0)
	local result = buffer.create(DIGEST_SIZE)

	for depth = self._depth - 1, 0, -1 do
		compress(cv, block, 0, counter, blockLength, flags, result)
		buffer.copy(block, 0, self._stack, depth * DIGEST_SIZE, DIGEST_SIZE)
		buffer.copy(block, DIGEST_SIZE, result)
		cv, counter, blockLength, flags = IV_BUFFER, 0, BLOCK_SIZE, PARENT
	end

	compress(cv, block, 0, counter, blockLength, bor(flags, ROOT), result)
	return result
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
	-- A single chunk never needs the tree stack or a streaming snapshot.
	if length <= BLOCK_SIZE * CHUNK_BLOCKS then
		local out = buffer.create(DIGEST_SIZE)
		local cv = IV_BUFFER
		local offset = 0
		local flags = CHUNK_START
		while length - offset > BLOCK_SIZE do
			compress(cv, data, offset, 0, BLOCK_SIZE, flags, out)
			cv = out
			offset += BLOCK_SIZE
			flags = 0
		end
		local remaining = length - offset
		if remaining < BLOCK_SIZE then
			local tail = buffer.create(BLOCK_SIZE)
			buffer.copy(tail, 0, data, offset, remaining)
			data, offset = tail, 0
		end
		compress(cv, data, offset, 0, remaining, bor(flags, CHUNK_END, ROOT), out)
		return out
	end
	local hasher = Blake3.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Blake3)

--!strict
--!native
--!optimize 2

-- ChaCha20-Poly1305 authenticated encryption (RFC 8439), and its extended nonce variant
-- XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03).

local KEY_SIZE = 32
local TAG_SIZE = 16
local BLOCK_SIZE = 64

-- "expand 32-byte k" as little-endian words.
local C0, C1, C2, C3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574

local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lrotate, lshift, rshift = bit32.lrotate, bit32.lshift, bit32.rshift
local readu32, writeu32, readbits = buffer.readu32, buffer.writeu32, buffer.readbits
local readf64, writef64 = buffer.readf64, buffer.writef64

-- XORs `blocks` whole blocks of `input` with the keystream into `output`.
-- Both start at `offset`. The first block uses the block counter `counter`.
local function xorBlocks(
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	offset: number,
	blocks: number
)
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k4, k5, k6, k7 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
	local n0, n1, n2 = readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8)

	local at = offset
	for _ = 1, blocks do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = k0, k1, k2, k3
		local v8, v9, v10, v11 = k4, k5, k6, k7
		local v12, v13, v14, v15 = counter, n0, n1, n2

		-- BEGIN GENERATED: tools/gen_arx.py
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)

		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = bor(v0 + v4, 0)
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = bor(v8 + v12, 0)
		v4 = lrotate(bxor(v4, v8), 7)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 16)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 12)
		v1 = bor(v1 + v5, 0)
		v13 = lrotate(bxor(v13, v1), 8)
		v9 = bor(v9 + v13, 0)
		v5 = lrotate(bxor(v5, v9), 7)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 16)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 12)
		v2 = bor(v2 + v6, 0)
		v14 = lrotate(bxor(v14, v2), 8)
		v10 = bor(v10 + v14, 0)
		v6 = lrotate(bxor(v6, v10), 7)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 16)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 12)
		v3 = bor(v3 + v7, 0)
		v15 = lrotate(bxor(v15, v3), 8)
		v11 = bor(v11 + v15, 0)
		v7 = lrotate(bxor(v7, v11), 7)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = bor(v0 + v5, 0)
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = bor(v10 + v15, 0)
		v5 = lrotate(bxor(v5, v10), 7)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = bor(v1 + v6, 0)
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = bor(v11 + v12, 0)
		v6 = lrotate(bxor(v6, v11), 7)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 16)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 12)
		v2 = bor(v2 + v7, 0)
		v13 = lrotate(bxor(v13, v2), 8)
		v8 = bor(v8 + v13, 0)
		v7 = lrotate(bxor(v7, v8), 7)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 16)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 12)
		v3 = bor(v3 + v4, 0)
		v14 = lrotate(bxor(v14, v3), 8)
		v9 = bor(v9 + v14, 0)
		v4 = lrotate(bxor(v4, v9), 7)
		-- END GENERATED

		writeu32(output, at, bxor(readu32(input, at), bor(v0 + C0, 0)))
		writeu32(output, at + 4, bxor(readu32(input, at + 4), bor(v1 + C1, 0)))
		writeu32(output, at + 8, bxor(readu32(input, at + 8), bor(v2 + C2, 0)))
		writeu32(output, at + 12, bxor(readu32(input, at + 12), bor(v3 + C3, 0)))
		writeu32(output, at + 16, bxor(readu32(input, at + 16), bor(v4 + k0, 0)))
		writeu32(output, at + 20, bxor(readu32(input, at + 20), bor(v5 + k1, 0)))
		writeu32(output, at + 24, bxor(readu32(input, at + 24), bor(v6 + k2, 0)))
		writeu32(output, at + 28, bxor(readu32(input, at + 28), bor(v7 + k3, 0)))
		writeu32(output, at + 32, bxor(readu32(input, at + 32), bor(v8 + k4, 0)))
		writeu32(output, at + 36, bxor(readu32(input, at + 36), bor(v9 + k5, 0)))
		writeu32(output, at + 40, bxor(readu32(input, at + 40), bor(v10 + k6, 0)))
		writeu32(output, at + 44, bxor(readu32(input, at + 44), bor(v11 + k7, 0)))
		writeu32(output, at + 48, bxor(readu32(input, at + 48), bor(v12 + counter, 0)))
		writeu32(output, at + 52, bxor(readu32(input, at + 52), bor(v13 + n0, 0)))
		writeu32(output, at + 56, bxor(readu32(input, at + 56), bor(v14 + n1, 0)))
		writeu32(output, at + 60, bxor(readu32(input, at + 60), bor(v15 + n2, 0)))

		counter += 1
		at += BLOCK_SIZE
	end
end

-- XORs `length` bytes from the start of `input` into `output`.
local function xorStream(key: buffer, nonce: buffer, input: buffer, output: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	xorBlocks(key, nonce, 1, input, output, 0, blocks)

	local done = blocks * BLOCK_SIZE
	if done < length then
		local last = buffer.create(BLOCK_SIZE)
		buffer.copy(last, 0, input, done, length - done)
		xorBlocks(key, nonce, 1 + blocks, last, last, 0, 1)
		buffer.copy(output, done, last, 0, length - done)
		buffer.fill(last, 0, 0)
	end
end

-- Poly1305 works modulo p = 2^130 - 5. A number is a buffer of six f64 limbs whose sum is
-- its value. Limb i is an integer multiple of 2^w, for w = 0, 22, 44, 65, 87 and 109, and
-- 2^130 folds back as 5.
--
-- A sum is exact while it stays below 2^53 times the finest weight in it. The largest one
-- is limb 2 after adding a message word, at 2^52.1: the word is below 2^96, and what the
-- last multiplication left is far smaller. Products stay below 2^52.
local FOLD = 5 * 2 ^ -130

-- Adding and subtracting one of these rounds to the nearest multiple of a weight.
local ROUND_1 = 1.5 * 2 ^ (22 + 52)
local ROUND_2 = 1.5 * 2 ^ (44 + 52)
local ROUND_3 = 1.5 * 2 ^ (65 + 52)
local ROUND_4 = 1.5 * 2 ^ (87 + 52)
local ROUND_5 = 1.5 * 2 ^ (109 + 52)
local ROUND_6 = 1.5 * 2 ^ (130 + 52)

-- Clamps the first half of the one-time key in place and returns it as limbs.
local function loadMultiplier(key: buffer): buffer
	writeu32(key, 0, band(readu32(key, 0), 0x0fffffff))
	writeu32(key, 4, band(readu32(key, 4), 0x0ffffffc))
	writeu32(key, 8, band(readu32(key, 8), 0x0ffffffc))
	writeu32(key, 12, band(readu32(key, 12), 0x0ffffffc))
	local r = buffer.create(48)
	writef64(r, 0, readbits(key, 0, 22))
	writef64(r, 8, readbits(key, 22, 22) * 2 ^ 22)
	writef64(r, 16, readbits(key, 44, 21) * 2 ^ 44)
	writef64(r, 24, readbits(key, 65, 22) * 2 ^ 65)
	writef64(r, 32, readbits(key, 87, 22) * 2 ^ 87)
	writef64(r, 40, readbits(key, 109, 19) * 2 ^ 109)
	return r
end

-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset` into the accumulator `h`.
local function absorbBlocks(h: buffer, r: buffer, data: buffer, offset: number, blocks: number)
	local r0, r1, r2 = readf64(r, 0), readf64(r, 8), readf64(r, 16)
	local r3, r4, r5 = readf64(r, 24), readf64(r, 32), readf64(r, 40)
	local s1, s2, s3, s4, s5 = r1 * FOLD, r2 * FOLD, r3 * FOLD, r4 * FOLD, r5 * FOLD
	local h0, h1, h2 = readf64(h, 0), readf64(h, 8), readf64(h, 16)
	local h3, h4, h5 = readf64(h, 24), readf64(h, 32), readf64(h, 40)

	local at = offset
	for _ = 1, blocks do
		-- Each word goes to the limb with the closest weight at or below its own. The last
		-- one carries the 2^128 bit that marks a whole block.
		h0 += readu32(data, at)
		h1 += readu32(data, at + 4) * 2 ^ 32
		h2 += readu32(data, at + 8) * 2 ^ 64
		h4 += readu32(data, at + 12) * 2 ^ 96 + 2 ^ 128

		local carry = (h0 + ROUND_1) - ROUND_1
		h0 -= carry
		h1 += carry
		carry = (h1 + ROUND_2) - ROUND_2
		h1 -= carry
		h2 += carry
		carry = (h2 + ROUND_3) - ROUND_3
		h2 -= carry
		h3 += carry
		carry = (h3 + ROUND_4) - ROUND_4
		h3 -= carry
		h4 += carry
		carry = (h4 + ROUND_5) - ROUND_5
		h4 -= carry
		h5 += carry
		carry = (h5 + ROUND_6) - ROUND_6
		h5 -= carry
		h0 += carry * FOLD

		local d0 = h0 * r0 + h1 * s5 + h2 * s4 + h3 * s3 + h4 * s2 + h5 * s1
		local d1 = h0 * r1 + h1 * r0 + h2 * s5 + h3 * s4 + h4 * s3 + h5 * s2
		local d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s5 + h4 * s4 + h5 * s3
		local d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s5 + h5 * s4
		local d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * s5
		local d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0
		h0, h1, h2, h3, h4, h5 = d0, d1, d2, d3, d4, d5
		at += 16
	end

	writef64(h, 0, h0)
	writef64(h, 8, h1)
	writef64(h, 16, h2)
	writef64(h, 24, h3)
	writef64(h, 32, h4)
	writef64(h, 40, h5)
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block.
local function absorbPadded(h: buffer, r: buffer, data: buffer, length: number)
	local blocks = length // 16
	absorbBlocks(h, r, data, 0, blocks)

	local done = blocks * 16
	if done < length then
		local last = buffer.create(16)
		buffer.copy(last, 0, data, done, length - done)
		absorbBlocks(h, r, last, 0, 1)
	end
end

-- Fully reduces the accumulator, adds the second half of `key` modulo 2^128, and returns
-- the tag as four little-endian words.
local function finish(h: buffer, key: buffer): (number, number, number, number)
	-- From here on, limbs are plain integers rather than multiples of their weight.
	local h0, h1, h2 = readf64(h, 0), readf64(h, 8) * 2 ^ -22, readf64(h, 16) * 2 ^ -44
	local h3, h4, h5 = readf64(h, 24) * 2 ^ -65, readf64(h, 32) * 2 ^ -87, readf64(h, 40) * 2 ^ -109
	-- Three passes bring the value into [0, 2^130), whatever the signs of the limbs.
	for _ = 1, 3 do
		h1 += h0 // 0x400000
		h2 += h1 // 0x400000
		h3 += h2 // 0x200000
		h4 += h3 // 0x400000
		h5 += h4 // 0x400000
		h0 = h0 % 0x400000 + h5 // 0x200000 * 5
		h1, h2, h3, h4, h5 = h1 % 0x400000, h2 % 0x200000, h3 % 0x400000, h4 % 0x400000, h5 % 0x200000
	end

	-- The value is at least p exactly when adding 5 reaches 2^130. Select the reduced value
	-- without branching on it. Its top two bits do not matter, since tags are 128 bits.
	local g0 = h0 + 5
	local g1 = h1 + rshift(g0, 22)
	local g2 = h2 + rshift(g1, 22)
	local g3 = h3 + rshift(g2, 21)
	local g4 = h4 + rshift(g3, 22)
	local g5 = h5 + rshift(g4, 22)
	local take = -rshift(g5, 21)
	local keep = bnot(take)
	h0 = bor(band(h0, keep), band(g0, take, 0x3fffff))
	h1 = bor(band(h1, keep), band(g1, take, 0x3fffff))
	h2 = bor(band(h2, keep), band(g2, take, 0x1fffff))
	h3 = bor(band(h3, keep), band(g3, take, 0x3fffff))
	h4 = bor(band(h4, keep), band(g4, take, 0x3fffff))
	h5 = bor(band(h5, keep), band(g5, take, 0x1fffff))

	local t0 = bor(h0, lshift(h1, 22)) + readu32(key, 16)
	local t1 = bor(rshift(h1, 10), lshift(h2, 12)) + readu32(key, 20) + t0 // 0x100000000
	local t2 = bor(rshift(h2, 20), lshift(h3, 1), lshift(h4, 23)) + readu32(key, 24) + t1 // 0x100000000
	local t3 = bor(rshift(h4, 9), lshift(h5, 13)) + readu32(key, 28) + t2 // 0x100000000
	return bor(t0, 0), bor(t1, 0), bor(t2, 0), bor(t3, 0)
end

-- Returns the tag of a message of whole blocks. Only tests use this: some of the values that
-- `finish` must handle are out of reach through the ciphers.
local function poly1305(key: buffer, message: buffer): buffer
	local oneTimeKey = buffer.create(32)
	buffer.copy(oneTimeKey, 0, key)
	local r, h = loadMultiplier(oneTimeKey), buffer.create(48)
	absorbBlocks(h, r, message, 0, buffer.len(message) // 16)
	local tag = buffer.create(TAG_SIZE)
	local t0, t1, t2, t3 = finish(h, oneTimeKey)
	writeu32(tag, 0, t0)
	writeu32(tag, 4, t1)
	writeu32(tag, 8, t2)
	writeu32(tag, 12, t3)
	for _, secret in { oneTimeKey, r, h } do
		buffer.fill(secret, 0, 0)
	end
	return tag
end

-- Computes the tag over `aad` and the first `length` bytes of `ciphertext`.
local function authenticate(
	key: buffer,
	nonce: buffer,
	aad: buffer,
	ciphertext: buffer,
	length: number
): (number, number, number, number)
	-- The one-time Poly1305 key is the start of keystream block 0.
	local oneTimeKey = buffer.create(BLOCK_SIZE)
	xorBlocks(key, nonce, 0, oneTimeKey, oneTimeKey, 0, 1)
	local r = loadMultiplier(oneTimeKey)

	-- Buffers are far smaller than 2^32 bytes, so the high length words stay zero.
	local lengths = buffer.create(16)
	writeu32(lengths, 0, buffer.len(aad))
	writeu32(lengths, 8, length)

	local h = buffer.create(48)
	absorbPadded(h, r, aad, buffer.len(aad))
	absorbPadded(h, r, ciphertext, length)
	absorbBlocks(h, r, lengths, 0, 1)
	local t0, t1, t2, t3 = finish(h, oneTimeKey)
	buffer.fill(oneTimeKey, 0, 0)
	buffer.fill(r, 0, 0)
	buffer.fill(h, 0, 0)
	return t0, t1, t2, t3
end

-- Encrypts `plaintext` with a 32-byte key and 12-byte nonce, and returns the ciphertext
-- followed by the 16-byte tag. A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	xorStream(key, nonce, plaintext, sealed, length)

	local t0, t1, t2, t3 = authenticate(key, nonce, aad, sealed, length)
	writeu32(sealed, length, t0)
	writeu32(sealed, length + 4, t1)
	writeu32(sealed, length + 8, t2)
	writeu32(sealed, length + 12, t3)
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic. Nothing is
-- decrypted until the tag has been verified.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end

	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local t0, t1, t2, t3 = authenticate(key, nonce, aad, sealed, length)
	local difference = bor(
		bxor(t0, readu32(sealed, length)),
		bxor(t1, readu32(sealed, length + 4)),
		bxor(t2, readu32(sealed, length + 8)),
		bxor(t3, readu32(sealed, length + 12))
	)
	if difference ~= 0 then
		return nil
	end

	local plaintext = buffer.create(length)
	xorStream(key, nonce, sealed, plaintext, length)
	return plaintext
end

-- Derives the key and 12-byte nonce that stand in for `key` and a 24-byte nonce.
local function extend(key: buffer, nonce: buffer): (buffer, buffer)
	-- HChaCha20 is the ChaCha20 block with nonce bytes 0 to 15 as its counter and nonce,
	-- without the final addition. Undo that for the eight output words, whose addends are
	-- the public constants and nonce.
	local block = buffer.create(BLOCK_SIZE)
	local tail = buffer.create(12)
	buffer.copy(tail, 0, nonce, 4, 12)
	xorBlocks(key, tail, readu32(nonce, 0), block, block, 0, 1)

	local subkey = buffer.create(KEY_SIZE)
	writeu32(subkey, 0, bor(readu32(block, 0) - C0, 0))
	writeu32(subkey, 4, bor(readu32(block, 4) - C1, 0))
	writeu32(subkey, 8, bor(readu32(block, 8) - C2, 0))
	writeu32(subkey, 12, bor(readu32(block, 12) - C3, 0))
	for offset = 0, 12, 4 do
		writeu32(subkey, 16 + offset, bor(readu32(block, 48 + offset) - readu32(nonce, offset), 0))
	end
	buffer.fill(block, 0, 0)

	writeu32(tail, 0, 0)
	buffer.copy(tail, 4, nonce, 16, 8)
	return subkey, tail
end

-- `seal` with a 24-byte nonce, which is long enough to choose at random.
local function xseal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local subkey, tail = extend(key, nonce)
	local sealed = seal(subkey, tail, plaintext, aad)
	buffer.fill(subkey, 0, 0)
	return sealed
end

-- `open` with a 24-byte nonce.
local function xopen(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local subkey, tail = extend(key, nonce)
	local plaintext = open(subkey, tail, sealed, aad)
	buffer.fill(subkey, 0, 0)
	return plaintext
end

return table.freeze({ seal = seal, open = open, xseal = xseal, xopen = xopen, poly1305 = poly1305 })

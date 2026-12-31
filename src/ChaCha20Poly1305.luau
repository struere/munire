--!strict
--!native
--!optimize 2

-- ChaCha20-Poly1305 authenticated encryption (RFC 8439), its reduced-round variants
-- ChaCha8-Poly1305 and ChaCha12-Poly1305, its extended nonce variant XChaCha20-Poly1305
-- (draft-irtf-cfrg-xchacha-03), and raw ChaCha8/ChaCha12/ChaCha20 stream XOR.

type XorBlocks = (
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	from: number,
	output: buffer,
	to: number,
	blocks: number
) -> ()

local KEY_SIZE = 32
local TAG_SIZE = 16
local BLOCK_SIZE = 64

-- "expand 32-byte k" as little-endian words.
local C0, C1, C2, C3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574

local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lrotate, lshift, rshift = bit32.lrotate, bit32.lshift, bit32.rshift
local readu32, writeu32 = buffer.readu32, buffer.writeu32
local readf64, writef64 = buffer.readf64, buffer.writef64

-- XORs `blocks` whole blocks of `input`, from `from`, with the keystream into `output`, from
-- `to`. The first block uses the block counter `counter`.
local function xorBlocks(
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	from: number,
	output: buffer,
	to: number,
	blocks: number
)
	-- The key and nonce are read again for every block. As locals that live across the loop,
	-- native code would turn them into doubles and back.
	for at = from, from + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
		local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
		local v12, v13, v14, v15 = counter, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8)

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

		writeu32(output, to, bxor(readu32(input, at), bor(v0 + C0, 0)))
		writeu32(output, to + 4, bxor(readu32(input, at + 4), bor(v1 + C1, 0)))
		writeu32(output, to + 8, bxor(readu32(input, at + 8), bor(v2 + C2, 0)))
		writeu32(output, to + 12, bxor(readu32(input, at + 12), bor(v3 + C3, 0)))
		writeu32(output, to + 16, bxor(readu32(input, at + 16), bor(v4 + readu32(key, 0), 0)))
		writeu32(output, to + 20, bxor(readu32(input, at + 20), bor(v5 + readu32(key, 4), 0)))
		writeu32(output, to + 24, bxor(readu32(input, at + 24), bor(v6 + readu32(key, 8), 0)))
		writeu32(output, to + 28, bxor(readu32(input, at + 28), bor(v7 + readu32(key, 12), 0)))
		writeu32(output, to + 32, bxor(readu32(input, at + 32), bor(v8 + readu32(key, 16), 0)))
		writeu32(output, to + 36, bxor(readu32(input, at + 36), bor(v9 + readu32(key, 20), 0)))
		writeu32(output, to + 40, bxor(readu32(input, at + 40), bor(v10 + readu32(key, 24), 0)))
		writeu32(output, to + 44, bxor(readu32(input, at + 44), bor(v11 + readu32(key, 28), 0)))
		writeu32(output, to + 48, bxor(readu32(input, at + 48), bor(v12 + counter, 0)))
		writeu32(output, to + 52, bxor(readu32(input, at + 52), bor(v13 + readu32(nonce, 0), 0)))
		writeu32(output, to + 56, bxor(readu32(input, at + 56), bor(v14 + readu32(nonce, 4), 0)))
		writeu32(output, to + 60, bxor(readu32(input, at + 60), bor(v15 + readu32(nonce, 8), 0)))

		counter += 1
		to += BLOCK_SIZE
	end
end

-- The CSPRNG's zero-nonce, zero-counter refill. Block zero contains its next key,
-- so it goes into `first`; the other fifteen blocks go straight to the destination.
-- The unwrapped additions in the interpreted kernel stay exact (tools/gen_arx.py
-- bounds them). XOR and the final stores use the low 32 bits of each sum.
-- BEGIN GENERATED: tools/gen_arx.py csprng
local function randomBlocksNative(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
	local destination = first
	local to = 0
	for counter = 0, blocks - 1 do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
		local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
		local v12, v13, v14, v15 = counter, 0, 0, 0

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

		writeu32(destination, to, bor(v0 + C0, 0))
		writeu32(destination, to + 4, bor(v1 + C1, 0))
		writeu32(destination, to + 8, bor(v2 + C2, 0))
		writeu32(destination, to + 12, bor(v3 + C3, 0))
		writeu32(destination, to + 16, bor(v4 + readu32(key, 0), 0))
		writeu32(destination, to + 20, bor(v5 + readu32(key, 4), 0))
		writeu32(destination, to + 24, bor(v6 + readu32(key, 8), 0))
		writeu32(destination, to + 28, bor(v7 + readu32(key, 12), 0))
		writeu32(destination, to + 32, bor(v8 + readu32(key, 16), 0))
		writeu32(destination, to + 36, bor(v9 + readu32(key, 20), 0))
		writeu32(destination, to + 40, bor(v10 + readu32(key, 24), 0))
		writeu32(destination, to + 44, bor(v11 + readu32(key, 28), 0))
		writeu32(destination, to + 48, bor(v12 + counter, 0))
		writeu32(destination, to + 52, v13)
		writeu32(destination, to + 56, v14)
		writeu32(destination, to + 60, v15)

		destination = output
		to = offset + counter * BLOCK_SIZE
	end
end

local function randomBlocksInterpreted(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
	local destination = first
	local to = 0
	for counter = 0, blocks - 1 do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
		local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
		local v12, v13, v14, v15 = counter, 0, 0, 0

		for _ = 1, 10 do
			v0 = v0 + v4
			v12 = lrotate(bxor(v12, v0), 16)
			v8 = v8 + v12
			v4 = lrotate(bxor(v4, v8), 12)
			v0 = v0 + v4
			v12 = lrotate(bxor(v12, v0), 8)
			v8 = v8 + v12
			v4 = lrotate(bxor(v4, v8), 7)
			v1 = v1 + v5
			v13 = lrotate(bxor(v13, v1), 16)
			v9 = v9 + v13
			v5 = lrotate(bxor(v5, v9), 12)
			v1 = v1 + v5
			v13 = lrotate(bxor(v13, v1), 8)
			v9 = v9 + v13
			v5 = lrotate(bxor(v5, v9), 7)
			v2 = v2 + v6
			v14 = lrotate(bxor(v14, v2), 16)
			v10 = v10 + v14
			v6 = lrotate(bxor(v6, v10), 12)
			v2 = v2 + v6
			v14 = lrotate(bxor(v14, v2), 8)
			v10 = v10 + v14
			v6 = lrotate(bxor(v6, v10), 7)
			v3 = v3 + v7
			v15 = lrotate(bxor(v15, v3), 16)
			v11 = v11 + v15
			v7 = lrotate(bxor(v7, v11), 12)
			v3 = v3 + v7
			v15 = lrotate(bxor(v15, v3), 8)
			v11 = v11 + v15
			v7 = lrotate(bxor(v7, v11), 7)
			v0 = v0 + v5
			v15 = lrotate(bxor(v15, v0), 16)
			v10 = v10 + v15
			v5 = lrotate(bxor(v5, v10), 12)
			v0 = v0 + v5
			v15 = lrotate(bxor(v15, v0), 8)
			v10 = v10 + v15
			v5 = lrotate(bxor(v5, v10), 7)
			v1 = v1 + v6
			v12 = lrotate(bxor(v12, v1), 16)
			v11 = v11 + v12
			v6 = lrotate(bxor(v6, v11), 12)
			v1 = v1 + v6
			v12 = lrotate(bxor(v12, v1), 8)
			v11 = v11 + v12
			v6 = lrotate(bxor(v6, v11), 7)
			v2 = v2 + v7
			v13 = lrotate(bxor(v13, v2), 16)
			v8 = v8 + v13
			v7 = lrotate(bxor(v7, v8), 12)
			v2 = v2 + v7
			v13 = lrotate(bxor(v13, v2), 8)
			v8 = v8 + v13
			v7 = lrotate(bxor(v7, v8), 7)
			v3 = v3 + v4
			v14 = lrotate(bxor(v14, v3), 16)
			v9 = v9 + v14
			v4 = lrotate(bxor(v4, v9), 12)
			v3 = v3 + v4
			v14 = lrotate(bxor(v14, v3), 8)
			v9 = v9 + v14
			v4 = lrotate(bxor(v4, v9), 7)
		end

		writeu32(destination, to, bor(v0 + C0, 0))
		writeu32(destination, to + 4, bor(v1 + C1, 0))
		writeu32(destination, to + 8, bor(v2 + C2, 0))
		writeu32(destination, to + 12, bor(v3 + C3, 0))
		writeu32(destination, to + 16, bor(v4 + readu32(key, 0), 0))
		writeu32(destination, to + 20, bor(v5 + readu32(key, 4), 0))
		writeu32(destination, to + 24, bor(v6 + readu32(key, 8), 0))
		writeu32(destination, to + 28, bor(v7 + readu32(key, 12), 0))
		writeu32(destination, to + 32, bor(v8 + readu32(key, 16), 0))
		writeu32(destination, to + 36, bor(v9 + readu32(key, 20), 0))
		writeu32(destination, to + 40, bor(v10 + readu32(key, 24), 0))
		writeu32(destination, to + 44, bor(v11 + readu32(key, 28), 0))
		writeu32(destination, to + 48, bor(v12 + counter, 0))
		writeu32(destination, to + 52, v13)
		writeu32(destination, to + 56, v14)
		writeu32(destination, to + 60, v15)

		destination = output
		to = offset + counter * BLOCK_SIZE
	end
end
-- END GENERATED

local function timeRandomBlock(mix: typeof(randomBlocksNative), zeroKey: buffer, probe: buffer): number
	local start = os.clock()
	mix(zeroKey, probe, probe, 0, 1)
	return os.clock() - start
end

local randomBlocks: typeof(randomBlocksNative)
local function pickRandomBlocks(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
	-- Time only a public, zero-key block. The probe is independent of both the
	-- generator's key and its scratch, and is cleared before the real refill.
	local zeroKey = buffer.create(KEY_SIZE)
	local probe = buffer.create(BLOCK_SIZE)
	local nativeTime, interpretedTime = math.huge, math.huge
	for _ = 1, 3 do
		nativeTime = math.min(nativeTime, timeRandomBlock(randomBlocksNative, zeroKey, probe))
		interpretedTime = math.min(interpretedTime, timeRandomBlock(randomBlocksInterpreted, zeroKey, probe))
	end
	buffer.fill(probe, 0, 0)
	randomBlocks = if interpretedTime < nativeTime then randomBlocksInterpreted else randomBlocksNative
	randomBlocks(key, first, output, offset, blocks)
end
randomBlocks = pickRandomBlocks

local function randomBlock(key: buffer, first: buffer, output: buffer, offset: number)
	randomBlocks(key, first, output, offset, 16)
end

-- Same block function with 8 rounds (4 double rounds).
local function xorBlocks8(
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	from: number,
	output: buffer,
	to: number,
	blocks: number
)
	for at = from, from + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
		local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
		local v12, v13, v14, v15 = counter, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8)

		-- BEGIN GENERATED: tools/gen_arx.py chacha8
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

		writeu32(output, to, bxor(readu32(input, at), bor(v0 + C0, 0)))
		writeu32(output, to + 4, bxor(readu32(input, at + 4), bor(v1 + C1, 0)))
		writeu32(output, to + 8, bxor(readu32(input, at + 8), bor(v2 + C2, 0)))
		writeu32(output, to + 12, bxor(readu32(input, at + 12), bor(v3 + C3, 0)))
		writeu32(output, to + 16, bxor(readu32(input, at + 16), bor(v4 + readu32(key, 0), 0)))
		writeu32(output, to + 20, bxor(readu32(input, at + 20), bor(v5 + readu32(key, 4), 0)))
		writeu32(output, to + 24, bxor(readu32(input, at + 24), bor(v6 + readu32(key, 8), 0)))
		writeu32(output, to + 28, bxor(readu32(input, at + 28), bor(v7 + readu32(key, 12), 0)))
		writeu32(output, to + 32, bxor(readu32(input, at + 32), bor(v8 + readu32(key, 16), 0)))
		writeu32(output, to + 36, bxor(readu32(input, at + 36), bor(v9 + readu32(key, 20), 0)))
		writeu32(output, to + 40, bxor(readu32(input, at + 40), bor(v10 + readu32(key, 24), 0)))
		writeu32(output, to + 44, bxor(readu32(input, at + 44), bor(v11 + readu32(key, 28), 0)))
		writeu32(output, to + 48, bxor(readu32(input, at + 48), bor(v12 + counter, 0)))
		writeu32(output, to + 52, bxor(readu32(input, at + 52), bor(v13 + readu32(nonce, 0), 0)))
		writeu32(output, to + 56, bxor(readu32(input, at + 56), bor(v14 + readu32(nonce, 4), 0)))
		writeu32(output, to + 60, bxor(readu32(input, at + 60), bor(v15 + readu32(nonce, 8), 0)))

		counter += 1
		to += BLOCK_SIZE
	end
end

-- Same block function with 12 rounds (6 double rounds).
local function xorBlocks12(
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	from: number,
	output: buffer,
	to: number,
	blocks: number
)
	for at = from, from + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local v0, v1, v2, v3 = C0, C1, C2, C3
		local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
		local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
		local v12, v13, v14, v15 = counter, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8)

		-- BEGIN GENERATED: tools/gen_arx.py chacha12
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

		writeu32(output, to, bxor(readu32(input, at), bor(v0 + C0, 0)))
		writeu32(output, to + 4, bxor(readu32(input, at + 4), bor(v1 + C1, 0)))
		writeu32(output, to + 8, bxor(readu32(input, at + 8), bor(v2 + C2, 0)))
		writeu32(output, to + 12, bxor(readu32(input, at + 12), bor(v3 + C3, 0)))
		writeu32(output, to + 16, bxor(readu32(input, at + 16), bor(v4 + readu32(key, 0), 0)))
		writeu32(output, to + 20, bxor(readu32(input, at + 20), bor(v5 + readu32(key, 4), 0)))
		writeu32(output, to + 24, bxor(readu32(input, at + 24), bor(v6 + readu32(key, 8), 0)))
		writeu32(output, to + 28, bxor(readu32(input, at + 28), bor(v7 + readu32(key, 12), 0)))
		writeu32(output, to + 32, bxor(readu32(input, at + 32), bor(v8 + readu32(key, 16), 0)))
		writeu32(output, to + 36, bxor(readu32(input, at + 36), bor(v9 + readu32(key, 20), 0)))
		writeu32(output, to + 40, bxor(readu32(input, at + 40), bor(v10 + readu32(key, 24), 0)))
		writeu32(output, to + 44, bxor(readu32(input, at + 44), bor(v11 + readu32(key, 28), 0)))
		writeu32(output, to + 48, bxor(readu32(input, at + 48), bor(v12 + counter, 0)))
		writeu32(output, to + 52, bxor(readu32(input, at + 52), bor(v13 + readu32(nonce, 0), 0)))
		writeu32(output, to + 56, bxor(readu32(input, at + 56), bor(v14 + readu32(nonce, 4), 0)))
		writeu32(output, to + 60, bxor(readu32(input, at + 60), bor(v15 + readu32(nonce, 8), 0)))

		counter += 1
		to += BLOCK_SIZE
	end
end

-- Working space of the functions below, which never yield. It holds keys and message parts, so
-- the public functions leave it zero. They count on finding it so.
--   0    keystream block 0, whose first half is the one-time key of Poly1305
--   64   the end of the message if it is not a whole block, zero padded, then both lengths
--   144  the Poly1305 accumulator
--   192  powers of the Poly1305 multiplier
local WORK = buffer.create(144 + 48 + 4 * 88)
local TAIL = 64

-- Poly1305 works modulo p = 2^130 - 5. A number is six doubles whose sum is its value. The
-- limb with index i is an integer multiple of 2^w, for w = 0, 22, 44, 65, 87 and 109, and
-- 2^130 folds back as 5. tools/gen_poly1305.py proves that no sum of them can round.
local FOLD = 5 * 2 ^ -130

-- Adding and subtracting one of these rounds to the nearest multiple of a weight.
local ROUND_1 = 1.5 * 2 ^ (22 + 52)
local ROUND_2 = 1.5 * 2 ^ (44 + 52)
local ROUND_3 = 1.5 * 2 ^ (65 + 52)
local ROUND_4 = 1.5 * 2 ^ (87 + 52)
local ROUND_5 = 1.5 * 2 ^ (109 + 52)
local ROUND_6 = 1.5 * 2 ^ (130 + 52)

-- From this many bytes on, computing three more powers of the multiplier costs less than
-- absorbing four blocks at a time saves.
local BATCH_THRESHOLD = 256

-- BEGIN GENERATED: tools/gen_poly1305.py
-- Writes r^(power + 1) after r^power.
local function nextPower(work: buffer, power: number)
	local r0, r1, r2, r3, r4, r5 =
		readf64(work, 192),
		readf64(work, 200),
		readf64(work, 208),
		readf64(work, 216),
		readf64(work, 224),
		readf64(work, 232)
	local s1, s2, s3, s4, s5 =
		readf64(work, 240), readf64(work, 248), readf64(work, 256), readf64(work, 264), readf64(work, 272)
	local from = 104 + power * 88
	local h0, h1, h2, h3, h4, h5 =
		readf64(work, from),
		readf64(work, from + 8),
		readf64(work, from + 16),
		readf64(work, from + 24),
		readf64(work, from + 32),
		readf64(work, from + 40)
	local d0, d1, d2, d3, d4, d5, carry
	d0 = h0 * r0
	d1 = h0 * r1
	d2 = h0 * r2
	d3 = h0 * r3
	d4 = h0 * r4
	d5 = h0 * r5
	d0 += h1 * s5
	d1 += h1 * r0
	d2 += h1 * r1
	d3 += h1 * r2
	d4 += h1 * r3
	d5 += h1 * r4
	d0 += h2 * s4
	d1 += h2 * s5
	d2 += h2 * r0
	d3 += h2 * r1
	d4 += h2 * r2
	d5 += h2 * r3
	d0 += h3 * s3
	d1 += h3 * s4
	d2 += h3 * s5
	d3 += h3 * r0
	d4 += h3 * r1
	d5 += h3 * r2
	d0 += h4 * s2
	d1 += h4 * s3
	d2 += h4 * s4
	d3 += h4 * s5
	d4 += h4 * r0
	d5 += h4 * r1
	d0 += h5 * s1
	d1 += h5 * s2
	d2 += h5 * s3
	d3 += h5 * s4
	d4 += h5 * s5
	d5 += h5 * r0
	carry = (d2 + ROUND_3) - ROUND_3
	d2 -= carry
	d3 += carry
	carry = (d5 + ROUND_6) - ROUND_6
	d5 -= carry
	d0 += carry * FOLD
	carry = (d0 + ROUND_1) - ROUND_1
	d0 -= carry
	d1 += carry
	carry = (d3 + ROUND_4) - ROUND_4
	d3 -= carry
	d4 += carry
	carry = (d1 + ROUND_2) - ROUND_2
	d1 -= carry
	d2 += carry
	carry = (d4 + ROUND_5) - ROUND_5
	d4 -= carry
	d5 += carry
	carry = (d2 + ROUND_3) - ROUND_3
	d2 -= carry
	d3 += carry
	carry = (d5 + ROUND_6) - ROUND_6
	d5 -= carry
	d0 += carry * FOLD
	writef64(work, from + 88, d0)
	writef64(work, from + 96, d1)
	writef64(work, from + 104, d2)
	writef64(work, from + 112, d3)
	writef64(work, from + 120, d4)
	writef64(work, from + 128, d5)
	writef64(work, from + 136, d1 * FOLD)
	writef64(work, from + 144, d2 * FOLD)
	writef64(work, from + 152, d3 * FOLD)
	writef64(work, from + 160, d4 * FOLD)
	writef64(work, from + 168, d5 * FOLD)
end

-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset`, a multiple of 4.
local function absorbBatches(work: buffer, data: buffer, offset: number, blocks: number)
	local r40, r41, r42, r43, r44, r45 =
		readf64(work, 456),
		readf64(work, 464),
		readf64(work, 472),
		readf64(work, 480),
		readf64(work, 488),
		readf64(work, 496)
	local s41, s42, s43, s44, s45 =
		readf64(work, 504), readf64(work, 512), readf64(work, 520), readf64(work, 528), readf64(work, 536)
	local r30, r31, r32, r33, r34, r35 =
		readf64(work, 368),
		readf64(work, 376),
		readf64(work, 384),
		readf64(work, 392),
		readf64(work, 400),
		readf64(work, 408)
	local s31, s32, s33, s34, s35 =
		readf64(work, 416), readf64(work, 424), readf64(work, 432), readf64(work, 440), readf64(work, 448)
	local r20, r21, r22, r23, r24, r25 =
		readf64(work, 280),
		readf64(work, 288),
		readf64(work, 296),
		readf64(work, 304),
		readf64(work, 312),
		readf64(work, 320)
	local s21, s22, s23, s24, s25 =
		readf64(work, 328), readf64(work, 336), readf64(work, 344), readf64(work, 352), readf64(work, 360)
	local r10, r11, r12, r13, r14, r15 =
		readf64(work, 192),
		readf64(work, 200),
		readf64(work, 208),
		readf64(work, 216),
		readf64(work, 224),
		readf64(work, 232)
	local s11, s12, s13, s14, s15 =
		readf64(work, 240), readf64(work, 248), readf64(work, 256), readf64(work, 264), readf64(work, 272)
	local h0, h1, h2, h3, h4, h5 =
		readf64(work, 144),
		readf64(work, 152),
		readf64(work, 160),
		readf64(work, 168),
		readf64(work, 176),
		readf64(work, 184)
	for at = offset, offset + (blocks - 4) * 16, 64 do
		local m0, m1, m2, m3, m4, m5
		local w0, w1, w2, w3
		local d0, d1, d2, d3, d4, d5, carry
		w0, w1, w2, w3 = readu32(data, at), readu32(data, at + 4), readu32(data, at + 8), readu32(data, at + 12)
		m0 = band(w0, 0x3fffff)
		m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22
		m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44
		m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65
		m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87
		m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128
		m0 += h0
		m1 += h1
		m2 += h2
		m3 += h3
		m4 += h4
		m5 += h5
		d0 = m0 * r40
		d1 = m0 * r41
		d2 = m0 * r42
		d3 = m0 * r43
		d4 = m0 * r44
		d5 = m0 * r45
		d0 += m1 * s45
		d1 += m1 * r40
		d2 += m1 * r41
		d3 += m1 * r42
		d4 += m1 * r43
		d5 += m1 * r44
		d0 += m2 * s44
		d1 += m2 * s45
		d2 += m2 * r40
		d3 += m2 * r41
		d4 += m2 * r42
		d5 += m2 * r43
		d0 += m3 * s43
		d1 += m3 * s44
		d2 += m3 * s45
		d3 += m3 * r40
		d4 += m3 * r41
		d5 += m3 * r42
		d0 += m4 * s42
		d1 += m4 * s43
		d2 += m4 * s44
		d3 += m4 * s45
		d4 += m4 * r40
		d5 += m4 * r41
		d0 += m5 * s41
		d1 += m5 * s42
		d2 += m5 * s43
		d3 += m5 * s44
		d4 += m5 * s45
		d5 += m5 * r40
		w0, w1, w2, w3 = readu32(data, at + 16), readu32(data, at + 20), readu32(data, at + 24), readu32(data, at + 28)
		m0 = band(w0, 0x3fffff)
		m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22
		m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44
		m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65
		m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87
		m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128
		d0 += m0 * r30
		d1 += m0 * r31
		d2 += m0 * r32
		d3 += m0 * r33
		d4 += m0 * r34
		d5 += m0 * r35
		d0 += m1 * s35
		d1 += m1 * r30
		d2 += m1 * r31
		d3 += m1 * r32
		d4 += m1 * r33
		d5 += m1 * r34
		d0 += m2 * s34
		d1 += m2 * s35
		d2 += m2 * r30
		d3 += m2 * r31
		d4 += m2 * r32
		d5 += m2 * r33
		d0 += m3 * s33
		d1 += m3 * s34
		d2 += m3 * s35
		d3 += m3 * r30
		d4 += m3 * r31
		d5 += m3 * r32
		d0 += m4 * s32
		d1 += m4 * s33
		d2 += m4 * s34
		d3 += m4 * s35
		d4 += m4 * r30
		d5 += m4 * r31
		d0 += m5 * s31
		d1 += m5 * s32
		d2 += m5 * s33
		d3 += m5 * s34
		d4 += m5 * s35
		d5 += m5 * r30
		w0, w1, w2, w3 = readu32(data, at + 32), readu32(data, at + 36), readu32(data, at + 40), readu32(data, at + 44)
		m0 = band(w0, 0x3fffff)
		m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22
		m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44
		m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65
		m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87
		m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128
		d0 += m0 * r20
		d1 += m0 * r21
		d2 += m0 * r22
		d3 += m0 * r23
		d4 += m0 * r24
		d5 += m0 * r25
		d0 += m1 * s25
		d1 += m1 * r20
		d2 += m1 * r21
		d3 += m1 * r22
		d4 += m1 * r23
		d5 += m1 * r24
		d0 += m2 * s24
		d1 += m2 * s25
		d2 += m2 * r20
		d3 += m2 * r21
		d4 += m2 * r22
		d5 += m2 * r23
		d0 += m3 * s23
		d1 += m3 * s24
		d2 += m3 * s25
		d3 += m3 * r20
		d4 += m3 * r21
		d5 += m3 * r22
		d0 += m4 * s22
		d1 += m4 * s23
		d2 += m4 * s24
		d3 += m4 * s25
		d4 += m4 * r20
		d5 += m4 * r21
		d0 += m5 * s21
		d1 += m5 * s22
		d2 += m5 * s23
		d3 += m5 * s24
		d4 += m5 * s25
		d5 += m5 * r20
		w0, w1, w2, w3 = readu32(data, at + 48), readu32(data, at + 52), readu32(data, at + 56), readu32(data, at + 60)
		m0 = band(w0, 0x3fffff)
		m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22
		m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44
		m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65
		m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87
		m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128
		d0 += m0 * r10
		d1 += m0 * r11
		d2 += m0 * r12
		d3 += m0 * r13
		d4 += m0 * r14
		d5 += m0 * r15
		d0 += m1 * s15
		d1 += m1 * r10
		d2 += m1 * r11
		d3 += m1 * r12
		d4 += m1 * r13
		d5 += m1 * r14
		d0 += m2 * s14
		d1 += m2 * s15
		d2 += m2 * r10
		d3 += m2 * r11
		d4 += m2 * r12
		d5 += m2 * r13
		d0 += m3 * s13
		d1 += m3 * s14
		d2 += m3 * s15
		d3 += m3 * r10
		d4 += m3 * r11
		d5 += m3 * r12
		d0 += m4 * s12
		d1 += m4 * s13
		d2 += m4 * s14
		d3 += m4 * s15
		d4 += m4 * r10
		d5 += m4 * r11
		d0 += m5 * s11
		d1 += m5 * s12
		d2 += m5 * s13
		d3 += m5 * s14
		d4 += m5 * s15
		d5 += m5 * r10
		carry = (d2 + ROUND_3) - ROUND_3
		d2 -= carry
		d3 += carry
		carry = (d5 + ROUND_6) - ROUND_6
		d5 -= carry
		d0 += carry * FOLD
		carry = (d0 + ROUND_1) - ROUND_1
		d0 -= carry
		d1 += carry
		carry = (d3 + ROUND_4) - ROUND_4
		d3 -= carry
		d4 += carry
		carry = (d1 + ROUND_2) - ROUND_2
		d1 -= carry
		d2 += carry
		carry = (d4 + ROUND_5) - ROUND_5
		d4 -= carry
		d5 += carry
		carry = (d2 + ROUND_3) - ROUND_3
		d2 -= carry
		d3 += carry
		carry = (d5 + ROUND_6) - ROUND_6
		d5 -= carry
		d0 += carry * FOLD
		h0, h1, h2, h3, h4, h5 = d0, d1, d2, d3, d4, d5
	end
	writef64(work, 144, h0)
	writef64(work, 152, h1)
	writef64(work, 160, h2)
	writef64(work, 168, h3)
	writef64(work, 176, h4)
	writef64(work, 184, h5)
end

-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset`.
local function absorbBlocks(work: buffer, data: buffer, offset: number, blocks: number)
	local r0, r1, r2, r3, r4, r5 =
		readf64(work, 192),
		readf64(work, 200),
		readf64(work, 208),
		readf64(work, 216),
		readf64(work, 224),
		readf64(work, 232)
	local s1, s2, s3, s4, s5 =
		readf64(work, 240), readf64(work, 248), readf64(work, 256), readf64(work, 264), readf64(work, 272)
	local h0, h1, h2, h3, h4, h5 =
		readf64(work, 144),
		readf64(work, 152),
		readf64(work, 160),
		readf64(work, 168),
		readf64(work, 176),
		readf64(work, 184)
	for at = offset, offset + (blocks - 1) * 16, 16 do
		local m0, m1, m2, m3, m4, m5
		local w0, w1, w2, w3
		local d0, d1, d2, d3, d4, d5, carry
		w0, w1, w2, w3 = readu32(data, at), readu32(data, at + 4), readu32(data, at + 8), readu32(data, at + 12)
		m0 = band(w0, 0x3fffff)
		m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22
		m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44
		m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65
		m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87
		m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128
		m0 += h0
		m1 += h1
		m2 += h2
		m3 += h3
		m4 += h4
		m5 += h5
		d0 = m0 * r0
		d1 = m0 * r1
		d2 = m0 * r2
		d3 = m0 * r3
		d4 = m0 * r4
		d5 = m0 * r5
		d0 += m1 * s5
		d1 += m1 * r0
		d2 += m1 * r1
		d3 += m1 * r2
		d4 += m1 * r3
		d5 += m1 * r4
		d0 += m2 * s4
		d1 += m2 * s5
		d2 += m2 * r0
		d3 += m2 * r1
		d4 += m2 * r2
		d5 += m2 * r3
		d0 += m3 * s3
		d1 += m3 * s4
		d2 += m3 * s5
		d3 += m3 * r0
		d4 += m3 * r1
		d5 += m3 * r2
		d0 += m4 * s2
		d1 += m4 * s3
		d2 += m4 * s4
		d3 += m4 * s5
		d4 += m4 * r0
		d5 += m4 * r1
		d0 += m5 * s1
		d1 += m5 * s2
		d2 += m5 * s3
		d3 += m5 * s4
		d4 += m5 * s5
		d5 += m5 * r0
		carry = (d2 + ROUND_3) - ROUND_3
		d2 -= carry
		d3 += carry
		carry = (d5 + ROUND_6) - ROUND_6
		d5 -= carry
		d0 += carry * FOLD
		carry = (d0 + ROUND_1) - ROUND_1
		d0 -= carry
		d1 += carry
		carry = (d3 + ROUND_4) - ROUND_4
		d3 -= carry
		d4 += carry
		carry = (d1 + ROUND_2) - ROUND_2
		d1 -= carry
		d2 += carry
		carry = (d4 + ROUND_5) - ROUND_5
		d4 -= carry
		d5 += carry
		carry = (d2 + ROUND_3) - ROUND_3
		d2 -= carry
		d3 += carry
		carry = (d5 + ROUND_6) - ROUND_6
		d5 -= carry
		d0 += carry * FOLD
		h0, h1, h2, h3, h4, h5 = d0, d1, d2, d3, d4, d5
	end
	writef64(work, 144, h0)
	writef64(work, 152, h1)
	writef64(work, 160, h2)
	writef64(work, 168, h3)
	writef64(work, 176, h4)
	writef64(work, 184, h5)
end
-- END GENERATED

-- Clamps the one-time key in the working space and stores its powers.
local function loadMultiplier(work: buffer, batched: boolean)
	local k0, k1 = band(readu32(work, 0), 0x0fffffff), band(readu32(work, 4), 0x0ffffffc)
	local k2, k3 = band(readu32(work, 8), 0x0ffffffc), band(readu32(work, 12), 0x0ffffffc)
	local r1 = bor(rshift(k0, 22), lshift(band(k1, 0xfff), 10)) * 2 ^ 22
	local r2 = bor(rshift(k1, 12), lshift(band(k2, 1), 20)) * 2 ^ 44
	local r3 = band(rshift(k2, 1), 0x3fffff) * 2 ^ 65
	local r4 = bor(rshift(k2, 23), lshift(band(k3, 0x1fff), 9)) * 2 ^ 87
	local r5 = rshift(k3, 13) * 2 ^ 109
	writef64(work, 192, band(k0, 0x3fffff))
	writef64(work, 200, r1)
	writef64(work, 208, r2)
	writef64(work, 216, r3)
	writef64(work, 224, r4)
	writef64(work, 232, r5)
	writef64(work, 240, r1 * FOLD)
	writef64(work, 248, r2 * FOLD)
	writef64(work, 256, r3 * FOLD)
	writef64(work, 264, r4 * FOLD)
	writef64(work, 272, r5 * FOLD)
	if batched then
		nextPower(work, 1)
		nextPower(work, 2)
		nextPower(work, 3)
	end
end

local function absorb(work: buffer, data: buffer, offset: number, blocks: number, batched: boolean)
	if batched and blocks >= 4 then
		local whole = blocks - blocks % 4
		absorbBatches(work, data, offset, whole)
		offset += whole * 16
		blocks -= whole
	end
	if blocks > 0 then
		absorbBlocks(work, data, offset, blocks)
	end
end

-- Fully reduces the accumulator, adds the second half of the one-time key modulo 2^128, and
-- returns the tag as four little-endian words.
local function finish(work: buffer): (number, number, number, number)
	-- From here on, limbs are plain integers rather than multiples of their weight. Adding 2 p
	-- makes all of them positive.
	local h0 = readf64(work, 144) + 0x7ffff6
	local h1 = readf64(work, 152) * 2 ^ -22 + 0x7ffffe
	local h2 = readf64(work, 160) * 2 ^ -44 + 0x3ffffe
	local h3 = readf64(work, 168) * 2 ^ -65 + 0x7ffffe
	local h4 = readf64(work, 176) * 2 ^ -87 + 0x7ffffe
	local h5 = readf64(work, 184) * 2 ^ -109 + 0x3ffffe
	-- The first pass brings the value below 2^130 + 20, and the second one below 2^130.
	for _ = 1, 2 do
		h1 += rshift(h0, 22)
		h2 += rshift(h1, 22)
		h3 += rshift(h2, 21)
		h4 += rshift(h3, 22)
		h5 += rshift(h4, 22)
		h0 = band(h0, 0x3fffff) + rshift(h5, 21) * 5
		h1, h2, h3 = band(h1, 0x3fffff), band(h2, 0x1fffff), band(h3, 0x3fffff)
		h4, h5 = band(h4, 0x3fffff), band(h5, 0x1fffff)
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

	local t0 = bor(h0, lshift(h1, 22)) + readu32(work, 16)
	local t1 = bor(rshift(h1, 10), lshift(h2, 12)) + readu32(work, 20) + t0 // 0x100000000
	local t2 = bor(rshift(h2, 20), lshift(h3, 1), lshift(h4, 23)) + readu32(work, 24) + t1 // 0x100000000
	local t3 = bor(rshift(h4, 9), lshift(h5, 13)) + readu32(work, 28) + t2 // 0x100000000
	return bor(t0, 0), bor(t1, 0), bor(t2, 0), bor(t3, 0)
end

-- Returns the tag of a message of whole blocks. Only tests use this: some of the values that
-- `finish` must handle are out of reach through the ciphers.
local function poly1305(key: buffer, message: buffer): buffer
	local size = buffer.len(message)
	local batched = size >= BATCH_THRESHOLD
	buffer.copy(WORK, 0, key, 0, KEY_SIZE)
	loadMultiplier(WORK, batched)
	absorb(WORK, message, 0, size // 16, batched)
	local tag = buffer.create(TAG_SIZE)
	local t0, t1, t2, t3 = finish(WORK)
	writeu32(tag, 0, t0)
	writeu32(tag, 4, t1)
	writeu32(tag, 8, t2)
	writeu32(tag, 12, t3)
	buffer.fill(WORK, 0, 0)
	return tag
end

-- Computes the tag over `aad` and the `length` bytes of ciphertext in `data` from `offset`.
-- The last `rest` of them, which do not fill a cipher block, must be in the working space too.
local function authenticate(
	mix: XorBlocks,
	key: buffer,
	nonce: buffer,
	aad: buffer,
	data: buffer,
	offset: number,
	length: number,
	rest: number
): (number, number, number, number)
	local work = WORK
	local aadLength = buffer.len(aad)
	local batched = aadLength + length >= BATCH_THRESHOLD
	-- The one-time Poly1305 key is the start of keystream block 0.
	mix(key, nonce, 0, work, 0, work, 0, 1)
	loadMultiplier(work, batched)

	if aadLength > 0 then
		local partial = aadLength % 16
		absorb(work, aad, 0, aadLength // 16, batched)
		if partial > 0 then
			-- The second half of keystream block 0 has no use, so pad there.
			writef64(work, 32, 0)
			writef64(work, 40, 0)
			buffer.copy(work, 32, aad, aadLength - partial, partial)
			absorbBlocks(work, work, 32, 1)
		end
	end
	absorb(work, data, offset, (length - rest) // 16, batched)

	-- Buffers are far smaller than 2^32 bytes, so the high length words stay zero.
	local blocks = (rest + 15) // 16
	writeu32(work, TAIL + blocks * 16, aadLength)
	writeu32(work, TAIL + blocks * 16 + 8, length)
	absorbBlocks(work, work, TAIL, blocks + 1)
	return finish(work)
end

-- Encrypts `plaintext` with a 32-byte key and 12-byte nonce using `mix`, and writes the
-- ciphertext followed by the 16-byte tag to `out` at `start`. A nonce must never be reused
-- with the same key.
local function sealToWith(
	mix: XorBlocks,
	key: buffer,
	nonce: buffer,
	plaintext: buffer,
	aad: buffer,
	out: buffer,
	start: number
)
	local length = buffer.len(plaintext)
	local rest = length % BLOCK_SIZE
	local whole = length - rest
	local blocks = whole // BLOCK_SIZE
	if blocks > 0 then
		mix(key, nonce, 1, plaintext, 0, out, start, blocks)
	end
	if rest > 0 then
		buffer.copy(WORK, TAIL, plaintext, whole, rest)
		mix(key, nonce, 1 + blocks, WORK, TAIL, WORK, TAIL, 1)
		buffer.copy(out, start + whole, WORK, TAIL, rest)
		-- Leave padding rather than unused keystream after the ciphertext.
		buffer.fill(WORK, TAIL + rest, 0, BLOCK_SIZE - rest)
	end

	local t0, t1, t2, t3 = authenticate(mix, key, nonce, aad, out, start, length, rest)
	writeu32(out, start + length, t0)
	writeu32(out, start + length + 4, t1)
	writeu32(out, start + length + 8, t2)
	writeu32(out, start + length + 12, t3)
	buffer.fill(WORK, 0, 0)
end

-- Returns the plaintext of what `sealToWith` wrote to `sealed` at `start`, which must extend
-- to the end, or nil if it is not authentic. Nothing is decrypted until the tag has been
-- verified.
local function openFromWith(
	mix: XorBlocks,
	key: buffer,
	nonce: buffer,
	sealed: buffer,
	start: number,
	aad: buffer
): buffer?
	local length = buffer.len(sealed) - start - TAG_SIZE
	if length < 0 then
		return nil
	end
	local rest = length % BLOCK_SIZE
	local whole = length - rest
	if rest > 0 then
		buffer.copy(WORK, TAIL, sealed, start + whole, rest)
	end

	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local t0, t1, t2, t3 = authenticate(mix, key, nonce, aad, sealed, start, length, rest)
	local tag = start + length
	local difference = bor(
		bxor(t0, readu32(sealed, tag)),
		bxor(t1, readu32(sealed, tag + 4)),
		bxor(t2, readu32(sealed, tag + 8)),
		bxor(t3, readu32(sealed, tag + 12))
	)

	local plaintext = nil
	if difference == 0 then
		plaintext = buffer.create(length)
		local blocks = whole // BLOCK_SIZE
		if blocks > 0 then
			mix(key, nonce, 1, sealed, start, plaintext, 0, blocks)
		end
		if rest > 0 then
			mix(key, nonce, 1 + blocks, WORK, TAIL, WORK, TAIL, 1)
			buffer.copy(plaintext, whole, WORK, TAIL, rest)
		end
	end
	buffer.fill(WORK, 0, 0)
	return plaintext
end

local function sealTo(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer, out: buffer, start: number)
	sealToWith(xorBlocks, key, nonce, plaintext, aad, out, start)
end

local function openFrom(key: buffer, nonce: buffer, sealed: buffer, start: number, aad: buffer): buffer?
	return openFromWith(xorBlocks, key, nonce, sealed, start, aad)
end

local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local sealed = buffer.create(buffer.len(plaintext) + TAG_SIZE)
	sealToWith(xorBlocks, key, nonce, plaintext, aad, sealed, 0)
	return sealed
end

local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	return openFromWith(xorBlocks, key, nonce, sealed, 0, aad)
end

local function seal8(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local sealed = buffer.create(buffer.len(plaintext) + TAG_SIZE)
	sealToWith(xorBlocks8, key, nonce, plaintext, aad, sealed, 0)
	return sealed
end

local function open8(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	return openFromWith(xorBlocks8, key, nonce, sealed, 0, aad)
end

local function seal12(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local sealed = buffer.create(buffer.len(plaintext) + TAG_SIZE)
	sealToWith(xorBlocks12, key, nonce, plaintext, aad, sealed, 0)
	return sealed
end

local function open12(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	return openFromWith(xorBlocks12, key, nonce, sealed, 0, aad)
end

-- XORs `data` with the keystream from `mix` starting at block `counter`.
local function xorStream(mix: XorBlocks, key: buffer, nonce: buffer, data: buffer, counter: number): buffer
	local length = buffer.len(data)
	local out = buffer.create(length)
	local rest = length % BLOCK_SIZE
	local whole = length - rest
	local blocks = whole // BLOCK_SIZE
	if blocks > 0 then
		mix(key, nonce, counter, data, 0, out, 0, blocks)
	end
	if rest > 0 then
		buffer.copy(WORK, TAIL, data, whole, rest)
		mix(key, nonce, counter + blocks, WORK, TAIL, WORK, TAIL, 1)
		buffer.copy(out, whole, WORK, TAIL, rest)
		buffer.fill(WORK, TAIL, 0, BLOCK_SIZE)
	end
	return out
end

local function xor8(key: buffer, nonce: buffer, data: buffer, counter: number): buffer
	return xorStream(xorBlocks8, key, nonce, data, counter)
end

local function xor12(key: buffer, nonce: buffer, data: buffer, counter: number): buffer
	return xorStream(xorBlocks12, key, nonce, data, counter)
end

local function xor20(key: buffer, nonce: buffer, data: buffer, counter: number): buffer
	return xorStream(xorBlocks, key, nonce, data, counter)
end

-- True when the internal scratch holds only zeros. Only tests use this.
local function workIsZero(): boolean
	for offset = 0, buffer.len(WORK) - 1 do
		if buffer.readu8(WORK, offset) ~= 0 then
			return false
		end
	end
	return true
end

-- The key and nonce that stand in for a 24-byte nonce. Used only within the functions below,
-- which never yield and leave the key zero.
local SUBKEY = buffer.create(KEY_SIZE)
local SUBNONCE = buffer.create(12)

-- Derives them from `key` and the 24 bytes of `nonce` at `at`.
local function extend(key: buffer, nonce: buffer, at: number)
	-- HChaCha20 is the ChaCha20 block with nonce bytes 0 to 15 as its counter and nonce,
	-- without the final addition. Undo that for the eight output words, whose addends are
	-- the public constants and nonce.
	local n0, n1 = readu32(nonce, at), readu32(nonce, at + 4)
	local n2, n3 = readu32(nonce, at + 8), readu32(nonce, at + 12)
	writeu32(SUBNONCE, 0, n1)
	writeu32(SUBNONCE, 4, n2)
	writeu32(SUBNONCE, 8, n3)
	xorBlocks(key, SUBNONCE, n0, WORK, 0, WORK, 0, 1)

	writeu32(SUBKEY, 0, bor(readu32(WORK, 0) - C0, 0))
	writeu32(SUBKEY, 4, bor(readu32(WORK, 4) - C1, 0))
	writeu32(SUBKEY, 8, bor(readu32(WORK, 8) - C2, 0))
	writeu32(SUBKEY, 12, bor(readu32(WORK, 12) - C3, 0))
	writeu32(SUBKEY, 16, bor(readu32(WORK, 48) - n0, 0))
	writeu32(SUBKEY, 20, bor(readu32(WORK, 52) - n1, 0))
	writeu32(SUBKEY, 24, bor(readu32(WORK, 56) - n2, 0))
	writeu32(SUBKEY, 28, bor(readu32(WORK, 60) - n3, 0))
	buffer.fill(WORK, 0, 0, BLOCK_SIZE)

	writeu32(SUBNONCE, 0, 0)
	writeu32(SUBNONCE, 4, readu32(nonce, at + 16))
	writeu32(SUBNONCE, 8, readu32(nonce, at + 20))
end

-- `sealTo` with a 24-byte nonce, which is long enough to choose at random.
local function xsealTo(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer, out: buffer, start: number)
	extend(key, nonce, 0)
	sealTo(SUBKEY, SUBNONCE, plaintext, aad, out, start)
	buffer.fill(SUBKEY, 0, 0)
end

-- `openFrom` with the 24-byte nonce in `nonce` at `at`.
local function xopenFrom(key: buffer, nonce: buffer, at: number, sealed: buffer, start: number, aad: buffer): buffer?
	extend(key, nonce, at)
	local plaintext = openFrom(SUBKEY, SUBNONCE, sealed, start, aad)
	buffer.fill(SUBKEY, 0, 0)
	return plaintext
end

local function xseal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local sealed = buffer.create(buffer.len(plaintext) + TAG_SIZE)
	xsealTo(key, nonce, plaintext, aad, sealed, 0)
	return sealed
end

local function xopen(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	return xopenFrom(key, nonce, 0, sealed, 0, aad)
end

return table.freeze({
	seal = seal,
	open = open,
	seal8 = seal8,
	open8 = open8,
	seal12 = seal12,
	open12 = open12,
	xor8 = xor8,
	xor12 = xor12,
	xor20 = xor20,
	randomBlock = randomBlock,
	xseal = xseal,
	xopen = xopen,
	xsealTo = xsealTo,
	xopenFrom = xopenFrom,
	poly1305 = poly1305,
	workIsZero = workIsZero,
})

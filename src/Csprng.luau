--!strict
--!native
--!optimize 2

-- ChaCha20 with fast key erasure. See docs/DESIGN.md for the byte layout.
local Blake3 = require("./Blake3")
local Input = require("./Input")
local Native = require("./Native")

type Bytes = Input.Bytes
type Provider = () -> Bytes
type Draws = {
	nextBytes: (n: number) -> buffer,
	nextInteger: (min: number, max: number) -> number,
	nextNumber: () -> number,
	shuffle: <T>(array: { T }) -> (),
	wipe: () -> (),
}
export type Random = Draws & { reseed: (entropy: Bytes) -> () }
export type SystemRandom = Draws & {
	reseed: (extra: Bytes?) -> (),
	addEntropyProvider: (fn: Provider) -> (),
	fromSeed: (seed: Bytes) -> Random,
}

local LABEL = "munire csprng v1"
local KEY = 32
local BLOCK = 1024
local BLOCK_SIZE = 64
local BLOCKS = BLOCK // BLOCK_SIZE
local POOL = BLOCK - KEY
local RESEED_INTERVAL = 4096
local TWO_32 = 2 ^ 32
local INV_32 = 2 ^ -32
local INV_21 = 2 ^ -21
local INV_53 = 2 ^ -53
local MAX_SAFE = 2 ^ 53
local LEMIRE_LIMIT = 2 ^ 21
local MAX_BYTES = 2 ^ 30
local SMALL_COPY_MIN = 8
local SMALL_COPY_MAX = 192
-- Each refill calls providers before touching this buffer and
-- completes generation, rekeying and erasure without yielding or calling user code.
local FIRST = buffer.create(BLOCK_SIZE)

-- "expand 32-byte k" as little-endian words.
local C0, C1, C2, C3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
local bor, bxor, lrotate = bit32.bor, bit32.bxor, bit32.lrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- The CSPRNG's zero-nonce, zero-counter refill. Block zero's first 32 bytes (the next key)
-- go into `first[0..31]`, and its remaining 32 bytes plus blocks 1..15 go straight to
-- `output[offset..offset + 991]`. Counter-independent Round 1-2 work is hoisted once per refill.
-- The unwrapped additions in the interpreted kernel stay exact (tools/gen_arx.py bounds them).
-- BEGIN GENERATED: tools/gen_arx.py csprng
local function randomBlocksNative(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
	local k7 = buffer.readu32(key, 28)
	local k0, k1, k2, k3 =
		buffer.readu32(key, 0), buffer.readu32(key, 4), buffer.readu32(key, 8), buffer.readu32(key, 12)
	local k5, k6 = buffer.readu32(key, 20), buffer.readu32(key, 24)
	local p0 = bit32.bor(C0 + k0)
	local p1, p5, p9, p13 = C1, k1, k5, 0
	p1 = bit32.bor(p1 + p5)
	p13 = bit32.lrotate(p1, 16)
	p9 = bit32.bor(p9 + p13)
	p5 = bit32.lrotate(bit32.bxor(p5, p9), 12)
	p1 = bit32.bor(p1 + p5)
	p13 = bit32.lrotate(bit32.bxor(p13, p1), 8)
	p9 = bit32.bor(p9 + p13)
	p5 = bit32.lrotate(bit32.bxor(p5, p9), 7)
	local p2, p6, p10, p14 = C2, k2, k6, 0
	p2 = bit32.bor(p2 + p6)
	p14 = bit32.lrotate(p2, 16)
	p10 = bit32.bor(p10 + p14)
	p6 = bit32.lrotate(bit32.bxor(p6, p10), 12)
	p2 = bit32.bor(p2 + p6)
	p14 = bit32.lrotate(bit32.bxor(p14, p2), 8)
	p10 = bit32.bor(p10 + p14)
	p6 = bit32.lrotate(bit32.bxor(p6, p10), 7)
	local p3, p7, p11, p15 = C3, k3, k7, 0
	p3 = bit32.bor(p3 + p7)
	p15 = bit32.lrotate(p3, 16)
	p11 = bit32.bor(p11 + p15)
	p7 = bit32.lrotate(bit32.bxor(p7, p11), 12)
	p3 = bit32.bor(p3 + p7)
	p15 = bit32.lrotate(bit32.bxor(p15, p3), 8)
	p11 = bit32.bor(p11 + p15)
	p7 = bit32.lrotate(bit32.bxor(p7, p11), 7)
	p1 = bit32.bor(p1 + p6)
	p2 = bit32.bor(p2 + p7)
	p13 = bit32.lrotate(bit32.bxor(p13, p2), 16)
	buffer.writeu32(first, 48, p0)
	buffer.writeu32(first, 0, p5)
	buffer.writeu32(first, 4, p10)
	buffer.writeu32(first, 8, p15)
	buffer.writeu32(first, 12, p1)
	buffer.writeu32(first, 16, p6)
	buffer.writeu32(first, 20, p11)
	buffer.writeu32(first, 24, p2)
	buffer.writeu32(first, 28, p7)
	buffer.writeu32(first, 32, p13)
	buffer.writeu32(first, 36, p3)
	buffer.writeu32(first, 40, p9)
	buffer.writeu32(first, 44, p14)
	local to = offset + KEY
	for counter = 1, blocks - 1 do
		local v0 = buffer.readu32(first, 48)
		local v4, v8 = buffer.readu32(key, 0), buffer.readu32(key, 16)
		local ctr = bit32.bor(counter)
		local v12 = ctr
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		local v5, v10, v15 = buffer.readu32(first, 0), buffer.readu32(first, 4), buffer.readu32(first, 8)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		local v1, v6, v11 = buffer.readu32(first, 12), buffer.readu32(first, 16), buffer.readu32(first, 20)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		local v2, v7, v13 = buffer.readu32(first, 24), buffer.readu32(first, 28), buffer.readu32(first, 32)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		local v3, v9, v14 = buffer.readu32(first, 36), buffer.readu32(first, 40), buffer.readu32(first, 44)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
		v0 = bit32.bor(v0 + v4)
		v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
		v8 = bit32.bor(v8 + v12)
		v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
		v1 = bit32.bor(v1 + v5)
		v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
		v9 = bit32.bor(v9 + v13)
		v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
		v2 = bit32.bor(v2 + v6)
		v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
		v10 = bit32.bor(v10 + v14)
		v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
		v3 = bit32.bor(v3 + v7)
		v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
		v11 = bit32.bor(v11 + v15)
		v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
		v0 = bit32.bor(v0 + v5)
		v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
		v10 = bit32.bor(v10 + v15)
		v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
		buffer.writeu32(output, to, bit32.bor(v0 + C0))
		buffer.writeu32(output, to + 60, v15)
		buffer.writeu32(output, to + 20, bit32.bor(v5 + buffer.readu32(key, 4)))
		buffer.writeu32(output, to + 40, bit32.bor(v10 + buffer.readu32(key, 24)))
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
		v1 = bit32.bor(v1 + v6)
		v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
		v11 = bit32.bor(v11 + v12)
		v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
		buffer.writeu32(output, to + 4, bit32.bor(v1 + C1))
		buffer.writeu32(output, to + 24, bit32.bor(v6 + buffer.readu32(key, 8)))
		buffer.writeu32(output, to + 44, bit32.bor(v11 + buffer.readu32(key, 28)))
		buffer.writeu32(output, to + 48, bit32.bor(v12 + ctr))
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
		v2 = bit32.bor(v2 + v7)
		v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
		v8 = bit32.bor(v8 + v13)
		v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
		buffer.writeu32(output, to + 8, bit32.bor(v2 + C2))
		buffer.writeu32(output, to + 28, bit32.bor(v7 + buffer.readu32(key, 12)))
		buffer.writeu32(output, to + 32, bit32.bor(v8 + buffer.readu32(key, 16)))
		buffer.writeu32(output, to + 52, v13)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
		v3 = bit32.bor(v3 + v4)
		v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
		v9 = bit32.bor(v9 + v14)
		v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)
		buffer.writeu32(output, to + 12, bit32.bor(v3 + C3))
		buffer.writeu32(output, to + 16, bit32.bor(v4 + buffer.readu32(key, 0)))
		buffer.writeu32(output, to + 36, bit32.bor(v9 + buffer.readu32(key, 20)))
		buffer.writeu32(output, to + 56, v14)
		to += BLOCK_SIZE
	end
	local v0 = buffer.readu32(first, 48)
	local v4, v8 = buffer.readu32(key, 0), buffer.readu32(key, 16)
	local v12 = 0
	v12 = bit32.lrotate(v0, 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	local v5, v10, v15 = buffer.readu32(first, 0), buffer.readu32(first, 4), buffer.readu32(first, 8)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	local v1, v6, v11 = buffer.readu32(first, 12), buffer.readu32(first, 16), buffer.readu32(first, 20)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	local v2, v7, v13 = buffer.readu32(first, 24), buffer.readu32(first, 28), buffer.readu32(first, 32)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	local v3, v9, v14 = buffer.readu32(first, 36), buffer.readu32(first, 40), buffer.readu32(first, 44)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)

	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 16)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 12)
	v0 = bit32.bor(v0 + v4)
	v12 = bit32.lrotate(bit32.bxor(v12, v0), 8)
	v8 = bit32.bor(v8 + v12)
	v4 = bit32.lrotate(bit32.bxor(v4, v8), 7)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 16)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 12)
	v1 = bit32.bor(v1 + v5)
	v13 = bit32.lrotate(bit32.bxor(v13, v1), 8)
	v9 = bit32.bor(v9 + v13)
	v5 = bit32.lrotate(bit32.bxor(v5, v9), 7)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 16)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 12)
	v2 = bit32.bor(v2 + v6)
	v14 = bit32.lrotate(bit32.bxor(v14, v2), 8)
	v10 = bit32.bor(v10 + v14)
	v6 = bit32.lrotate(bit32.bxor(v6, v10), 7)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 16)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 12)
	v3 = bit32.bor(v3 + v7)
	v15 = bit32.lrotate(bit32.bxor(v15, v3), 8)
	v11 = bit32.bor(v11 + v15)
	v7 = bit32.lrotate(bit32.bxor(v7, v11), 7)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 16)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 12)
	v0 = bit32.bor(v0 + v5)
	v15 = bit32.lrotate(bit32.bxor(v15, v0), 8)
	v10 = bit32.bor(v10 + v15)
	v5 = bit32.lrotate(bit32.bxor(v5, v10), 7)
	buffer.writeu32(first, 0, bit32.bor(v0 + C0))
	buffer.writeu32(output, offset + 28, v15)
	buffer.writeu32(output, offset + 8, bit32.bor(v10 + buffer.readu32(key, 24)))
	buffer.writeu32(first, 20, bit32.bor(v5 + buffer.readu32(key, 4)))
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 16)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 12)
	v1 = bit32.bor(v1 + v6)
	v12 = bit32.lrotate(bit32.bxor(v12, v1), 8)
	v11 = bit32.bor(v11 + v12)
	v6 = bit32.lrotate(bit32.bxor(v6, v11), 7)
	buffer.writeu32(first, 4, bit32.bor(v1 + C1))
	buffer.writeu32(first, 24, bit32.bor(v6 + buffer.readu32(key, 8)))
	buffer.writeu32(output, offset + 12, bit32.bor(v11 + buffer.readu32(key, 28)))
	buffer.writeu32(output, offset + 16, v12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 16)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 12)
	v2 = bit32.bor(v2 + v7)
	v13 = bit32.lrotate(bit32.bxor(v13, v2), 8)
	v8 = bit32.bor(v8 + v13)
	v7 = bit32.lrotate(bit32.bxor(v7, v8), 7)
	buffer.writeu32(first, 8, bit32.bor(v2 + C2))
	buffer.writeu32(first, 28, bit32.bor(v7 + buffer.readu32(key, 12)))
	buffer.writeu32(output, offset, bit32.bor(v8 + buffer.readu32(key, 16)))
	buffer.writeu32(output, offset + 20, v13)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 16)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 12)
	v3 = bit32.bor(v3 + v4)
	v14 = bit32.lrotate(bit32.bxor(v14, v3), 8)
	v9 = bit32.bor(v9 + v14)
	v4 = bit32.lrotate(bit32.bxor(v4, v9), 7)
	buffer.writeu32(first, 12, bit32.bor(v3 + C3))
	buffer.writeu32(first, 16, bit32.bor(v4 + buffer.readu32(key, 0)))
	buffer.writeu32(output, offset + 4, bit32.bor(v9 + buffer.readu32(key, 20)))
	buffer.writeu32(output, offset + 24, v14)
end

local function randomBlocksInterpreted(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k4, k5, k6, k7 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
	local p0 = C0 + k0
	local p1, p5, p9, p13 = C1, k1, k5, 0
	p1 = p1 + p5
	p13 = lrotate(p1, 16)
	p9 = p9 + p13
	p5 = lrotate(bxor(p5, p9), 12)
	p1 = p1 + p5
	p13 = lrotate(bxor(p13, p1), 8)
	p9 = p9 + p13
	p5 = lrotate(bxor(p5, p9), 7)
	local p2, p6, p10, p14 = C2, k2, k6, 0
	p2 = p2 + p6
	p14 = lrotate(p2, 16)
	p10 = p10 + p14
	p6 = lrotate(bxor(p6, p10), 12)
	p2 = p2 + p6
	p14 = lrotate(bxor(p14, p2), 8)
	p10 = p10 + p14
	p6 = lrotate(bxor(p6, p10), 7)
	local p3, p7, p11, p15 = C3, k3, k7, 0
	p3 = p3 + p7
	p15 = lrotate(p3, 16)
	p11 = p11 + p15
	p7 = lrotate(bxor(p7, p11), 12)
	p3 = p3 + p7
	p15 = lrotate(bxor(p15, p3), 8)
	p11 = p11 + p15
	p7 = lrotate(bxor(p7, p11), 7)
	p1 = p1 + p6
	p2 = p2 + p7
	p13 = lrotate(bxor(p13, p2), 16)
	local to = offset - KEY
	for counter = 0, blocks - 1 do
		local v0, v4, v8, v12 = p0, k0, k4, counter
		v12 = lrotate(bxor(v12, v0), 16)
		v8 = v8 + v12
		v4 = lrotate(bxor(v4, v8), 12)
		v0 = v0 + v4
		v12 = lrotate(bxor(v12, v0), 8)
		v8 = v8 + v12
		v4 = lrotate(bxor(v4, v8), 7)
		local v1, v2, v3 = p1, p2, p3
		local v5, v6, v7 = p5, p6, p7
		local v9, v10, v11 = p9, p10, p11
		local v13, v14, v15 = p13, p14, p15
		v0 = v0 + v5
		v15 = lrotate(bxor(v15, v0), 16)
		v10 = v10 + v15
		v5 = lrotate(bxor(v5, v10), 12)
		v0 = v0 + v5
		v15 = lrotate(bxor(v15, v0), 8)
		v10 = v10 + v15
		v5 = lrotate(bxor(v5, v10), 7)
		v12 = lrotate(bxor(v12, v1), 16)
		v11 = v11 + v12
		v6 = lrotate(bxor(v6, v11), 12)
		v1 = v1 + v6
		v12 = lrotate(bxor(v12, v1), 8)
		v11 = v11 + v12
		v6 = lrotate(bxor(v6, v11), 7)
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
		for _ = 1, 9 do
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
		if counter == 0 then
			writeu32(first, 0, bor(v0 + C0, 0))
			writeu32(first, 4, bor(v1 + C1, 0))
			writeu32(first, 8, bor(v2 + C2, 0))
			writeu32(first, 12, bor(v3 + C3, 0))
			writeu32(first, 16, bor(v4 + k0, 0))
			writeu32(first, 20, bor(v5 + k1, 0))
			writeu32(first, 24, bor(v6 + k2, 0))
			writeu32(first, 28, bor(v7 + k3, 0))
			writeu32(output, offset, bor(v8 + k4, 0))
			writeu32(output, offset + 4, bor(v9 + k5, 0))
			writeu32(output, offset + 8, bor(v10 + k6, 0))
			writeu32(output, offset + 12, bor(v11 + k7, 0))
			writeu32(output, offset + 16, bor(v12, 0))
			writeu32(output, offset + 20, v13)
			writeu32(output, offset + 24, v14)
			writeu32(output, offset + 28, v15)
		else
			writeu32(output, to, bor(v0 + C0, 0))
			writeu32(output, to + 4, bor(v1 + C1, 0))
			writeu32(output, to + 8, bor(v2 + C2, 0))
			writeu32(output, to + 12, bor(v3 + C3, 0))
			writeu32(output, to + 16, bor(v4 + k0, 0))
			writeu32(output, to + 20, bor(v5 + k1, 0))
			writeu32(output, to + 24, bor(v6 + k2, 0))
			writeu32(output, to + 28, bor(v7 + k3, 0))
			writeu32(output, to + 32, bor(v8 + k4, 0))
			writeu32(output, to + 36, bor(v9 + k5, 0))
			writeu32(output, to + 40, bor(v10 + k6, 0))
			writeu32(output, to + 44, bor(v11 + k7, 0))
			writeu32(output, to + 48, bor(v12 + counter, 0))
			writeu32(output, to + 52, v13)
			writeu32(output, to + 56, v14)
			writeu32(output, to + 60, v15)
		end
		to += BLOCK_SIZE
	end
end
-- END GENERATED

local function timeRandomBlock(mix: typeof(randomBlocksNative), zeroKey: buffer, probe: buffer): number
	local start = os.clock()
	mix(zeroKey, probe, probe, KEY, 1)
	return os.clock() - start
end

local kernelId = 0 -- 0 = unpicked, 1 = native, 2 = interpreted

local function pickKernel(): number
	-- Time only a public, zero-key block. The probe is independent of both the
	-- generator's key and its scratch, and is cleared before the real refill.
	local zeroKey = buffer.create(KEY)
	local probe = buffer.create(BLOCK_SIZE)
	local nativeTime, interpretedTime = math.huge, math.huge
	for _ = 1, 3 do
		nativeTime = math.min(nativeTime, timeRandomBlock(randomBlocksNative, zeroKey, probe))
		interpretedTime = math.min(interpretedTime, timeRandomBlock(randomBlocksInterpreted, zeroKey, probe))
	end
	buffer.fill(probe, 0, 0)
	local picked = if interpretedTime < nativeTime then 2 else 1
	kernelId = picked
	return picked
end

local function clearFirstNative()
	buffer.writef64(FIRST, 56, 0)
	buffer.writef64(FIRST, 0, 0)
	buffer.writef64(FIRST, 8, 0)
	buffer.writef64(FIRST, 16, 0)
	buffer.writef64(FIRST, 24, 0)
	buffer.writef64(FIRST, 32, 0)
	buffer.writef64(FIRST, 40, 0)
	buffer.writef64(FIRST, 48, 0)
end

-- Copies `n` bytes with inline 32-bit loads/stores on small native draws, avoiding `buffer.copy`'s C call.
local function copyWordsNative(dst: buffer, dstOffset: number, src: buffer, srcOffset: number, n: number)
	local i = 0
	for j = 0, n - 32, 32 do
		local d, s = dstOffset + j, srcOffset + j
		buffer.writeu32(dst, d, buffer.readu32(src, s))
		buffer.writeu32(dst, d + 4, buffer.readu32(src, s + 4))
		buffer.writeu32(dst, d + 8, buffer.readu32(src, s + 8))
		buffer.writeu32(dst, d + 12, buffer.readu32(src, s + 12))
		buffer.writeu32(dst, d + 16, buffer.readu32(src, s + 16))
		buffer.writeu32(dst, d + 20, buffer.readu32(src, s + 20))
		buffer.writeu32(dst, d + 24, buffer.readu32(src, s + 24))
		buffer.writeu32(dst, d + 28, buffer.readu32(src, s + 28))
		i = j + 32
	end
	while i <= n - 8 do
		local d, s = dstOffset + i, srcOffset + i
		buffer.writeu32(dst, d, buffer.readu32(src, s))
		buffer.writeu32(dst, d + 4, buffer.readu32(src, s + 4))
		i += 8
	end
	if i <= n - 4 then
		buffer.writeu32(dst, dstOffset + i, buffer.readu32(src, srcOffset + i))
		i += 4
	end
	while i < n do
		buffer.writeu8(dst, dstOffset + i, buffer.readu8(src, srcOffset + i))
		i += 1
	end
end

-- Zeroes `n` retired bytes with inline 64-bit stores on small native draws, avoiding `buffer.fill`'s C call.
local function wipeWordsNative(buf: buffer, offset: number, n: number)
	local stop = offset + n
	local w = offset
	for j = offset, stop - 32, 32 do
		buffer.writef64(buf, j, 0)
		buffer.writef64(buf, j + 8, 0)
		buffer.writef64(buf, j + 16, 0)
		buffer.writef64(buf, j + 24, 0)
		w = j + 32
	end
	while w <= stop - 8 do
		buffer.writef64(buf, w, 0)
		w += 8
	end
	if w <= stop - 4 then
		buffer.writeu32(buf, w, 0)
		w += 4
	end
	while w < stop do
		buffer.writeu8(buf, w, 0)
		w += 1
	end
end

local function formatIntegerError(min: any, max: any): string
	if type(min) ~= "number" or not (min >= -MAX_SAFE and min <= MAX_SAFE and math.floor(min) == min) then
		return `Munire.csprng.nextInteger: min must be an integer from -2^53 to 2^53, got {min}`
	end
	if type(max) ~= "number" or not (max >= -MAX_SAFE and max <= MAX_SAFE and math.floor(max) == max) then
		return `Munire.csprng.nextInteger: max must be an integer from -2^53 to 2^53, got {max}`
	end
	if max < min then
		return `Munire.csprng.nextInteger: max must be at least min ({min}), got {max}`
	end
	return `Munire.csprng.nextInteger: max - min must be less than 2^53, got {max - min}`
end

-- Only for the specs. The whole 1,024-byte refill for `key`, blocks 0 to 15 of RFC 8439
-- ChaCha20 with a zero nonce, from the kernel in use, called exactly as a refill calls it.
local function testStream(key: buffer): buffer
	local out = buffer.create(BLOCK)
	local k = if kernelId == 0 then pickKernel() else kernelId
	if k == 1 then
		randomBlocksNative(key, out, out, KEY, BLOCKS)
	else
		randomBlocksInterpreted(key, out, out, KEY, BLOCKS)
	end
	return out
end

local function useKernel(name: string?)
	assert(name == nil or name == "native" or name == "interpreted", "unknown CSPRNG kernel")
	kernelId = if name == "native" then 1 elseif name == "interpreted" then 2 else 0
end

local function kernel(): string?
	return if kernelId == 1 then "native" elseif kernelId == 2 then "interpreted" else nil
end

-- Only for the internal specs. A reader captures the live buffers and cursor,
-- without retaining the public generator used as its weak key.
type Reader = () -> (buffer, buffer, number)
local readers = setmetatable({} :: { [Random | SystemRandom]: Reader }, { __mode = "k" })
local function inspect(generator: Random | SystemRandom): (buffer, buffer, number)
	return readers[generator]()
end

local function condition(key: buffer, parts: { buffer })
	local length = #LABEL + KEY
	for _, part in parts do
		length += 4 + buffer.len(part)
	end
	local message = buffer.create(length)
	buffer.writestring(message, 0, LABEL)
	buffer.copy(message, #LABEL, key)
	local offset = #LABEL + KEY
	for _, part in parts do
		local size = buffer.len(part)
		buffer.writeu32(message, offset, size)
		buffer.copy(message, offset + 4, part)
		offset += 4 + size
	end
	local digest = Blake3.hash(message)
	buffer.fill(message, 0, 0)
	buffer.copy(key, 0, digest)
	buffer.fill(digest, 0, 0)
end

-- Best effort only. Neither Roblox GUIDs nor clock jitter promise secret randomness.
local function defaults(): buffer
	local ids = {}
	for _ = 1, 4 do
		table.insert(ids, Native.guid() or "")
	end
	local prefix = table.concat(ids)
	local suffix = (Native.jobId() or "") .. tostring({}) .. tostring({})
	local blob = buffer.create(#prefix + 24 + 64 * 8 + #suffix)
	buffer.writestring(blob, 0, prefix)
	buffer.writef64(blob, #prefix, Native.millis() or 0)
	buffer.writef64(blob, #prefix + 8, os.clock())
	buffer.writef64(blob, #prefix + 16, os.time())
	for i = 0, 63 do
		local start = os.clock()
		local _scratch = buffer.create(64 + i)
		buffer.writef64(blob, #prefix + 24 + i * 8, os.clock() - start)
	end
	buffer.writestring(blob, #prefix + 24 + 64 * 8, suffix)
	return blob
end

-- Take a snapshot before calling the next provider, which might reuse the same buffer.
local function snapshot(value: any): buffer?
	if type(value) == "string" then
		return buffer.fromstring(value)
	elseif type(value) == "buffer" then
		local copy = buffer.create(buffer.len(value))
		buffer.copy(copy, 0, value)
		return copy
	end
	return nil
end

local function create(seed: buffer?): Random | SystemRandom
	local key = buffer.create(KEY)
	local pool = buffer.create(POOL)
	local position = POOL
	-- True once a seeded generator is wiped, or the coroutine of the provider being run.
	local blocked: (thread | boolean)? = nil
	local providers: { Provider }? = if seed then nil else {}
	local seeded = false
	local refills = 0

	-- Why the generator refuses a call, or nil. Each caller raises for itself, since -O2 inlines
	-- local functions, which makes a deeper error level unreliable.
	local function refusal(): string?
		if blocked == true then
			return "generator has been wiped"
		end
		local status = coroutine.status(blocked :: thread)
		if status == "running" or status == "normal" then
			return "an entropy provider cannot call the system generator"
		end
		-- Left by a reseed that was stopped. That provider is not running any more.
		blocked = nil
		return nil
	end

	local function read(): (buffer, buffer, number)
		return key, pool, position
	end

	local function discard()
		local offset = position
		position = POOL
		buffer.fill(pool, offset, 0)
	end

	local function reseed(parts: { buffer })
		condition(key, parts)
		if position < POOL then
			discard()
		end
		refills = 0
		seeded = true
	end

	local function reseedSystem(extra: buffer?)
		-- Discard unread pool bytes before running providers so `blocked ~= nil` always implies `position == POOL`.
		if position < POOL then
			discard()
		end
		local parts = { defaults() }
		for _, provider in providers :: { Provider } do
			local thread = coroutine.create(provider)
			-- Blocks calls only while this coroutine is active, so a reseed that is stopped
			-- here cannot block the generator for good.
			blocked = thread
			local ok, value = coroutine.resume(thread)
			blocked = nil
			if coroutine.status(thread) ~= "dead" then
				coroutine.close(thread)
			elseif ok then
				local part = snapshot(value)
				if part then
					table.insert(parts, part)
				end
			end
		end
		local owned = #parts
		if extra then
			table.insert(parts, extra)
		end
		reseed(parts)
		for i = 1, owned do
			buffer.fill(parts[i], 0, 0)
		end
	end

	-- Advances the key and writes the 992 output bytes to their final destination.
	local function advance(out: buffer, offset: number)
		if providers then
			if not seeded or refills == RESEED_INTERVAL then
				reseedSystem(nil)
			end
			refills += 1
		end
		local k = if kernelId == 0 then pickKernel() else kernelId
		if k == 1 then
			randomBlocksNative(key, FIRST, out, offset, BLOCKS)
			buffer.copy(key, 0, FIRST, 0, KEY)
			clearFirstNative()
		else
			randomBlocksInterpreted(key, FIRST, out, offset, BLOCKS)
			buffer.copy(key, 0, FIRST, 0, KEY)
			buffer.fill(FIRST, 0, 0)
		end
	end

	-- Advances the key across `count` consecutive 992-byte pools directly into `out`,
	-- wiping `FIRST` at the end of each batch and before any interval reseed.
	local function advanceMany(out: buffer, offset: number, count: number)
		local remaining = count
		while remaining > 0 do
			local batch = remaining
			if providers then
				if not seeded or refills == RESEED_INTERVAL then
					reseedSystem(nil)
				end
				local untilReseed = RESEED_INTERVAL - refills
				if batch > untilReseed then
					batch = untilReseed
				end
			end
			-- Count attempts individually, as in advance. A stop can cancel the rest of the batch.
			local k = if kernelId == 0 then pickKernel() else kernelId
			if k == 1 then
				for _ = 1, batch do
					if providers then
						refills += 1
					end
					randomBlocksNative(key, FIRST, out, offset, BLOCKS)
					buffer.copy(key, 0, FIRST, 0, KEY)
					offset += POOL
				end
				clearFirstNative()
			else
				for _ = 1, batch do
					if providers then
						refills += 1
					end
					randomBlocksInterpreted(key, FIRST, out, offset, BLOCKS)
					buffer.copy(key, 0, FIRST, 0, KEY)
					offset += POOL
				end
				buffer.fill(FIRST, 0, 0)
			end
			remaining -= batch
		end
	end

	local function refill()
		advance(pool, 0)
		position = 0
	end

	local function nextBytes(n: number): buffer
		local offset = position
		if type(n) == "number" and n > 0 and n <= POOL - offset and math.floor(n) == n then
			local out = buffer.create(n)
			if kernelId == 1 and n >= SMALL_COPY_MIN and n <= SMALL_COPY_MAX then
				local i = 0
				for j = 0, n - 32, 32 do
					local src = offset + j
					buffer.writeu32(out, j, buffer.readu32(pool, src))
					buffer.writeu32(out, j + 4, buffer.readu32(pool, src + 4))
					buffer.writeu32(out, j + 8, buffer.readu32(pool, src + 8))
					buffer.writeu32(out, j + 12, buffer.readu32(pool, src + 12))
					buffer.writeu32(out, j + 16, buffer.readu32(pool, src + 16))
					buffer.writeu32(out, j + 20, buffer.readu32(pool, src + 20))
					buffer.writeu32(out, j + 24, buffer.readu32(pool, src + 24))
					buffer.writeu32(out, j + 28, buffer.readu32(pool, src + 28))
					i = j + 32
				end
				while i <= n - 8 do
					local src = offset + i
					buffer.writeu32(out, i, buffer.readu32(pool, src))
					buffer.writeu32(out, i + 4, buffer.readu32(pool, src + 4))
					i += 8
				end
				if i <= n - 4 then
					buffer.writeu32(out, i, buffer.readu32(pool, offset + i))
					i += 4
				end
				while i < n do
					buffer.writeu8(out, i, buffer.readu8(pool, offset + i))
					i += 1
				end
				local stop = offset + n
				-- Retire bytes before wiping them so an interrupted wipe cannot expose zeros.
				position = stop
				local w = offset
				for j = offset, stop - 32, 32 do
					buffer.writef64(pool, j, 0)
					buffer.writef64(pool, j + 8, 0)
					buffer.writef64(pool, j + 16, 0)
					buffer.writef64(pool, j + 24, 0)
					w = j + 32
				end
				while w <= stop - 8 do
					buffer.writef64(pool, w, 0)
					w += 8
				end
				if w <= stop - 4 then
					buffer.writeu32(pool, w, 0)
					w += 4
				end
				while w < stop do
					buffer.writeu8(pool, w, 0)
					w += 1
				end
			else
				buffer.copy(out, 0, pool, offset, n)
				-- Retire bytes before wiping them so an interrupted wipe cannot expose zeros.
				position = offset + n
				buffer.fill(pool, offset, 0, n)
			end
			return out
		end
		if blocked then
			local reason = refusal()
			if reason then
				error(`Munire.csprng.nextBytes: {reason}`, 2)
			end
		end
		if type(n) ~= "number" or not (n >= 0 and n <= MAX_BYTES and math.floor(n) == n) then
			error(`Munire.csprng.nextBytes: n must be an integer from 0 to 2^30, got {n}`, 2)
		end
		local out = buffer.create(n)
		if n == 0 then
			return out
		end
		local rem = POOL - position
		if n <= rem then
			local cur = position
			buffer.copy(out, 0, pool, cur, n)
			position = cur + n
			buffer.fill(pool, cur, 0, n)
			return out
		end
		local outOffset = 0
		if rem > 0 then
			local cur = position
			if kernelId == 1 and rem >= SMALL_COPY_MIN and rem <= SMALL_COPY_MAX then
				copyWordsNative(out, 0, pool, cur, rem)
				position = POOL
				wipeWordsNative(pool, cur, rem)
			else
				buffer.copy(out, 0, pool, cur, rem)
				discard()
			end
			outOffset = rem
			n -= rem
		end
		if n >= POOL then
			local count = n // POOL
			advanceMany(out, outOffset, count)
			local taken = count * POOL
			outOffset += taken
			n -= taken
		end
		if n > 0 then
			advance(pool, 0)
			if kernelId == 1 and n >= SMALL_COPY_MIN and n <= SMALL_COPY_MAX then
				copyWordsNative(out, outOffset, pool, 0, n)
				wipeWordsNative(pool, 0, n)
			else
				buffer.copy(out, outOffset, pool, 0, n)
				buffer.fill(pool, 0, 0, n)
			end
			position = n
		end
		return out
	end

	-- A word never straddles two pools. `blocked ~= nil` always implies `position == POOL`,
	-- so hot paths only check `blocked` on refill.
	local function nextNumber(): number
		local offset = position
		if offset > POOL - 8 then
			if blocked then
				local reason = refusal()
				if reason then
					error(`Munire.csprng.nextNumber: {reason}`, 2)
				end
			end
			if offset < POOL then
				discard()
			end
			refill()
			offset = 0
		end
		local lo = buffer.readu32(pool, offset)
		local hi = buffer.readu32(pool, offset + 4)
		position = offset + 8
		buffer.writef64(pool, offset, 0)
		return bit32.rshift(hi, 11) * INV_21 + lo * INV_53
	end

	local function nextInteger(min: number, max: number): number
		if
			type(min) == "number"
			and type(max) == "number"
			and min >= -MAX_SAFE
			and max <= MAX_SAFE
			and math.floor(min) == min
			and math.floor(max) == max
		then
			local span = max - min
			if span > 0 then
				if span < LEMIRE_LIMIT then
					-- Lemire's multiply and reject. The product fits in 53 bits.
					local range = span + 1
					local offset = position
					if offset > POOL - 4 then
						if blocked then
							local reason = refusal()
							if reason then
								error(`Munire.csprng.nextInteger: {reason}`, 2)
							end
						end
						if offset < POOL then
							discard()
						end
						refill()
						offset = 0
					end
					local product = buffer.readu32(pool, offset) * range
					position = offset + 4
					buffer.writeu32(pool, offset, 0)
					local high = math.floor(product * INV_32)
					local low = product - high * TWO_32
					if low < range then
						local threshold = TWO_32 % range
						while low < threshold do
							offset = position
							if offset > POOL - 4 then
								if offset < POOL then
									discard()
								end
								refill()
								offset = 0
							end
							product = buffer.readu32(pool, offset) * range
							position = offset + 4
							buffer.writeu32(pool, offset, 0)
							high = math.floor(product * INV_32)
							low = product - high * TWO_32
						end
					end
					return min + high
				elseif span < TWO_32 then
					local mask = bit32.rshift(0xffffffff, bit32.countlz(span))
					while true do
						local offset = position
						if offset > POOL - 4 then
							if blocked then
								local reason = refusal()
								if reason then
									error(`Munire.csprng.nextInteger: {reason}`, 2)
								end
							end
							if offset < POOL then
								discard()
							end
							refill()
							offset = 0
						end
						local value = bit32.band(buffer.readu32(pool, offset), mask)
						position = offset + 4
						buffer.writeu32(pool, offset, 0)
						if value <= span then
							return min + value
						end
					end
				elseif span < MAX_SAFE then
					local top = math.floor(span * INV_32)
					local mask = bit32.rshift(0xffffffff, bit32.countlz(top))
					while true do
						local offset = position
						if offset > POOL - 8 then
							if blocked then
								local reason = refusal()
								if reason then
									error(`Munire.csprng.nextInteger: {reason}`, 2)
								end
							end
							if offset < POOL then
								discard()
							end
							refill()
							offset = 0
						end
						local lo = buffer.readu32(pool, offset)
						local hi = buffer.readu32(pool, offset + 4)
						position = offset + 8
						buffer.writef64(pool, offset, 0)
						local value = bit32.band(hi, mask) * TWO_32 + lo
						if value <= span then
							return min + value
						end
					end
				end
			elseif span == 0 then
				if blocked then
					local reason = refusal()
					if reason then
						error(`Munire.csprng.nextInteger: {reason}`, 2)
					end
				end
				return min
			end
		end
		if blocked then
			local reason = refusal()
			if reason then
				error(`Munire.csprng.nextInteger: {reason}`, 2)
			end
		end
		error(formatIntegerError(min, max), 2)
	end

	local function shuffle<T>(array: { T })
		if blocked then
			local reason = refusal()
			if reason then
				error(`Munire.csprng.shuffle: {reason}`, 2)
			end
		end
		if type(array) ~= "table" or table.isfrozen(array) then
			error("Munire.csprng.shuffle: array must be a mutable table", 2)
		end
		local count = #array
		if type(count) ~= "number" or count % 1 ~= 0 then
			error("Munire.csprng.shuffle: array must have a whole number of elements", 2)
		end
		for i = count, 2, -1 do
			local j = nextInteger(1, i)
			array[i], array[j] = array[j], array[i]
		end
	end

	local function wipe()
		if providers and blocked then
			local reason = refusal()
			if reason then
				error(`Munire.csprng.wipe: {reason}`, 2)
			end
		end
		-- Retire everything first, so that a stop while erasing cannot leave the generator in use.
		position = POOL
		seeded = false
		if not providers then
			blocked = true
		end
		-- An interrupted erase can leave bytes behind the cursor.
		buffer.fill(pool, 0, 0)
		buffer.fill(key, 0, 0)
	end

	if seed then
		reseed({ seed })
		local generator: Random = {
			nextBytes = nextBytes,
			nextInteger = nextInteger,
			nextNumber = nextNumber,
			shuffle = shuffle,
			wipe = wipe,
			reseed = function(entropy: Bytes)
				if blocked then
					local reason = refusal()
					if reason then
						error(`Munire.csprng.reseed: {reason}`, 2)
					end
				end
				local part = Input.bytes(entropy, "csprng.reseed", "entropy")
				reseed({ part })
				if type(entropy) == "string" then
					buffer.fill(part, 0, 0)
				end
			end,
		}
		readers[generator] = read
		table.freeze(generator)
		return generator
	end

	local system: SystemRandom = {
		nextBytes = nextBytes,
		nextInteger = nextInteger,
		nextNumber = nextNumber,
		shuffle = shuffle,
		wipe = wipe,
		fromSeed = function(input: Bytes): Random
			local data = Input.bytes(input, "csprng.fromSeed", "seed")
			local generator = create(data) :: Random
			if type(input) == "string" then
				buffer.fill(data, 0, 0)
			end
			return generator
		end,
		reseed = function(extra: Bytes?)
			if blocked then
				local reason = refusal()
				if reason then
					error(`Munire.csprng.reseed: {reason}`, 2)
				end
			end
			local part = if extra == nil then nil else Input.bytes(extra, "csprng.reseed", "extra")
			reseedSystem(part)
			if part and type(extra) == "string" then
				buffer.fill(part, 0, 0)
			end
		end,
		addEntropyProvider = function(fn: Provider)
			if blocked then
				local reason = refusal()
				if reason then
					error(`Munire.csprng.addEntropyProvider: {reason}`, 2)
				end
			end
			if type(fn) ~= "function" then
				error(`Munire.csprng.addEntropyProvider: fn must be a function, got {type(fn)}`, 2)
			end
			table.insert(providers :: { Provider }, fn)
			if seeded then
				reseedSystem(nil)
			end
		end,
	}
	readers[system] = read
	table.freeze(system)
	return system
end

return table.freeze({
	system = create(nil) :: SystemRandom,
	-- Only for the specs.
	inspect = inspect,
	testStream = testStream,
	useKernel = useKernel,
	kernel = kernel,
})

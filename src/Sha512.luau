--!strict
--!native
--!optimize 2

-- SHA-512 and SHA-384 (FIPS 180-4) over buffers, with incremental hashing. SHA-384 is the same
-- compression from other initial values, truncated to 48 bytes.
-- Each 64-bit word is a pair of unsigned 32-bit halves, high half first.

local Input = require("./Input")

local BLOCK_SIZE = 128
local DIGEST_SIZE = 64

-- A sum of low halves is exact as a double. With 2^52 added, the bytes of that double are the
-- low 32 bits of the sum, then 0x43300000 plus the carry. Storing it and reading two words
-- back costs far less than converting both to integers. Adding UNBIAS removes the constant.
local BIAS = 2 ^ 52
local UNBIAS = 0x100000000 - 0x43300000

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, rrotate, byteswap = bit32.lshift, bit32.rshift, bit32.rrotate, bit32.byteswap
local readu32, writeu32 = buffer.readu32, buffer.writeu32
local readf64, writef64 = buffer.readf64, buffer.writef64

-- stylua: ignore
local ROUND_CONSTANTS: { number } = {
	0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
	0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
	0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
	0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
	0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
	0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
	0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
	0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
	0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
	0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
	0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
	0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
	0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
	0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
	0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
	0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
	0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
	0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
	0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
	0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
}

-- stylua: ignore
local INITIAL_STATE: { number } = {
	0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
	0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
}

-- stylua: ignore
local INITIAL_STATE_384: { number } = {
	0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, 0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
	0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, 0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
}

-- The high half as an integer, then the low half as a double, matching how each is added.
-- They hold UNBIAS and BIAS, so that a round adds neither.
local K = buffer.create(80 * 16)
for i = 0, 79 do
	writeu32(K, i * 16, bor(ROUND_CONSTANTS[1 + 2 * i] + UNBIAS, 0))
	writef64(K, i * 16 + 8, ROUND_CONSTANTS[2 + 2 * i] + BIAS)
end

-- Working space of `compress`, which never yields. It holds parts of the last message, so
-- callers finish with `wipe`.
local SCRATCH = buffer.create(256 + 64 + 8)

local function wipe()
	buffer.fill(SCRATCH, 0, 0)
end

-- Compresses `blocks` consecutive blocks of `data`, starting at `offset`, into `state`.
-- BEGIN GENERATED: tools/gen_sha512.py
local function compress(state: buffer, data: buffer, offset: number, blocks: number)
	local w, k = SCRATCH, K
	for from = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local word
		word = byteswap(readu32(data, from + 4))
		writeu32(w, 0, word)
		writeu32(w, 4, byteswap(readu32(data, from)))
		writef64(w, 8, word)
		word = byteswap(readu32(data, from + 12))
		writeu32(w, 16, word)
		writeu32(w, 20, byteswap(readu32(data, from + 8)))
		writef64(w, 24, word)
		word = byteswap(readu32(data, from + 20))
		writeu32(w, 32, word)
		writeu32(w, 36, byteswap(readu32(data, from + 16)))
		writef64(w, 40, word)
		word = byteswap(readu32(data, from + 28))
		writeu32(w, 48, word)
		writeu32(w, 52, byteswap(readu32(data, from + 24)))
		writef64(w, 56, word)
		word = byteswap(readu32(data, from + 36))
		writeu32(w, 64, word)
		writeu32(w, 68, byteswap(readu32(data, from + 32)))
		writef64(w, 72, word)
		word = byteswap(readu32(data, from + 44))
		writeu32(w, 80, word)
		writeu32(w, 84, byteswap(readu32(data, from + 40)))
		writef64(w, 88, word)
		word = byteswap(readu32(data, from + 52))
		writeu32(w, 96, word)
		writeu32(w, 100, byteswap(readu32(data, from + 48)))
		writef64(w, 104, word)
		word = byteswap(readu32(data, from + 60))
		writeu32(w, 112, word)
		writeu32(w, 116, byteswap(readu32(data, from + 56)))
		writef64(w, 120, word)
		word = byteswap(readu32(data, from + 68))
		writeu32(w, 128, word)
		writeu32(w, 132, byteswap(readu32(data, from + 64)))
		writef64(w, 136, word)
		word = byteswap(readu32(data, from + 76))
		writeu32(w, 144, word)
		writeu32(w, 148, byteswap(readu32(data, from + 72)))
		writef64(w, 152, word)
		word = byteswap(readu32(data, from + 84))
		writeu32(w, 160, word)
		writeu32(w, 164, byteswap(readu32(data, from + 80)))
		writef64(w, 168, word)
		word = byteswap(readu32(data, from + 92))
		writeu32(w, 176, word)
		writeu32(w, 180, byteswap(readu32(data, from + 88)))
		writef64(w, 184, word)
		word = byteswap(readu32(data, from + 100))
		writeu32(w, 192, word)
		writeu32(w, 196, byteswap(readu32(data, from + 96)))
		writef64(w, 200, word)
		word = byteswap(readu32(data, from + 108))
		writeu32(w, 208, word)
		writeu32(w, 212, byteswap(readu32(data, from + 104)))
		writef64(w, 216, word)
		word = byteswap(readu32(data, from + 116))
		writeu32(w, 224, word)
		writeu32(w, 228, byteswap(readu32(data, from + 112)))
		writef64(w, 232, word)
		word = byteswap(readu32(data, from + 124))
		writeu32(w, 240, word)
		writeu32(w, 244, byteswap(readu32(data, from + 120)))
		writef64(w, 248, word)
		writef64(w, 256, readf64(state, 0))
		writef64(w, 264, readf64(state, 8))
		writef64(w, 272, readf64(state, 16))
		writef64(w, 280, readf64(state, 24))
		writef64(w, 288, readf64(state, 32))
		writef64(w, 296, readf64(state, 40))
		writef64(w, 304, readf64(state, 48))
		writef64(w, 312, readf64(state, 56))

		for key = 0, 1024, 256 do
			if key > 0 then
				do
					local xl, xh = readu32(w, 16), readu32(w, 20)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 8) + BIAS + readf64(w, 152) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 4), 0) + readu32(w, 148), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 224), readu32(w, 228)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 0, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						4,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 4),
							0
						)
					)
					writef64(w, 8, readu32(w, 0))
				end
				do
					local xl, xh = readu32(w, 32), readu32(w, 36)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 24) + BIAS + readf64(w, 168) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 20), 0) + readu32(w, 164), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 240), readu32(w, 244)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 16, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						20,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 20),
							0
						)
					)
					writef64(w, 24, readu32(w, 16))
				end
				do
					local xl, xh = readu32(w, 48), readu32(w, 52)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 40) + BIAS + readf64(w, 184) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 36), 0) + readu32(w, 180), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 0), readu32(w, 4)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 32, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						36,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 36),
							0
						)
					)
					writef64(w, 40, readu32(w, 32))
				end
				do
					local xl, xh = readu32(w, 64), readu32(w, 68)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 56) + BIAS + readf64(w, 200) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 52), 0) + readu32(w, 196), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 16), readu32(w, 20)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 48, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						52,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 52),
							0
						)
					)
					writef64(w, 56, readu32(w, 48))
				end
				do
					local xl, xh = readu32(w, 80), readu32(w, 84)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 72) + BIAS + readf64(w, 216) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 68), 0) + readu32(w, 212), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 32), readu32(w, 36)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 64, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						68,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 68),
							0
						)
					)
					writef64(w, 72, readu32(w, 64))
				end
				do
					local xl, xh = readu32(w, 96), readu32(w, 100)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 88) + BIAS + readf64(w, 232) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 84), 0) + readu32(w, 228), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 48), readu32(w, 52)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 80, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						84,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0) + readu32(w, 84),
							0
						)
					)
					writef64(w, 88, readu32(w, 80))
				end
				do
					local xl, xh = readu32(w, 112), readu32(w, 116)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 104) + BIAS + readf64(w, 248) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 100), 0) + readu32(w, 244), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 64), readu32(w, 68)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 96, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						100,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 100),
							0
						)
					)
					writef64(w, 104, readu32(w, 96))
				end
				do
					local xl, xh = readu32(w, 128), readu32(w, 132)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 120) + BIAS + readf64(w, 8) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 116), 0) + readu32(w, 4), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 80), readu32(w, 84)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 112, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						116,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 116),
							0
						)
					)
					writef64(w, 120, readu32(w, 112))
				end
				do
					local xl, xh = readu32(w, 144), readu32(w, 148)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 136) + BIAS + readf64(w, 24) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 132), 0) + readu32(w, 20), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 96), readu32(w, 100)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 128, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						132,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 132),
							0
						)
					)
					writef64(w, 136, readu32(w, 128))
				end
				do
					local xl, xh = readu32(w, 160), readu32(w, 164)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 152) + BIAS + readf64(w, 40) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 148), 0) + readu32(w, 36), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 112), readu32(w, 116)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 144, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						148,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 148),
							0
						)
					)
					writef64(w, 152, readu32(w, 144))
				end
				do
					local xl, xh = readu32(w, 176), readu32(w, 180)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 168) + BIAS + readf64(w, 56) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 164), 0) + readu32(w, 52), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 128), readu32(w, 132)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 160, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						164,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 164),
							0
						)
					)
					writef64(w, 168, readu32(w, 160))
				end
				do
					local xl, xh = readu32(w, 192), readu32(w, 196)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 184) + BIAS + readf64(w, 72) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 180), 0) + readu32(w, 68), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 144), readu32(w, 148)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 176, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						180,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 180),
							0
						)
					)
					writef64(w, 184, readu32(w, 176))
				end
				do
					local xl, xh = readu32(w, 208), readu32(w, 212)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 200) + BIAS + readf64(w, 88) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 196), 0) + readu32(w, 84), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 160), readu32(w, 164)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 192, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						196,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 196),
							0
						)
					)
					writef64(w, 200, readu32(w, 192))
				end
				do
					local xl, xh = readu32(w, 224), readu32(w, 228)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 216) + BIAS + readf64(w, 104) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 212), 0) + readu32(w, 100), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 176), readu32(w, 180)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 208, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						212,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 212),
							0
						)
					)
					writef64(w, 216, readu32(w, 208))
				end
				do
					local xl, xh = readu32(w, 240), readu32(w, 244)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 232) + BIAS + readf64(w, 120) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 228), 0) + readu32(w, 116), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 192), readu32(w, 196)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 224, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						228,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 228),
							0
						)
					)
					writef64(w, 232, readu32(w, 224))
				end
				do
					local xl, xh = readu32(w, 0), readu32(w, 4)
					local sh = rshift(xh, 7)
					local sl = bor(rshift(xl, 7), lshift(xh, 25))
					local yh = bxor(bor(lshift(xl, 25), sh), xh)
					local yl = bxor(xl, sl)
					local mixed = rshift(bxor(yh, yl), 1)
					local low = readf64(w, 248) + BIAS + readf64(w, 136) + bxor(rrotate(yh, 1), mixed, sl)
					local high = bor(
						bor(bor(bxor(rrotate(yl, 1), mixed, sh) + readu32(w, 244), 0) + readu32(w, 132), 0) + UNBIAS,
						0
					)
					local zl, zh = readu32(w, 208), readu32(w, 212)
					mixed = bxor(zh, zl)
					local shifted = lshift(mixed, 26)
					mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
					writef64(w, 240, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))
					writeu32(
						w,
						244,
						bor(
							bor(high + bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed), 0)
								+ readu32(w, 244),
							0
						)
					)
					writef64(w, 248, readu32(w, 240))
				end
			end

			local ah, al = readu32(w, 256), readu32(w, 260)
			local bh, bl = readu32(w, 264), readu32(w, 268)
			local ch, cl = readu32(w, 272), readu32(w, 276)
			local dh, dl = readu32(w, 280), readu32(w, 284)
			local eh, el = readu32(w, 288), readu32(w, 292)
			local fh, fl = readu32(w, 296), readu32(w, 300)
			local gh, gl = readu32(w, 304), readu32(w, 308)
			local hh, hl = readu32(w, 312), readu32(w, 316)
			local xh, xl, yh, yl = 0, 0, bxor(bh, ch), bxor(bl, cl)
			do
				local mixed = bxor(eh, el)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(fh, gh), eh), gh)
									+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
								0
							) + hh,
							0
						) + readu32(w, 4),
						0
					) + readu32(k, key),
					0
				)
				local low = readf64(k, key + 8)
					+ readf64(w, 8)
					+ hl
					+ dl
					+ bxor(band(bxor(fl, gl), el), gl)
					+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
				writef64(w, 320, low)
				low -= dl
				dh, dl = bor(bor(dh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(ah, al)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(ah, bh), bxor(al, bl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), bl) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
				)
				hh, hl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), bh), 0)
								+ bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(dh, dl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(eh, fh), dh), fh)
									+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
								0
							) + gh,
							0
						) + readu32(w, 20),
						0
					) + readu32(k, key + 16),
					0
				)
				local low = readf64(k, key + 24)
					+ readf64(w, 24)
					+ gl
					+ cl
					+ bxor(band(bxor(el, fl), dl), fl)
					+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
				writef64(w, 320, low)
				low -= cl
				ch, cl = bor(bor(ch + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(hh, hl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(hh, ah), bxor(hl, al)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), al) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
				)
				gh, gl =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), ah), 0)
								+ bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(ch, cl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(dh, eh), ch), eh)
									+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
								0
							) + fh,
							0
						) + readu32(w, 36),
						0
					) + readu32(k, key + 32),
					0
				)
				local low = readf64(k, key + 40)
					+ readf64(w, 40)
					+ fl
					+ bl
					+ bxor(band(bxor(dl, el), cl), el)
					+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
				writef64(w, 320, low)
				low -= bl
				bh, bl = bor(bor(bh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(gh, gl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(gh, hh), bxor(gl, hl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), hl) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
				)
				fh, fl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), hh), 0)
								+ bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(bh, bl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(ch, dh), bh), dh)
									+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
								0
							) + eh,
							0
						) + readu32(w, 52),
						0
					) + readu32(k, key + 48),
					0
				)
				local low = readf64(k, key + 56)
					+ readf64(w, 56)
					+ el
					+ al
					+ bxor(band(bxor(cl, dl), bl), dl)
					+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
				writef64(w, 320, low)
				low -= al
				ah, al = bor(bor(ah + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(fh, fl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(fh, gh), bxor(fl, gl)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), gl) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
				)
				eh, el =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), gh), 0)
								+ bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(ah, al)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(bh, ch), ah), ch)
									+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
								0
							) + dh,
							0
						) + readu32(w, 68),
						0
					) + readu32(k, key + 64),
					0
				)
				local low = readf64(k, key + 72)
					+ readf64(w, 72)
					+ dl
					+ hl
					+ bxor(band(bxor(bl, cl), al), cl)
					+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
				writef64(w, 320, low)
				low -= hl
				hh, hl = bor(bor(hh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(eh, el)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(eh, fh), bxor(el, fl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), fl) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
				)
				dh, dl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), fh), 0)
								+ bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(hh, hl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(ah, bh), hh), bh)
									+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
								0
							) + ch,
							0
						) + readu32(w, 84),
						0
					) + readu32(k, key + 80),
					0
				)
				local low = readf64(k, key + 88)
					+ readf64(w, 88)
					+ cl
					+ gl
					+ bxor(band(bxor(al, bl), hl), bl)
					+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
				writef64(w, 320, low)
				low -= gl
				gh, gl = bor(bor(gh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(dh, dl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(dh, eh), bxor(dl, el)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), el) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
				)
				ch, cl =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), eh), 0)
								+ bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(gh, gl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(hh, ah), gh), ah)
									+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
								0
							) + bh,
							0
						) + readu32(w, 100),
						0
					) + readu32(k, key + 96),
					0
				)
				local low = readf64(k, key + 104)
					+ readf64(w, 104)
					+ bl
					+ fl
					+ bxor(band(bxor(hl, al), gl), al)
					+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
				writef64(w, 320, low)
				low -= fl
				fh, fl = bor(bor(fh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(ch, cl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(ch, dh), bxor(cl, dl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), dl) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
				)
				bh, bl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), dh), 0)
								+ bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(fh, fl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(gh, hh), fh), hh)
									+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
								0
							) + ah,
							0
						) + readu32(w, 116),
						0
					) + readu32(k, key + 112),
					0
				)
				local low = readf64(k, key + 120)
					+ readf64(w, 120)
					+ al
					+ el
					+ bxor(band(bxor(gl, hl), fl), hl)
					+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
				writef64(w, 320, low)
				low -= el
				eh, el = bor(bor(eh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(bh, bl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(bh, ch), bxor(bl, cl)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), cl) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
				)
				ah, al =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), ch), 0)
								+ bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(eh, el)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(fh, gh), eh), gh)
									+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
								0
							) + hh,
							0
						) + readu32(w, 132),
						0
					) + readu32(k, key + 128),
					0
				)
				local low = readf64(k, key + 136)
					+ readf64(w, 136)
					+ hl
					+ dl
					+ bxor(band(bxor(fl, gl), el), gl)
					+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
				writef64(w, 320, low)
				low -= dl
				dh, dl = bor(bor(dh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(ah, al)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(ah, bh), bxor(al, bl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), bl) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
				)
				hh, hl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), bh), 0)
								+ bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(dh, dl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(eh, fh), dh), fh)
									+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
								0
							) + gh,
							0
						) + readu32(w, 148),
						0
					) + readu32(k, key + 144),
					0
				)
				local low = readf64(k, key + 152)
					+ readf64(w, 152)
					+ gl
					+ cl
					+ bxor(band(bxor(el, fl), dl), fl)
					+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
				writef64(w, 320, low)
				low -= cl
				ch, cl = bor(bor(ch + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(hh, hl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(hh, ah), bxor(hl, al)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), al) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
				)
				gh, gl =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), ah), 0)
								+ bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(ch, cl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(dh, eh), ch), eh)
									+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
								0
							) + fh,
							0
						) + readu32(w, 164),
						0
					) + readu32(k, key + 160),
					0
				)
				local low = readf64(k, key + 168)
					+ readf64(w, 168)
					+ fl
					+ bl
					+ bxor(band(bxor(dl, el), cl), el)
					+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
				writef64(w, 320, low)
				low -= bl
				bh, bl = bor(bor(bh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(gh, gl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(gh, hh), bxor(gl, hl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), hl) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
				)
				fh, fl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), hh), 0)
								+ bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(bh, bl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(ch, dh), bh), dh)
									+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
								0
							) + eh,
							0
						) + readu32(w, 180),
						0
					) + readu32(k, key + 176),
					0
				)
				local low = readf64(k, key + 184)
					+ readf64(w, 184)
					+ el
					+ al
					+ bxor(band(bxor(cl, dl), bl), dl)
					+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
				writef64(w, 320, low)
				low -= al
				ah, al = bor(bor(ah + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(fh, fl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(fh, gh), bxor(fl, gl)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), gl) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
				)
				eh, el =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), gh), 0)
								+ bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(ah, al)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(bh, ch), ah), ch)
									+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
								0
							) + dh,
							0
						) + readu32(w, 196),
						0
					) + readu32(k, key + 192),
					0
				)
				local low = readf64(k, key + 200)
					+ readf64(w, 200)
					+ dl
					+ hl
					+ bxor(band(bxor(bl, cl), al), cl)
					+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
				writef64(w, 320, low)
				low -= hl
				hh, hl = bor(bor(hh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(eh, el)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(eh, fh), bxor(el, fl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), fl) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
				)
				dh, dl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), fh), 0)
								+ bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(hh, hl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(ah, bh), hh), bh)
									+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
								0
							) + ch,
							0
						) + readu32(w, 212),
						0
					) + readu32(k, key + 208),
					0
				)
				local low = readf64(k, key + 216)
					+ readf64(w, 216)
					+ cl
					+ gl
					+ bxor(band(bxor(al, bl), hl), bl)
					+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
				writef64(w, 320, low)
				low -= gl
				gh, gl = bor(bor(gh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(dh, dl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(dh, eh), bxor(dl, el)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), el) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
				)
				ch, cl =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), eh), 0)
								+ bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(gh, gl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(hh, ah), gh), ah)
									+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
								0
							) + bh,
							0
						) + readu32(w, 228),
						0
					) + readu32(k, key + 224),
					0
				)
				local low = readf64(k, key + 232)
					+ readf64(w, 232)
					+ bl
					+ fl
					+ bxor(band(bxor(hl, al), gl), al)
					+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
				writef64(w, 320, low)
				low -= fl
				fh, fl = bor(bor(fh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(ch, cl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				xh, xl = bxor(ch, dh), bxor(cl, dl)
				writef64(
					w,
					320,
					low + bxor(band(yl, xl), dl) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
				)
				bh, bl =
					bor(
						bor(
							bor(high + bxor(band(yh, xh), dh), 0)
								+ bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			do
				local mixed = bxor(fh, fl)
				mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
				local high = bor(
					bor(
						bor(
							bor(
								bxor(band(bxor(gh, hh), fh), hh)
									+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
								0
							) + ah,
							0
						) + readu32(w, 244),
						0
					) + readu32(k, key + 240),
					0
				)
				local low = readf64(k, key + 248)
					+ readf64(w, 248)
					+ al
					+ el
					+ bxor(band(bxor(gl, hl), fl), hl)
					+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
				writef64(w, 320, low)
				low -= el
				eh, el = bor(bor(eh + high, 0) + readu32(w, 324), 0), readu32(w, 320)
				mixed = bxor(bh, bl)
				mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
				yh, yl = bxor(bh, ch), bxor(bl, cl)
				writef64(
					w,
					320,
					low + bxor(band(xl, yl), cl) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
				)
				ah, al =
					bor(
						bor(
							bor(high + bxor(band(xh, yh), ch), 0)
								+ bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed),
							0
						) + readu32(w, 324),
						0
					),
					readu32(w, 320)
			end
			writeu32(w, 256, ah)
			writeu32(w, 260, al)
			writeu32(w, 264, bh)
			writeu32(w, 268, bl)
			writeu32(w, 272, ch)
			writeu32(w, 276, cl)
			writeu32(w, 280, dh)
			writeu32(w, 284, dl)
			writeu32(w, 288, eh)
			writeu32(w, 292, el)
			writeu32(w, 296, fh)
			writeu32(w, 300, fl)
			writeu32(w, 304, gh)
			writeu32(w, 308, gl)
			writeu32(w, 312, hh)
			writeu32(w, 316, hl)
		end

		writef64(w, 320, BIAS + readu32(state, 4) + readu32(w, 260))
		writeu32(state, 0, bor(bor(bor(readu32(state, 0) + readu32(w, 256), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 4, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 12) + readu32(w, 268))
		writeu32(state, 8, bor(bor(bor(readu32(state, 8) + readu32(w, 264), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 12, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 20) + readu32(w, 276))
		writeu32(state, 16, bor(bor(bor(readu32(state, 16) + readu32(w, 272), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 20, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 28) + readu32(w, 284))
		writeu32(state, 24, bor(bor(bor(readu32(state, 24) + readu32(w, 280), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 28, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 36) + readu32(w, 292))
		writeu32(state, 32, bor(bor(bor(readu32(state, 32) + readu32(w, 288), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 36, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 44) + readu32(w, 300))
		writeu32(state, 40, bor(bor(bor(readu32(state, 40) + readu32(w, 296), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 44, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 52) + readu32(w, 308))
		writeu32(state, 48, bor(bor(bor(readu32(state, 48) + readu32(w, 304), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 52, readu32(w, 320))
		writef64(w, 320, BIAS + readu32(state, 60) + readu32(w, 316))
		writeu32(state, 56, bor(bor(bor(readu32(state, 56) + readu32(w, 312), 0) + readu32(w, 324), 0) + UNBIAS, 0))
		writeu32(state, 60, readu32(w, 320))
	end
end
-- END GENERATED

local INITIAL = buffer.create(DIGEST_SIZE)
for i, half in INITIAL_STATE do
	writeu32(INITIAL, (i - 1) * 4, half)
end
local INITIAL_384 = buffer.create(DIGEST_SIZE)
for i, half in INITIAL_STATE_384 do
	writeu32(INITIAL_384, (i - 1) * 4, half)
end

-- Makes `state` the one before any input.
local function reset(state: buffer)
	writef64(state, 0, readf64(INITIAL, 0))
	writef64(state, 8, readf64(INITIAL, 8))
	writef64(state, 16, readf64(INITIAL, 16))
	writef64(state, 24, readf64(INITIAL, 24))
	writef64(state, 32, readf64(INITIAL, 32))
	writef64(state, 40, readf64(INITIAL, 40))
	writef64(state, 48, readf64(INITIAL, 48))
	writef64(state, 56, readf64(INITIAL, 56))
end

-- Makes `state` the one before any SHA-384 input (FIPS 180-4, section 5.3.4).
local function reset384(state: buffer)
	buffer.copy(state, 0, INITIAL_384)
end

-- The padded end of a message. Used only within `pad`, which never yields and leaves it zero.
-- A call stopped partway, as by a script timeout, can leave it dirty, so `pad` writes every
-- byte it reads.
local TAIL = buffer.create(2 * BLOCK_SIZE)

-- Pads the last `remaining` (< BLOCK_SIZE) bytes of a `length` byte message, found
-- at `offset` in `data`, and turns `state` into the digest in place.
local function pad(state: buffer, data: buffer, offset: number, remaining: number, length: number)
	local blocks = if remaining < BLOCK_SIZE - 16 then 1 else 2
	local tail = TAIL
	if remaining > 0 then
		buffer.copy(tail, 0, data, offset, remaining)
	end
	buffer.writeu8(tail, remaining, 0x80)

	-- 128-bit big-endian bit length. Byte counts are exact integers below 2^53, so the
	-- upper 64 bits are zero. The rest is split so each half stays an exact integer. The
	-- zero padding and the upper half are written too, not assumed.
	local lengthOffset = blocks * BLOCK_SIZE - 8
	buffer.fill(tail, remaining + 1, 0, lengthOffset - remaining - 1)
	writeu32(tail, lengthOffset, byteswap(length // 0x20000000))
	writeu32(tail, lengthOffset + 4, byteswap((length % 0x20000000) * 8))

	compress(state, tail, 0, blocks)
	wipe()
	buffer.fill(tail, 0, 0, blocks * BLOCK_SIZE)
	writeu32(state, 0, byteswap(readu32(state, 0)))
	writeu32(state, 4, byteswap(readu32(state, 4)))
	writeu32(state, 8, byteswap(readu32(state, 8)))
	writeu32(state, 12, byteswap(readu32(state, 12)))
	writeu32(state, 16, byteswap(readu32(state, 16)))
	writeu32(state, 20, byteswap(readu32(state, 20)))
	writeu32(state, 24, byteswap(readu32(state, 24)))
	writeu32(state, 28, byteswap(readu32(state, 28)))
	writeu32(state, 32, byteswap(readu32(state, 32)))
	writeu32(state, 36, byteswap(readu32(state, 36)))
	writeu32(state, 40, byteswap(readu32(state, 40)))
	writeu32(state, 44, byteswap(readu32(state, 44)))
	writeu32(state, 48, byteswap(readu32(state, 48)))
	writeu32(state, 52, byteswap(readu32(state, 52)))
	writeu32(state, 56, byteswap(readu32(state, 56)))
	writeu32(state, 60, byteswap(readu32(state, 60)))
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer, -- Input bytes not yet forming a whole block.
	_pendingLength: number, -- Always less than BLOCK_SIZE between calls.
	_length: number, -- Total bytes absorbed.
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs `data`, which is not retained or modified.
local function absorb(self: Hasher, data: buffer)
	local size = buffer.len(data)
	local pendingLength = self._pendingLength
	local offset = 0
	self._length += size

	if pendingLength > 0 then
		local taken = math.min(BLOCK_SIZE - pendingLength, size)
		buffer.copy(self._pending, pendingLength, data, 0, taken)
		pendingLength += taken
		if pendingLength < BLOCK_SIZE then
			self._pendingLength = pendingLength
			return
		end
		compress(self._state, self._pending, 0, 1)
		offset = taken
	end

	local blocks = (size - offset) // BLOCK_SIZE
	if blocks > 0 then
		compress(self._state, data, offset, blocks)
		offset += blocks * BLOCK_SIZE
	end
	if offset > 0 then
		wipe()
	end

	local remaining = size - offset
	if remaining > 0 then
		buffer.copy(self._pending, 0, data, offset, remaining)
	end
	self._pendingLength = remaining
end

function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	absorb(self, Input.bytes(message, "Hasher:update", "data"))
end

-- Returns the 64-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local result = buffer.create(DIGEST_SIZE)
	buffer.copy(result, 0, self._state)
	pad(result, self._pending, 0, self._pendingLength, self._length)
	return result
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

-- The same object with a 48-byte SHA-384 digest.
local Hasher384 = {}
Hasher384.__index = Hasher384

function Hasher384.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher384, "Hasher:update")
	absorb(self, Input.bytes(message, "Hasher:update", "data"))
end

function Hasher384.digest(self: Hasher): buffer
	Input.method(self, Hasher384, "Hasher:digest")
	local state = buffer.create(DIGEST_SIZE)
	buffer.copy(state, 0, self._state)
	pad(state, self._pending, 0, self._pendingLength, self._length)
	local result = buffer.create(48)
	buffer.copy(result, 0, state, 0, 48)
	buffer.fill(state, 0, 0)
	return result
end

table.freeze(Hasher384 :: any)

-- Creates an empty incremental hasher.
local function new(): Hasher
	local state = buffer.create(DIGEST_SIZE)
	reset(state)
	return setmetatable({
		_state = state,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_length = 0,
	}, Hasher)
end

-- Creates an empty incremental SHA-384 hasher.
local function new384(): Hasher
	local state = buffer.create(DIGEST_SIZE)
	reset384(state)
	return setmetatable({
		_state = state,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_length = 0,
	}, Hasher384 :: any)
end

-- Turns `state`, which has absorbed `before` bytes of whole blocks, into the digest of those
-- followed by `data` from `offset` on.
local function finish(state: buffer, data: buffer, offset: number, before: number)
	local size = buffer.len(data) - offset
	local remaining = size % BLOCK_SIZE
	local whole = size - remaining
	if whole > 0 then
		compress(state, data, offset, whole // BLOCK_SIZE)
	end
	pad(state, data, offset + whole, remaining, before + size)
end

-- Returns the digest of `prefix`, which is shorter than a block, followed by `data`.
local function hashPrefixed(prefix: buffer, data: buffer): buffer
	local state = buffer.create(DIGEST_SIZE)
	reset(state)
	local length, size = buffer.len(prefix), buffer.len(data)
	local head = buffer.create(BLOCK_SIZE)
	local taken = math.min(BLOCK_SIZE - length, size)
	buffer.copy(head, 0, prefix)
	buffer.copy(head, length, data, 0, taken)
	if length + taken < BLOCK_SIZE then
		pad(state, head, 0, length + taken, length + taken)
	else
		compress(state, head, 0, 1)
		finish(state, data, taken, BLOCK_SIZE)
	end
	buffer.fill(head, 0, 0)
	return state
end

-- Hashes `data` in one call, returning the 64-byte digest.
local function hash(data: buffer): buffer
	local state = buffer.create(DIGEST_SIZE)
	reset(state)
	finish(state, data, 0, 0)
	return state
end

-- Hashes `data` in one call with SHA-384, returning the 48-byte digest. The rest of the final
-- state is cleared, since HMAC hashes long keys with this.
local function hash384(data: buffer): buffer
	local state = buffer.create(DIGEST_SIZE)
	reset384(state)
	finish(state, data, 0, 0)
	local result = buffer.create(48)
	buffer.copy(result, 0, state, 0, 48)
	buffer.fill(state, 0, 0)
	return result
end

return table.freeze({
	compress = compress,
	reset = reset,
	reset384 = reset384,
	finish = finish,
	hash = hash,
	hash384 = hash384,
	hashPrefixed = hashPrefixed,
	new = new,
	new384 = new384,
})

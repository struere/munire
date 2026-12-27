--!strict
--!native
--!optimize 2

-- SHA-512 (FIPS 180-4) over buffers, with incremental hashing.
-- Each 64-bit word is a pair of unsigned 32-bit halves, high half first.

local Input = require("./Input")

local BLOCK_SIZE = 128
local DIGEST_SIZE = 64
-- Scales the bits above a low half down to the carry they represent.
local CARRY = 1 / 0x100000000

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

-- Constants for rounds 16 to 79: the high half as an integer, then the low half as a double,
-- matching how each is added. The first sixteen rounds have theirs inlined.
local K = buffer.create(64 * 16)
for i = 0, 63 do
	writeu32(K, i * 16, ROUND_CONSTANTS[33 + 2 * i])
	writef64(K, i * 16 + 8, ROUND_CONSTANTS[34 + 2 * i])
end

-- Compresses `blocks` consecutive blocks of `data`, starting at `offset`, into `state`.
-- Low halves are summed exactly as doubles. Subtracting the truncated sum leaves only the
-- bits to carry, which also stays exact. High halves wrap after every addition.
-- BEGIN GENERATED: tools/gen_sha512.py
local function compress(state: buffer, data: buffer, offset: number, blocks: number)
	local k = K
	local ah, al = readu32(state, 0), readu32(state, 4)
	local bh, bl = readu32(state, 8), readu32(state, 12)
	local ch, cl = readu32(state, 16), readu32(state, 20)
	local dh, dl = readu32(state, 24), readu32(state, 28)
	local eh, el = readu32(state, 32), readu32(state, 36)
	local fh, fl = readu32(state, 40), readu32(state, 44)
	local gh, gl = readu32(state, 48), readu32(state, 52)
	local hh, hl = readu32(state, 56), readu32(state, 60)
	for _ = 1, blocks do
		local w0h, w0l = byteswap(readu32(data, offset + 0)), byteswap(readu32(data, offset + 4))
		local w1h, w1l = byteswap(readu32(data, offset + 8)), byteswap(readu32(data, offset + 12))
		local w2h, w2l = byteswap(readu32(data, offset + 16)), byteswap(readu32(data, offset + 20))
		local w3h, w3l = byteswap(readu32(data, offset + 24)), byteswap(readu32(data, offset + 28))
		local w4h, w4l = byteswap(readu32(data, offset + 32)), byteswap(readu32(data, offset + 36))
		local w5h, w5l = byteswap(readu32(data, offset + 40)), byteswap(readu32(data, offset + 44))
		local w6h, w6l = byteswap(readu32(data, offset + 48)), byteswap(readu32(data, offset + 52))
		local w7h, w7l = byteswap(readu32(data, offset + 56)), byteswap(readu32(data, offset + 60))
		local w8h, w8l = byteswap(readu32(data, offset + 64)), byteswap(readu32(data, offset + 68))
		local w9h, w9l = byteswap(readu32(data, offset + 72)), byteswap(readu32(data, offset + 76))
		local w10h, w10l = byteswap(readu32(data, offset + 80)), byteswap(readu32(data, offset + 84))
		local w11h, w11l = byteswap(readu32(data, offset + 88)), byteswap(readu32(data, offset + 92))
		local w12h, w12l = byteswap(readu32(data, offset + 96)), byteswap(readu32(data, offset + 100))
		local w13h, w13l = byteswap(readu32(data, offset + 104)), byteswap(readu32(data, offset + 108))
		local w14h, w14l = byteswap(readu32(data, offset + 112)), byteswap(readu32(data, offset + 116))
		local w15h, w15l = byteswap(readu32(data, offset + 120)), byteswap(readu32(data, offset + 124))
		local xh, xl, yh, yl = 0, 0, bxor(bh, ch), bxor(bl, cl)
		local th, tl, low, mixed, extra = 0, 0, 0, 0, 0

		mixed = bxor(eh, el)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = hl
			+ w0l
			+ 0xd728ae22
			+ bxor(gl, band(el, bxor(fl, gl)))
			+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(hh + w0h, 0) + 0x428a2f98, 0) + bxor(gh, band(eh, bxor(fh, gh))), 0)
					+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = dl + tl
		dl = bor(low, 0)
		dh = bor(bor(dh + th, 0) + bor((low - dl) * CARRY, 0), 0)
		xl = bxor(al, bl)
		xh = bxor(ah, bh)
		mixed = bxor(ah, al)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(bl, band(xl, yl)) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
		hl = bor(low, 0)
		hh = bor(
			bor(bor(th + bxor(bh, band(xh, yh)), 0) + bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed), 0)
				+ bor((low - hl) * CARRY, 0),
			0
		)
		mixed = bxor(dh, dl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = gl
			+ w1l
			+ 0x23ef65cd
			+ bxor(fl, band(dl, bxor(el, fl)))
			+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(gh + w1h, 0) + 0x71374491, 0) + bxor(fh, band(dh, bxor(eh, fh))), 0)
					+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = cl + tl
		cl = bor(low, 0)
		ch = bor(bor(ch + th, 0) + bor((low - cl) * CARRY, 0), 0)
		yl = bxor(hl, al)
		yh = bxor(hh, ah)
		mixed = bxor(hh, hl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(al, band(yl, xl)) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
		gl = bor(low, 0)
		gh = bor(
			bor(bor(th + bxor(ah, band(yh, xh)), 0) + bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed), 0)
				+ bor((low - gl) * CARRY, 0),
			0
		)
		mixed = bxor(ch, cl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = fl
			+ w2l
			+ 0xec4d3b2f
			+ bxor(el, band(cl, bxor(dl, el)))
			+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(fh + w2h, 0) + 0xb5c0fbcf, 0) + bxor(eh, band(ch, bxor(dh, eh))), 0)
					+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = bl + tl
		bl = bor(low, 0)
		bh = bor(bor(bh + th, 0) + bor((low - bl) * CARRY, 0), 0)
		xl = bxor(gl, hl)
		xh = bxor(gh, hh)
		mixed = bxor(gh, gl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(hl, band(xl, yl)) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
		fl = bor(low, 0)
		fh = bor(
			bor(bor(th + bxor(hh, band(xh, yh)), 0) + bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed), 0)
				+ bor((low - fl) * CARRY, 0),
			0
		)
		mixed = bxor(bh, bl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = el
			+ w3l
			+ 0x8189dbbc
			+ bxor(dl, band(bl, bxor(cl, dl)))
			+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(eh + w3h, 0) + 0xe9b5dba5, 0) + bxor(dh, band(bh, bxor(ch, dh))), 0)
					+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = al + tl
		al = bor(low, 0)
		ah = bor(bor(ah + th, 0) + bor((low - al) * CARRY, 0), 0)
		yl = bxor(fl, gl)
		yh = bxor(fh, gh)
		mixed = bxor(fh, fl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(gl, band(yl, xl)) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
		el = bor(low, 0)
		eh = bor(
			bor(bor(th + bxor(gh, band(yh, xh)), 0) + bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed), 0)
				+ bor((low - el) * CARRY, 0),
			0
		)
		mixed = bxor(ah, al)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = dl
			+ w4l
			+ 0xf348b538
			+ bxor(cl, band(al, bxor(bl, cl)))
			+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(dh + w4h, 0) + 0x3956c25b, 0) + bxor(ch, band(ah, bxor(bh, ch))), 0)
					+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = hl + tl
		hl = bor(low, 0)
		hh = bor(bor(hh + th, 0) + bor((low - hl) * CARRY, 0), 0)
		xl = bxor(el, fl)
		xh = bxor(eh, fh)
		mixed = bxor(eh, el)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(fl, band(xl, yl)) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
		dl = bor(low, 0)
		dh = bor(
			bor(bor(th + bxor(fh, band(xh, yh)), 0) + bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed), 0)
				+ bor((low - dl) * CARRY, 0),
			0
		)
		mixed = bxor(hh, hl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = cl
			+ w5l
			+ 0xb605d019
			+ bxor(bl, band(hl, bxor(al, bl)))
			+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(ch + w5h, 0) + 0x59f111f1, 0) + bxor(bh, band(hh, bxor(ah, bh))), 0)
					+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = gl + tl
		gl = bor(low, 0)
		gh = bor(bor(gh + th, 0) + bor((low - gl) * CARRY, 0), 0)
		yl = bxor(dl, el)
		yh = bxor(dh, eh)
		mixed = bxor(dh, dl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(el, band(yl, xl)) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
		cl = bor(low, 0)
		ch = bor(
			bor(bor(th + bxor(eh, band(yh, xh)), 0) + bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed), 0)
				+ bor((low - cl) * CARRY, 0),
			0
		)
		mixed = bxor(gh, gl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = bl
			+ w6l
			+ 0xaf194f9b
			+ bxor(al, band(gl, bxor(hl, al)))
			+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(bh + w6h, 0) + 0x923f82a4, 0) + bxor(ah, band(gh, bxor(hh, ah))), 0)
					+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = fl + tl
		fl = bor(low, 0)
		fh = bor(bor(fh + th, 0) + bor((low - fl) * CARRY, 0), 0)
		xl = bxor(cl, dl)
		xh = bxor(ch, dh)
		mixed = bxor(ch, cl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(dl, band(xl, yl)) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
		bl = bor(low, 0)
		bh = bor(
			bor(bor(th + bxor(dh, band(xh, yh)), 0) + bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed), 0)
				+ bor((low - bl) * CARRY, 0),
			0
		)
		mixed = bxor(fh, fl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = al
			+ w7l
			+ 0xda6d8118
			+ bxor(hl, band(fl, bxor(gl, hl)))
			+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(ah + w7h, 0) + 0xab1c5ed5, 0) + bxor(hh, band(fh, bxor(gh, hh))), 0)
					+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = el + tl
		el = bor(low, 0)
		eh = bor(bor(eh + th, 0) + bor((low - el) * CARRY, 0), 0)
		yl = bxor(bl, cl)
		yh = bxor(bh, ch)
		mixed = bxor(bh, bl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(cl, band(yl, xl)) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
		al = bor(low, 0)
		ah = bor(
			bor(bor(th + bxor(ch, band(yh, xh)), 0) + bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed), 0)
				+ bor((low - al) * CARRY, 0),
			0
		)
		mixed = bxor(eh, el)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = hl
			+ w8l
			+ 0xa3030242
			+ bxor(gl, band(el, bxor(fl, gl)))
			+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(hh + w8h, 0) + 0xd807aa98, 0) + bxor(gh, band(eh, bxor(fh, gh))), 0)
					+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = dl + tl
		dl = bor(low, 0)
		dh = bor(bor(dh + th, 0) + bor((low - dl) * CARRY, 0), 0)
		xl = bxor(al, bl)
		xh = bxor(ah, bh)
		mixed = bxor(ah, al)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(bl, band(xl, yl)) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
		hl = bor(low, 0)
		hh = bor(
			bor(bor(th + bxor(bh, band(xh, yh)), 0) + bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed), 0)
				+ bor((low - hl) * CARRY, 0),
			0
		)
		mixed = bxor(dh, dl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = gl
			+ w9l
			+ 0x45706fbe
			+ bxor(fl, band(dl, bxor(el, fl)))
			+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(gh + w9h, 0) + 0x12835b01, 0) + bxor(fh, band(dh, bxor(eh, fh))), 0)
					+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = cl + tl
		cl = bor(low, 0)
		ch = bor(bor(ch + th, 0) + bor((low - cl) * CARRY, 0), 0)
		yl = bxor(hl, al)
		yh = bxor(hh, ah)
		mixed = bxor(hh, hl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(al, band(yl, xl)) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
		gl = bor(low, 0)
		gh = bor(
			bor(bor(th + bxor(ah, band(yh, xh)), 0) + bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed), 0)
				+ bor((low - gl) * CARRY, 0),
			0
		)
		mixed = bxor(ch, cl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = fl
			+ w10l
			+ 0x4ee4b28c
			+ bxor(el, band(cl, bxor(dl, el)))
			+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(fh + w10h, 0) + 0x243185be, 0) + bxor(eh, band(ch, bxor(dh, eh))), 0)
					+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = bl + tl
		bl = bor(low, 0)
		bh = bor(bor(bh + th, 0) + bor((low - bl) * CARRY, 0), 0)
		xl = bxor(gl, hl)
		xh = bxor(gh, hh)
		mixed = bxor(gh, gl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(hl, band(xl, yl)) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
		fl = bor(low, 0)
		fh = bor(
			bor(bor(th + bxor(hh, band(xh, yh)), 0) + bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed), 0)
				+ bor((low - fl) * CARRY, 0),
			0
		)
		mixed = bxor(bh, bl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = el
			+ w11l
			+ 0xd5ffb4e2
			+ bxor(dl, band(bl, bxor(cl, dl)))
			+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(eh + w11h, 0) + 0x550c7dc3, 0) + bxor(dh, band(bh, bxor(ch, dh))), 0)
					+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = al + tl
		al = bor(low, 0)
		ah = bor(bor(ah + th, 0) + bor((low - al) * CARRY, 0), 0)
		yl = bxor(fl, gl)
		yh = bxor(fh, gh)
		mixed = bxor(fh, fl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(gl, band(yl, xl)) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
		el = bor(low, 0)
		eh = bor(
			bor(bor(th + bxor(gh, band(yh, xh)), 0) + bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed), 0)
				+ bor((low - el) * CARRY, 0),
			0
		)
		mixed = bxor(ah, al)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = dl
			+ w12l
			+ 0xf27b896f
			+ bxor(cl, band(al, bxor(bl, cl)))
			+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(dh + w12h, 0) + 0x72be5d74, 0) + bxor(ch, band(ah, bxor(bh, ch))), 0)
					+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = hl + tl
		hl = bor(low, 0)
		hh = bor(bor(hh + th, 0) + bor((low - hl) * CARRY, 0), 0)
		xl = bxor(el, fl)
		xh = bxor(eh, fh)
		mixed = bxor(eh, el)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(fl, band(xl, yl)) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
		dl = bor(low, 0)
		dh = bor(
			bor(bor(th + bxor(fh, band(xh, yh)), 0) + bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed), 0)
				+ bor((low - dl) * CARRY, 0),
			0
		)
		mixed = bxor(hh, hl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = cl
			+ w13l
			+ 0x3b1696b1
			+ bxor(bl, band(hl, bxor(al, bl)))
			+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(ch + w13h, 0) + 0x80deb1fe, 0) + bxor(bh, band(hh, bxor(ah, bh))), 0)
					+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = gl + tl
		gl = bor(low, 0)
		gh = bor(bor(gh + th, 0) + bor((low - gl) * CARRY, 0), 0)
		yl = bxor(dl, el)
		yh = bxor(dh, eh)
		mixed = bxor(dh, dl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(el, band(yl, xl)) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
		cl = bor(low, 0)
		ch = bor(
			bor(bor(th + bxor(eh, band(yh, xh)), 0) + bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed), 0)
				+ bor((low - cl) * CARRY, 0),
			0
		)
		mixed = bxor(gh, gl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = bl
			+ w14l
			+ 0x25c71235
			+ bxor(al, band(gl, bxor(hl, al)))
			+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(bh + w14h, 0) + 0x9bdc06a7, 0) + bxor(ah, band(gh, bxor(hh, ah))), 0)
					+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = fl + tl
		fl = bor(low, 0)
		fh = bor(bor(fh + th, 0) + bor((low - fl) * CARRY, 0), 0)
		xl = bxor(cl, dl)
		xh = bxor(ch, dh)
		mixed = bxor(ch, cl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(dl, band(xl, yl)) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
		bl = bor(low, 0)
		bh = bor(
			bor(bor(th + bxor(dh, band(xh, yh)), 0) + bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed), 0)
				+ bor((low - bl) * CARRY, 0),
			0
		)
		mixed = bxor(fh, fl)
		mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
		low = al
			+ w15l
			+ 0xcf692694
			+ bxor(hl, band(fl, bxor(gl, hl)))
			+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
		tl = bor(low, 0)
		th = bor(
			bor(
				bor(bor(bor(ah + w15h, 0) + 0xc19bf174, 0) + bxor(hh, band(fh, bxor(gh, hh))), 0)
					+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
				0
			) + bor((low - tl) * CARRY, 0),
			0
		)
		low = el + tl
		el = bor(low, 0)
		eh = bor(bor(eh + th, 0) + bor((low - el) * CARRY, 0), 0)
		yl = bxor(bl, cl)
		yh = bxor(bh, ch)
		mixed = bxor(bh, bl)
		mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
		low = tl + bxor(cl, band(yl, xl)) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
		al = bor(low, 0)
		ah = bor(
			bor(bor(th + bxor(ch, band(yh, xh)), 0) + bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed), 0)
				+ bor((low - al) * CARRY, 0),
			0
		)

		for key = 0, 768, 256 do
			mixed = bxor(w1h, w1l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w1h, 1), rrotate(w1h, 8), rshift(w1h, 7), mixed),
				bxor(rrotate(w1l, 1), rrotate(w1l, 8), rrotate(w1l, 7), bxor(mixed, extra))
			mixed = bxor(w14h, w14l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w0l + w9l + tl + bxor(rrotate(w14l, 19), rrotate(w14h, 29), rrotate(w14l, 6), bxor(mixed, extra))
			w0l = bor(low, 0)
			w0h = bor(
				bor(
					bor(bor(w0h + w9h, 0) + th, 0) + bxor(rrotate(w14h, 19), rrotate(w14l, 29), rshift(w14h, 6), mixed),
					0
				) + bor((low - w0l) * CARRY, 0),
				0
			)
			mixed = bxor(eh, el)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = hl
				+ w0l
				+ readf64(k, key + 8)
				+ bxor(gl, band(el, bxor(fl, gl)))
				+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(hh + w0h, 0) + readu32(k, key + 0), 0) + bxor(gh, band(eh, bxor(fh, gh))), 0)
						+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = dl + tl
			dl = bor(low, 0)
			dh = bor(bor(dh + th, 0) + bor((low - dl) * CARRY, 0), 0)
			xl = bxor(al, bl)
			xh = bxor(ah, bh)
			mixed = bxor(ah, al)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(bl, band(xl, yl)) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
			hl = bor(low, 0)
			hh = bor(
				bor(
					bor(th + bxor(bh, band(xh, yh)), 0) + bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed),
					0
				) + bor((low - hl) * CARRY, 0),
				0
			)
			mixed = bxor(w2h, w2l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w2h, 1), rrotate(w2h, 8), rshift(w2h, 7), mixed),
				bxor(rrotate(w2l, 1), rrotate(w2l, 8), rrotate(w2l, 7), bxor(mixed, extra))
			mixed = bxor(w15h, w15l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w1l + w10l + tl + bxor(rrotate(w15l, 19), rrotate(w15h, 29), rrotate(w15l, 6), bxor(mixed, extra))
			w1l = bor(low, 0)
			w1h = bor(
				bor(
					bor(bor(w1h + w10h, 0) + th, 0) + bxor(rrotate(w15h, 19), rrotate(w15l, 29), rshift(w15h, 6), mixed),
					0
				) + bor((low - w1l) * CARRY, 0),
				0
			)
			mixed = bxor(dh, dl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = gl
				+ w1l
				+ readf64(k, key + 24)
				+ bxor(fl, band(dl, bxor(el, fl)))
				+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(gh + w1h, 0) + readu32(k, key + 16), 0) + bxor(fh, band(dh, bxor(eh, fh))), 0)
						+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = cl + tl
			cl = bor(low, 0)
			ch = bor(bor(ch + th, 0) + bor((low - cl) * CARRY, 0), 0)
			yl = bxor(hl, al)
			yh = bxor(hh, ah)
			mixed = bxor(hh, hl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(al, band(yl, xl)) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
			gl = bor(low, 0)
			gh = bor(
				bor(
					bor(th + bxor(ah, band(yh, xh)), 0) + bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed),
					0
				) + bor((low - gl) * CARRY, 0),
				0
			)
			mixed = bxor(w3h, w3l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w3h, 1), rrotate(w3h, 8), rshift(w3h, 7), mixed),
				bxor(rrotate(w3l, 1), rrotate(w3l, 8), rrotate(w3l, 7), bxor(mixed, extra))
			mixed = bxor(w0h, w0l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w2l + w11l + tl + bxor(rrotate(w0l, 19), rrotate(w0h, 29), rrotate(w0l, 6), bxor(mixed, extra))
			w2l = bor(low, 0)
			w2h = bor(
				bor(
					bor(bor(w2h + w11h, 0) + th, 0) + bxor(rrotate(w0h, 19), rrotate(w0l, 29), rshift(w0h, 6), mixed),
					0
				) + bor((low - w2l) * CARRY, 0),
				0
			)
			mixed = bxor(ch, cl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = fl
				+ w2l
				+ readf64(k, key + 40)
				+ bxor(el, band(cl, bxor(dl, el)))
				+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(fh + w2h, 0) + readu32(k, key + 32), 0) + bxor(eh, band(ch, bxor(dh, eh))), 0)
						+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = bl + tl
			bl = bor(low, 0)
			bh = bor(bor(bh + th, 0) + bor((low - bl) * CARRY, 0), 0)
			xl = bxor(gl, hl)
			xh = bxor(gh, hh)
			mixed = bxor(gh, gl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(hl, band(xl, yl)) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
			fl = bor(low, 0)
			fh = bor(
				bor(
					bor(th + bxor(hh, band(xh, yh)), 0) + bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed),
					0
				) + bor((low - fl) * CARRY, 0),
				0
			)
			mixed = bxor(w4h, w4l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w4h, 1), rrotate(w4h, 8), rshift(w4h, 7), mixed),
				bxor(rrotate(w4l, 1), rrotate(w4l, 8), rrotate(w4l, 7), bxor(mixed, extra))
			mixed = bxor(w1h, w1l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w3l + w12l + tl + bxor(rrotate(w1l, 19), rrotate(w1h, 29), rrotate(w1l, 6), bxor(mixed, extra))
			w3l = bor(low, 0)
			w3h = bor(
				bor(
					bor(bor(w3h + w12h, 0) + th, 0) + bxor(rrotate(w1h, 19), rrotate(w1l, 29), rshift(w1h, 6), mixed),
					0
				) + bor((low - w3l) * CARRY, 0),
				0
			)
			mixed = bxor(bh, bl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = el
				+ w3l
				+ readf64(k, key + 56)
				+ bxor(dl, band(bl, bxor(cl, dl)))
				+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(eh + w3h, 0) + readu32(k, key + 48), 0) + bxor(dh, band(bh, bxor(ch, dh))), 0)
						+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = al + tl
			al = bor(low, 0)
			ah = bor(bor(ah + th, 0) + bor((low - al) * CARRY, 0), 0)
			yl = bxor(fl, gl)
			yh = bxor(fh, gh)
			mixed = bxor(fh, fl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(gl, band(yl, xl)) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
			el = bor(low, 0)
			eh = bor(
				bor(
					bor(th + bxor(gh, band(yh, xh)), 0) + bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed),
					0
				) + bor((low - el) * CARRY, 0),
				0
			)
			mixed = bxor(w5h, w5l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w5h, 1), rrotate(w5h, 8), rshift(w5h, 7), mixed),
				bxor(rrotate(w5l, 1), rrotate(w5l, 8), rrotate(w5l, 7), bxor(mixed, extra))
			mixed = bxor(w2h, w2l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w4l + w13l + tl + bxor(rrotate(w2l, 19), rrotate(w2h, 29), rrotate(w2l, 6), bxor(mixed, extra))
			w4l = bor(low, 0)
			w4h = bor(
				bor(
					bor(bor(w4h + w13h, 0) + th, 0) + bxor(rrotate(w2h, 19), rrotate(w2l, 29), rshift(w2h, 6), mixed),
					0
				) + bor((low - w4l) * CARRY, 0),
				0
			)
			mixed = bxor(ah, al)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = dl
				+ w4l
				+ readf64(k, key + 72)
				+ bxor(cl, band(al, bxor(bl, cl)))
				+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(dh + w4h, 0) + readu32(k, key + 64), 0) + bxor(ch, band(ah, bxor(bh, ch))), 0)
						+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = hl + tl
			hl = bor(low, 0)
			hh = bor(bor(hh + th, 0) + bor((low - hl) * CARRY, 0), 0)
			xl = bxor(el, fl)
			xh = bxor(eh, fh)
			mixed = bxor(eh, el)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(fl, band(xl, yl)) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
			dl = bor(low, 0)
			dh = bor(
				bor(
					bor(th + bxor(fh, band(xh, yh)), 0) + bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed),
					0
				) + bor((low - dl) * CARRY, 0),
				0
			)
			mixed = bxor(w6h, w6l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w6h, 1), rrotate(w6h, 8), rshift(w6h, 7), mixed),
				bxor(rrotate(w6l, 1), rrotate(w6l, 8), rrotate(w6l, 7), bxor(mixed, extra))
			mixed = bxor(w3h, w3l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w5l + w14l + tl + bxor(rrotate(w3l, 19), rrotate(w3h, 29), rrotate(w3l, 6), bxor(mixed, extra))
			w5l = bor(low, 0)
			w5h = bor(
				bor(
					bor(bor(w5h + w14h, 0) + th, 0) + bxor(rrotate(w3h, 19), rrotate(w3l, 29), rshift(w3h, 6), mixed),
					0
				) + bor((low - w5l) * CARRY, 0),
				0
			)
			mixed = bxor(hh, hl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = cl
				+ w5l
				+ readf64(k, key + 88)
				+ bxor(bl, band(hl, bxor(al, bl)))
				+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(ch + w5h, 0) + readu32(k, key + 80), 0) + bxor(bh, band(hh, bxor(ah, bh))), 0)
						+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = gl + tl
			gl = bor(low, 0)
			gh = bor(bor(gh + th, 0) + bor((low - gl) * CARRY, 0), 0)
			yl = bxor(dl, el)
			yh = bxor(dh, eh)
			mixed = bxor(dh, dl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(el, band(yl, xl)) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
			cl = bor(low, 0)
			ch = bor(
				bor(
					bor(th + bxor(eh, band(yh, xh)), 0) + bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed),
					0
				) + bor((low - cl) * CARRY, 0),
				0
			)
			mixed = bxor(w7h, w7l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w7h, 1), rrotate(w7h, 8), rshift(w7h, 7), mixed),
				bxor(rrotate(w7l, 1), rrotate(w7l, 8), rrotate(w7l, 7), bxor(mixed, extra))
			mixed = bxor(w4h, w4l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w6l + w15l + tl + bxor(rrotate(w4l, 19), rrotate(w4h, 29), rrotate(w4l, 6), bxor(mixed, extra))
			w6l = bor(low, 0)
			w6h = bor(
				bor(
					bor(bor(w6h + w15h, 0) + th, 0) + bxor(rrotate(w4h, 19), rrotate(w4l, 29), rshift(w4h, 6), mixed),
					0
				) + bor((low - w6l) * CARRY, 0),
				0
			)
			mixed = bxor(gh, gl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = bl
				+ w6l
				+ readf64(k, key + 104)
				+ bxor(al, band(gl, bxor(hl, al)))
				+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(bh + w6h, 0) + readu32(k, key + 96), 0) + bxor(ah, band(gh, bxor(hh, ah))), 0)
						+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = fl + tl
			fl = bor(low, 0)
			fh = bor(bor(fh + th, 0) + bor((low - fl) * CARRY, 0), 0)
			xl = bxor(cl, dl)
			xh = bxor(ch, dh)
			mixed = bxor(ch, cl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(dl, band(xl, yl)) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
			bl = bor(low, 0)
			bh = bor(
				bor(
					bor(th + bxor(dh, band(xh, yh)), 0) + bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed),
					0
				) + bor((low - bl) * CARRY, 0),
				0
			)
			mixed = bxor(w8h, w8l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w8h, 1), rrotate(w8h, 8), rshift(w8h, 7), mixed),
				bxor(rrotate(w8l, 1), rrotate(w8l, 8), rrotate(w8l, 7), bxor(mixed, extra))
			mixed = bxor(w5h, w5l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w7l + w0l + tl + bxor(rrotate(w5l, 19), rrotate(w5h, 29), rrotate(w5l, 6), bxor(mixed, extra))
			w7l = bor(low, 0)
			w7h = bor(
				bor(bor(bor(w7h + w0h, 0) + th, 0) + bxor(rrotate(w5h, 19), rrotate(w5l, 29), rshift(w5h, 6), mixed), 0)
					+ bor((low - w7l) * CARRY, 0),
				0
			)
			mixed = bxor(fh, fl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = al
				+ w7l
				+ readf64(k, key + 120)
				+ bxor(hl, band(fl, bxor(gl, hl)))
				+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(ah + w7h, 0) + readu32(k, key + 112), 0) + bxor(hh, band(fh, bxor(gh, hh))), 0)
						+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = el + tl
			el = bor(low, 0)
			eh = bor(bor(eh + th, 0) + bor((low - el) * CARRY, 0), 0)
			yl = bxor(bl, cl)
			yh = bxor(bh, ch)
			mixed = bxor(bh, bl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(cl, band(yl, xl)) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
			al = bor(low, 0)
			ah = bor(
				bor(
					bor(th + bxor(ch, band(yh, xh)), 0) + bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed),
					0
				) + bor((low - al) * CARRY, 0),
				0
			)
			mixed = bxor(w9h, w9l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w9h, 1), rrotate(w9h, 8), rshift(w9h, 7), mixed),
				bxor(rrotate(w9l, 1), rrotate(w9l, 8), rrotate(w9l, 7), bxor(mixed, extra))
			mixed = bxor(w6h, w6l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w8l + w1l + tl + bxor(rrotate(w6l, 19), rrotate(w6h, 29), rrotate(w6l, 6), bxor(mixed, extra))
			w8l = bor(low, 0)
			w8h = bor(
				bor(bor(bor(w8h + w1h, 0) + th, 0) + bxor(rrotate(w6h, 19), rrotate(w6l, 29), rshift(w6h, 6), mixed), 0)
					+ bor((low - w8l) * CARRY, 0),
				0
			)
			mixed = bxor(eh, el)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = hl
				+ w8l
				+ readf64(k, key + 136)
				+ bxor(gl, band(el, bxor(fl, gl)))
				+ bxor(rrotate(el, 14), rrotate(el, 18), rrotate(eh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(hh + w8h, 0) + readu32(k, key + 128), 0) + bxor(gh, band(eh, bxor(fh, gh))), 0)
						+ bxor(rrotate(eh, 14), rrotate(eh, 18), rrotate(el, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = dl + tl
			dl = bor(low, 0)
			dh = bor(bor(dh + th, 0) + bor((low - dl) * CARRY, 0), 0)
			xl = bxor(al, bl)
			xh = bxor(ah, bh)
			mixed = bxor(ah, al)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(bl, band(xl, yl)) + bxor(rrotate(al, 28), rrotate(ah, 2), rrotate(ah, 7), mixed)
			hl = bor(low, 0)
			hh = bor(
				bor(
					bor(th + bxor(bh, band(xh, yh)), 0) + bxor(rrotate(ah, 28), rrotate(al, 2), rrotate(al, 7), mixed),
					0
				) + bor((low - hl) * CARRY, 0),
				0
			)
			mixed = bxor(w10h, w10l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w10h, 1), rrotate(w10h, 8), rshift(w10h, 7), mixed),
				bxor(rrotate(w10l, 1), rrotate(w10l, 8), rrotate(w10l, 7), bxor(mixed, extra))
			mixed = bxor(w7h, w7l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w9l + w2l + tl + bxor(rrotate(w7l, 19), rrotate(w7h, 29), rrotate(w7l, 6), bxor(mixed, extra))
			w9l = bor(low, 0)
			w9h = bor(
				bor(bor(bor(w9h + w2h, 0) + th, 0) + bxor(rrotate(w7h, 19), rrotate(w7l, 29), rshift(w7h, 6), mixed), 0)
					+ bor((low - w9l) * CARRY, 0),
				0
			)
			mixed = bxor(dh, dl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = gl
				+ w9l
				+ readf64(k, key + 152)
				+ bxor(fl, band(dl, bxor(el, fl)))
				+ bxor(rrotate(dl, 14), rrotate(dl, 18), rrotate(dh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(gh + w9h, 0) + readu32(k, key + 144), 0) + bxor(fh, band(dh, bxor(eh, fh))), 0)
						+ bxor(rrotate(dh, 14), rrotate(dh, 18), rrotate(dl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = cl + tl
			cl = bor(low, 0)
			ch = bor(bor(ch + th, 0) + bor((low - cl) * CARRY, 0), 0)
			yl = bxor(hl, al)
			yh = bxor(hh, ah)
			mixed = bxor(hh, hl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(al, band(yl, xl)) + bxor(rrotate(hl, 28), rrotate(hh, 2), rrotate(hh, 7), mixed)
			gl = bor(low, 0)
			gh = bor(
				bor(
					bor(th + bxor(ah, band(yh, xh)), 0) + bxor(rrotate(hh, 28), rrotate(hl, 2), rrotate(hl, 7), mixed),
					0
				) + bor((low - gl) * CARRY, 0),
				0
			)
			mixed = bxor(w11h, w11l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w11h, 1), rrotate(w11h, 8), rshift(w11h, 7), mixed),
				bxor(rrotate(w11l, 1), rrotate(w11l, 8), rrotate(w11l, 7), bxor(mixed, extra))
			mixed = bxor(w8h, w8l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w10l + w3l + tl + bxor(rrotate(w8l, 19), rrotate(w8h, 29), rrotate(w8l, 6), bxor(mixed, extra))
			w10l = bor(low, 0)
			w10h = bor(
				bor(
					bor(bor(w10h + w3h, 0) + th, 0) + bxor(rrotate(w8h, 19), rrotate(w8l, 29), rshift(w8h, 6), mixed),
					0
				) + bor((low - w10l) * CARRY, 0),
				0
			)
			mixed = bxor(ch, cl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = fl
				+ w10l
				+ readf64(k, key + 168)
				+ bxor(el, band(cl, bxor(dl, el)))
				+ bxor(rrotate(cl, 14), rrotate(cl, 18), rrotate(ch, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(fh + w10h, 0) + readu32(k, key + 160), 0) + bxor(eh, band(ch, bxor(dh, eh))), 0)
						+ bxor(rrotate(ch, 14), rrotate(ch, 18), rrotate(cl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = bl + tl
			bl = bor(low, 0)
			bh = bor(bor(bh + th, 0) + bor((low - bl) * CARRY, 0), 0)
			xl = bxor(gl, hl)
			xh = bxor(gh, hh)
			mixed = bxor(gh, gl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(hl, band(xl, yl)) + bxor(rrotate(gl, 28), rrotate(gh, 2), rrotate(gh, 7), mixed)
			fl = bor(low, 0)
			fh = bor(
				bor(
					bor(th + bxor(hh, band(xh, yh)), 0) + bxor(rrotate(gh, 28), rrotate(gl, 2), rrotate(gl, 7), mixed),
					0
				) + bor((low - fl) * CARRY, 0),
				0
			)
			mixed = bxor(w12h, w12l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w12h, 1), rrotate(w12h, 8), rshift(w12h, 7), mixed),
				bxor(rrotate(w12l, 1), rrotate(w12l, 8), rrotate(w12l, 7), bxor(mixed, extra))
			mixed = bxor(w9h, w9l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w11l + w4l + tl + bxor(rrotate(w9l, 19), rrotate(w9h, 29), rrotate(w9l, 6), bxor(mixed, extra))
			w11l = bor(low, 0)
			w11h = bor(
				bor(
					bor(bor(w11h + w4h, 0) + th, 0) + bxor(rrotate(w9h, 19), rrotate(w9l, 29), rshift(w9h, 6), mixed),
					0
				) + bor((low - w11l) * CARRY, 0),
				0
			)
			mixed = bxor(bh, bl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = el
				+ w11l
				+ readf64(k, key + 184)
				+ bxor(dl, band(bl, bxor(cl, dl)))
				+ bxor(rrotate(bl, 14), rrotate(bl, 18), rrotate(bh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(eh + w11h, 0) + readu32(k, key + 176), 0) + bxor(dh, band(bh, bxor(ch, dh))), 0)
						+ bxor(rrotate(bh, 14), rrotate(bh, 18), rrotate(bl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = al + tl
			al = bor(low, 0)
			ah = bor(bor(ah + th, 0) + bor((low - al) * CARRY, 0), 0)
			yl = bxor(fl, gl)
			yh = bxor(fh, gh)
			mixed = bxor(fh, fl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(gl, band(yl, xl)) + bxor(rrotate(fl, 28), rrotate(fh, 2), rrotate(fh, 7), mixed)
			el = bor(low, 0)
			eh = bor(
				bor(
					bor(th + bxor(gh, band(yh, xh)), 0) + bxor(rrotate(fh, 28), rrotate(fl, 2), rrotate(fl, 7), mixed),
					0
				) + bor((low - el) * CARRY, 0),
				0
			)
			mixed = bxor(w13h, w13l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w13h, 1), rrotate(w13h, 8), rshift(w13h, 7), mixed),
				bxor(rrotate(w13l, 1), rrotate(w13l, 8), rrotate(w13l, 7), bxor(mixed, extra))
			mixed = bxor(w10h, w10l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w12l + w5l + tl + bxor(rrotate(w10l, 19), rrotate(w10h, 29), rrotate(w10l, 6), bxor(mixed, extra))
			w12l = bor(low, 0)
			w12h = bor(
				bor(
					bor(bor(w12h + w5h, 0) + th, 0) + bxor(rrotate(w10h, 19), rrotate(w10l, 29), rshift(w10h, 6), mixed),
					0
				) + bor((low - w12l) * CARRY, 0),
				0
			)
			mixed = bxor(ah, al)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = dl
				+ w12l
				+ readf64(k, key + 200)
				+ bxor(cl, band(al, bxor(bl, cl)))
				+ bxor(rrotate(al, 14), rrotate(al, 18), rrotate(ah, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(dh + w12h, 0) + readu32(k, key + 192), 0) + bxor(ch, band(ah, bxor(bh, ch))), 0)
						+ bxor(rrotate(ah, 14), rrotate(ah, 18), rrotate(al, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = hl + tl
			hl = bor(low, 0)
			hh = bor(bor(hh + th, 0) + bor((low - hl) * CARRY, 0), 0)
			xl = bxor(el, fl)
			xh = bxor(eh, fh)
			mixed = bxor(eh, el)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(fl, band(xl, yl)) + bxor(rrotate(el, 28), rrotate(eh, 2), rrotate(eh, 7), mixed)
			dl = bor(low, 0)
			dh = bor(
				bor(
					bor(th + bxor(fh, band(xh, yh)), 0) + bxor(rrotate(eh, 28), rrotate(el, 2), rrotate(el, 7), mixed),
					0
				) + bor((low - dl) * CARRY, 0),
				0
			)
			mixed = bxor(w14h, w14l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w14h, 1), rrotate(w14h, 8), rshift(w14h, 7), mixed),
				bxor(rrotate(w14l, 1), rrotate(w14l, 8), rrotate(w14l, 7), bxor(mixed, extra))
			mixed = bxor(w11h, w11l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w13l + w6l + tl + bxor(rrotate(w11l, 19), rrotate(w11h, 29), rrotate(w11l, 6), bxor(mixed, extra))
			w13l = bor(low, 0)
			w13h = bor(
				bor(
					bor(bor(w13h + w6h, 0) + th, 0) + bxor(rrotate(w11h, 19), rrotate(w11l, 29), rshift(w11h, 6), mixed),
					0
				) + bor((low - w13l) * CARRY, 0),
				0
			)
			mixed = bxor(hh, hl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = cl
				+ w13l
				+ readf64(k, key + 216)
				+ bxor(bl, band(hl, bxor(al, bl)))
				+ bxor(rrotate(hl, 14), rrotate(hl, 18), rrotate(hh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(ch + w13h, 0) + readu32(k, key + 208), 0) + bxor(bh, band(hh, bxor(ah, bh))), 0)
						+ bxor(rrotate(hh, 14), rrotate(hh, 18), rrotate(hl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = gl + tl
			gl = bor(low, 0)
			gh = bor(bor(gh + th, 0) + bor((low - gl) * CARRY, 0), 0)
			yl = bxor(dl, el)
			yh = bxor(dh, eh)
			mixed = bxor(dh, dl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(el, band(yl, xl)) + bxor(rrotate(dl, 28), rrotate(dh, 2), rrotate(dh, 7), mixed)
			cl = bor(low, 0)
			ch = bor(
				bor(
					bor(th + bxor(eh, band(yh, xh)), 0) + bxor(rrotate(dh, 28), rrotate(dl, 2), rrotate(dl, 7), mixed),
					0
				) + bor((low - cl) * CARRY, 0),
				0
			)
			mixed = bxor(w15h, w15l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w15h, 1), rrotate(w15h, 8), rshift(w15h, 7), mixed),
				bxor(rrotate(w15l, 1), rrotate(w15l, 8), rrotate(w15l, 7), bxor(mixed, extra))
			mixed = bxor(w12h, w12l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w14l + w7l + tl + bxor(rrotate(w12l, 19), rrotate(w12h, 29), rrotate(w12l, 6), bxor(mixed, extra))
			w14l = bor(low, 0)
			w14h = bor(
				bor(
					bor(bor(w14h + w7h, 0) + th, 0) + bxor(rrotate(w12h, 19), rrotate(w12l, 29), rshift(w12h, 6), mixed),
					0
				) + bor((low - w14l) * CARRY, 0),
				0
			)
			mixed = bxor(gh, gl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = bl
				+ w14l
				+ readf64(k, key + 232)
				+ bxor(al, band(gl, bxor(hl, al)))
				+ bxor(rrotate(gl, 14), rrotate(gl, 18), rrotate(gh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(bh + w14h, 0) + readu32(k, key + 224), 0) + bxor(ah, band(gh, bxor(hh, ah))), 0)
						+ bxor(rrotate(gh, 14), rrotate(gh, 18), rrotate(gl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = fl + tl
			fl = bor(low, 0)
			fh = bor(bor(fh + th, 0) + bor((low - fl) * CARRY, 0), 0)
			xl = bxor(cl, dl)
			xh = bxor(ch, dh)
			mixed = bxor(ch, cl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(dl, band(xl, yl)) + bxor(rrotate(cl, 28), rrotate(ch, 2), rrotate(ch, 7), mixed)
			bl = bor(low, 0)
			bh = bor(
				bor(
					bor(th + bxor(dh, band(xh, yh)), 0) + bxor(rrotate(ch, 28), rrotate(cl, 2), rrotate(cl, 7), mixed),
					0
				) + bor((low - bl) * CARRY, 0),
				0
			)
			mixed = bxor(w0h, w0l)
			extra = lshift(mixed, 25)
			mixed = bxor(lshift(mixed, 31), lshift(mixed, 24))
			th, tl =
				bxor(rrotate(w0h, 1), rrotate(w0h, 8), rshift(w0h, 7), mixed),
				bxor(rrotate(w0l, 1), rrotate(w0l, 8), rrotate(w0l, 7), bxor(mixed, extra))
			mixed = bxor(w13h, w13l)
			extra = lshift(mixed, 26)
			mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))
			low = w15l + w8l + tl + bxor(rrotate(w13l, 19), rrotate(w13h, 29), rrotate(w13l, 6), bxor(mixed, extra))
			w15l = bor(low, 0)
			w15h = bor(
				bor(
					bor(bor(w15h + w8h, 0) + th, 0) + bxor(rrotate(w13h, 19), rrotate(w13l, 29), rshift(w13h, 6), mixed),
					0
				) + bor((low - w15l) * CARRY, 0),
				0
			)
			mixed = bxor(fh, fl)
			mixed = bxor(lshift(mixed, 18), lshift(mixed, 14), lshift(mixed, 23))
			low = al
				+ w15l
				+ readf64(k, key + 248)
				+ bxor(hl, band(fl, bxor(gl, hl)))
				+ bxor(rrotate(fl, 14), rrotate(fl, 18), rrotate(fh, 9), mixed)
			tl = bor(low, 0)
			th = bor(
				bor(
					bor(bor(bor(ah + w15h, 0) + readu32(k, key + 240), 0) + bxor(hh, band(fh, bxor(gh, hh))), 0)
						+ bxor(rrotate(fh, 14), rrotate(fh, 18), rrotate(fl, 9), mixed),
					0
				) + bor((low - tl) * CARRY, 0),
				0
			)
			low = el + tl
			el = bor(low, 0)
			eh = bor(bor(eh + th, 0) + bor((low - el) * CARRY, 0), 0)
			yl = bxor(bl, cl)
			yh = bxor(bh, ch)
			mixed = bxor(bh, bl)
			mixed = bxor(lshift(mixed, 4), lshift(mixed, 30), lshift(mixed, 25))
			low = tl + bxor(cl, band(yl, xl)) + bxor(rrotate(bl, 28), rrotate(bh, 2), rrotate(bh, 7), mixed)
			al = bor(low, 0)
			ah = bor(
				bor(
					bor(th + bxor(ch, band(yh, xh)), 0) + bxor(rrotate(bh, 28), rrotate(bl, 2), rrotate(bl, 7), mixed),
					0
				) + bor((low - al) * CARRY, 0),
				0
			)
		end

		low = readu32(state, 4) + al
		al = bor(low, 0)
		ah = bor(bor(readu32(state, 0) + ah, 0) + bor((low - al) * CARRY, 0), 0)
		writeu32(state, 0, ah)
		writeu32(state, 4, al)
		low = readu32(state, 12) + bl
		bl = bor(low, 0)
		bh = bor(bor(readu32(state, 8) + bh, 0) + bor((low - bl) * CARRY, 0), 0)
		writeu32(state, 8, bh)
		writeu32(state, 12, bl)
		low = readu32(state, 20) + cl
		cl = bor(low, 0)
		ch = bor(bor(readu32(state, 16) + ch, 0) + bor((low - cl) * CARRY, 0), 0)
		writeu32(state, 16, ch)
		writeu32(state, 20, cl)
		low = readu32(state, 28) + dl
		dl = bor(low, 0)
		dh = bor(bor(readu32(state, 24) + dh, 0) + bor((low - dl) * CARRY, 0), 0)
		writeu32(state, 24, dh)
		writeu32(state, 28, dl)
		low = readu32(state, 36) + el
		el = bor(low, 0)
		eh = bor(bor(readu32(state, 32) + eh, 0) + bor((low - el) * CARRY, 0), 0)
		writeu32(state, 32, eh)
		writeu32(state, 36, el)
		low = readu32(state, 44) + fl
		fl = bor(low, 0)
		fh = bor(bor(readu32(state, 40) + fh, 0) + bor((low - fl) * CARRY, 0), 0)
		writeu32(state, 40, fh)
		writeu32(state, 44, fl)
		low = readu32(state, 52) + gl
		gl = bor(low, 0)
		gh = bor(bor(readu32(state, 48) + gh, 0) + bor((low - gl) * CARRY, 0), 0)
		writeu32(state, 48, gh)
		writeu32(state, 52, gl)
		low = readu32(state, 60) + hl
		hl = bor(low, 0)
		hh = bor(bor(readu32(state, 56) + hh, 0) + bor((low - hl) * CARRY, 0), 0)
		writeu32(state, 56, hh)
		writeu32(state, 60, hl)
		offset += BLOCK_SIZE
	end
end
-- END GENERATED

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer, -- Input bytes not yet forming a whole block.
	_pendingLength: number, -- Always less than BLOCK_SIZE between calls.
	_length: number, -- Total bytes absorbed.
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs `data`. A buffer is not retained or modified.
function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	local data = Input.bytes(message, "Hasher:update", "data")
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

	local remaining = size - offset
	buffer.copy(self._pending, 0, data, offset, remaining)
	self._pendingLength = remaining
end

-- Returns the 64-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local pendingLength = self._pendingLength
	local blocks = if pendingLength < BLOCK_SIZE - 16 then 1 else 2
	local tail = buffer.create(blocks * BLOCK_SIZE)
	buffer.copy(tail, 0, self._pending, 0, pendingLength)
	buffer.writeu8(tail, pendingLength, 0x80)

	-- 128-bit big-endian bit length. Byte counts are exact integers below 2^53, so the
	-- upper 64 bits stay zero. The rest is split so each half stays an exact integer.
	local lengthOffset = blocks * BLOCK_SIZE - 8
	writeu32(tail, lengthOffset, byteswap(self._length // 0x20000000))
	writeu32(tail, lengthOffset + 4, byteswap((self._length % 0x20000000) * 8))

	local result = buffer.create(DIGEST_SIZE)
	buffer.copy(result, 0, self._state)
	compress(result, tail, 0, blocks)
	buffer.fill(tail, 0, 0)
	for offset = 0, DIGEST_SIZE - 4, 4 do
		writeu32(result, offset, byteswap(readu32(result, offset)))
	end
	return result
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Sha512 = {}

-- Creates an empty incremental hasher.
function Sha512.new(): Hasher
	local state = buffer.create(DIGEST_SIZE)
	for i, word in INITIAL_STATE do
		writeu32(state, (i - 1) * 4, word)
	end
	return setmetatable({
		_state = state,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_length = 0,
	}, Hasher)
end

-- Returns the digest and wipes `hasher`, which must not be used again.
function Sha512.finish(hasher: Hasher): buffer
	local digest = hasher:digest()
	buffer.fill(hasher._state, 0, 0)
	buffer.fill(hasher._pending, 0, 0)
	return digest
end

-- Hashes `data` in one call, returning the 64-byte digest.
function Sha512.hash(data: buffer): buffer
	local hasher = Sha512.new()
	hasher:update(data)
	return Sha512.finish(hasher)
end

return table.freeze(Sha512)

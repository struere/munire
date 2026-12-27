--!strict
--!native
--!optimize 2

-- SHA-512 (FIPS 180-4) over buffers, with incremental hashing.
-- Each 64-bit word is a pair of unsigned 32-bit halves, high half first.

local BLOCK_SIZE = 128
local DIGEST_SIZE = 64
-- Scales the bits above a low half down to the carry they represent.
local CARRY = 1 / 0x100000000

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, byteswap = bit32.lshift, bit32.rshift, bit32.byteswap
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

-- Constants for rounds 16 to 79 as doubles, since they are only ever added. The first
-- sixteen rounds have theirs inlined.
local K = buffer.create(128 * 8)
for i = 33, 160 do
	writef64(K, (i - 33) * 8, ROUND_CONSTANTS[i])
end

-- Compresses `blocks` consecutive blocks of `data`, starting at `offset`, into `state`.
-- Low halves are summed exactly as doubles. Subtracting the truncated sum leaves only the
-- bits to carry, which also stays exact.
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
		local th, tl, low = 0, 0, 0

		tl = (hl + w0l + 0xd728ae22)
			+ (
				bxor(
					bor(rshift(el, 14), lshift(eh, 18)),
					bor(rshift(el, 18), lshift(eh, 14)),
					bor(rshift(eh, 9), lshift(el, 23))
				) + bxor(gl, band(el, bxor(fl, gl)))
			)
		th = (hh + w0h + 0x428a2f98)
			+ (
				bxor(
					bor(rshift(eh, 14), lshift(el, 18)),
					bor(rshift(eh, 18), lshift(el, 14)),
					bor(rshift(el, 9), lshift(eh, 23))
				) + bxor(gh, band(eh, bxor(fh, gh)))
			)
		low = dl + tl
		dl = bor(low, 0)
		dh = bor(dh + th + (low - dl) * CARRY, 0)
		xl = bxor(al, bl)
		xh = bxor(ah, bh)
		low = tl
			+ (
				bxor(
					bor(rshift(al, 28), lshift(ah, 4)),
					bor(rshift(ah, 2), lshift(al, 30)),
					bor(rshift(ah, 7), lshift(al, 25))
				) + bxor(bl, band(xl, yl))
			)
		hl = bor(low, 0)
		hh = bor(
			th
				+ (bxor(
					bor(rshift(ah, 28), lshift(al, 4)),
					bor(rshift(al, 2), lshift(ah, 30)),
					bor(rshift(al, 7), lshift(ah, 25))
				) + bxor(bh, band(xh, yh)))
				+ (low - hl) * CARRY,
			0
		)
		tl = (gl + w1l + 0x23ef65cd)
			+ (
				bxor(
					bor(rshift(dl, 14), lshift(dh, 18)),
					bor(rshift(dl, 18), lshift(dh, 14)),
					bor(rshift(dh, 9), lshift(dl, 23))
				) + bxor(fl, band(dl, bxor(el, fl)))
			)
		th = (gh + w1h + 0x71374491)
			+ (
				bxor(
					bor(rshift(dh, 14), lshift(dl, 18)),
					bor(rshift(dh, 18), lshift(dl, 14)),
					bor(rshift(dl, 9), lshift(dh, 23))
				) + bxor(fh, band(dh, bxor(eh, fh)))
			)
		low = cl + tl
		cl = bor(low, 0)
		ch = bor(ch + th + (low - cl) * CARRY, 0)
		yl = bxor(hl, al)
		yh = bxor(hh, ah)
		low = tl
			+ (
				bxor(
					bor(rshift(hl, 28), lshift(hh, 4)),
					bor(rshift(hh, 2), lshift(hl, 30)),
					bor(rshift(hh, 7), lshift(hl, 25))
				) + bxor(al, band(yl, xl))
			)
		gl = bor(low, 0)
		gh = bor(
			th
				+ (bxor(
					bor(rshift(hh, 28), lshift(hl, 4)),
					bor(rshift(hl, 2), lshift(hh, 30)),
					bor(rshift(hl, 7), lshift(hh, 25))
				) + bxor(ah, band(yh, xh)))
				+ (low - gl) * CARRY,
			0
		)
		tl = (fl + w2l + 0xec4d3b2f)
			+ (
				bxor(
					bor(rshift(cl, 14), lshift(ch, 18)),
					bor(rshift(cl, 18), lshift(ch, 14)),
					bor(rshift(ch, 9), lshift(cl, 23))
				) + bxor(el, band(cl, bxor(dl, el)))
			)
		th = (fh + w2h + 0xb5c0fbcf)
			+ (
				bxor(
					bor(rshift(ch, 14), lshift(cl, 18)),
					bor(rshift(ch, 18), lshift(cl, 14)),
					bor(rshift(cl, 9), lshift(ch, 23))
				) + bxor(eh, band(ch, bxor(dh, eh)))
			)
		low = bl + tl
		bl = bor(low, 0)
		bh = bor(bh + th + (low - bl) * CARRY, 0)
		xl = bxor(gl, hl)
		xh = bxor(gh, hh)
		low = tl
			+ (
				bxor(
					bor(rshift(gl, 28), lshift(gh, 4)),
					bor(rshift(gh, 2), lshift(gl, 30)),
					bor(rshift(gh, 7), lshift(gl, 25))
				) + bxor(hl, band(xl, yl))
			)
		fl = bor(low, 0)
		fh = bor(
			th
				+ (bxor(
					bor(rshift(gh, 28), lshift(gl, 4)),
					bor(rshift(gl, 2), lshift(gh, 30)),
					bor(rshift(gl, 7), lshift(gh, 25))
				) + bxor(hh, band(xh, yh)))
				+ (low - fl) * CARRY,
			0
		)
		tl = (el + w3l + 0x8189dbbc)
			+ (
				bxor(
					bor(rshift(bl, 14), lshift(bh, 18)),
					bor(rshift(bl, 18), lshift(bh, 14)),
					bor(rshift(bh, 9), lshift(bl, 23))
				) + bxor(dl, band(bl, bxor(cl, dl)))
			)
		th = (eh + w3h + 0xe9b5dba5)
			+ (
				bxor(
					bor(rshift(bh, 14), lshift(bl, 18)),
					bor(rshift(bh, 18), lshift(bl, 14)),
					bor(rshift(bl, 9), lshift(bh, 23))
				) + bxor(dh, band(bh, bxor(ch, dh)))
			)
		low = al + tl
		al = bor(low, 0)
		ah = bor(ah + th + (low - al) * CARRY, 0)
		yl = bxor(fl, gl)
		yh = bxor(fh, gh)
		low = tl
			+ (
				bxor(
					bor(rshift(fl, 28), lshift(fh, 4)),
					bor(rshift(fh, 2), lshift(fl, 30)),
					bor(rshift(fh, 7), lshift(fl, 25))
				) + bxor(gl, band(yl, xl))
			)
		el = bor(low, 0)
		eh = bor(
			th
				+ (bxor(
					bor(rshift(fh, 28), lshift(fl, 4)),
					bor(rshift(fl, 2), lshift(fh, 30)),
					bor(rshift(fl, 7), lshift(fh, 25))
				) + bxor(gh, band(yh, xh)))
				+ (low - el) * CARRY,
			0
		)
		tl = (dl + w4l + 0xf348b538)
			+ (
				bxor(
					bor(rshift(al, 14), lshift(ah, 18)),
					bor(rshift(al, 18), lshift(ah, 14)),
					bor(rshift(ah, 9), lshift(al, 23))
				) + bxor(cl, band(al, bxor(bl, cl)))
			)
		th = (dh + w4h + 0x3956c25b)
			+ (
				bxor(
					bor(rshift(ah, 14), lshift(al, 18)),
					bor(rshift(ah, 18), lshift(al, 14)),
					bor(rshift(al, 9), lshift(ah, 23))
				) + bxor(ch, band(ah, bxor(bh, ch)))
			)
		low = hl + tl
		hl = bor(low, 0)
		hh = bor(hh + th + (low - hl) * CARRY, 0)
		xl = bxor(el, fl)
		xh = bxor(eh, fh)
		low = tl
			+ (
				bxor(
					bor(rshift(el, 28), lshift(eh, 4)),
					bor(rshift(eh, 2), lshift(el, 30)),
					bor(rshift(eh, 7), lshift(el, 25))
				) + bxor(fl, band(xl, yl))
			)
		dl = bor(low, 0)
		dh = bor(
			th
				+ (bxor(
					bor(rshift(eh, 28), lshift(el, 4)),
					bor(rshift(el, 2), lshift(eh, 30)),
					bor(rshift(el, 7), lshift(eh, 25))
				) + bxor(fh, band(xh, yh)))
				+ (low - dl) * CARRY,
			0
		)
		tl = (cl + w5l + 0xb605d019)
			+ (
				bxor(
					bor(rshift(hl, 14), lshift(hh, 18)),
					bor(rshift(hl, 18), lshift(hh, 14)),
					bor(rshift(hh, 9), lshift(hl, 23))
				) + bxor(bl, band(hl, bxor(al, bl)))
			)
		th = (ch + w5h + 0x59f111f1)
			+ (
				bxor(
					bor(rshift(hh, 14), lshift(hl, 18)),
					bor(rshift(hh, 18), lshift(hl, 14)),
					bor(rshift(hl, 9), lshift(hh, 23))
				) + bxor(bh, band(hh, bxor(ah, bh)))
			)
		low = gl + tl
		gl = bor(low, 0)
		gh = bor(gh + th + (low - gl) * CARRY, 0)
		yl = bxor(dl, el)
		yh = bxor(dh, eh)
		low = tl
			+ (
				bxor(
					bor(rshift(dl, 28), lshift(dh, 4)),
					bor(rshift(dh, 2), lshift(dl, 30)),
					bor(rshift(dh, 7), lshift(dl, 25))
				) + bxor(el, band(yl, xl))
			)
		cl = bor(low, 0)
		ch = bor(
			th
				+ (bxor(
					bor(rshift(dh, 28), lshift(dl, 4)),
					bor(rshift(dl, 2), lshift(dh, 30)),
					bor(rshift(dl, 7), lshift(dh, 25))
				) + bxor(eh, band(yh, xh)))
				+ (low - cl) * CARRY,
			0
		)
		tl = (bl + w6l + 0xaf194f9b)
			+ (
				bxor(
					bor(rshift(gl, 14), lshift(gh, 18)),
					bor(rshift(gl, 18), lshift(gh, 14)),
					bor(rshift(gh, 9), lshift(gl, 23))
				) + bxor(al, band(gl, bxor(hl, al)))
			)
		th = (bh + w6h + 0x923f82a4)
			+ (
				bxor(
					bor(rshift(gh, 14), lshift(gl, 18)),
					bor(rshift(gh, 18), lshift(gl, 14)),
					bor(rshift(gl, 9), lshift(gh, 23))
				) + bxor(ah, band(gh, bxor(hh, ah)))
			)
		low = fl + tl
		fl = bor(low, 0)
		fh = bor(fh + th + (low - fl) * CARRY, 0)
		xl = bxor(cl, dl)
		xh = bxor(ch, dh)
		low = tl
			+ (
				bxor(
					bor(rshift(cl, 28), lshift(ch, 4)),
					bor(rshift(ch, 2), lshift(cl, 30)),
					bor(rshift(ch, 7), lshift(cl, 25))
				) + bxor(dl, band(xl, yl))
			)
		bl = bor(low, 0)
		bh = bor(
			th
				+ (bxor(
					bor(rshift(ch, 28), lshift(cl, 4)),
					bor(rshift(cl, 2), lshift(ch, 30)),
					bor(rshift(cl, 7), lshift(ch, 25))
				) + bxor(dh, band(xh, yh)))
				+ (low - bl) * CARRY,
			0
		)
		tl = (al + w7l + 0xda6d8118)
			+ (
				bxor(
					bor(rshift(fl, 14), lshift(fh, 18)),
					bor(rshift(fl, 18), lshift(fh, 14)),
					bor(rshift(fh, 9), lshift(fl, 23))
				) + bxor(hl, band(fl, bxor(gl, hl)))
			)
		th = (ah + w7h + 0xab1c5ed5)
			+ (
				bxor(
					bor(rshift(fh, 14), lshift(fl, 18)),
					bor(rshift(fh, 18), lshift(fl, 14)),
					bor(rshift(fl, 9), lshift(fh, 23))
				) + bxor(hh, band(fh, bxor(gh, hh)))
			)
		low = el + tl
		el = bor(low, 0)
		eh = bor(eh + th + (low - el) * CARRY, 0)
		yl = bxor(bl, cl)
		yh = bxor(bh, ch)
		low = tl
			+ (
				bxor(
					bor(rshift(bl, 28), lshift(bh, 4)),
					bor(rshift(bh, 2), lshift(bl, 30)),
					bor(rshift(bh, 7), lshift(bl, 25))
				) + bxor(cl, band(yl, xl))
			)
		al = bor(low, 0)
		ah = bor(
			th
				+ (bxor(
					bor(rshift(bh, 28), lshift(bl, 4)),
					bor(rshift(bl, 2), lshift(bh, 30)),
					bor(rshift(bl, 7), lshift(bh, 25))
				) + bxor(ch, band(yh, xh)))
				+ (low - al) * CARRY,
			0
		)
		tl = (hl + w8l + 0xa3030242)
			+ (
				bxor(
					bor(rshift(el, 14), lshift(eh, 18)),
					bor(rshift(el, 18), lshift(eh, 14)),
					bor(rshift(eh, 9), lshift(el, 23))
				) + bxor(gl, band(el, bxor(fl, gl)))
			)
		th = (hh + w8h + 0xd807aa98)
			+ (
				bxor(
					bor(rshift(eh, 14), lshift(el, 18)),
					bor(rshift(eh, 18), lshift(el, 14)),
					bor(rshift(el, 9), lshift(eh, 23))
				) + bxor(gh, band(eh, bxor(fh, gh)))
			)
		low = dl + tl
		dl = bor(low, 0)
		dh = bor(dh + th + (low - dl) * CARRY, 0)
		xl = bxor(al, bl)
		xh = bxor(ah, bh)
		low = tl
			+ (
				bxor(
					bor(rshift(al, 28), lshift(ah, 4)),
					bor(rshift(ah, 2), lshift(al, 30)),
					bor(rshift(ah, 7), lshift(al, 25))
				) + bxor(bl, band(xl, yl))
			)
		hl = bor(low, 0)
		hh = bor(
			th
				+ (bxor(
					bor(rshift(ah, 28), lshift(al, 4)),
					bor(rshift(al, 2), lshift(ah, 30)),
					bor(rshift(al, 7), lshift(ah, 25))
				) + bxor(bh, band(xh, yh)))
				+ (low - hl) * CARRY,
			0
		)
		tl = (gl + w9l + 0x45706fbe)
			+ (
				bxor(
					bor(rshift(dl, 14), lshift(dh, 18)),
					bor(rshift(dl, 18), lshift(dh, 14)),
					bor(rshift(dh, 9), lshift(dl, 23))
				) + bxor(fl, band(dl, bxor(el, fl)))
			)
		th = (gh + w9h + 0x12835b01)
			+ (
				bxor(
					bor(rshift(dh, 14), lshift(dl, 18)),
					bor(rshift(dh, 18), lshift(dl, 14)),
					bor(rshift(dl, 9), lshift(dh, 23))
				) + bxor(fh, band(dh, bxor(eh, fh)))
			)
		low = cl + tl
		cl = bor(low, 0)
		ch = bor(ch + th + (low - cl) * CARRY, 0)
		yl = bxor(hl, al)
		yh = bxor(hh, ah)
		low = tl
			+ (
				bxor(
					bor(rshift(hl, 28), lshift(hh, 4)),
					bor(rshift(hh, 2), lshift(hl, 30)),
					bor(rshift(hh, 7), lshift(hl, 25))
				) + bxor(al, band(yl, xl))
			)
		gl = bor(low, 0)
		gh = bor(
			th
				+ (bxor(
					bor(rshift(hh, 28), lshift(hl, 4)),
					bor(rshift(hl, 2), lshift(hh, 30)),
					bor(rshift(hl, 7), lshift(hh, 25))
				) + bxor(ah, band(yh, xh)))
				+ (low - gl) * CARRY,
			0
		)
		tl = (fl + w10l + 0x4ee4b28c)
			+ (
				bxor(
					bor(rshift(cl, 14), lshift(ch, 18)),
					bor(rshift(cl, 18), lshift(ch, 14)),
					bor(rshift(ch, 9), lshift(cl, 23))
				) + bxor(el, band(cl, bxor(dl, el)))
			)
		th = (fh + w10h + 0x243185be)
			+ (
				bxor(
					bor(rshift(ch, 14), lshift(cl, 18)),
					bor(rshift(ch, 18), lshift(cl, 14)),
					bor(rshift(cl, 9), lshift(ch, 23))
				) + bxor(eh, band(ch, bxor(dh, eh)))
			)
		low = bl + tl
		bl = bor(low, 0)
		bh = bor(bh + th + (low - bl) * CARRY, 0)
		xl = bxor(gl, hl)
		xh = bxor(gh, hh)
		low = tl
			+ (
				bxor(
					bor(rshift(gl, 28), lshift(gh, 4)),
					bor(rshift(gh, 2), lshift(gl, 30)),
					bor(rshift(gh, 7), lshift(gl, 25))
				) + bxor(hl, band(xl, yl))
			)
		fl = bor(low, 0)
		fh = bor(
			th
				+ (bxor(
					bor(rshift(gh, 28), lshift(gl, 4)),
					bor(rshift(gl, 2), lshift(gh, 30)),
					bor(rshift(gl, 7), lshift(gh, 25))
				) + bxor(hh, band(xh, yh)))
				+ (low - fl) * CARRY,
			0
		)
		tl = (el + w11l + 0xd5ffb4e2)
			+ (
				bxor(
					bor(rshift(bl, 14), lshift(bh, 18)),
					bor(rshift(bl, 18), lshift(bh, 14)),
					bor(rshift(bh, 9), lshift(bl, 23))
				) + bxor(dl, band(bl, bxor(cl, dl)))
			)
		th = (eh + w11h + 0x550c7dc3)
			+ (
				bxor(
					bor(rshift(bh, 14), lshift(bl, 18)),
					bor(rshift(bh, 18), lshift(bl, 14)),
					bor(rshift(bl, 9), lshift(bh, 23))
				) + bxor(dh, band(bh, bxor(ch, dh)))
			)
		low = al + tl
		al = bor(low, 0)
		ah = bor(ah + th + (low - al) * CARRY, 0)
		yl = bxor(fl, gl)
		yh = bxor(fh, gh)
		low = tl
			+ (
				bxor(
					bor(rshift(fl, 28), lshift(fh, 4)),
					bor(rshift(fh, 2), lshift(fl, 30)),
					bor(rshift(fh, 7), lshift(fl, 25))
				) + bxor(gl, band(yl, xl))
			)
		el = bor(low, 0)
		eh = bor(
			th
				+ (bxor(
					bor(rshift(fh, 28), lshift(fl, 4)),
					bor(rshift(fl, 2), lshift(fh, 30)),
					bor(rshift(fl, 7), lshift(fh, 25))
				) + bxor(gh, band(yh, xh)))
				+ (low - el) * CARRY,
			0
		)
		tl = (dl + w12l + 0xf27b896f)
			+ (
				bxor(
					bor(rshift(al, 14), lshift(ah, 18)),
					bor(rshift(al, 18), lshift(ah, 14)),
					bor(rshift(ah, 9), lshift(al, 23))
				) + bxor(cl, band(al, bxor(bl, cl)))
			)
		th = (dh + w12h + 0x72be5d74)
			+ (
				bxor(
					bor(rshift(ah, 14), lshift(al, 18)),
					bor(rshift(ah, 18), lshift(al, 14)),
					bor(rshift(al, 9), lshift(ah, 23))
				) + bxor(ch, band(ah, bxor(bh, ch)))
			)
		low = hl + tl
		hl = bor(low, 0)
		hh = bor(hh + th + (low - hl) * CARRY, 0)
		xl = bxor(el, fl)
		xh = bxor(eh, fh)
		low = tl
			+ (
				bxor(
					bor(rshift(el, 28), lshift(eh, 4)),
					bor(rshift(eh, 2), lshift(el, 30)),
					bor(rshift(eh, 7), lshift(el, 25))
				) + bxor(fl, band(xl, yl))
			)
		dl = bor(low, 0)
		dh = bor(
			th
				+ (bxor(
					bor(rshift(eh, 28), lshift(el, 4)),
					bor(rshift(el, 2), lshift(eh, 30)),
					bor(rshift(el, 7), lshift(eh, 25))
				) + bxor(fh, band(xh, yh)))
				+ (low - dl) * CARRY,
			0
		)
		tl = (cl + w13l + 0x3b1696b1)
			+ (
				bxor(
					bor(rshift(hl, 14), lshift(hh, 18)),
					bor(rshift(hl, 18), lshift(hh, 14)),
					bor(rshift(hh, 9), lshift(hl, 23))
				) + bxor(bl, band(hl, bxor(al, bl)))
			)
		th = (ch + w13h + 0x80deb1fe)
			+ (
				bxor(
					bor(rshift(hh, 14), lshift(hl, 18)),
					bor(rshift(hh, 18), lshift(hl, 14)),
					bor(rshift(hl, 9), lshift(hh, 23))
				) + bxor(bh, band(hh, bxor(ah, bh)))
			)
		low = gl + tl
		gl = bor(low, 0)
		gh = bor(gh + th + (low - gl) * CARRY, 0)
		yl = bxor(dl, el)
		yh = bxor(dh, eh)
		low = tl
			+ (
				bxor(
					bor(rshift(dl, 28), lshift(dh, 4)),
					bor(rshift(dh, 2), lshift(dl, 30)),
					bor(rshift(dh, 7), lshift(dl, 25))
				) + bxor(el, band(yl, xl))
			)
		cl = bor(low, 0)
		ch = bor(
			th
				+ (bxor(
					bor(rshift(dh, 28), lshift(dl, 4)),
					bor(rshift(dl, 2), lshift(dh, 30)),
					bor(rshift(dl, 7), lshift(dh, 25))
				) + bxor(eh, band(yh, xh)))
				+ (low - cl) * CARRY,
			0
		)
		tl = (bl + w14l + 0x25c71235)
			+ (
				bxor(
					bor(rshift(gl, 14), lshift(gh, 18)),
					bor(rshift(gl, 18), lshift(gh, 14)),
					bor(rshift(gh, 9), lshift(gl, 23))
				) + bxor(al, band(gl, bxor(hl, al)))
			)
		th = (bh + w14h + 0x9bdc06a7)
			+ (
				bxor(
					bor(rshift(gh, 14), lshift(gl, 18)),
					bor(rshift(gh, 18), lshift(gl, 14)),
					bor(rshift(gl, 9), lshift(gh, 23))
				) + bxor(ah, band(gh, bxor(hh, ah)))
			)
		low = fl + tl
		fl = bor(low, 0)
		fh = bor(fh + th + (low - fl) * CARRY, 0)
		xl = bxor(cl, dl)
		xh = bxor(ch, dh)
		low = tl
			+ (
				bxor(
					bor(rshift(cl, 28), lshift(ch, 4)),
					bor(rshift(ch, 2), lshift(cl, 30)),
					bor(rshift(ch, 7), lshift(cl, 25))
				) + bxor(dl, band(xl, yl))
			)
		bl = bor(low, 0)
		bh = bor(
			th
				+ (bxor(
					bor(rshift(ch, 28), lshift(cl, 4)),
					bor(rshift(cl, 2), lshift(ch, 30)),
					bor(rshift(cl, 7), lshift(ch, 25))
				) + bxor(dh, band(xh, yh)))
				+ (low - bl) * CARRY,
			0
		)
		tl = (al + w15l + 0xcf692694)
			+ (
				bxor(
					bor(rshift(fl, 14), lshift(fh, 18)),
					bor(rshift(fl, 18), lshift(fh, 14)),
					bor(rshift(fh, 9), lshift(fl, 23))
				) + bxor(hl, band(fl, bxor(gl, hl)))
			)
		th = (ah + w15h + 0xc19bf174)
			+ (
				bxor(
					bor(rshift(fh, 14), lshift(fl, 18)),
					bor(rshift(fh, 18), lshift(fl, 14)),
					bor(rshift(fl, 9), lshift(fh, 23))
				) + bxor(hh, band(fh, bxor(gh, hh)))
			)
		low = el + tl
		el = bor(low, 0)
		eh = bor(eh + th + (low - el) * CARRY, 0)
		yl = bxor(bl, cl)
		yh = bxor(bh, ch)
		low = tl
			+ (
				bxor(
					bor(rshift(bl, 28), lshift(bh, 4)),
					bor(rshift(bh, 2), lshift(bl, 30)),
					bor(rshift(bh, 7), lshift(bl, 25))
				) + bxor(cl, band(yl, xl))
			)
		al = bor(low, 0)
		ah = bor(
			th
				+ (bxor(
					bor(rshift(bh, 28), lshift(bl, 4)),
					bor(rshift(bl, 2), lshift(bh, 30)),
					bor(rshift(bl, 7), lshift(bh, 25))
				) + bxor(ch, band(yh, xh)))
				+ (low - al) * CARRY,
			0
		)

		for key = 0, 768, 256 do
			low = (w0l + w9l)
				+ (
					bxor(
						bor(rshift(w1l, 1), lshift(w1h, 31)),
						bor(rshift(w1l, 8), lshift(w1h, 24)),
						bor(rshift(w1l, 7), lshift(w1h, 25))
					)
					+ bxor(
						bor(rshift(w14l, 19), lshift(w14h, 13)),
						bor(rshift(w14h, 29), lshift(w14l, 3)),
						bor(rshift(w14l, 6), lshift(w14h, 26))
					)
				)
			w0l = bor(low, 0)
			w0h = bor(
				(w0h + w9h)
					+ (bxor(bor(rshift(w1h, 1), lshift(w1l, 31)), bor(rshift(w1h, 8), lshift(w1l, 24)), rshift(w1h, 7)) + bxor(
						bor(rshift(w14h, 19), lshift(w14l, 13)),
						bor(rshift(w14l, 29), lshift(w14h, 3)),
						rshift(w14h, 6)
					))
					+ (low - w0l) * CARRY,
				0
			)
			tl = (hl + w0l + readf64(k, key + 8))
				+ (
					bxor(
						bor(rshift(el, 14), lshift(eh, 18)),
						bor(rshift(el, 18), lshift(eh, 14)),
						bor(rshift(eh, 9), lshift(el, 23))
					) + bxor(gl, band(el, bxor(fl, gl)))
				)
			th = (hh + w0h + readf64(k, key + 0))
				+ (
					bxor(
						bor(rshift(eh, 14), lshift(el, 18)),
						bor(rshift(eh, 18), lshift(el, 14)),
						bor(rshift(el, 9), lshift(eh, 23))
					) + bxor(gh, band(eh, bxor(fh, gh)))
				)
			low = dl + tl
			dl = bor(low, 0)
			dh = bor(dh + th + (low - dl) * CARRY, 0)
			xl = bxor(al, bl)
			xh = bxor(ah, bh)
			low = tl
				+ (
					bxor(
						bor(rshift(al, 28), lshift(ah, 4)),
						bor(rshift(ah, 2), lshift(al, 30)),
						bor(rshift(ah, 7), lshift(al, 25))
					) + bxor(bl, band(xl, yl))
				)
			hl = bor(low, 0)
			hh = bor(
				th
					+ (bxor(
						bor(rshift(ah, 28), lshift(al, 4)),
						bor(rshift(al, 2), lshift(ah, 30)),
						bor(rshift(al, 7), lshift(ah, 25))
					) + bxor(bh, band(xh, yh)))
					+ (low - hl) * CARRY,
				0
			)
			low = (w1l + w10l)
				+ (
					bxor(
						bor(rshift(w2l, 1), lshift(w2h, 31)),
						bor(rshift(w2l, 8), lshift(w2h, 24)),
						bor(rshift(w2l, 7), lshift(w2h, 25))
					)
					+ bxor(
						bor(rshift(w15l, 19), lshift(w15h, 13)),
						bor(rshift(w15h, 29), lshift(w15l, 3)),
						bor(rshift(w15l, 6), lshift(w15h, 26))
					)
				)
			w1l = bor(low, 0)
			w1h = bor(
				(w1h + w10h)
					+ (bxor(bor(rshift(w2h, 1), lshift(w2l, 31)), bor(rshift(w2h, 8), lshift(w2l, 24)), rshift(w2h, 7)) + bxor(
						bor(rshift(w15h, 19), lshift(w15l, 13)),
						bor(rshift(w15l, 29), lshift(w15h, 3)),
						rshift(w15h, 6)
					))
					+ (low - w1l) * CARRY,
				0
			)
			tl = (gl + w1l + readf64(k, key + 24))
				+ (
					bxor(
						bor(rshift(dl, 14), lshift(dh, 18)),
						bor(rshift(dl, 18), lshift(dh, 14)),
						bor(rshift(dh, 9), lshift(dl, 23))
					) + bxor(fl, band(dl, bxor(el, fl)))
				)
			th = (gh + w1h + readf64(k, key + 16))
				+ (
					bxor(
						bor(rshift(dh, 14), lshift(dl, 18)),
						bor(rshift(dh, 18), lshift(dl, 14)),
						bor(rshift(dl, 9), lshift(dh, 23))
					) + bxor(fh, band(dh, bxor(eh, fh)))
				)
			low = cl + tl
			cl = bor(low, 0)
			ch = bor(ch + th + (low - cl) * CARRY, 0)
			yl = bxor(hl, al)
			yh = bxor(hh, ah)
			low = tl
				+ (
					bxor(
						bor(rshift(hl, 28), lshift(hh, 4)),
						bor(rshift(hh, 2), lshift(hl, 30)),
						bor(rshift(hh, 7), lshift(hl, 25))
					) + bxor(al, band(yl, xl))
				)
			gl = bor(low, 0)
			gh = bor(
				th
					+ (bxor(
						bor(rshift(hh, 28), lshift(hl, 4)),
						bor(rshift(hl, 2), lshift(hh, 30)),
						bor(rshift(hl, 7), lshift(hh, 25))
					) + bxor(ah, band(yh, xh)))
					+ (low - gl) * CARRY,
				0
			)
			low = (w2l + w11l)
				+ (
					bxor(
						bor(rshift(w3l, 1), lshift(w3h, 31)),
						bor(rshift(w3l, 8), lshift(w3h, 24)),
						bor(rshift(w3l, 7), lshift(w3h, 25))
					)
					+ bxor(
						bor(rshift(w0l, 19), lshift(w0h, 13)),
						bor(rshift(w0h, 29), lshift(w0l, 3)),
						bor(rshift(w0l, 6), lshift(w0h, 26))
					)
				)
			w2l = bor(low, 0)
			w2h = bor(
				(w2h + w11h)
					+ (bxor(bor(rshift(w3h, 1), lshift(w3l, 31)), bor(rshift(w3h, 8), lshift(w3l, 24)), rshift(w3h, 7)) + bxor(
						bor(rshift(w0h, 19), lshift(w0l, 13)),
						bor(rshift(w0l, 29), lshift(w0h, 3)),
						rshift(w0h, 6)
					))
					+ (low - w2l) * CARRY,
				0
			)
			tl = (fl + w2l + readf64(k, key + 40))
				+ (
					bxor(
						bor(rshift(cl, 14), lshift(ch, 18)),
						bor(rshift(cl, 18), lshift(ch, 14)),
						bor(rshift(ch, 9), lshift(cl, 23))
					) + bxor(el, band(cl, bxor(dl, el)))
				)
			th = (fh + w2h + readf64(k, key + 32))
				+ (
					bxor(
						bor(rshift(ch, 14), lshift(cl, 18)),
						bor(rshift(ch, 18), lshift(cl, 14)),
						bor(rshift(cl, 9), lshift(ch, 23))
					) + bxor(eh, band(ch, bxor(dh, eh)))
				)
			low = bl + tl
			bl = bor(low, 0)
			bh = bor(bh + th + (low - bl) * CARRY, 0)
			xl = bxor(gl, hl)
			xh = bxor(gh, hh)
			low = tl
				+ (
					bxor(
						bor(rshift(gl, 28), lshift(gh, 4)),
						bor(rshift(gh, 2), lshift(gl, 30)),
						bor(rshift(gh, 7), lshift(gl, 25))
					) + bxor(hl, band(xl, yl))
				)
			fl = bor(low, 0)
			fh = bor(
				th
					+ (bxor(
						bor(rshift(gh, 28), lshift(gl, 4)),
						bor(rshift(gl, 2), lshift(gh, 30)),
						bor(rshift(gl, 7), lshift(gh, 25))
					) + bxor(hh, band(xh, yh)))
					+ (low - fl) * CARRY,
				0
			)
			low = (w3l + w12l)
				+ (
					bxor(
						bor(rshift(w4l, 1), lshift(w4h, 31)),
						bor(rshift(w4l, 8), lshift(w4h, 24)),
						bor(rshift(w4l, 7), lshift(w4h, 25))
					)
					+ bxor(
						bor(rshift(w1l, 19), lshift(w1h, 13)),
						bor(rshift(w1h, 29), lshift(w1l, 3)),
						bor(rshift(w1l, 6), lshift(w1h, 26))
					)
				)
			w3l = bor(low, 0)
			w3h = bor(
				(w3h + w12h)
					+ (bxor(bor(rshift(w4h, 1), lshift(w4l, 31)), bor(rshift(w4h, 8), lshift(w4l, 24)), rshift(w4h, 7)) + bxor(
						bor(rshift(w1h, 19), lshift(w1l, 13)),
						bor(rshift(w1l, 29), lshift(w1h, 3)),
						rshift(w1h, 6)
					))
					+ (low - w3l) * CARRY,
				0
			)
			tl = (el + w3l + readf64(k, key + 56))
				+ (
					bxor(
						bor(rshift(bl, 14), lshift(bh, 18)),
						bor(rshift(bl, 18), lshift(bh, 14)),
						bor(rshift(bh, 9), lshift(bl, 23))
					) + bxor(dl, band(bl, bxor(cl, dl)))
				)
			th = (eh + w3h + readf64(k, key + 48))
				+ (
					bxor(
						bor(rshift(bh, 14), lshift(bl, 18)),
						bor(rshift(bh, 18), lshift(bl, 14)),
						bor(rshift(bl, 9), lshift(bh, 23))
					) + bxor(dh, band(bh, bxor(ch, dh)))
				)
			low = al + tl
			al = bor(low, 0)
			ah = bor(ah + th + (low - al) * CARRY, 0)
			yl = bxor(fl, gl)
			yh = bxor(fh, gh)
			low = tl
				+ (
					bxor(
						bor(rshift(fl, 28), lshift(fh, 4)),
						bor(rshift(fh, 2), lshift(fl, 30)),
						bor(rshift(fh, 7), lshift(fl, 25))
					) + bxor(gl, band(yl, xl))
				)
			el = bor(low, 0)
			eh = bor(
				th
					+ (bxor(
						bor(rshift(fh, 28), lshift(fl, 4)),
						bor(rshift(fl, 2), lshift(fh, 30)),
						bor(rshift(fl, 7), lshift(fh, 25))
					) + bxor(gh, band(yh, xh)))
					+ (low - el) * CARRY,
				0
			)
			low = (w4l + w13l)
				+ (
					bxor(
						bor(rshift(w5l, 1), lshift(w5h, 31)),
						bor(rshift(w5l, 8), lshift(w5h, 24)),
						bor(rshift(w5l, 7), lshift(w5h, 25))
					)
					+ bxor(
						bor(rshift(w2l, 19), lshift(w2h, 13)),
						bor(rshift(w2h, 29), lshift(w2l, 3)),
						bor(rshift(w2l, 6), lshift(w2h, 26))
					)
				)
			w4l = bor(low, 0)
			w4h = bor(
				(w4h + w13h)
					+ (bxor(bor(rshift(w5h, 1), lshift(w5l, 31)), bor(rshift(w5h, 8), lshift(w5l, 24)), rshift(w5h, 7)) + bxor(
						bor(rshift(w2h, 19), lshift(w2l, 13)),
						bor(rshift(w2l, 29), lshift(w2h, 3)),
						rshift(w2h, 6)
					))
					+ (low - w4l) * CARRY,
				0
			)
			tl = (dl + w4l + readf64(k, key + 72))
				+ (
					bxor(
						bor(rshift(al, 14), lshift(ah, 18)),
						bor(rshift(al, 18), lshift(ah, 14)),
						bor(rshift(ah, 9), lshift(al, 23))
					) + bxor(cl, band(al, bxor(bl, cl)))
				)
			th = (dh + w4h + readf64(k, key + 64))
				+ (
					bxor(
						bor(rshift(ah, 14), lshift(al, 18)),
						bor(rshift(ah, 18), lshift(al, 14)),
						bor(rshift(al, 9), lshift(ah, 23))
					) + bxor(ch, band(ah, bxor(bh, ch)))
				)
			low = hl + tl
			hl = bor(low, 0)
			hh = bor(hh + th + (low - hl) * CARRY, 0)
			xl = bxor(el, fl)
			xh = bxor(eh, fh)
			low = tl
				+ (
					bxor(
						bor(rshift(el, 28), lshift(eh, 4)),
						bor(rshift(eh, 2), lshift(el, 30)),
						bor(rshift(eh, 7), lshift(el, 25))
					) + bxor(fl, band(xl, yl))
				)
			dl = bor(low, 0)
			dh = bor(
				th
					+ (bxor(
						bor(rshift(eh, 28), lshift(el, 4)),
						bor(rshift(el, 2), lshift(eh, 30)),
						bor(rshift(el, 7), lshift(eh, 25))
					) + bxor(fh, band(xh, yh)))
					+ (low - dl) * CARRY,
				0
			)
			low = (w5l + w14l)
				+ (
					bxor(
						bor(rshift(w6l, 1), lshift(w6h, 31)),
						bor(rshift(w6l, 8), lshift(w6h, 24)),
						bor(rshift(w6l, 7), lshift(w6h, 25))
					)
					+ bxor(
						bor(rshift(w3l, 19), lshift(w3h, 13)),
						bor(rshift(w3h, 29), lshift(w3l, 3)),
						bor(rshift(w3l, 6), lshift(w3h, 26))
					)
				)
			w5l = bor(low, 0)
			w5h = bor(
				(w5h + w14h)
					+ (bxor(bor(rshift(w6h, 1), lshift(w6l, 31)), bor(rshift(w6h, 8), lshift(w6l, 24)), rshift(w6h, 7)) + bxor(
						bor(rshift(w3h, 19), lshift(w3l, 13)),
						bor(rshift(w3l, 29), lshift(w3h, 3)),
						rshift(w3h, 6)
					))
					+ (low - w5l) * CARRY,
				0
			)
			tl = (cl + w5l + readf64(k, key + 88))
				+ (
					bxor(
						bor(rshift(hl, 14), lshift(hh, 18)),
						bor(rshift(hl, 18), lshift(hh, 14)),
						bor(rshift(hh, 9), lshift(hl, 23))
					) + bxor(bl, band(hl, bxor(al, bl)))
				)
			th = (ch + w5h + readf64(k, key + 80))
				+ (
					bxor(
						bor(rshift(hh, 14), lshift(hl, 18)),
						bor(rshift(hh, 18), lshift(hl, 14)),
						bor(rshift(hl, 9), lshift(hh, 23))
					) + bxor(bh, band(hh, bxor(ah, bh)))
				)
			low = gl + tl
			gl = bor(low, 0)
			gh = bor(gh + th + (low - gl) * CARRY, 0)
			yl = bxor(dl, el)
			yh = bxor(dh, eh)
			low = tl
				+ (
					bxor(
						bor(rshift(dl, 28), lshift(dh, 4)),
						bor(rshift(dh, 2), lshift(dl, 30)),
						bor(rshift(dh, 7), lshift(dl, 25))
					) + bxor(el, band(yl, xl))
				)
			cl = bor(low, 0)
			ch = bor(
				th
					+ (bxor(
						bor(rshift(dh, 28), lshift(dl, 4)),
						bor(rshift(dl, 2), lshift(dh, 30)),
						bor(rshift(dl, 7), lshift(dh, 25))
					) + bxor(eh, band(yh, xh)))
					+ (low - cl) * CARRY,
				0
			)
			low = (w6l + w15l)
				+ (
					bxor(
						bor(rshift(w7l, 1), lshift(w7h, 31)),
						bor(rshift(w7l, 8), lshift(w7h, 24)),
						bor(rshift(w7l, 7), lshift(w7h, 25))
					)
					+ bxor(
						bor(rshift(w4l, 19), lshift(w4h, 13)),
						bor(rshift(w4h, 29), lshift(w4l, 3)),
						bor(rshift(w4l, 6), lshift(w4h, 26))
					)
				)
			w6l = bor(low, 0)
			w6h = bor(
				(w6h + w15h)
					+ (bxor(bor(rshift(w7h, 1), lshift(w7l, 31)), bor(rshift(w7h, 8), lshift(w7l, 24)), rshift(w7h, 7)) + bxor(
						bor(rshift(w4h, 19), lshift(w4l, 13)),
						bor(rshift(w4l, 29), lshift(w4h, 3)),
						rshift(w4h, 6)
					))
					+ (low - w6l) * CARRY,
				0
			)
			tl = (bl + w6l + readf64(k, key + 104))
				+ (
					bxor(
						bor(rshift(gl, 14), lshift(gh, 18)),
						bor(rshift(gl, 18), lshift(gh, 14)),
						bor(rshift(gh, 9), lshift(gl, 23))
					) + bxor(al, band(gl, bxor(hl, al)))
				)
			th = (bh + w6h + readf64(k, key + 96))
				+ (
					bxor(
						bor(rshift(gh, 14), lshift(gl, 18)),
						bor(rshift(gh, 18), lshift(gl, 14)),
						bor(rshift(gl, 9), lshift(gh, 23))
					) + bxor(ah, band(gh, bxor(hh, ah)))
				)
			low = fl + tl
			fl = bor(low, 0)
			fh = bor(fh + th + (low - fl) * CARRY, 0)
			xl = bxor(cl, dl)
			xh = bxor(ch, dh)
			low = tl
				+ (
					bxor(
						bor(rshift(cl, 28), lshift(ch, 4)),
						bor(rshift(ch, 2), lshift(cl, 30)),
						bor(rshift(ch, 7), lshift(cl, 25))
					) + bxor(dl, band(xl, yl))
				)
			bl = bor(low, 0)
			bh = bor(
				th
					+ (bxor(
						bor(rshift(ch, 28), lshift(cl, 4)),
						bor(rshift(cl, 2), lshift(ch, 30)),
						bor(rshift(cl, 7), lshift(ch, 25))
					) + bxor(dh, band(xh, yh)))
					+ (low - bl) * CARRY,
				0
			)
			low = (w7l + w0l)
				+ (
					bxor(
						bor(rshift(w8l, 1), lshift(w8h, 31)),
						bor(rshift(w8l, 8), lshift(w8h, 24)),
						bor(rshift(w8l, 7), lshift(w8h, 25))
					)
					+ bxor(
						bor(rshift(w5l, 19), lshift(w5h, 13)),
						bor(rshift(w5h, 29), lshift(w5l, 3)),
						bor(rshift(w5l, 6), lshift(w5h, 26))
					)
				)
			w7l = bor(low, 0)
			w7h = bor(
				(w7h + w0h)
					+ (bxor(bor(rshift(w8h, 1), lshift(w8l, 31)), bor(rshift(w8h, 8), lshift(w8l, 24)), rshift(w8h, 7)) + bxor(
						bor(rshift(w5h, 19), lshift(w5l, 13)),
						bor(rshift(w5l, 29), lshift(w5h, 3)),
						rshift(w5h, 6)
					))
					+ (low - w7l) * CARRY,
				0
			)
			tl = (al + w7l + readf64(k, key + 120))
				+ (
					bxor(
						bor(rshift(fl, 14), lshift(fh, 18)),
						bor(rshift(fl, 18), lshift(fh, 14)),
						bor(rshift(fh, 9), lshift(fl, 23))
					) + bxor(hl, band(fl, bxor(gl, hl)))
				)
			th = (ah + w7h + readf64(k, key + 112))
				+ (
					bxor(
						bor(rshift(fh, 14), lshift(fl, 18)),
						bor(rshift(fh, 18), lshift(fl, 14)),
						bor(rshift(fl, 9), lshift(fh, 23))
					) + bxor(hh, band(fh, bxor(gh, hh)))
				)
			low = el + tl
			el = bor(low, 0)
			eh = bor(eh + th + (low - el) * CARRY, 0)
			yl = bxor(bl, cl)
			yh = bxor(bh, ch)
			low = tl
				+ (
					bxor(
						bor(rshift(bl, 28), lshift(bh, 4)),
						bor(rshift(bh, 2), lshift(bl, 30)),
						bor(rshift(bh, 7), lshift(bl, 25))
					) + bxor(cl, band(yl, xl))
				)
			al = bor(low, 0)
			ah = bor(
				th
					+ (bxor(
						bor(rshift(bh, 28), lshift(bl, 4)),
						bor(rshift(bl, 2), lshift(bh, 30)),
						bor(rshift(bl, 7), lshift(bh, 25))
					) + bxor(ch, band(yh, xh)))
					+ (low - al) * CARRY,
				0
			)
			low = (w8l + w1l)
				+ (
					bxor(
						bor(rshift(w9l, 1), lshift(w9h, 31)),
						bor(rshift(w9l, 8), lshift(w9h, 24)),
						bor(rshift(w9l, 7), lshift(w9h, 25))
					)
					+ bxor(
						bor(rshift(w6l, 19), lshift(w6h, 13)),
						bor(rshift(w6h, 29), lshift(w6l, 3)),
						bor(rshift(w6l, 6), lshift(w6h, 26))
					)
				)
			w8l = bor(low, 0)
			w8h = bor(
				(w8h + w1h)
					+ (bxor(bor(rshift(w9h, 1), lshift(w9l, 31)), bor(rshift(w9h, 8), lshift(w9l, 24)), rshift(w9h, 7)) + bxor(
						bor(rshift(w6h, 19), lshift(w6l, 13)),
						bor(rshift(w6l, 29), lshift(w6h, 3)),
						rshift(w6h, 6)
					))
					+ (low - w8l) * CARRY,
				0
			)
			tl = (hl + w8l + readf64(k, key + 136))
				+ (
					bxor(
						bor(rshift(el, 14), lshift(eh, 18)),
						bor(rshift(el, 18), lshift(eh, 14)),
						bor(rshift(eh, 9), lshift(el, 23))
					) + bxor(gl, band(el, bxor(fl, gl)))
				)
			th = (hh + w8h + readf64(k, key + 128))
				+ (
					bxor(
						bor(rshift(eh, 14), lshift(el, 18)),
						bor(rshift(eh, 18), lshift(el, 14)),
						bor(rshift(el, 9), lshift(eh, 23))
					) + bxor(gh, band(eh, bxor(fh, gh)))
				)
			low = dl + tl
			dl = bor(low, 0)
			dh = bor(dh + th + (low - dl) * CARRY, 0)
			xl = bxor(al, bl)
			xh = bxor(ah, bh)
			low = tl
				+ (
					bxor(
						bor(rshift(al, 28), lshift(ah, 4)),
						bor(rshift(ah, 2), lshift(al, 30)),
						bor(rshift(ah, 7), lshift(al, 25))
					) + bxor(bl, band(xl, yl))
				)
			hl = bor(low, 0)
			hh = bor(
				th
					+ (bxor(
						bor(rshift(ah, 28), lshift(al, 4)),
						bor(rshift(al, 2), lshift(ah, 30)),
						bor(rshift(al, 7), lshift(ah, 25))
					) + bxor(bh, band(xh, yh)))
					+ (low - hl) * CARRY,
				0
			)
			low = (w9l + w2l)
				+ (
					bxor(
						bor(rshift(w10l, 1), lshift(w10h, 31)),
						bor(rshift(w10l, 8), lshift(w10h, 24)),
						bor(rshift(w10l, 7), lshift(w10h, 25))
					)
					+ bxor(
						bor(rshift(w7l, 19), lshift(w7h, 13)),
						bor(rshift(w7h, 29), lshift(w7l, 3)),
						bor(rshift(w7l, 6), lshift(w7h, 26))
					)
				)
			w9l = bor(low, 0)
			w9h = bor(
				(w9h + w2h)
					+ (bxor(
						bor(rshift(w10h, 1), lshift(w10l, 31)),
						bor(rshift(w10h, 8), lshift(w10l, 24)),
						rshift(w10h, 7)
					) + bxor(
						bor(rshift(w7h, 19), lshift(w7l, 13)),
						bor(rshift(w7l, 29), lshift(w7h, 3)),
						rshift(w7h, 6)
					))
					+ (low - w9l) * CARRY,
				0
			)
			tl = (gl + w9l + readf64(k, key + 152))
				+ (
					bxor(
						bor(rshift(dl, 14), lshift(dh, 18)),
						bor(rshift(dl, 18), lshift(dh, 14)),
						bor(rshift(dh, 9), lshift(dl, 23))
					) + bxor(fl, band(dl, bxor(el, fl)))
				)
			th = (gh + w9h + readf64(k, key + 144))
				+ (
					bxor(
						bor(rshift(dh, 14), lshift(dl, 18)),
						bor(rshift(dh, 18), lshift(dl, 14)),
						bor(rshift(dl, 9), lshift(dh, 23))
					) + bxor(fh, band(dh, bxor(eh, fh)))
				)
			low = cl + tl
			cl = bor(low, 0)
			ch = bor(ch + th + (low - cl) * CARRY, 0)
			yl = bxor(hl, al)
			yh = bxor(hh, ah)
			low = tl
				+ (
					bxor(
						bor(rshift(hl, 28), lshift(hh, 4)),
						bor(rshift(hh, 2), lshift(hl, 30)),
						bor(rshift(hh, 7), lshift(hl, 25))
					) + bxor(al, band(yl, xl))
				)
			gl = bor(low, 0)
			gh = bor(
				th
					+ (bxor(
						bor(rshift(hh, 28), lshift(hl, 4)),
						bor(rshift(hl, 2), lshift(hh, 30)),
						bor(rshift(hl, 7), lshift(hh, 25))
					) + bxor(ah, band(yh, xh)))
					+ (low - gl) * CARRY,
				0
			)
			low = (w10l + w3l)
				+ (
					bxor(
						bor(rshift(w11l, 1), lshift(w11h, 31)),
						bor(rshift(w11l, 8), lshift(w11h, 24)),
						bor(rshift(w11l, 7), lshift(w11h, 25))
					)
					+ bxor(
						bor(rshift(w8l, 19), lshift(w8h, 13)),
						bor(rshift(w8h, 29), lshift(w8l, 3)),
						bor(rshift(w8l, 6), lshift(w8h, 26))
					)
				)
			w10l = bor(low, 0)
			w10h = bor(
				(w10h + w3h)
					+ (bxor(
						bor(rshift(w11h, 1), lshift(w11l, 31)),
						bor(rshift(w11h, 8), lshift(w11l, 24)),
						rshift(w11h, 7)
					) + bxor(
						bor(rshift(w8h, 19), lshift(w8l, 13)),
						bor(rshift(w8l, 29), lshift(w8h, 3)),
						rshift(w8h, 6)
					))
					+ (low - w10l) * CARRY,
				0
			)
			tl = (fl + w10l + readf64(k, key + 168))
				+ (
					bxor(
						bor(rshift(cl, 14), lshift(ch, 18)),
						bor(rshift(cl, 18), lshift(ch, 14)),
						bor(rshift(ch, 9), lshift(cl, 23))
					) + bxor(el, band(cl, bxor(dl, el)))
				)
			th = (fh + w10h + readf64(k, key + 160))
				+ (
					bxor(
						bor(rshift(ch, 14), lshift(cl, 18)),
						bor(rshift(ch, 18), lshift(cl, 14)),
						bor(rshift(cl, 9), lshift(ch, 23))
					) + bxor(eh, band(ch, bxor(dh, eh)))
				)
			low = bl + tl
			bl = bor(low, 0)
			bh = bor(bh + th + (low - bl) * CARRY, 0)
			xl = bxor(gl, hl)
			xh = bxor(gh, hh)
			low = tl
				+ (
					bxor(
						bor(rshift(gl, 28), lshift(gh, 4)),
						bor(rshift(gh, 2), lshift(gl, 30)),
						bor(rshift(gh, 7), lshift(gl, 25))
					) + bxor(hl, band(xl, yl))
				)
			fl = bor(low, 0)
			fh = bor(
				th
					+ (bxor(
						bor(rshift(gh, 28), lshift(gl, 4)),
						bor(rshift(gl, 2), lshift(gh, 30)),
						bor(rshift(gl, 7), lshift(gh, 25))
					) + bxor(hh, band(xh, yh)))
					+ (low - fl) * CARRY,
				0
			)
			low = (w11l + w4l)
				+ (
					bxor(
						bor(rshift(w12l, 1), lshift(w12h, 31)),
						bor(rshift(w12l, 8), lshift(w12h, 24)),
						bor(rshift(w12l, 7), lshift(w12h, 25))
					)
					+ bxor(
						bor(rshift(w9l, 19), lshift(w9h, 13)),
						bor(rshift(w9h, 29), lshift(w9l, 3)),
						bor(rshift(w9l, 6), lshift(w9h, 26))
					)
				)
			w11l = bor(low, 0)
			w11h = bor(
				(w11h + w4h)
					+ (bxor(
						bor(rshift(w12h, 1), lshift(w12l, 31)),
						bor(rshift(w12h, 8), lshift(w12l, 24)),
						rshift(w12h, 7)
					) + bxor(
						bor(rshift(w9h, 19), lshift(w9l, 13)),
						bor(rshift(w9l, 29), lshift(w9h, 3)),
						rshift(w9h, 6)
					))
					+ (low - w11l) * CARRY,
				0
			)
			tl = (el + w11l + readf64(k, key + 184))
				+ (
					bxor(
						bor(rshift(bl, 14), lshift(bh, 18)),
						bor(rshift(bl, 18), lshift(bh, 14)),
						bor(rshift(bh, 9), lshift(bl, 23))
					) + bxor(dl, band(bl, bxor(cl, dl)))
				)
			th = (eh + w11h + readf64(k, key + 176))
				+ (
					bxor(
						bor(rshift(bh, 14), lshift(bl, 18)),
						bor(rshift(bh, 18), lshift(bl, 14)),
						bor(rshift(bl, 9), lshift(bh, 23))
					) + bxor(dh, band(bh, bxor(ch, dh)))
				)
			low = al + tl
			al = bor(low, 0)
			ah = bor(ah + th + (low - al) * CARRY, 0)
			yl = bxor(fl, gl)
			yh = bxor(fh, gh)
			low = tl
				+ (
					bxor(
						bor(rshift(fl, 28), lshift(fh, 4)),
						bor(rshift(fh, 2), lshift(fl, 30)),
						bor(rshift(fh, 7), lshift(fl, 25))
					) + bxor(gl, band(yl, xl))
				)
			el = bor(low, 0)
			eh = bor(
				th
					+ (bxor(
						bor(rshift(fh, 28), lshift(fl, 4)),
						bor(rshift(fl, 2), lshift(fh, 30)),
						bor(rshift(fl, 7), lshift(fh, 25))
					) + bxor(gh, band(yh, xh)))
					+ (low - el) * CARRY,
				0
			)
			low = (w12l + w5l)
				+ (
					bxor(
						bor(rshift(w13l, 1), lshift(w13h, 31)),
						bor(rshift(w13l, 8), lshift(w13h, 24)),
						bor(rshift(w13l, 7), lshift(w13h, 25))
					)
					+ bxor(
						bor(rshift(w10l, 19), lshift(w10h, 13)),
						bor(rshift(w10h, 29), lshift(w10l, 3)),
						bor(rshift(w10l, 6), lshift(w10h, 26))
					)
				)
			w12l = bor(low, 0)
			w12h = bor(
				(w12h + w5h)
					+ (bxor(
						bor(rshift(w13h, 1), lshift(w13l, 31)),
						bor(rshift(w13h, 8), lshift(w13l, 24)),
						rshift(w13h, 7)
					) + bxor(
						bor(rshift(w10h, 19), lshift(w10l, 13)),
						bor(rshift(w10l, 29), lshift(w10h, 3)),
						rshift(w10h, 6)
					))
					+ (low - w12l) * CARRY,
				0
			)
			tl = (dl + w12l + readf64(k, key + 200))
				+ (
					bxor(
						bor(rshift(al, 14), lshift(ah, 18)),
						bor(rshift(al, 18), lshift(ah, 14)),
						bor(rshift(ah, 9), lshift(al, 23))
					) + bxor(cl, band(al, bxor(bl, cl)))
				)
			th = (dh + w12h + readf64(k, key + 192))
				+ (
					bxor(
						bor(rshift(ah, 14), lshift(al, 18)),
						bor(rshift(ah, 18), lshift(al, 14)),
						bor(rshift(al, 9), lshift(ah, 23))
					) + bxor(ch, band(ah, bxor(bh, ch)))
				)
			low = hl + tl
			hl = bor(low, 0)
			hh = bor(hh + th + (low - hl) * CARRY, 0)
			xl = bxor(el, fl)
			xh = bxor(eh, fh)
			low = tl
				+ (
					bxor(
						bor(rshift(el, 28), lshift(eh, 4)),
						bor(rshift(eh, 2), lshift(el, 30)),
						bor(rshift(eh, 7), lshift(el, 25))
					) + bxor(fl, band(xl, yl))
				)
			dl = bor(low, 0)
			dh = bor(
				th
					+ (bxor(
						bor(rshift(eh, 28), lshift(el, 4)),
						bor(rshift(el, 2), lshift(eh, 30)),
						bor(rshift(el, 7), lshift(eh, 25))
					) + bxor(fh, band(xh, yh)))
					+ (low - dl) * CARRY,
				0
			)
			low = (w13l + w6l)
				+ (
					bxor(
						bor(rshift(w14l, 1), lshift(w14h, 31)),
						bor(rshift(w14l, 8), lshift(w14h, 24)),
						bor(rshift(w14l, 7), lshift(w14h, 25))
					)
					+ bxor(
						bor(rshift(w11l, 19), lshift(w11h, 13)),
						bor(rshift(w11h, 29), lshift(w11l, 3)),
						bor(rshift(w11l, 6), lshift(w11h, 26))
					)
				)
			w13l = bor(low, 0)
			w13h = bor(
				(w13h + w6h)
					+ (bxor(
						bor(rshift(w14h, 1), lshift(w14l, 31)),
						bor(rshift(w14h, 8), lshift(w14l, 24)),
						rshift(w14h, 7)
					) + bxor(
						bor(rshift(w11h, 19), lshift(w11l, 13)),
						bor(rshift(w11l, 29), lshift(w11h, 3)),
						rshift(w11h, 6)
					))
					+ (low - w13l) * CARRY,
				0
			)
			tl = (cl + w13l + readf64(k, key + 216))
				+ (
					bxor(
						bor(rshift(hl, 14), lshift(hh, 18)),
						bor(rshift(hl, 18), lshift(hh, 14)),
						bor(rshift(hh, 9), lshift(hl, 23))
					) + bxor(bl, band(hl, bxor(al, bl)))
				)
			th = (ch + w13h + readf64(k, key + 208))
				+ (
					bxor(
						bor(rshift(hh, 14), lshift(hl, 18)),
						bor(rshift(hh, 18), lshift(hl, 14)),
						bor(rshift(hl, 9), lshift(hh, 23))
					) + bxor(bh, band(hh, bxor(ah, bh)))
				)
			low = gl + tl
			gl = bor(low, 0)
			gh = bor(gh + th + (low - gl) * CARRY, 0)
			yl = bxor(dl, el)
			yh = bxor(dh, eh)
			low = tl
				+ (
					bxor(
						bor(rshift(dl, 28), lshift(dh, 4)),
						bor(rshift(dh, 2), lshift(dl, 30)),
						bor(rshift(dh, 7), lshift(dl, 25))
					) + bxor(el, band(yl, xl))
				)
			cl = bor(low, 0)
			ch = bor(
				th
					+ (bxor(
						bor(rshift(dh, 28), lshift(dl, 4)),
						bor(rshift(dl, 2), lshift(dh, 30)),
						bor(rshift(dl, 7), lshift(dh, 25))
					) + bxor(eh, band(yh, xh)))
					+ (low - cl) * CARRY,
				0
			)
			low = (w14l + w7l)
				+ (
					bxor(
						bor(rshift(w15l, 1), lshift(w15h, 31)),
						bor(rshift(w15l, 8), lshift(w15h, 24)),
						bor(rshift(w15l, 7), lshift(w15h, 25))
					)
					+ bxor(
						bor(rshift(w12l, 19), lshift(w12h, 13)),
						bor(rshift(w12h, 29), lshift(w12l, 3)),
						bor(rshift(w12l, 6), lshift(w12h, 26))
					)
				)
			w14l = bor(low, 0)
			w14h = bor(
				(w14h + w7h)
					+ (bxor(
						bor(rshift(w15h, 1), lshift(w15l, 31)),
						bor(rshift(w15h, 8), lshift(w15l, 24)),
						rshift(w15h, 7)
					) + bxor(
						bor(rshift(w12h, 19), lshift(w12l, 13)),
						bor(rshift(w12l, 29), lshift(w12h, 3)),
						rshift(w12h, 6)
					))
					+ (low - w14l) * CARRY,
				0
			)
			tl = (bl + w14l + readf64(k, key + 232))
				+ (
					bxor(
						bor(rshift(gl, 14), lshift(gh, 18)),
						bor(rshift(gl, 18), lshift(gh, 14)),
						bor(rshift(gh, 9), lshift(gl, 23))
					) + bxor(al, band(gl, bxor(hl, al)))
				)
			th = (bh + w14h + readf64(k, key + 224))
				+ (
					bxor(
						bor(rshift(gh, 14), lshift(gl, 18)),
						bor(rshift(gh, 18), lshift(gl, 14)),
						bor(rshift(gl, 9), lshift(gh, 23))
					) + bxor(ah, band(gh, bxor(hh, ah)))
				)
			low = fl + tl
			fl = bor(low, 0)
			fh = bor(fh + th + (low - fl) * CARRY, 0)
			xl = bxor(cl, dl)
			xh = bxor(ch, dh)
			low = tl
				+ (
					bxor(
						bor(rshift(cl, 28), lshift(ch, 4)),
						bor(rshift(ch, 2), lshift(cl, 30)),
						bor(rshift(ch, 7), lshift(cl, 25))
					) + bxor(dl, band(xl, yl))
				)
			bl = bor(low, 0)
			bh = bor(
				th
					+ (bxor(
						bor(rshift(ch, 28), lshift(cl, 4)),
						bor(rshift(cl, 2), lshift(ch, 30)),
						bor(rshift(cl, 7), lshift(ch, 25))
					) + bxor(dh, band(xh, yh)))
					+ (low - bl) * CARRY,
				0
			)
			low = (w15l + w8l)
				+ (
					bxor(
						bor(rshift(w0l, 1), lshift(w0h, 31)),
						bor(rshift(w0l, 8), lshift(w0h, 24)),
						bor(rshift(w0l, 7), lshift(w0h, 25))
					)
					+ bxor(
						bor(rshift(w13l, 19), lshift(w13h, 13)),
						bor(rshift(w13h, 29), lshift(w13l, 3)),
						bor(rshift(w13l, 6), lshift(w13h, 26))
					)
				)
			w15l = bor(low, 0)
			w15h = bor(
				(w15h + w8h)
					+ (bxor(bor(rshift(w0h, 1), lshift(w0l, 31)), bor(rshift(w0h, 8), lshift(w0l, 24)), rshift(w0h, 7)) + bxor(
						bor(rshift(w13h, 19), lshift(w13l, 13)),
						bor(rshift(w13l, 29), lshift(w13h, 3)),
						rshift(w13h, 6)
					))
					+ (low - w15l) * CARRY,
				0
			)
			tl = (al + w15l + readf64(k, key + 248))
				+ (
					bxor(
						bor(rshift(fl, 14), lshift(fh, 18)),
						bor(rshift(fl, 18), lshift(fh, 14)),
						bor(rshift(fh, 9), lshift(fl, 23))
					) + bxor(hl, band(fl, bxor(gl, hl)))
				)
			th = (ah + w15h + readf64(k, key + 240))
				+ (
					bxor(
						bor(rshift(fh, 14), lshift(fl, 18)),
						bor(rshift(fh, 18), lshift(fl, 14)),
						bor(rshift(fl, 9), lshift(fh, 23))
					) + bxor(hh, band(fh, bxor(gh, hh)))
				)
			low = el + tl
			el = bor(low, 0)
			eh = bor(eh + th + (low - el) * CARRY, 0)
			yl = bxor(bl, cl)
			yh = bxor(bh, ch)
			low = tl
				+ (
					bxor(
						bor(rshift(bl, 28), lshift(bh, 4)),
						bor(rshift(bh, 2), lshift(bl, 30)),
						bor(rshift(bh, 7), lshift(bl, 25))
					) + bxor(cl, band(yl, xl))
				)
			al = bor(low, 0)
			ah = bor(
				th
					+ (bxor(
						bor(rshift(bh, 28), lshift(bl, 4)),
						bor(rshift(bl, 2), lshift(bh, 30)),
						bor(rshift(bl, 7), lshift(bh, 25))
					) + bxor(ch, band(yh, xh)))
					+ (low - al) * CARRY,
				0
			)
		end

		low = readu32(state, 4) + al
		al = bor(low, 0)
		ah = bor(readu32(state, 0) + ah + (low - al) * CARRY, 0)
		writeu32(state, 0, ah)
		writeu32(state, 4, al)
		low = readu32(state, 12) + bl
		bl = bor(low, 0)
		bh = bor(readu32(state, 8) + bh + (low - bl) * CARRY, 0)
		writeu32(state, 8, bh)
		writeu32(state, 12, bl)
		low = readu32(state, 20) + cl
		cl = bor(low, 0)
		ch = bor(readu32(state, 16) + ch + (low - cl) * CARRY, 0)
		writeu32(state, 16, ch)
		writeu32(state, 20, cl)
		low = readu32(state, 28) + dl
		dl = bor(low, 0)
		dh = bor(readu32(state, 24) + dh + (low - dl) * CARRY, 0)
		writeu32(state, 24, dh)
		writeu32(state, 28, dl)
		low = readu32(state, 36) + el
		el = bor(low, 0)
		eh = bor(readu32(state, 32) + eh + (low - el) * CARRY, 0)
		writeu32(state, 32, eh)
		writeu32(state, 36, el)
		low = readu32(state, 44) + fl
		fl = bor(low, 0)
		fh = bor(readu32(state, 40) + fh + (low - fl) * CARRY, 0)
		writeu32(state, 40, fh)
		writeu32(state, 44, fl)
		low = readu32(state, 52) + gl
		gl = bor(low, 0)
		gh = bor(readu32(state, 48) + gh + (low - gl) * CARRY, 0)
		writeu32(state, 48, gh)
		writeu32(state, 52, gl)
		low = readu32(state, 60) + hl
		hl = bor(low, 0)
		hh = bor(readu32(state, 56) + hh + (low - hl) * CARRY, 0)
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

-- Absorbs `data`. The buffer is not retained or modified.
function Hasher.update(self: Hasher, data: buffer)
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

-- Hashes `data` in one call, returning the 64-byte digest.
function Sha512.hash(data: buffer): buffer
	local hasher = Sha512.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Sha512)

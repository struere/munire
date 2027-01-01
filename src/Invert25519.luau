--!strict
--!native
--!optimize 2

-- Constant-time modular inversion modulo p = 2^255 - 19 using Bernstein-Yang safegcd
-- (the delta = 1/2 variant with 590+ divsteps, following libsecp256k1's
-- doc/safegcd_implementation.md).
--
-- Input:  12 signed f64 limbs carrying their own weight 2^WEIGHT[i], with
--         |limb i| <= 2^(WEIGHT[i+1] + 1).
-- Output: a^-1 (0 when a = 0 mod p) in the same representation, balanced around zero.
--         out may alias a.
--
-- No branches or memory indices depend on the input value. Per-call scratch is wiped
-- before returning.

local Interpreted = require("./Curve25519Interpreted")
local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, arshift = bit32.lshift, bit32.rshift, bit32.arshift
local readf64, writef64 = buffer.readf64, buffer.writef64
local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- Public read-only zero byte used for the dynamic barrier offset.
local BAR_ZERO = buffer.create(4)

-- BEGIN GENERATED: tools/gen_invert25519.py
local P_INV_K = 7064091
local INV_RADIX = 1.4901161193847656e-08
local P_TOP_W = 8.627182933488205e+68
local TO_INT_BIAS = 6755399441055744.0

local R1 = 1.5 * 2 ^ 78
local R2 = 1.5 * 2 ^ 104
local R3 = 1.5 * 2 ^ 130
local R4 = 1.5 * 2 ^ 156
local R5 = 1.5 * 2 ^ 182
local R6 = 1.5 * 2 ^ 208
local R7 = 1.5 * 2 ^ 234
local R8 = 1.5 * 2 ^ 260
local R9 = 1.5 * 2 ^ 286

local PW0 = 67108845.0
local PW1 = 4503599560261632.0
local PW2 = 3.0223145040005767e+23
local PW3 = 2.0282409301420216e+31
local PW4 = 1.3611294474013443e+39
local PW5 = 9.134385097205196e+46
local PW6 = 6.129982072119703e+54
local PW7 = 4.1137613320031935e+62
local PW8 = 2.7606984975786116e+70
local PW9 = 5.789601701167271e+76

local function loadCanonicalG(buf: buffer, a: buffer, aAt: number)
	local l0 = readf64(a, aAt + 0)
	local l1 = readf64(a, aAt + 8)
	local l2 = readf64(a, aAt + 16)
	local l3 = readf64(a, aAt + 24)
	local l4 = readf64(a, aAt + 32)
	local l5 = readf64(a, aAt + 40)
	local l6 = readf64(a, aAt + 48)
	local l7 = readf64(a, aAt + 56)
	local l8 = readf64(a, aAt + 64)
	local l9 = readf64(a, aAt + 72)
	local l10 = readf64(a, aAt + 80)
	local l11 = readf64(a, aAt + 88)
	local carry
	carry = (l5 + 1.5 * 2 ^ 180) - 1.5 * 2 ^ 180
	l5 -= carry
	l6 += carry
	carry = (l11 + 1.5 * 2 ^ 307) - 1.5 * 2 ^ 307
	l11 -= carry
	l0 += carry * (19 * 2 ^ -255)
	carry = (l0 + 1.5 * 2 ^ 74) - 1.5 * 2 ^ 74
	l0 -= carry
	l1 += carry
	carry = (l6 + 1.5 * 2 ^ 201) - 1.5 * 2 ^ 201
	l6 -= carry
	l7 += carry
	carry = (l1 + 1.5 * 2 ^ 95) - 1.5 * 2 ^ 95
	l1 -= carry
	l2 += carry
	carry = (l7 + 1.5 * 2 ^ 222) - 1.5 * 2 ^ 222
	l7 -= carry
	l8 += carry
	carry = (l2 + 1.5 * 2 ^ 116) - 1.5 * 2 ^ 116
	l2 -= carry
	l3 += carry
	carry = (l8 + 1.5 * 2 ^ 244) - 1.5 * 2 ^ 244
	l8 -= carry
	l9 += carry
	carry = (l3 + 1.5 * 2 ^ 137) - 1.5 * 2 ^ 137
	l3 -= carry
	l4 += carry
	carry = (l9 + 1.5 * 2 ^ 265) - 1.5 * 2 ^ 265
	l9 -= carry
	l10 += carry
	carry = (l4 + 1.5 * 2 ^ 159) - 1.5 * 2 ^ 159
	l4 -= carry
	l5 += carry
	carry = (l10 + 1.5 * 2 ^ 286) - 1.5 * 2 ^ 286
	l10 -= carry
	l11 += carry
	carry = (l5 + 1.5 * 2 ^ 180) - 1.5 * 2 ^ 180
	l5 -= carry
	l6 += carry
	carry = (l11 + 1.5 * 2 ^ 307) - 1.5 * 2 ^ 307
	l11 -= carry
	l0 += carry * (19 * 2 ^ -255)
	local g0 = l0 + l1
	local g1 = l2
	local g2 = l3
	local g3 = l4
	local g4 = l5 + l6
	local g5 = l7
	local g6 = l8
	local g7 = l9
	local g8 = l10
	local g9 = l11
	carry = (g0 + R1) - R1
	writef64(buf, 80, g0 - carry)
	g1 += carry
	carry = (g1 + R2) - R2
	writef64(buf, 88, g1 - carry)
	g2 += carry
	carry = (g2 + R3) - R3
	writef64(buf, 96, g2 - carry)
	g3 += carry
	carry = (g3 + R4) - R4
	writef64(buf, 104, g3 - carry)
	g4 += carry
	carry = (g4 + R5) - R5
	writef64(buf, 112, g4 - carry)
	g5 += carry
	carry = (g5 + R6) - R6
	writef64(buf, 120, g5 - carry)
	g6 += carry
	carry = (g6 + R7) - R7
	writef64(buf, 128, g6 - carry)
	g7 += carry
	carry = (g7 + R8) - R8
	writef64(buf, 136, g7 - carry)
	g8 += carry
	carry = (g8 + R9) - R9
	writef64(buf, 144, g8 - carry)
	g9 += carry
	writef64(buf, 152, g9)
end

local function storeField(out: buffer, outAt: number, buf: buffer, fSign: number)
	local d0 = readf64(buf, 160) * fSign
	local d1 = readf64(buf, 168) * fSign
	local d2 = readf64(buf, 176) * fSign
	local d3 = readf64(buf, 184) * fSign
	local d4 = readf64(buf, 192) * fSign
	local d5 = readf64(buf, 200) * fSign
	local d6 = readf64(buf, 208) * fSign
	local d7 = readf64(buf, 216) * fSign
	local d8 = readf64(buf, 224) * fSign
	local d9 = readf64(buf, 232) * fSign
	local foldTop = (d9 + 1.5 * 2 ^ 307) - 1.5 * 2 ^ 307
	d9 -= foldTop
	d0 += foldTop * (19 * 2 ^ -255)
	local l0 = d0
	local l1 = d1
	local l2 = d2
	local l3 = d3
	local l4 = d4
	local l5 = 0
	local l6 = d5
	local l7 = d6
	local l8 = d7
	local l9 = d8
	local l10 = 0
	local l11 = d9
	local carry
	carry = (l0 + 1.5 * 2 ^ 74) - 1.5 * 2 ^ 74
	l0 -= carry
	l1 += carry
	carry = (l1 + 1.5 * 2 ^ 95) - 1.5 * 2 ^ 95
	l1 -= carry
	l2 += carry
	carry = (l2 + 1.5 * 2 ^ 116) - 1.5 * 2 ^ 116
	l2 -= carry
	l3 += carry
	carry = (l3 + 1.5 * 2 ^ 137) - 1.5 * 2 ^ 137
	l3 -= carry
	l4 += carry
	carry = (l4 + 1.5 * 2 ^ 159) - 1.5 * 2 ^ 159
	l4 -= carry
	l5 += carry
	carry = (l5 + 1.5 * 2 ^ 180) - 1.5 * 2 ^ 180
	l5 -= carry
	l6 += carry
	carry = (l6 + 1.5 * 2 ^ 201) - 1.5 * 2 ^ 201
	l6 -= carry
	l7 += carry
	carry = (l7 + 1.5 * 2 ^ 222) - 1.5 * 2 ^ 222
	l7 -= carry
	l8 += carry
	carry = (l8 + 1.5 * 2 ^ 244) - 1.5 * 2 ^ 244
	l8 -= carry
	l9 += carry
	carry = (l9 + 1.5 * 2 ^ 265) - 1.5 * 2 ^ 265
	l9 -= carry
	l10 += carry
	carry = (l10 + 1.5 * 2 ^ 286) - 1.5 * 2 ^ 286
	l10 -= carry
	l11 += carry
	carry = (l11 + 1.5 * 2 ^ 307) - 1.5 * 2 ^ 307
	l11 -= carry
	l0 += carry * (19 * 2 ^ -255)
	writef64(out, outAt + 0, l0)
	writef64(out, outAt + 8, l1)
	writef64(out, outAt + 16, l2)
	writef64(out, outAt + 24, l3)
	writef64(out, outAt + 32, l4)
	writef64(out, outAt + 40, l5)
	writef64(out, outAt + 48, l6)
	writef64(out, outAt + 56, l7)
	writef64(out, outAt + 64, l8)
	writef64(out, outAt + 72, l9)
	writef64(out, outAt + 80, l10)
	writef64(out, outAt + 88, l11)
end

local P_INV_LAST = 248347
local INV_LAST = 3.814697265625e-06
local R_LAST = 1.5 * 2 ^ 70
local P_TOP_LAST = 2.2085588309729804e+71

local function invert(out: buffer, outAt: number, a: buffer, aAt: number)
	local buf = buffer.create(344)
	local bar = 336 + readu8(BAR_ZERO, 0)
	loadCanonicalG(buf, a, aAt)
	writef64(buf, 0, PW0)
	writef64(buf, 8, PW1)
	writef64(buf, 16, PW2)
	writef64(buf, 24, PW3)
	writef64(buf, 32, PW4)
	writef64(buf, 40, PW5)
	writef64(buf, 48, PW6)
	writef64(buf, 56, PW7)
	writef64(buf, 64, PW8)
	writef64(buf, 72, PW9)

	do
		writeu8(buf, bar, 0)
		local zeta = 0xffffffff
		writef64(buf, 328, readf64(buf, 0) + TO_INT_BIAS)
		local f0 = readu32(buf, 328)
		writef64(buf, 328, readf64(buf, 80) + TO_INT_BIAS)
		local g0 = readu32(buf, 328)
		local u, v, q, r = 1, 0, 0, 1
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		writeu32(buf, 320, zeta)
		u -= rshift(u, 31) * 4294967296
		v -= rshift(v, 31) * 4294967296
		q -= rshift(q, 31) * 4294967296
		r -= rshift(r, 31) * 4294967296
		writeu8(buf, bar, 0)
		local fv0 = readf64(buf, 0)
		local gv0 = readf64(buf, 80)
		local fv1 = readf64(buf, 8)
		local gv1 = readf64(buf, 88)
		local fv2 = readf64(buf, 16)
		local gv2 = readf64(buf, 96)
		local fv3 = readf64(buf, 24)
		local gv3 = readf64(buf, 104)
		local fv4 = readf64(buf, 32)
		local gv4 = readf64(buf, 112)
		local fv5 = readf64(buf, 40)
		local gv5 = readf64(buf, 120)
		local fv6 = readf64(buf, 48)
		local gv6 = readf64(buf, 128)
		local fv7 = readf64(buf, 56)
		local gv7 = readf64(buf, 136)
		local fv8 = readf64(buf, 64)
		local gv8 = readf64(buf, 144)
		local fv9 = readf64(buf, 72)
		local gv9 = readf64(buf, 152)
		local u26, v26 = u * INV_RADIX, v * INV_RADIX
		local q26, r26 = q * INV_RADIX, r * INV_RADIX
		do
			local c = (u * fv0 + v * gv0) * INV_RADIX
			local x = u26 * fv1 + v26 * gv1 + c
			local carry = (x + R1) - R1
			writef64(buf, 0, x - carry)
			c = carry
			local x = u26 * fv2 + v26 * gv2 + c
			local carry = (x + R2) - R2
			writef64(buf, 8, x - carry)
			c = carry
			local x = u26 * fv3 + v26 * gv3 + c
			local carry = (x + R3) - R3
			writef64(buf, 16, x - carry)
			c = carry
			local x = u26 * fv4 + v26 * gv4 + c
			local carry = (x + R4) - R4
			writef64(buf, 24, x - carry)
			c = carry
			local x = u26 * fv5 + v26 * gv5 + c
			local carry = (x + R5) - R5
			writef64(buf, 32, x - carry)
			c = carry
			local x = u26 * fv6 + v26 * gv6 + c
			local carry = (x + R6) - R6
			writef64(buf, 40, x - carry)
			c = carry
			local x = u26 * fv7 + v26 * gv7 + c
			local carry = (x + R7) - R7
			writef64(buf, 48, x - carry)
			c = carry
			local x = u26 * fv8 + v26 * gv8 + c
			local carry = (x + R8) - R8
			writef64(buf, 56, x - carry)
			c = carry
			local x = u26 * fv9 + v26 * gv9 + c
			local carry = (x + R9) - R9
			writef64(buf, 64, x - carry)
			c = carry
			writef64(buf, 72, c)
		end
		do
			local c = (q * fv0 + r * gv0) * INV_RADIX
			local x = q26 * fv1 + r26 * gv1 + c
			local carry = (x + R1) - R1
			writef64(buf, 80, x - carry)
			c = carry
			local x = q26 * fv2 + r26 * gv2 + c
			local carry = (x + R2) - R2
			writef64(buf, 88, x - carry)
			c = carry
			local x = q26 * fv3 + r26 * gv3 + c
			local carry = (x + R3) - R3
			writef64(buf, 96, x - carry)
			c = carry
			local x = q26 * fv4 + r26 * gv4 + c
			local carry = (x + R4) - R4
			writef64(buf, 104, x - carry)
			c = carry
			local x = q26 * fv5 + r26 * gv5 + c
			local carry = (x + R5) - R5
			writef64(buf, 112, x - carry)
			c = carry
			local x = q26 * fv6 + r26 * gv6 + c
			local carry = (x + R6) - R6
			writef64(buf, 120, x - carry)
			c = carry
			local x = q26 * fv7 + r26 * gv7 + c
			local carry = (x + R7) - R7
			writef64(buf, 128, x - carry)
			c = carry
			local x = q26 * fv8 + r26 * gv8 + c
			local carry = (x + R8) - R8
			writef64(buf, 136, x - carry)
			c = carry
			local x = q26 * fv9 + r26 * gv9 + c
			local carry = (x + R9) - R9
			writef64(buf, 144, x - carry)
			c = carry
			writef64(buf, 152, c)
		end
		writeu8(buf, bar, 0)
		do
			local prod = v * P_INV_K
			local m = prod - ((prod + R1) - R1)
			writef64(buf, 160, (v - 19 * m) * INV_RADIX)
			writef64(buf, 168, 0)
			writef64(buf, 176, 0)
			writef64(buf, 184, 0)
			writef64(buf, 192, 0)
			writef64(buf, 200, 0)
			writef64(buf, 208, 0)
			writef64(buf, 216, 0)
			local x9 = P_TOP_W * m
			local c9 = (x9 + R9) - R9
			writef64(buf, 224, x9 - c9)
			writef64(buf, 232, c9)
		end
		do
			local prod = r * P_INV_K
			local m = prod - ((prod + R1) - R1)
			writef64(buf, 240, (r - 19 * m) * INV_RADIX)
			writef64(buf, 248, 0)
			writef64(buf, 256, 0)
			writef64(buf, 264, 0)
			writef64(buf, 272, 0)
			writef64(buf, 280, 0)
			writef64(buf, 288, 0)
			writef64(buf, 296, 0)
			local x9 = P_TOP_W * m
			local c9 = (x9 + R9) - R9
			writef64(buf, 304, x9 - c9)
			writef64(buf, 312, c9)
		end
	end

	for _ = 2, 22 do
		writeu8(buf, bar, 0)
		local zeta = readu32(buf, 320)
		writef64(buf, 328, readf64(buf, 0) + TO_INT_BIAS)
		local f0 = readu32(buf, 328)
		writef64(buf, 328, readf64(buf, 80) + TO_INT_BIAS)
		local g0 = readu32(buf, 328)
		local u, v, q, r = 1, 0, 0, 1
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		writeu32(buf, 320, zeta)
		u -= rshift(u, 31) * 4294967296
		v -= rshift(v, 31) * 4294967296
		q -= rshift(q, 31) * 4294967296
		r -= rshift(r, 31) * 4294967296

		writeu8(buf, bar, 0)
		local fv0 = readf64(buf, 0)
		local gv0 = readf64(buf, 80)
		local fv1 = readf64(buf, 8)
		local gv1 = readf64(buf, 88)
		local fv2 = readf64(buf, 16)
		local gv2 = readf64(buf, 96)
		local fv3 = readf64(buf, 24)
		local gv3 = readf64(buf, 104)
		local fv4 = readf64(buf, 32)
		local gv4 = readf64(buf, 112)
		local fv5 = readf64(buf, 40)
		local gv5 = readf64(buf, 120)
		local fv6 = readf64(buf, 48)
		local gv6 = readf64(buf, 128)
		local fv7 = readf64(buf, 56)
		local gv7 = readf64(buf, 136)
		local fv8 = readf64(buf, 64)
		local gv8 = readf64(buf, 144)
		local fv9 = readf64(buf, 72)
		local gv9 = readf64(buf, 152)
		local u26, v26 = u * INV_RADIX, v * INV_RADIX
		local q26, r26 = q * INV_RADIX, r * INV_RADIX
		do
			local c = (u * fv0 + v * gv0) * INV_RADIX
			local x = u26 * fv1 + v26 * gv1 + c
			local carry = (x + R1) - R1
			writef64(buf, 0, x - carry)
			c = carry
			local x = u26 * fv2 + v26 * gv2 + c
			local carry = (x + R2) - R2
			writef64(buf, 8, x - carry)
			c = carry
			local x = u26 * fv3 + v26 * gv3 + c
			local carry = (x + R3) - R3
			writef64(buf, 16, x - carry)
			c = carry
			local x = u26 * fv4 + v26 * gv4 + c
			local carry = (x + R4) - R4
			writef64(buf, 24, x - carry)
			c = carry
			local x = u26 * fv5 + v26 * gv5 + c
			local carry = (x + R5) - R5
			writef64(buf, 32, x - carry)
			c = carry
			local x = u26 * fv6 + v26 * gv6 + c
			local carry = (x + R6) - R6
			writef64(buf, 40, x - carry)
			c = carry
			local x = u26 * fv7 + v26 * gv7 + c
			local carry = (x + R7) - R7
			writef64(buf, 48, x - carry)
			c = carry
			local x = u26 * fv8 + v26 * gv8 + c
			local carry = (x + R8) - R8
			writef64(buf, 56, x - carry)
			c = carry
			local x = u26 * fv9 + v26 * gv9 + c
			local carry = (x + R9) - R9
			writef64(buf, 64, x - carry)
			c = carry
			writef64(buf, 72, c)
		end
		do
			local c = (q * fv0 + r * gv0) * INV_RADIX
			local x = q26 * fv1 + r26 * gv1 + c
			local carry = (x + R1) - R1
			writef64(buf, 80, x - carry)
			c = carry
			local x = q26 * fv2 + r26 * gv2 + c
			local carry = (x + R2) - R2
			writef64(buf, 88, x - carry)
			c = carry
			local x = q26 * fv3 + r26 * gv3 + c
			local carry = (x + R3) - R3
			writef64(buf, 96, x - carry)
			c = carry
			local x = q26 * fv4 + r26 * gv4 + c
			local carry = (x + R4) - R4
			writef64(buf, 104, x - carry)
			c = carry
			local x = q26 * fv5 + r26 * gv5 + c
			local carry = (x + R5) - R5
			writef64(buf, 112, x - carry)
			c = carry
			local x = q26 * fv6 + r26 * gv6 + c
			local carry = (x + R6) - R6
			writef64(buf, 120, x - carry)
			c = carry
			local x = q26 * fv7 + r26 * gv7 + c
			local carry = (x + R7) - R7
			writef64(buf, 128, x - carry)
			c = carry
			local x = q26 * fv8 + r26 * gv8 + c
			local carry = (x + R8) - R8
			writef64(buf, 136, x - carry)
			c = carry
			local x = q26 * fv9 + r26 * gv9 + c
			local carry = (x + R9) - R9
			writef64(buf, 144, x - carry)
			c = carry
			writef64(buf, 152, c)
		end
		writeu8(buf, bar, 0)
		local dv0 = readf64(buf, 160)
		local ev0 = readf64(buf, 240)
		local dv1 = readf64(buf, 168)
		local ev1 = readf64(buf, 248)
		local dv2 = readf64(buf, 176)
		local ev2 = readf64(buf, 256)
		local dv3 = readf64(buf, 184)
		local ev3 = readf64(buf, 264)
		local dv4 = readf64(buf, 192)
		local ev4 = readf64(buf, 272)
		local dv5 = readf64(buf, 200)
		local ev5 = readf64(buf, 280)
		local dv6 = readf64(buf, 208)
		local ev6 = readf64(buf, 288)
		local dv7 = readf64(buf, 216)
		local ev7 = readf64(buf, 296)
		local dv8 = readf64(buf, 224)
		local ev8 = readf64(buf, 304)
		local dv9 = readf64(buf, 232)
		local ev9 = readf64(buf, 312)
		do
			local nd0 = u * dv0 + v * ev0
			local nd0lo = nd0 - ((nd0 + R1) - R1)
			local prod = nd0lo * P_INV_K
			local m = prod - ((prod + R1) - R1)
			local c = (nd0 - 19 * m) * INV_RADIX
			local x = u26 * dv1 + v26 * ev1 + c
			local carry = (x + R1) - R1
			writef64(buf, 160, x - carry)
			c = carry
			local x = u26 * dv2 + v26 * ev2 + c
			local carry = (x + R2) - R2
			writef64(buf, 168, x - carry)
			c = carry
			local x = u26 * dv3 + v26 * ev3 + c
			local carry = (x + R3) - R3
			writef64(buf, 176, x - carry)
			c = carry
			local x = u26 * dv4 + v26 * ev4 + c
			local carry = (x + R4) - R4
			writef64(buf, 184, x - carry)
			c = carry
			local x = u26 * dv5 + v26 * ev5 + c
			local carry = (x + R5) - R5
			writef64(buf, 192, x - carry)
			c = carry
			local x = u26 * dv6 + v26 * ev6 + c
			local carry = (x + R6) - R6
			writef64(buf, 200, x - carry)
			c = carry
			local x = u26 * dv7 + v26 * ev7 + c
			local carry = (x + R7) - R7
			writef64(buf, 208, x - carry)
			c = carry
			local x = u26 * dv8 + v26 * ev8 + c
			local carry = (x + R8) - R8
			writef64(buf, 216, x - carry)
			c = carry
			local x9 = u26 * dv9 + v26 * ev9 + P_TOP_W * m + c
			local carry9 = (x9 + R9) - R9
			writef64(buf, 224, x9 - carry9)
			writef64(buf, 232, carry9)
		end
		do
			local nd0 = q * dv0 + r * ev0
			local nd0lo = nd0 - ((nd0 + R1) - R1)
			local prod = nd0lo * P_INV_K
			local m = prod - ((prod + R1) - R1)
			local c = (nd0 - 19 * m) * INV_RADIX
			local x = q26 * dv1 + r26 * ev1 + c
			local carry = (x + R1) - R1
			writef64(buf, 240, x - carry)
			c = carry
			local x = q26 * dv2 + r26 * ev2 + c
			local carry = (x + R2) - R2
			writef64(buf, 248, x - carry)
			c = carry
			local x = q26 * dv3 + r26 * ev3 + c
			local carry = (x + R3) - R3
			writef64(buf, 256, x - carry)
			c = carry
			local x = q26 * dv4 + r26 * ev4 + c
			local carry = (x + R4) - R4
			writef64(buf, 264, x - carry)
			c = carry
			local x = q26 * dv5 + r26 * ev5 + c
			local carry = (x + R5) - R5
			writef64(buf, 272, x - carry)
			c = carry
			local x = q26 * dv6 + r26 * ev6 + c
			local carry = (x + R6) - R6
			writef64(buf, 280, x - carry)
			c = carry
			local x = q26 * dv7 + r26 * ev7 + c
			local carry = (x + R7) - R7
			writef64(buf, 288, x - carry)
			c = carry
			local x = q26 * dv8 + r26 * ev8 + c
			local carry = (x + R8) - R8
			writef64(buf, 296, x - carry)
			c = carry
			local x9 = q26 * dv9 + r26 * ev9 + P_TOP_W * m + c
			local carry9 = (x9 + R9) - R9
			writef64(buf, 304, x9 - carry9)
			writef64(buf, 312, carry9)
		end
	end

	do
		writeu8(buf, bar, 0)
		local zeta = readu32(buf, 320)
		writef64(buf, 328, readf64(buf, 0) + TO_INT_BIAS)
		local f0 = readu32(buf, 328)
		writef64(buf, 328, readf64(buf, 80) + TO_INT_BIAS)
		local g0 = readu32(buf, 328)
		local u, v, q, r = 1, 0, 0, 1
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		do
			local c1 = arshift(zeta, 31)
			local c2 = arshift(lshift(g0, 31), 31)
			local m = band(c1, c2)
			zeta = bor(bxor(zeta, m) - 1, 0)
			local ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)
			f0 = bxor(f0, band(bxor(f0, g0), m))
			g0 = ng
			local nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)
			u = lshift(bxor(u, band(bxor(u, q), m)), 1)
			q = nq
			local nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)
			v = lshift(bxor(v, band(bxor(v, r), m)), 1)
			r = nr
		end
		u -= rshift(u, 31) * 4294967296
		v -= rshift(v, 31) * 4294967296
		writeu8(buf, bar, 0)
		local fEnd0 = (u * readf64(buf, 0) + v * readf64(buf, 80)) * INV_LAST
		local fEnd1 = (u * readf64(buf, 8) + v * readf64(buf, 88)) * INV_LAST + fEnd0
		local fCarry = (fEnd1 + R1) - R1
		local fLow = fEnd1 - fCarry
		local dv0 = readf64(buf, 160)
		local ev0 = readf64(buf, 240)
		local dv1 = readf64(buf, 168)
		local ev1 = readf64(buf, 248)
		local dv2 = readf64(buf, 176)
		local ev2 = readf64(buf, 256)
		local dv3 = readf64(buf, 184)
		local ev3 = readf64(buf, 264)
		local dv4 = readf64(buf, 192)
		local ev4 = readf64(buf, 272)
		local dv5 = readf64(buf, 200)
		local ev5 = readf64(buf, 280)
		local dv6 = readf64(buf, 208)
		local ev6 = readf64(buf, 288)
		local dv7 = readf64(buf, 216)
		local ev7 = readf64(buf, 296)
		local dv8 = readf64(buf, 224)
		local ev8 = readf64(buf, 304)
		local dv9 = readf64(buf, 232)
		local ev9 = readf64(buf, 312)
		local uL, vL = u * INV_LAST, v * INV_LAST
		local nd0 = u * dv0 + v * ev0
		local nd0lo = nd0 - ((nd0 + R_LAST) - R_LAST)
		local prod = nd0lo * P_INV_LAST
		local m = prod - ((prod + R_LAST) - R_LAST)
		local c = (nd0 - 19 * m) * INV_LAST
		local x = uL * dv1 + vL * ev1 + c
		local carry = (x + R1) - R1
		writef64(buf, 160, x - carry)
		c = carry
		local x = uL * dv2 + vL * ev2 + c
		local carry = (x + R2) - R2
		writef64(buf, 168, x - carry)
		c = carry
		local x = uL * dv3 + vL * ev3 + c
		local carry = (x + R3) - R3
		writef64(buf, 176, x - carry)
		c = carry
		local x = uL * dv4 + vL * ev4 + c
		local carry = (x + R4) - R4
		writef64(buf, 184, x - carry)
		c = carry
		local x = uL * dv5 + vL * ev5 + c
		local carry = (x + R5) - R5
		writef64(buf, 192, x - carry)
		c = carry
		local x = uL * dv6 + vL * ev6 + c
		local carry = (x + R6) - R6
		writef64(buf, 200, x - carry)
		c = carry
		local x = uL * dv7 + vL * ev7 + c
		local carry = (x + R7) - R7
		writef64(buf, 208, x - carry)
		c = carry
		local x = uL * dv8 + vL * ev8 + c
		local carry = (x + R8) - R8
		writef64(buf, 216, x - carry)
		c = carry
		local x9 = uL * dv9 + vL * ev9 + P_TOP_LAST * m + c
		local carry9 = (x9 + R9) - R9
		writef64(buf, 224, x9 - carry9)
		writef64(buf, 232, carry9)
		writef64(buf, 328, fLow + TO_INT_BIAS)
		local fEnd = readu32(buf, 328)
		local fSign = 1 - 2 * rshift(fEnd, 31)
		storeField(out, outAt, buf, fSign)
	end
	buffer.fill(buf, 0, 0, 344)
end
-- END GENERATED

local function invertInterpreted(out: buffer, outAt: number, a: buffer, aAt: number)
	local buf = buffer.create(240)
	loadCanonicalG(buf, a, aAt)
	local sign = Interpreted.invert(buf)
	storeField(out, outAt, buf, sign)
	buffer.fill(buf, 0, 0)
end

-- Only time a public input. The same choice determines the fixed-base table
-- layout before construction. Never time a caller's key or a point from it.
local picked: boolean? = nil
local function elapsed(run: typeof(invert), probe: buffer, result: buffer): number
	local start = os.clock()
	run(result, 0, probe, 0)
	return os.clock() - start
end

local function useInterpreted(): boolean
	if picked == nil then
		local probe, result = buffer.create(96), buffer.create(96)
		writef64(probe, 0, 9)
		local native, interpreted = math.huge, math.huge
		for _ = 1, 3 do
			native = math.min(native, elapsed(invert, probe, result))
			interpreted = math.min(interpreted, elapsed(invertInterpreted, probe, result))
		end
		buffer.fill(probe, 0, 0)
		buffer.fill(result, 0, 0)
		picked = interpreted < native
	end
	return picked :: boolean
end

-- Internal test hook. A changed choice invalidates the public comb on next use.
local function forceKernel(name: string?)
	assert(name == nil or name == "native" or name == "interpreted", "unknown curve kernel")
	picked = if name == nil then nil else name == "interpreted"
end

local function dispatch(out: buffer, outAt: number, a: buffer, aAt: number)
	if useInterpreted() then
		invertInterpreted(out, outAt, a, aAt)
	else
		invert(out, outAt, a, aAt)
	end
end

return table.freeze({ invert = dispatch, useInterpreted = useInterpreted, forceKernel = forceKernel })

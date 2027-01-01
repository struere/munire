--!strict
--!native
--!optimize 2

-- Pure Ed25519 signatures (RFC 8032, section 5.1).

local Edwards = require("./Edwards25519")
local Sha512 = require("./Sha512")
local Split = require("./Split25519")

local KEY_SIZE = 32
local SIGNATURE_SIZE = 64

local readu32, writeu32 = buffer.readu32, buffer.writeu32
local band, bor, lshift, rshift = bit32.band, bit32.bor, bit32.lshift, bit32.rshift

-- The group order L as base-256 digits, least significant first.
local ORDER: { number } = table.create(KEY_SIZE)
for i = 1, KEY_SIZE do
	ORDER[i] = buffer.readu8(Edwards.ORDER, i - 1)
end

-- BEGIN GENERATED: tools/gen_scalar.py
local SROUND_1 = 1.5 * 2 ^ 73
local SROUND_2 = 1.5 * 2 ^ 94
local SROUND_3 = 1.5 * 2 ^ 115
local SROUND_4 = 1.5 * 2 ^ 136
local SROUND_5 = 1.5 * 2 ^ 157
local SROUND_6 = 1.5 * 2 ^ 178
local SROUND_7 = 1.5 * 2 ^ 199
local SROUND_8 = 1.5 * 2 ^ 220
local SROUND_9 = 1.5 * 2 ^ 241
local SROUND_10 = 1.5 * 2 ^ 262
local SROUND_11 = 1.5 * 2 ^ 283
local SROUND_12 = 1.5 * 2 ^ 304
local SROUND_13 = 1.5 * 2 ^ 325
local SROUND_14 = 1.5 * 2 ^ 346
local SROUND_15 = 1.5 * 2 ^ 367
local SROUND_16 = 1.5 * 2 ^ 388
local SROUND_17 = 1.5 * 2 ^ 409
local SROUND_18 = 1.5 * 2 ^ 430
local SROUND_19 = 1.5 * 2 ^ 451
local SROUND_20 = 1.5 * 2 ^ 472
local SROUND_21 = 1.5 * 2 ^ 493
local SROUND_22 = 1.5 * 2 ^ 514
local SROUND_23 = 1.5 * 2 ^ 535
local SROUND_24 = 1.5 * 2 ^ 556
local SROUND_SIGN = 1.5 * 2 ^ 305
local SHALF_0 = 1048575.5 * 2 ^ 0
local SHALF_1 = 1048575.5 * 2 ^ 21
local SHALF_2 = 1048575.5 * 2 ^ 42
local SHALF_3 = 1048575.5 * 2 ^ 63
local SHALF_4 = 1048575.5 * 2 ^ 84
local SHALF_5 = 1048575.5 * 2 ^ 105
local SHALF_6 = 1048575.5 * 2 ^ 126
local SHALF_7 = 1048575.5 * 2 ^ 147
local SHALF_8 = 1048575.5 * 2 ^ 168
local SHALF_9 = 1048575.5 * 2 ^ 189
local SHALF_10 = 1048575.5 * 2 ^ 210
local SHALF_11 = 1048575.5 * 2 ^ 231
local SHALF_SIGN = 2097151.5 * 2 ^ 231
local LFOLD_0 = 1430509 * 2 ^ -252
local LFOLD_1 = 1626855 * 2 ^ -231
local LFOLD_2 = 1442968 * 2 ^ -210
local LFOLD_3 = 997804 * 2 ^ -189
local LFOLD_4 = 1960495 * 2 ^ -168
local LFOLD_5 = 683900 * 2 ^ -147
local LLIMB_0 = 1430509 * 2 ^ 0
local LLIMB_1 = 1626855 * 2 ^ 21
local LLIMB_2 = 1442968 * 2 ^ 42
local LLIMB_3 = 997804 * 2 ^ 63
local LLIMB_4 = 1960495 * 2 ^ 84
local LLIMB_5 = 683900 * 2 ^ 105
local INV_1 = 2 ^ -21
local INV_2 = 2 ^ -42
local INV_3 = 2 ^ -63
local INV_4 = 2 ^ -84
local INV_5 = 2 ^ -105
local INV_6 = 2 ^ -126
local INV_7 = 2 ^ -147
local INV_8 = 2 ^ -168
local INV_9 = 2 ^ -189
local INV_10 = 2 ^ -210
local INV_11 = 2 ^ -231

-- Reduces 64 little-endian bytes modulo L into 32 canonical bytes.
local function reduce(bytes: buffer): buffer
	local w0 = readu32(bytes, 0)
	local w1 = readu32(bytes, 4)
	local w2 = readu32(bytes, 8)
	local w3 = readu32(bytes, 12)
	local w4 = readu32(bytes, 16)
	local w5 = readu32(bytes, 20)
	local w6 = readu32(bytes, 24)
	local w7 = readu32(bytes, 28)
	local w8 = readu32(bytes, 32)
	local w9 = readu32(bytes, 36)
	local w10 = readu32(bytes, 40)
	local w11 = readu32(bytes, 44)
	local w12 = readu32(bytes, 48)
	local w13 = readu32(bytes, 52)
	local w14 = readu32(bytes, 56)
	local w15 = readu32(bytes, 60)
	local d0 = band(w0, 0x1fffff)
	local d1 = bor(rshift(w0, 21), lshift(band(w1, 0x3ff), 11)) * 2 ^ 21
	local d2 = band(rshift(w1, 10), 0x1fffff) * 2 ^ 42
	local d3 = bor(rshift(w1, 31), lshift(band(w2, 0xfffff), 1)) * 2 ^ 63
	local d4 = bor(rshift(w2, 20), lshift(band(w3, 0x1ff), 12)) * 2 ^ 84
	local d5 = band(rshift(w3, 9), 0x1fffff) * 2 ^ 105
	local d6 = bor(rshift(w3, 30), lshift(band(w4, 0x7ffff), 2)) * 2 ^ 126
	local d7 = bor(rshift(w4, 19), lshift(band(w5, 0xff), 13)) * 2 ^ 147
	local d8 = band(rshift(w5, 8), 0x1fffff) * 2 ^ 168
	local d9 = bor(rshift(w5, 29), lshift(band(w6, 0x3ffff), 3)) * 2 ^ 189
	local d10 = bor(rshift(w6, 18), lshift(band(w7, 0x7f), 14)) * 2 ^ 210
	local d11 = band(rshift(w7, 7), 0x1fffff) * 2 ^ 231
	local d12 = bor(rshift(w7, 28), lshift(band(w8, 0x1ffff), 4)) * 2 ^ 252
	local d13 = bor(rshift(w8, 17), lshift(band(w9, 0x3f), 15)) * 2 ^ 273
	local d14 = band(rshift(w9, 6), 0x1fffff) * 2 ^ 294
	local d15 = bor(rshift(w9, 27), lshift(band(w10, 0xffff), 5)) * 2 ^ 315
	local d16 = bor(rshift(w10, 16), lshift(band(w11, 0x1f), 16)) * 2 ^ 336
	local d17 = band(rshift(w11, 5), 0x1fffff) * 2 ^ 357
	local d18 = bor(rshift(w11, 26), lshift(band(w12, 0x7fff), 6)) * 2 ^ 378
	local d19 = bor(rshift(w12, 15), lshift(band(w13, 0xf), 17)) * 2 ^ 399
	local d20 = band(rshift(w13, 4), 0x1fffff) * 2 ^ 420
	local d21 = bor(rshift(w13, 25), lshift(band(w14, 0x3fff), 7)) * 2 ^ 441
	local d22 = bor(rshift(w14, 14), lshift(band(w15, 0x7), 18)) * 2 ^ 462
	local d23 = band(rshift(w15, 3), 0x1fffff) * 2 ^ 483
	local d24 = rshift(w15, 24) * 2 ^ 504
	local carry
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	carry = (d12 + SROUND_13) - SROUND_13
	d12 -= carry
	d13 += carry
	carry = (d13 + SROUND_14) - SROUND_14
	d13 -= carry
	d14 += carry
	carry = (d14 + SROUND_15) - SROUND_15
	d14 -= carry
	d15 += carry
	carry = (d15 + SROUND_16) - SROUND_16
	d15 -= carry
	d16 += carry
	carry = (d16 + SROUND_17) - SROUND_17
	d16 -= carry
	d17 += carry
	carry = (d17 + SROUND_18) - SROUND_18
	d17 -= carry
	d18 += carry
	carry = (d18 + SROUND_19) - SROUND_19
	d18 -= carry
	d19 += carry
	carry = (d19 + SROUND_20) - SROUND_20
	d19 -= carry
	d20 += carry
	carry = (d20 + SROUND_21) - SROUND_21
	d20 -= carry
	d21 += carry
	carry = (d21 + SROUND_22) - SROUND_22
	d21 -= carry
	d22 += carry
	carry = (d22 + SROUND_23) - SROUND_23
	d22 -= carry
	d23 += carry
	carry = (d23 + SROUND_24) - SROUND_24
	d23 -= carry
	d24 += carry
	d12 -= d24 * LFOLD_0
	d13 -= d24 * LFOLD_1
	d14 -= d24 * LFOLD_2
	d15 -= d24 * LFOLD_3
	d16 -= d24 * LFOLD_4
	d17 -= d24 * LFOLD_5
	d11 -= d23 * LFOLD_0
	d12 -= d23 * LFOLD_1
	d13 -= d23 * LFOLD_2
	d14 -= d23 * LFOLD_3
	d15 -= d23 * LFOLD_4
	d16 -= d23 * LFOLD_5
	d10 -= d22 * LFOLD_0
	d11 -= d22 * LFOLD_1
	d12 -= d22 * LFOLD_2
	d13 -= d22 * LFOLD_3
	d14 -= d22 * LFOLD_4
	d15 -= d22 * LFOLD_5
	d9 -= d21 * LFOLD_0
	d10 -= d21 * LFOLD_1
	d11 -= d21 * LFOLD_2
	d12 -= d21 * LFOLD_3
	d13 -= d21 * LFOLD_4
	d14 -= d21 * LFOLD_5
	d8 -= d20 * LFOLD_0
	d9 -= d20 * LFOLD_1
	d10 -= d20 * LFOLD_2
	d11 -= d20 * LFOLD_3
	d12 -= d20 * LFOLD_4
	d13 -= d20 * LFOLD_5
	d7 -= d19 * LFOLD_0
	d8 -= d19 * LFOLD_1
	d9 -= d19 * LFOLD_2
	d10 -= d19 * LFOLD_3
	d11 -= d19 * LFOLD_4
	d12 -= d19 * LFOLD_5
	d6 -= d18 * LFOLD_0
	d7 -= d18 * LFOLD_1
	d8 -= d18 * LFOLD_2
	d9 -= d18 * LFOLD_3
	d10 -= d18 * LFOLD_4
	d11 -= d18 * LFOLD_5
	d18 = 0
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	carry = (d12 + SROUND_13) - SROUND_13
	d12 -= carry
	d13 += carry
	carry = (d13 + SROUND_14) - SROUND_14
	d13 -= carry
	d14 += carry
	carry = (d14 + SROUND_15) - SROUND_15
	d14 -= carry
	d15 += carry
	carry = (d15 + SROUND_16) - SROUND_16
	d15 -= carry
	d16 += carry
	carry = (d16 + SROUND_17) - SROUND_17
	d16 -= carry
	d17 += carry
	carry = (d17 + SROUND_18) - SROUND_18
	d17 -= carry
	d18 += carry
	d6 -= d18 * LFOLD_0
	d7 -= d18 * LFOLD_1
	d8 -= d18 * LFOLD_2
	d9 -= d18 * LFOLD_3
	d10 -= d18 * LFOLD_4
	d11 -= d18 * LFOLD_5
	d5 -= d17 * LFOLD_0
	d6 -= d17 * LFOLD_1
	d7 -= d17 * LFOLD_2
	d8 -= d17 * LFOLD_3
	d9 -= d17 * LFOLD_4
	d10 -= d17 * LFOLD_5
	d4 -= d16 * LFOLD_0
	d5 -= d16 * LFOLD_1
	d6 -= d16 * LFOLD_2
	d7 -= d16 * LFOLD_3
	d8 -= d16 * LFOLD_4
	d9 -= d16 * LFOLD_5
	d3 -= d15 * LFOLD_0
	d4 -= d15 * LFOLD_1
	d5 -= d15 * LFOLD_2
	d6 -= d15 * LFOLD_3
	d7 -= d15 * LFOLD_4
	d8 -= d15 * LFOLD_5
	d2 -= d14 * LFOLD_0
	d3 -= d14 * LFOLD_1
	d4 -= d14 * LFOLD_2
	d5 -= d14 * LFOLD_3
	d6 -= d14 * LFOLD_4
	d7 -= d14 * LFOLD_5
	d1 -= d13 * LFOLD_0
	d2 -= d13 * LFOLD_1
	d3 -= d13 * LFOLD_2
	d4 -= d13 * LFOLD_3
	d5 -= d13 * LFOLD_4
	d6 -= d13 * LFOLD_5
	d0 -= d12 * LFOLD_0
	d1 -= d12 * LFOLD_1
	d2 -= d12 * LFOLD_2
	d3 -= d12 * LFOLD_3
	d4 -= d12 * LFOLD_4
	d5 -= d12 * LFOLD_5
	d12 = 0
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	d0 -= d12 * LFOLD_0
	d1 -= d12 * LFOLD_1
	d2 -= d12 * LFOLD_2
	d3 -= d12 * LFOLD_3
	d4 -= d12 * LFOLD_4
	d5 -= d12 * LFOLD_5
	d12 = 0
	local q
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = ((d11 - SHALF_11) + SROUND_12) - SROUND_12
	d11 -= carry
	q = carry * 2 ^ -252
	d0 -= q * LLIMB_0
	d1 -= q * LLIMB_1
	d2 -= q * LLIMB_2
	d3 -= q * LLIMB_3
	d4 -= q * LLIMB_4
	d5 -= q * LLIMB_5
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	local borrow = (((d11 - SHALF_SIGN) + SROUND_SIGN) - SROUND_SIGN) * 2 ^ -253
	d0 -= borrow * LLIMB_0
	d1 -= borrow * LLIMB_1
	d2 -= borrow * LLIMB_2
	d3 -= borrow * LLIMB_3
	d4 -= borrow * LLIMB_4
	d5 -= borrow * LLIMB_5
	d11 -= borrow * 2 ^ 252
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	local u0 = d0
	local u1 = d1 * INV_1
	local u2 = d2 * INV_2
	local u3 = d3 * INV_3
	local u4 = d4 * INV_4
	local u5 = d5 * INV_5
	local u6 = d6 * INV_6
	local u7 = d7 * INV_7
	local u8 = d8 * INV_8
	local u9 = d9 * INV_9
	local u10 = d10 * INV_10
	local u11 = d11 * INV_11
	local out = buffer.create(KEY_SIZE)
	writeu32(out, 0, bor(u0, lshift(u1, 21)))
	writeu32(out, 4, bor(rshift(u1, 11), lshift(u2, 10), lshift(u3, 31)))
	writeu32(out, 8, bor(rshift(u3, 1), lshift(u4, 20)))
	writeu32(out, 12, bor(rshift(u4, 12), lshift(u5, 9), lshift(u6, 30)))
	writeu32(out, 16, bor(rshift(u6, 2), lshift(u7, 19)))
	writeu32(out, 20, bor(rshift(u7, 13), lshift(u8, 8), lshift(u9, 29)))
	writeu32(out, 24, bor(rshift(u9, 3), lshift(u10, 18)))
	writeu32(out, 28, bor(rshift(u10, 14), lshift(u11, 7)))
	return out
end

-- Computes (a * b + c) modulo L for 32-byte little-endian scalars.
local function multiplyAdd(a: buffer, b: buffer, c: buffer): buffer
	local w0, w1, w2, w3, w4, w5, w6, w7
	w0 = readu32(c, 0)
	w1 = readu32(c, 4)
	w2 = readu32(c, 8)
	w3 = readu32(c, 12)
	w4 = readu32(c, 16)
	w5 = readu32(c, 20)
	w6 = readu32(c, 24)
	w7 = readu32(c, 28)
	local d0 = band(w0, 0x1fffff)
	local d1 = bor(rshift(w0, 21), lshift(band(w1, 0x3ff), 11)) * 2 ^ 21
	local d2 = band(rshift(w1, 10), 0x1fffff) * 2 ^ 42
	local d3 = bor(rshift(w1, 31), lshift(band(w2, 0xfffff), 1)) * 2 ^ 63
	local d4 = bor(rshift(w2, 20), lshift(band(w3, 0x1ff), 12)) * 2 ^ 84
	local d5 = band(rshift(w3, 9), 0x1fffff) * 2 ^ 105
	local d6 = bor(rshift(w3, 30), lshift(band(w4, 0x7ffff), 2)) * 2 ^ 126
	local d7 = bor(rshift(w4, 19), lshift(band(w5, 0xff), 13)) * 2 ^ 147
	local d8 = band(rshift(w5, 8), 0x1fffff) * 2 ^ 168
	local d9 = bor(rshift(w5, 29), lshift(band(w6, 0x3ffff), 3)) * 2 ^ 189
	local d10 = bor(rshift(w6, 18), lshift(band(w7, 0x7f), 14)) * 2 ^ 210
	local d11 = band(rshift(w7, 7), 0x1fffff) * 2 ^ 231
	local d12 = rshift(w7, 28) * 2 ^ 252
	local d13 = 0
	local d14 = 0
	local d15 = 0
	local d16 = 0
	local d17 = 0
	local d18 = 0
	local d19 = 0
	local d20 = 0
	local d21 = 0
	local d22 = 0
	local d23 = 0
	local d24 = 0
	do
		w0 = readu32(a, 0)
		w1 = readu32(a, 4)
		w2 = readu32(a, 8)
		w3 = readu32(a, 12)
		w4 = readu32(a, 16)
		w5 = readu32(a, 20)
		w6 = readu32(a, 24)
		w7 = readu32(a, 28)
		local a0 = band(w0, 0x1fffff)
		local a1 = bor(rshift(w0, 21), lshift(band(w1, 0x3ff), 11)) * 2 ^ 21
		local a2 = band(rshift(w1, 10), 0x1fffff) * 2 ^ 42
		local a3 = bor(rshift(w1, 31), lshift(band(w2, 0xfffff), 1)) * 2 ^ 63
		local a4 = bor(rshift(w2, 20), lshift(band(w3, 0x1ff), 12)) * 2 ^ 84
		local a5 = band(rshift(w3, 9), 0x1fffff) * 2 ^ 105
		local a6 = bor(rshift(w3, 30), lshift(band(w4, 0x7ffff), 2)) * 2 ^ 126
		local a7 = bor(rshift(w4, 19), lshift(band(w5, 0xff), 13)) * 2 ^ 147
		local a8 = band(rshift(w5, 8), 0x1fffff) * 2 ^ 168
		local a9 = bor(rshift(w5, 29), lshift(band(w6, 0x3ffff), 3)) * 2 ^ 189
		local a10 = bor(rshift(w6, 18), lshift(band(w7, 0x7f), 14)) * 2 ^ 210
		local a11 = band(rshift(w7, 7), 0x1fffff) * 2 ^ 231
		local a12 = rshift(w7, 28) * 2 ^ 252
		w0 = readu32(b, 0)
		w1 = readu32(b, 4)
		w2 = readu32(b, 8)
		w3 = readu32(b, 12)
		w4 = readu32(b, 16)
		w5 = readu32(b, 20)
		w6 = readu32(b, 24)
		w7 = readu32(b, 28)
		local b0 = band(w0, 0x1fffff)
		local b1 = bor(rshift(w0, 21), lshift(band(w1, 0x3ff), 11)) * 2 ^ 21
		local b2 = band(rshift(w1, 10), 0x1fffff) * 2 ^ 42
		local b3 = bor(rshift(w1, 31), lshift(band(w2, 0xfffff), 1)) * 2 ^ 63
		local b4 = bor(rshift(w2, 20), lshift(band(w3, 0x1ff), 12)) * 2 ^ 84
		local b5 = band(rshift(w3, 9), 0x1fffff) * 2 ^ 105
		local b6 = bor(rshift(w3, 30), lshift(band(w4, 0x7ffff), 2)) * 2 ^ 126
		local b7 = bor(rshift(w4, 19), lshift(band(w5, 0xff), 13)) * 2 ^ 147
		local b8 = band(rshift(w5, 8), 0x1fffff) * 2 ^ 168
		local b9 = bor(rshift(w5, 29), lshift(band(w6, 0x3ffff), 3)) * 2 ^ 189
		local b10 = bor(rshift(w6, 18), lshift(band(w7, 0x7f), 14)) * 2 ^ 210
		local b11 = band(rshift(w7, 7), 0x1fffff) * 2 ^ 231
		local b12 = rshift(w7, 28) * 2 ^ 252
		d0 += a0 * b0
		d1 += a0 * b1
		d2 += a0 * b2
		d3 += a0 * b3
		d4 += a0 * b4
		d5 += a0 * b5
		d6 += a0 * b6
		d7 += a0 * b7
		d8 += a0 * b8
		d9 += a0 * b9
		d10 += a0 * b10
		d11 += a0 * b11
		d12 += a0 * b12
		d1 += a1 * b0
		d2 += a1 * b1
		d3 += a1 * b2
		d4 += a1 * b3
		d5 += a1 * b4
		d6 += a1 * b5
		d7 += a1 * b6
		d8 += a1 * b7
		d9 += a1 * b8
		d10 += a1 * b9
		d11 += a1 * b10
		d12 += a1 * b11
		d13 += a1 * b12
		d2 += a2 * b0
		d3 += a2 * b1
		d4 += a2 * b2
		d5 += a2 * b3
		d6 += a2 * b4
		d7 += a2 * b5
		d8 += a2 * b6
		d9 += a2 * b7
		d10 += a2 * b8
		d11 += a2 * b9
		d12 += a2 * b10
		d13 += a2 * b11
		d14 += a2 * b12
		d3 += a3 * b0
		d4 += a3 * b1
		d5 += a3 * b2
		d6 += a3 * b3
		d7 += a3 * b4
		d8 += a3 * b5
		d9 += a3 * b6
		d10 += a3 * b7
		d11 += a3 * b8
		d12 += a3 * b9
		d13 += a3 * b10
		d14 += a3 * b11
		d15 += a3 * b12
		d4 += a4 * b0
		d5 += a4 * b1
		d6 += a4 * b2
		d7 += a4 * b3
		d8 += a4 * b4
		d9 += a4 * b5
		d10 += a4 * b6
		d11 += a4 * b7
		d12 += a4 * b8
		d13 += a4 * b9
		d14 += a4 * b10
		d15 += a4 * b11
		d16 += a4 * b12
		d5 += a5 * b0
		d6 += a5 * b1
		d7 += a5 * b2
		d8 += a5 * b3
		d9 += a5 * b4
		d10 += a5 * b5
		d11 += a5 * b6
		d12 += a5 * b7
		d13 += a5 * b8
		d14 += a5 * b9
		d15 += a5 * b10
		d16 += a5 * b11
		d17 += a5 * b12
		d6 += a6 * b0
		d7 += a6 * b1
		d8 += a6 * b2
		d9 += a6 * b3
		d10 += a6 * b4
		d11 += a6 * b5
		d12 += a6 * b6
		d13 += a6 * b7
		d14 += a6 * b8
		d15 += a6 * b9
		d16 += a6 * b10
		d17 += a6 * b11
		d18 += a6 * b12
		d7 += a7 * b0
		d8 += a7 * b1
		d9 += a7 * b2
		d10 += a7 * b3
		d11 += a7 * b4
		d12 += a7 * b5
		d13 += a7 * b6
		d14 += a7 * b7
		d15 += a7 * b8
		d16 += a7 * b9
		d17 += a7 * b10
		d18 += a7 * b11
		d19 += a7 * b12
		d8 += a8 * b0
		d9 += a8 * b1
		d10 += a8 * b2
		d11 += a8 * b3
		d12 += a8 * b4
		d13 += a8 * b5
		d14 += a8 * b6
		d15 += a8 * b7
		d16 += a8 * b8
		d17 += a8 * b9
		d18 += a8 * b10
		d19 += a8 * b11
		d20 += a8 * b12
		d9 += a9 * b0
		d10 += a9 * b1
		d11 += a9 * b2
		d12 += a9 * b3
		d13 += a9 * b4
		d14 += a9 * b5
		d15 += a9 * b6
		d16 += a9 * b7
		d17 += a9 * b8
		d18 += a9 * b9
		d19 += a9 * b10
		d20 += a9 * b11
		d21 += a9 * b12
		d10 += a10 * b0
		d11 += a10 * b1
		d12 += a10 * b2
		d13 += a10 * b3
		d14 += a10 * b4
		d15 += a10 * b5
		d16 += a10 * b6
		d17 += a10 * b7
		d18 += a10 * b8
		d19 += a10 * b9
		d20 += a10 * b10
		d21 += a10 * b11
		d22 += a10 * b12
		d11 += a11 * b0
		d12 += a11 * b1
		d13 += a11 * b2
		d14 += a11 * b3
		d15 += a11 * b4
		d16 += a11 * b5
		d17 += a11 * b6
		d18 += a11 * b7
		d19 += a11 * b8
		d20 += a11 * b9
		d21 += a11 * b10
		d22 += a11 * b11
		d23 += a11 * b12
		d12 += a12 * b0
		d13 += a12 * b1
		d14 += a12 * b2
		d15 += a12 * b3
		d16 += a12 * b4
		d17 += a12 * b5
		d18 += a12 * b6
		d19 += a12 * b7
		d20 += a12 * b8
		d21 += a12 * b9
		d22 += a12 * b10
		d23 += a12 * b11
		d24 += a12 * b12
	end
	local carry
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	carry = (d12 + SROUND_13) - SROUND_13
	d12 -= carry
	d13 += carry
	carry = (d13 + SROUND_14) - SROUND_14
	d13 -= carry
	d14 += carry
	carry = (d14 + SROUND_15) - SROUND_15
	d14 -= carry
	d15 += carry
	carry = (d15 + SROUND_16) - SROUND_16
	d15 -= carry
	d16 += carry
	carry = (d16 + SROUND_17) - SROUND_17
	d16 -= carry
	d17 += carry
	carry = (d17 + SROUND_18) - SROUND_18
	d17 -= carry
	d18 += carry
	carry = (d18 + SROUND_19) - SROUND_19
	d18 -= carry
	d19 += carry
	carry = (d19 + SROUND_20) - SROUND_20
	d19 -= carry
	d20 += carry
	carry = (d20 + SROUND_21) - SROUND_21
	d20 -= carry
	d21 += carry
	carry = (d21 + SROUND_22) - SROUND_22
	d21 -= carry
	d22 += carry
	carry = (d22 + SROUND_23) - SROUND_23
	d22 -= carry
	d23 += carry
	carry = (d23 + SROUND_24) - SROUND_24
	d23 -= carry
	d24 += carry
	d12 -= d24 * LFOLD_0
	d13 -= d24 * LFOLD_1
	d14 -= d24 * LFOLD_2
	d15 -= d24 * LFOLD_3
	d16 -= d24 * LFOLD_4
	d17 -= d24 * LFOLD_5
	d11 -= d23 * LFOLD_0
	d12 -= d23 * LFOLD_1
	d13 -= d23 * LFOLD_2
	d14 -= d23 * LFOLD_3
	d15 -= d23 * LFOLD_4
	d16 -= d23 * LFOLD_5
	d10 -= d22 * LFOLD_0
	d11 -= d22 * LFOLD_1
	d12 -= d22 * LFOLD_2
	d13 -= d22 * LFOLD_3
	d14 -= d22 * LFOLD_4
	d15 -= d22 * LFOLD_5
	d9 -= d21 * LFOLD_0
	d10 -= d21 * LFOLD_1
	d11 -= d21 * LFOLD_2
	d12 -= d21 * LFOLD_3
	d13 -= d21 * LFOLD_4
	d14 -= d21 * LFOLD_5
	d8 -= d20 * LFOLD_0
	d9 -= d20 * LFOLD_1
	d10 -= d20 * LFOLD_2
	d11 -= d20 * LFOLD_3
	d12 -= d20 * LFOLD_4
	d13 -= d20 * LFOLD_5
	d7 -= d19 * LFOLD_0
	d8 -= d19 * LFOLD_1
	d9 -= d19 * LFOLD_2
	d10 -= d19 * LFOLD_3
	d11 -= d19 * LFOLD_4
	d12 -= d19 * LFOLD_5
	d6 -= d18 * LFOLD_0
	d7 -= d18 * LFOLD_1
	d8 -= d18 * LFOLD_2
	d9 -= d18 * LFOLD_3
	d10 -= d18 * LFOLD_4
	d11 -= d18 * LFOLD_5
	d18 = 0
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	carry = (d12 + SROUND_13) - SROUND_13
	d12 -= carry
	d13 += carry
	carry = (d13 + SROUND_14) - SROUND_14
	d13 -= carry
	d14 += carry
	carry = (d14 + SROUND_15) - SROUND_15
	d14 -= carry
	d15 += carry
	carry = (d15 + SROUND_16) - SROUND_16
	d15 -= carry
	d16 += carry
	carry = (d16 + SROUND_17) - SROUND_17
	d16 -= carry
	d17 += carry
	carry = (d17 + SROUND_18) - SROUND_18
	d17 -= carry
	d18 += carry
	d6 -= d18 * LFOLD_0
	d7 -= d18 * LFOLD_1
	d8 -= d18 * LFOLD_2
	d9 -= d18 * LFOLD_3
	d10 -= d18 * LFOLD_4
	d11 -= d18 * LFOLD_5
	d5 -= d17 * LFOLD_0
	d6 -= d17 * LFOLD_1
	d7 -= d17 * LFOLD_2
	d8 -= d17 * LFOLD_3
	d9 -= d17 * LFOLD_4
	d10 -= d17 * LFOLD_5
	d4 -= d16 * LFOLD_0
	d5 -= d16 * LFOLD_1
	d6 -= d16 * LFOLD_2
	d7 -= d16 * LFOLD_3
	d8 -= d16 * LFOLD_4
	d9 -= d16 * LFOLD_5
	d3 -= d15 * LFOLD_0
	d4 -= d15 * LFOLD_1
	d5 -= d15 * LFOLD_2
	d6 -= d15 * LFOLD_3
	d7 -= d15 * LFOLD_4
	d8 -= d15 * LFOLD_5
	d2 -= d14 * LFOLD_0
	d3 -= d14 * LFOLD_1
	d4 -= d14 * LFOLD_2
	d5 -= d14 * LFOLD_3
	d6 -= d14 * LFOLD_4
	d7 -= d14 * LFOLD_5
	d1 -= d13 * LFOLD_0
	d2 -= d13 * LFOLD_1
	d3 -= d13 * LFOLD_2
	d4 -= d13 * LFOLD_3
	d5 -= d13 * LFOLD_4
	d6 -= d13 * LFOLD_5
	d0 -= d12 * LFOLD_0
	d1 -= d12 * LFOLD_1
	d2 -= d12 * LFOLD_2
	d3 -= d12 * LFOLD_3
	d4 -= d12 * LFOLD_4
	d5 -= d12 * LFOLD_5
	d12 = 0
	carry = (d0 + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = (d1 + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = (d2 + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = (d3 + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = (d4 + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = (d5 + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = (d6 + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = (d7 + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = (d8 + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = (d9 + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = (d10 + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = (d11 + SROUND_12) - SROUND_12
	d11 -= carry
	d12 += carry
	d0 -= d12 * LFOLD_0
	d1 -= d12 * LFOLD_1
	d2 -= d12 * LFOLD_2
	d3 -= d12 * LFOLD_3
	d4 -= d12 * LFOLD_4
	d5 -= d12 * LFOLD_5
	d12 = 0
	local q
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	carry = ((d11 - SHALF_11) + SROUND_12) - SROUND_12
	d11 -= carry
	q = carry * 2 ^ -252
	d0 -= q * LLIMB_0
	d1 -= q * LLIMB_1
	d2 -= q * LLIMB_2
	d3 -= q * LLIMB_3
	d4 -= q * LLIMB_4
	d5 -= q * LLIMB_5
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	local borrow = (((d11 - SHALF_SIGN) + SROUND_SIGN) - SROUND_SIGN) * 2 ^ -253
	d0 -= borrow * LLIMB_0
	d1 -= borrow * LLIMB_1
	d2 -= borrow * LLIMB_2
	d3 -= borrow * LLIMB_3
	d4 -= borrow * LLIMB_4
	d5 -= borrow * LLIMB_5
	d11 -= borrow * 2 ^ 252
	carry = ((d0 - SHALF_0) + SROUND_1) - SROUND_1
	d0 -= carry
	d1 += carry
	carry = ((d1 - SHALF_1) + SROUND_2) - SROUND_2
	d1 -= carry
	d2 += carry
	carry = ((d2 - SHALF_2) + SROUND_3) - SROUND_3
	d2 -= carry
	d3 += carry
	carry = ((d3 - SHALF_3) + SROUND_4) - SROUND_4
	d3 -= carry
	d4 += carry
	carry = ((d4 - SHALF_4) + SROUND_5) - SROUND_5
	d4 -= carry
	d5 += carry
	carry = ((d5 - SHALF_5) + SROUND_6) - SROUND_6
	d5 -= carry
	d6 += carry
	carry = ((d6 - SHALF_6) + SROUND_7) - SROUND_7
	d6 -= carry
	d7 += carry
	carry = ((d7 - SHALF_7) + SROUND_8) - SROUND_8
	d7 -= carry
	d8 += carry
	carry = ((d8 - SHALF_8) + SROUND_9) - SROUND_9
	d8 -= carry
	d9 += carry
	carry = ((d9 - SHALF_9) + SROUND_10) - SROUND_10
	d9 -= carry
	d10 += carry
	carry = ((d10 - SHALF_10) + SROUND_11) - SROUND_11
	d10 -= carry
	d11 += carry
	local u0 = d0
	local u1 = d1 * INV_1
	local u2 = d2 * INV_2
	local u3 = d3 * INV_3
	local u4 = d4 * INV_4
	local u5 = d5 * INV_5
	local u6 = d6 * INV_6
	local u7 = d7 * INV_7
	local u8 = d8 * INV_8
	local u9 = d9 * INV_9
	local u10 = d10 * INV_10
	local u11 = d11 * INV_11
	local out = buffer.create(KEY_SIZE)
	writeu32(out, 0, bor(u0, lshift(u1, 21)))
	writeu32(out, 4, bor(rshift(u1, 11), lshift(u2, 10), lshift(u3, 31)))
	writeu32(out, 8, bor(rshift(u3, 1), lshift(u4, 20)))
	writeu32(out, 12, bor(rshift(u4, 12), lshift(u5, 9), lshift(u6, 30)))
	writeu32(out, 16, bor(rshift(u6, 2), lshift(u7, 19)))
	writeu32(out, 20, bor(rshift(u7, 13), lshift(u8, 8), lshift(u9, 29)))
	writeu32(out, 24, bor(rshift(u9, 3), lshift(u10, 18)))
	writeu32(out, 28, bor(rshift(u10, 14), lshift(u11, 7)))
	return out
end
-- END GENERATED

-- SHA-512 of `prefix` followed by `message`, as a scalar modulo L.
local function hashToScalar(prefix: buffer, message: buffer): buffer
	local digest = Sha512.hashPrefixed(prefix, message)
	local scalar = reduce(digest)
	buffer.fill(digest, 0, 0)
	return scalar
end

local function isReducedScalar(scalar: buffer): boolean
	for i = KEY_SIZE, 1, -1 do
		local byte = buffer.readu8(scalar, i - 1)
		if byte ~= ORDER[i] then
			return byte < ORDER[i]
		end
	end
	return false
end

local function slice(source: buffer, offset: number): buffer
	local out = buffer.create(KEY_SIZE)
	buffer.copy(out, 0, source, offset, KEY_SIZE)
	return out
end

local function join(a: buffer, b: buffer): buffer
	local out = buffer.create(2 * KEY_SIZE)
	buffer.copy(out, 0, a)
	buffer.copy(out, KEY_SIZE, b)
	return out
end

-- Returns the clamped secret scalar and the nonce prefix.
local function expandSeed(seed: buffer): (buffer, buffer)
	local digest = Sha512.hash(seed)
	buffer.writebits(digest, 0, 3, 0)
	buffer.writebits(digest, 254, 2, 1)
	local secret, prefix = slice(digest, 0), slice(digest, KEY_SIZE)
	buffer.fill(digest, 0, 0)
	return secret, prefix
end

-- Encodes a secret multiple of the base point and wipes what it leaves behind.
local function encodeMultiple(scalar: buffer): buffer
	local point = Edwards.multiplyBase(scalar)
	local bytes = Edwards.encode(point)
	Edwards.wipePoint(point)
	Edwards.wipe()
	return bytes
end

-- Derives the 32-byte public key for a 32-byte secret seed.
local function publicKey(seed: buffer): buffer
	local secret, prefix = expandSeed(seed)
	local public = encodeMultiple(secret)
	buffer.fill(secret, 0, 0)
	buffer.fill(prefix, 0, 0)
	return public
end

-- Returns the 64-byte deterministic signature of `message`. The public key is derived from
-- the seed on every call, so a mismatched key can never leak the secret scalar.
local function sign(seed: buffer, message: buffer): buffer
	local secret, prefix = expandSeed(seed)
	local nonce = hashToScalar(prefix, message)
	buffer.fill(prefix, 0, 0)
	local public, commitment = Edwards.encodeBasePair(secret, nonce)
	local challenge = hashToScalar(join(commitment, public), message)

	local signature = buffer.create(SIGNATURE_SIZE)
	buffer.copy(signature, 0, commitment)
	buffer.copy(signature, KEY_SIZE, multiplyAdd(challenge, secret, nonce))
	buffer.fill(secret, 0, 0)
	buffer.fill(nonce, 0, 0)
	return signature
end

-- Whether S B - k A encodes as R. `expected` has order dividing L. Only the identity among
-- those encodes as 1, and comparing encodings rejects every non-canonical R.
local function matchesCommitment(expected: Edwards.Projective, commitment: buffer): boolean
	local bytes = Edwards.encode(expected)
	local difference, isIdentity = 0, true
	for offset = 0, KEY_SIZE - 4, 4 do
		local word = buffer.readu32(bytes, offset)
		difference = bit32.bor(difference, bit32.bxor(word, buffer.readu32(commitment, offset)))
		isIdentity = isIdentity and word == (if offset == 0 then 1 else 0)
	end
	return difference == 0 and not isIdentity
end

local ZERO = buffer.create(KEY_SIZE)

-- The encoding of the identity, which has order 1.
local IDENTITY = buffer.create(KEY_SIZE)
buffer.writeu8(IDENTITY, 0, 1)

local function isIdentityEncoding(bytes: buffer): boolean
	for offset = 0, KEY_SIZE - 4, 4 do
		if buffer.readu32(bytes, offset) ~= buffer.readu32(IDENTITY, offset) then
			return false
		end
	end
	return true
end

-- Whether d S B = d R + c A, for the split k = c / d of the challenge. `point` is the decoded
-- public key, of order exactly L, and `r` the decoded commitment.
local function checkSplit(
	public: buffer,
	message: buffer,
	commitment: buffer,
	response: buffer,
	point: Edwards.Point,
	r: Edwards.Point
): boolean
	local c, cNegative, d = Split.split(hashToScalar(join(commitment, public), message))
	return Edwards.checkSplit(multiplyAdd(d, response, ZERO), c, cNegative, d, point, r)
end

-- Checks a signature. A key or signature of the wrong length yields false.
--
-- Stricter than RFC 8032 requires: the public key A and commitment R must be canonical
-- encodings of points of order exactly L, and the equation S B = R + k A is checked without
-- multiplying by the cofactor. With k = c / d modulo L and d odd, the check d S B = d R + c A
-- is equivalent and needs half the doublings. See docs/DESIGN.md.
local function verify(public: buffer, message: buffer, signature: buffer): boolean
	if buffer.len(public) ~= KEY_SIZE or buffer.len(signature) ~= SIGNATURE_SIZE then
		return false
	end
	local commitment, response = slice(signature, 0), slice(signature, KEY_SIZE)
	if not isReducedScalar(response) or isIdentityEncoding(commitment) then
		return false
	end
	local point = Edwards.decode(public)
	if not point then
		return false
	end
	local r = Edwards.decode(commitment)
	if not r or not Edwards.inPrimeOrderSubgroup(point) then
		return false
	end
	return checkSplit(public, message, commitment, response, point, r)
end

-- A public key checked once. Until a signature verifies under it, `point` holds the decoded
-- key. The next verification replaces it with the comb that speeds up its multiples.
export type Prepared = { public: buffer, point: Edwards.Point?, comb: buffer?, verified: boolean }

-- Returns nil unless `public` is a canonical encoding of a point of order exactly L.
local function prepare(public: buffer): Prepared?
	if buffer.len(public) ~= KEY_SIZE then
		return nil
	end
	local point = Edwards.decode(public)
	if not point or not Edwards.inPrimeOrderSubgroup(point) then
		return nil
	end
	local copy = buffer.create(KEY_SIZE)
	buffer.copy(copy, 0, public)
	return { public = copy, point = point, comb = nil, verified = false }
end

-- The same check as `verify`, with a prepared key.
local function verifyPrepared(prepared: Prepared, message: buffer, signature: buffer): boolean
	if buffer.len(signature) ~= SIGNATURE_SIZE then
		return false
	end
	local commitment, response = slice(signature, 0), slice(signature, KEY_SIZE)
	if not isReducedScalar(response) then
		return false
	end
	local comb = prepared.comb
	if not comb then
		local point = prepared.point :: Edwards.Point
		if not prepared.verified then
			-- As `verify` does, once the key is known to be valid.
			if isIdentityEncoding(commitment) then
				return false
			end
			local r = Edwards.decode(commitment)
			if not r or not checkSplit(prepared.public, message, commitment, response, point, r) then
				return false
			end
			prepared.verified = true
			return true
		end
		-- Assigned only once complete, so an interrupted build is simply repeated.
		comb = Edwards.buildComb(point)
		prepared.comb = comb
		prepared.point = nil
	end
	local challenge = hashToScalar(join(commitment, prepared.public), message)
	return matchesCommitment(Edwards.subtractMultipleWithComb(response, challenge, comb :: buffer), commitment)
end

return table.freeze({
	prepare = prepare,
	verifyPrepared = verifyPrepared,
	publicKey = publicKey,
	sign = sign,
	verify = verify,
	reduce = reduce,
	multiplyAdd = multiplyAdd,
})

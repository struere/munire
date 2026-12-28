--!strict
--!native
--!optimize 2

-- Internal prototype of Xoodyak (NIST LWC final round / Round 3 submission).
-- Not part of the public API. Assumes valid buffer sizes (16-byte key, 16-byte nonce).

local Input = require("./Input")

local STATE_SIZE = 48
local TAG_SIZE = 16
local R_HASH = 16
local R_KIN = 44
local R_KOUT = 24

local band, bnot, bxor, bor = bit32.band, bit32.bnot, bit32.bxor, bit32.bor
local lrotate = bit32.lrotate
local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- Module-level 48-byte Xoodoo state. None of the functions below yield, and every
-- entry point wipes it before returning.
local WORK = buffer.create(STATE_SIZE)

-- BEGIN GENERATED: tools/gen_xoodoo.py
local function permute(state: buffer)
	local a0, a1, a2, a3 = readu32(state, 0), readu32(state, 4), readu32(state, 8), readu32(state, 12)
	local a4, a5, a6, a7 = readu32(state, 16), readu32(state, 20), readu32(state, 24), readu32(state, 28)
	local a8, a9, a10, a11 = readu32(state, 32), readu32(state, 36), readu32(state, 40), readu32(state, 44)
	local p0, p1, p2, p3, e0, e1, e2, e3
	local t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11
	-- Round 1
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000058)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 2
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000038)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 3
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x000003c0)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 4
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x000000d0)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 5
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000120)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 6
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000014)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 7
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000060)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 8
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x0000002c)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 9
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000380)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 10
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x000000f0)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 11
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x000001a0)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	-- Round 12
	p0 = bxor(a0, a4, a8)
	p1 = bxor(a1, a5, a9)
	p2 = bxor(a2, a6, a10)
	p3 = bxor(a3, a7, a11)
	e0 = bxor(lrotate(p3, 5), lrotate(p3, 14))
	e1 = bxor(lrotate(p0, 5), lrotate(p0, 14))
	e2 = bxor(lrotate(p1, 5), lrotate(p1, 14))
	e3 = bxor(lrotate(p2, 5), lrotate(p2, 14))
	a0 = bxor(a0, e0)
	a1 = bxor(a1, e1)
	a2 = bxor(a2, e2)
	a3 = bxor(a3, e3)
	a4 = bxor(a4, e0)
	a5 = bxor(a5, e1)
	a6 = bxor(a6, e2)
	a7 = bxor(a7, e3)
	a8 = bxor(a8, e0)
	a9 = bxor(a9, e1)
	a10 = bxor(a10, e2)
	a11 = bxor(a11, e3)
	a0 = bxor(a0, 0x00000012)
	a8 = lrotate(a8, 11)
	a9 = lrotate(a9, 11)
	a10 = lrotate(a10, 11)
	a11 = lrotate(a11, 11)
	t0 = bxor(a0, band(bnot(a7), a8))
	t4 = bxor(a7, band(bnot(a8), a0))
	t8 = bxor(a8, band(bnot(a0), a7))
	t1 = bxor(a1, band(bnot(a4), a9))
	t5 = bxor(a4, band(bnot(a9), a1))
	t9 = bxor(a9, band(bnot(a1), a4))
	t2 = bxor(a2, band(bnot(a5), a10))
	t6 = bxor(a5, band(bnot(a10), a2))
	t10 = bxor(a10, band(bnot(a2), a5))
	t3 = bxor(a3, band(bnot(a6), a11))
	t7 = bxor(a6, band(bnot(a11), a3))
	t11 = bxor(a11, band(bnot(a3), a6))
	a0 = t0
	a1 = t1
	a2 = t2
	a3 = t3
	a4 = lrotate(t4, 1)
	a5 = lrotate(t5, 1)
	a6 = lrotate(t6, 1)
	a7 = lrotate(t7, 1)
	a8 = lrotate(t10, 8)
	a9 = lrotate(t11, 8)
	a10 = lrotate(t8, 8)
	a11 = lrotate(t9, 8)
	writeu32(state, 0, a0)
	writeu32(state, 4, a1)
	writeu32(state, 8, a2)
	writeu32(state, 12, a3)
	writeu32(state, 16, a4)
	writeu32(state, 20, a5)
	writeu32(state, 24, a6)
	writeu32(state, 28, a7)
	writeu32(state, 32, a8)
	writeu32(state, 36, a9)
	writeu32(state, 40, a10)
	writeu32(state, 44, a11)
end
-- END GENERATED

-- XORs `length` bytes of `input` starting at `from` into `state` starting at offset 0.
local function xorInto(state: buffer, input: buffer, from: number, length: number)
	local words = length // 4
	for i = 0, words - 1 do
		local off = i * 4
		writeu32(state, off, bxor(readu32(state, off), readu32(input, from + off)))
	end
	for off = words * 4, length - 1 do
		writeu8(state, off, bxor(readu8(state, off), readu8(input, from + off)))
	end
end

local function down(state: buffer, input: buffer, from: number, length: number, cd: number)
	if length > 0 then
		xorInto(state, input, from, length)
	end
	writeu8(state, length, bxor(readu8(state, length), 0x01))
	if cd ~= 0 then
		writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), cd))
	end
end

local function absorbKeyAndAad(state: buffer, key: buffer, nonce: buffer, aad: buffer)
	-- AbsorbKey: KID = key (16B) || nonce (16B) || 0x10 (1B), padded with 0x01, Cd = 0x02.
	buffer.fill(state, 0, 0)
	buffer.copy(state, 0, key, 0, 16)
	buffer.copy(state, 16, nonce, 0, 16)
	writeu8(state, 32, 16)
	writeu8(state, 33, 0x01)
	writeu8(state, STATE_SIZE - 1, 0x02)

	-- Absorb AAD with Rkin = 44 and initial Cd = 0x03.
	local aadLen = buffer.len(aad)
	local offset = 0
	local cd = 0x03
	repeat
		permute(state)
		local take = aadLen - offset
		if take > R_KIN then
			take = R_KIN
		end
		down(state, aad, offset, take, cd)
		cd = 0
		offset += take
	until offset >= aadLen
end

-- Computes the 32-byte Xoodyak hash of `message`.
local function hash(message: buffer): buffer
	local state = WORK
	buffer.fill(state, 0, 0)
	local msgLen = buffer.len(message)
	local offset = 0
	local first = true
	repeat
		if not first then
			permute(state)
		end
		local take = msgLen - offset
		if take > R_HASH then
			take = R_HASH
		end
		if take == R_HASH then
			writeu32(state, 0, bxor(readu32(state, 0), readu32(message, offset)))
			writeu32(state, 4, bxor(readu32(state, 4), readu32(message, offset + 4)))
			writeu32(state, 8, bxor(readu32(state, 8), readu32(message, offset + 8)))
			writeu32(state, 12, bxor(readu32(state, 12), readu32(message, offset + 12)))
			writeu8(state, R_HASH, bxor(readu8(state, R_HASH), 0x01))
			if first then
				writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), 0x01))
			end
		else
			down(state, message, offset, take, if first then 0x01 else 0)
		end
		first = false
		offset += take
	until offset >= msgLen

	local out = buffer.create(32)
	permute(state)
	buffer.copy(out, 0, state, 0, 16)
	writeu8(state, 0, bxor(readu8(state, 0), 0x01))
	permute(state)
	buffer.copy(out, 16, state, 0, 16)
	buffer.fill(state, 0, 0)
	return out
end

-- Encrypts `plaintext` with a 16-byte key, 16-byte nonce and `aad`.
-- Returns ciphertext followed by the 16-byte tag.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local state = WORK
	absorbKeyAndAad(state, key, nonce, aad)

	local ptLen = buffer.len(plaintext)
	local out = buffer.create(ptLen + TAG_SIZE)
	local offset = 0
	local cu = 0x80
	repeat
		if cu ~= 0 then
			writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), cu))
			cu = 0
		end
		permute(state)
		local take = ptLen - offset
		if take > R_KOUT then
			take = R_KOUT
		end
		-- Encrypt and absorb plaintext in one pass (state[i] ^= p[i] equals ciphertext c[i]).
		if take == R_KOUT then
			for off = 0, 20, 4 do
				local c = bxor(readu32(state, off), readu32(plaintext, offset + off))
				writeu32(out, offset + off, c)
				writeu32(state, off, c)
			end
			writeu8(state, R_KOUT, bxor(readu8(state, R_KOUT), 0x01))
		else
			local words = take // 4
			for i = 0, words - 1 do
				local off = i * 4
				local c = bxor(readu32(state, off), readu32(plaintext, offset + off))
				writeu32(out, offset + off, c)
				writeu32(state, off, c)
			end
			for off = words * 4, take - 1 do
				local c = bxor(readu8(state, off), readu8(plaintext, offset + off))
				writeu8(out, offset + off, c)
				writeu8(state, off, c)
			end
			writeu8(state, take, bxor(readu8(state, take), 0x01))
		end
		offset += take
	until offset >= ptLen

	writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), 0x40))
	permute(state)
	buffer.copy(out, ptLen, state, 0, TAG_SIZE)
	buffer.fill(state, 0, 0)
	return out
end

-- Decrypts and authenticates `sealed` (ciphertext || 16-byte tag).
-- Compares all tag words without an early exit and wipes any decrypted bytes on failure.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local ptLen = buffer.len(sealed) - TAG_SIZE
	if ptLen < 0 then
		return nil
	end
	local state = WORK
	absorbKeyAndAad(state, key, nonce, aad)

	local out = buffer.create(ptLen)
	local offset = 0
	local cu = 0x80
	repeat
		if cu ~= 0 then
			writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), cu))
			cu = 0
		end
		permute(state)
		local take = ptLen - offset
		if take > R_KOUT then
			take = R_KOUT
		end
		-- Decrypt and absorb plaintext in one pass (state[i] ^= p[i] equals ciphertext c[i]).
		if take == R_KOUT then
			for off = 0, 20, 4 do
				local c = readu32(sealed, offset + off)
				writeu32(out, offset + off, bxor(readu32(state, off), c))
				writeu32(state, off, c)
			end
			writeu8(state, R_KOUT, bxor(readu8(state, R_KOUT), 0x01))
		else
			local words = take // 4
			for i = 0, words - 1 do
				local off = i * 4
				local c = readu32(sealed, offset + off)
				writeu32(out, offset + off, bxor(readu32(state, off), c))
				writeu32(state, off, c)
			end
			for off = words * 4, take - 1 do
				local c = readu8(sealed, offset + off)
				writeu8(out, offset + off, bxor(readu8(state, off), c))
				writeu8(state, off, c)
			end
			writeu8(state, take, bxor(readu8(state, take), 0x01))
		end
		offset += take
	until offset >= ptLen

	writeu8(state, STATE_SIZE - 1, bxor(readu8(state, STATE_SIZE - 1), 0x40))
	permute(state)
	local difference = bor(
		bxor(readu32(state, 0), readu32(sealed, ptLen)),
		bxor(readu32(state, 4), readu32(sealed, ptLen + 4)),
		bxor(readu32(state, 8), readu32(sealed, ptLen + 8)),
		bxor(readu32(state, 12), readu32(sealed, ptLen + 12))
	)
	buffer.fill(state, 0, 0)
	if difference ~= 0 then
		buffer.fill(out, 0, 0)
		return nil
	end
	return out
end

local function isScratchZero(): boolean
	local acc = 0
	for i = 0, STATE_SIZE - 4, 4 do
		acc = bor(acc, readu32(WORK, i))
	end
	return acc == 0
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer,
	_pendingLength: number,
	_first: boolean,
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs bytes into the incremental Xoodyak hasher, holding back up to one
-- full 16-byte block until more data arrives or `digest` is called.
local function absorbHash(self: Hasher, data: buffer)
	local size = buffer.len(data)
	if size == 0 then
		return
	end
	local state = self._state
	local pending = self._pending
	local pendingLength = self._pendingLength
	local offset = 0

	if pendingLength > 0 then
		if pendingLength + size <= R_HASH then
			buffer.copy(pending, pendingLength, data, 0, size)
			self._pendingLength = pendingLength + size
			return
		end
		if pendingLength < R_HASH then
			local taken = R_HASH - pendingLength
			buffer.copy(pending, pendingLength, data, 0, taken)
			offset = taken
		end
		if not self._first then
			permute(state)
		end
		down(state, pending, 0, R_HASH, if self._first then 0x01 else 0)
		self._first = false
	end

	while size - offset > R_HASH do
		if not self._first then
			permute(state)
		end
		down(state, data, offset, R_HASH, if self._first then 0x01 else 0)
		self._first = false
		offset += R_HASH
	end

	local remaining = size - offset
	buffer.copy(pending, 0, data, offset, remaining)
	self._pendingLength = remaining
end

function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	absorbHash(self, Input.bytes(message, "Hasher:update", "data"))
end

-- Returns the 32-byte Xoodyak hash of everything absorbed so far without
-- altering the hasher, so it may be called repeatedly and followed by updates.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local state = WORK
	buffer.copy(state, 0, self._state, 0, STATE_SIZE)
	if not self._first then
		permute(state)
	end
	down(state, self._pending, 0, self._pendingLength, if self._first then 0x01 else 0)
	local out = buffer.create(32)
	permute(state)
	buffer.copy(out, 0, state, 0, 16)
	writeu8(state, 0, bxor(readu8(state, 0), 0x01))
	permute(state)
	buffer.copy(out, 16, state, 0, 16)
	buffer.fill(state, 0, 0)
	return out
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

-- Creates an empty incremental Xoodyak hasher.
local function newHash(): Hasher
	return setmetatable({
		_state = buffer.create(STATE_SIZE),
		_pending = buffer.create(R_HASH),
		_pendingLength = 0,
		_first = true,
	}, Hasher)
end

return table.freeze({
	hash = hash,
	newHash = newHash,
	seal = seal,
	open = open,
	isScratchZero = isScratchZero,
})

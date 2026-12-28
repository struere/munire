--!strict
--!native
--!optimize 2

-- Arithmetic modulo p = 2^255 - 19, shared by X25519 and Edwards25519.
--
-- An element is a buffer of twelve f64 limbs whose sum is its value. Limb i is an integer
-- multiple of 2^WEIGHT[i], where the weights grow by 21.25 bits on average, so 2^255 falls
-- on a limb boundary and folds back as 19. Limbs are signed. Addition and subtraction do
-- not carry. tools/gen_field25519.py proves that no formula in this library can round;
-- extend its proof before adding one.
-- Every function reads its inputs before writing, so `out` may alias them.

local Invert = require("./Invert25519")

local KEY_SIZE = 32
local ELEMENT_SIZE = 96
local FOLD = 19 * 2 ^ -255

local readf64, writef64 = buffer.readf64, buffer.writef64

local function element(): buffer
	return buffer.create(ELEMENT_SIZE)
end

local function one(): buffer
	local out = buffer.create(ELEMENT_SIZE)
	writef64(out, 0, 1)
	return out
end

local function negate(out: buffer, a: buffer)
	for offset = 0, ELEMENT_SIZE - 8, 8 do
		writef64(out, offset, -readf64(a, offset))
	end
end

-- BEGIN GENERATED: tools/gen_field25519.py
-- out = a + b, without carrying.
local function add(out: buffer, a: buffer, b: buffer)
	writef64(out, 0, readf64(a, 0) + readf64(b, 0))
	writef64(out, 8, readf64(a, 8) + readf64(b, 8))
	writef64(out, 16, readf64(a, 16) + readf64(b, 16))
	writef64(out, 24, readf64(a, 24) + readf64(b, 24))
	writef64(out, 32, readf64(a, 32) + readf64(b, 32))
	writef64(out, 40, readf64(a, 40) + readf64(b, 40))
	writef64(out, 48, readf64(a, 48) + readf64(b, 48))
	writef64(out, 56, readf64(a, 56) + readf64(b, 56))
	writef64(out, 64, readf64(a, 64) + readf64(b, 64))
	writef64(out, 72, readf64(a, 72) + readf64(b, 72))
	writef64(out, 80, readf64(a, 80) + readf64(b, 80))
	writef64(out, 88, readf64(a, 88) + readf64(b, 88))
end

-- out = a - b, without carrying.
local function sub(out: buffer, a: buffer, b: buffer)
	writef64(out, 0, readf64(a, 0) - readf64(b, 0))
	writef64(out, 8, readf64(a, 8) - readf64(b, 8))
	writef64(out, 16, readf64(a, 16) - readf64(b, 16))
	writef64(out, 24, readf64(a, 24) - readf64(b, 24))
	writef64(out, 32, readf64(a, 32) - readf64(b, 32))
	writef64(out, 40, readf64(a, 40) - readf64(b, 40))
	writef64(out, 48, readf64(a, 48) - readf64(b, 48))
	writef64(out, 56, readf64(a, 56) - readf64(b, 56))
	writef64(out, 64, readf64(a, 64) - readf64(b, 64))
	writef64(out, 72, readf64(a, 72) - readf64(b, 72))
	writef64(out, 80, readf64(a, 80) - readf64(b, 80))
	writef64(out, 88, readf64(a, 88) - readf64(b, 88))
end

local ROUND_1 = 1.5 * 2 ^ 74
local ROUND_2 = 1.5 * 2 ^ 95
local ROUND_3 = 1.5 * 2 ^ 116
local ROUND_4 = 1.5 * 2 ^ 137
local ROUND_5 = 1.5 * 2 ^ 159
local ROUND_6 = 1.5 * 2 ^ 180
local ROUND_7 = 1.5 * 2 ^ 201
local ROUND_8 = 1.5 * 2 ^ 222
local ROUND_9 = 1.5 * 2 ^ 244
local ROUND_10 = 1.5 * 2 ^ 265
local ROUND_11 = 1.5 * 2 ^ 286
local ROUND_12 = 1.5 * 2 ^ 307

local function mul(out: buffer, a: buffer, b: buffer)
	local a0, a1, a2 = readf64(a, 0), readf64(a, 8), readf64(a, 16)
	local a3, a4, a5 = readf64(a, 24), readf64(a, 32), readf64(a, 40)
	local a6, a7, a8 = readf64(a, 48), readf64(a, 56), readf64(a, 64)
	local a9, a10, a11 = readf64(a, 72), readf64(a, 80), readf64(a, 88)
	local b0, b1, b2 = readf64(b, 0), readf64(b, 8), readf64(b, 16)
	local b3, b4, b5 = readf64(b, 24), readf64(b, 32), readf64(b, 40)
	local b6, b7, b8 = readf64(b, 48), readf64(b, 56), readf64(b, 64)
	local b9, b10, b11 = readf64(b, 72), readf64(b, 80), readf64(b, 88)
	local c0 = a1 * b11
	c0 += a2 * b10
	local c1 = a2 * b11
	c0 += a3 * b9
	c1 += a3 * b10
	local c2 = a3 * b11
	c0 += a4 * b8
	c1 += a4 * b9
	c2 += a4 * b10
	local c3 = a4 * b11
	c0 += a5 * b7
	c1 += a5 * b8
	c2 += a5 * b9
	c3 += a5 * b10
	c0 += a6 * b6
	c1 += a6 * b7
	c2 += a6 * b8
	c3 += a6 * b9
	c0 += a7 * b5
	c1 += a7 * b6
	c2 += a7 * b7
	c3 += a7 * b8
	c0 += a8 * b4
	c1 += a8 * b5
	c2 += a8 * b6
	c3 += a8 * b7
	c0 += a9 * b3
	c1 += a9 * b4
	c2 += a9 * b5
	c3 += a9 * b6
	c0 += a10 * b2
	c1 += a10 * b3
	c2 += a10 * b4
	c3 += a10 * b5
	c0 += a11 * b1
	c1 += a11 * b2
	c2 += a11 * b3
	c3 += a11 * b4
	c0 = c0 * FOLD + a0 * b0
	c1 = c1 * FOLD + a0 * b1
	c2 = c2 * FOLD + a0 * b2
	c3 = c3 * FOLD + a0 * b3
	c1 += a1 * b0
	c2 += a1 * b1
	c3 += a1 * b2
	c2 += a2 * b0
	c3 += a2 * b1
	c3 += a3 * b0
	local c4 = a5 * b11
	c4 += a6 * b10
	local c5 = a6 * b11
	c4 += a7 * b9
	c5 += a7 * b10
	local c6 = a7 * b11
	c4 += a8 * b8
	c5 += a8 * b9
	c6 += a8 * b10
	local c7 = a8 * b11
	c4 += a9 * b7
	c5 += a9 * b8
	c6 += a9 * b9
	c7 += a9 * b10
	c4 += a10 * b6
	c5 += a10 * b7
	c6 += a10 * b8
	c7 += a10 * b9
	c4 += a11 * b5
	c5 += a11 * b6
	c6 += a11 * b7
	c7 += a11 * b8
	c4 = c4 * FOLD + a0 * b4
	c5 = c5 * FOLD + a0 * b5
	c6 = c6 * FOLD + a0 * b6
	c7 = c7 * FOLD + a0 * b7
	c4 += a1 * b3
	c5 += a1 * b4
	c6 += a1 * b5
	c7 += a1 * b6
	c4 += a2 * b2
	c5 += a2 * b3
	c6 += a2 * b4
	c7 += a2 * b5
	c4 += a3 * b1
	c5 += a3 * b2
	c6 += a3 * b3
	c7 += a3 * b4
	c4 += a4 * b0
	c5 += a4 * b1
	c6 += a4 * b2
	c7 += a4 * b3
	c5 += a5 * b0
	c6 += a5 * b1
	c7 += a5 * b2
	c6 += a6 * b0
	c7 += a6 * b1
	c7 += a7 * b0
	local c8 = a9 * b11
	c8 += a10 * b10
	local c9 = a10 * b11
	c8 += a11 * b9
	c9 += a11 * b10
	local c10 = a11 * b11
	c8 = c8 * FOLD + a0 * b8
	c9 = c9 * FOLD + a0 * b9
	c10 = c10 * FOLD + a0 * b10
	local c11 = a0 * b11
	c8 += a1 * b7
	c9 += a1 * b8
	c10 += a1 * b9
	c11 += a1 * b10
	c8 += a2 * b6
	c9 += a2 * b7
	c10 += a2 * b8
	c11 += a2 * b9
	c8 += a3 * b5
	c9 += a3 * b6
	c10 += a3 * b7
	c11 += a3 * b8
	c8 += a4 * b4
	c9 += a4 * b5
	c10 += a4 * b6
	c11 += a4 * b7
	c8 += a5 * b3
	c9 += a5 * b4
	c10 += a5 * b5
	c11 += a5 * b6
	c8 += a6 * b2
	c9 += a6 * b3
	c10 += a6 * b4
	c11 += a6 * b5
	c8 += a7 * b1
	c9 += a7 * b2
	c10 += a7 * b3
	c11 += a7 * b4
	c8 += a8 * b0
	c9 += a8 * b1
	c10 += a8 * b2
	c11 += a8 * b3
	c9 += a9 * b0
	c10 += a9 * b1
	c11 += a9 * b2
	c10 += a10 * b0
	c11 += a10 * b1
	c11 += a11 * b0

	local carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD
	carry = (c0 + ROUND_1) - ROUND_1
	c0 -= carry
	c1 += carry
	carry = (c6 + ROUND_7) - ROUND_7
	c6 -= carry
	c7 += carry
	carry = (c1 + ROUND_2) - ROUND_2
	c1 -= carry
	c2 += carry
	carry = (c7 + ROUND_8) - ROUND_8
	c7 -= carry
	c8 += carry
	carry = (c2 + ROUND_3) - ROUND_3
	c2 -= carry
	c3 += carry
	carry = (c8 + ROUND_9) - ROUND_9
	c8 -= carry
	c9 += carry
	carry = (c3 + ROUND_4) - ROUND_4
	c3 -= carry
	c4 += carry
	carry = (c9 + ROUND_10) - ROUND_10
	c9 -= carry
	c10 += carry
	carry = (c4 + ROUND_5) - ROUND_5
	c4 -= carry
	c5 += carry
	carry = (c10 + ROUND_11) - ROUND_11
	c10 -= carry
	c11 += carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD

	writef64(out, 0, c0)
	writef64(out, 8, c1)
	writef64(out, 16, c2)
	writef64(out, 24, c3)
	writef64(out, 32, c4)
	writef64(out, 40, c5)
	writef64(out, 48, c6)
	writef64(out, 56, c7)
	writef64(out, 64, c8)
	writef64(out, 72, c9)
	writef64(out, 80, c10)
	writef64(out, 88, c11)
end

local function squareTimes(out: buffer, a: buffer, count: number)
	local a0, a1, a2 = readf64(a, 0), readf64(a, 8), readf64(a, 16)
	local a3, a4, a5 = readf64(a, 24), readf64(a, 32), readf64(a, 40)
	local a6, a7, a8 = readf64(a, 48), readf64(a, 56), readf64(a, 64)
	local a9, a10, a11 = readf64(a, 72), readf64(a, 80), readf64(a, 88)
	for _ = 1, count do
		local d0 = a0 * 2
		local d1 = a1 * 2
		local d2 = a2 * 2
		local d3 = a3 * 2
		local d4 = a4 * 2
		local d5 = a5 * 2
		local d6 = a6 * 2
		local d7 = a7 * 2
		local d8 = a8 * 2
		local d9 = a9 * 2
		local d10 = a10 * 2
		local c0 = d1 * a11
		c0 += d2 * a10
		local c1 = d2 * a11
		c0 += d3 * a9
		c1 += d3 * a10
		local c2 = d3 * a11
		c0 += d4 * a8
		c1 += d4 * a9
		c2 += d4 * a10
		local c3 = d4 * a11
		c0 += d5 * a7
		c1 += d5 * a8
		c2 += d5 * a9
		c3 += d5 * a10
		c0 += a6 * a6
		c1 += d6 * a7
		c2 += d6 * a8
		c3 += d6 * a9
		c2 += a7 * a7
		c3 += d7 * a8
		c0 = c0 * FOLD + a0 * a0
		c1 = c1 * FOLD + d0 * a1
		c2 = c2 * FOLD + d0 * a2
		c3 = c3 * FOLD + d0 * a3
		c2 += a1 * a1
		c3 += d1 * a2
		local c4 = d5 * a11
		c4 += d6 * a10
		local c5 = d6 * a11
		c4 += d7 * a9
		c5 += d7 * a10
		local c6 = d7 * a11
		c4 += a8 * a8
		c5 += d8 * a9
		c6 += d8 * a10
		local c7 = d8 * a11
		c6 += a9 * a9
		c7 += d9 * a10
		c4 = c4 * FOLD + d0 * a4
		c5 = c5 * FOLD + d0 * a5
		c6 = c6 * FOLD + d0 * a6
		c7 = c7 * FOLD + d0 * a7
		c4 += d1 * a3
		c5 += d1 * a4
		c6 += d1 * a5
		c7 += d1 * a6
		c4 += a2 * a2
		c5 += d2 * a3
		c6 += d2 * a4
		c7 += d2 * a5
		c6 += a3 * a3
		c7 += d3 * a4
		local c8 = d9 * a11
		c8 += a10 * a10
		local c9 = d10 * a11
		local c10 = a11 * a11
		c8 = c8 * FOLD + d0 * a8
		c9 = c9 * FOLD + d0 * a9
		c10 = c10 * FOLD + d0 * a10
		local c11 = d0 * a11
		c8 += d1 * a7
		c9 += d1 * a8
		c10 += d1 * a9
		c11 += d1 * a10
		c8 += d2 * a6
		c9 += d2 * a7
		c10 += d2 * a8
		c11 += d2 * a9
		c8 += d3 * a5
		c9 += d3 * a6
		c10 += d3 * a7
		c11 += d3 * a8
		c8 += a4 * a4
		c9 += d4 * a5
		c10 += d4 * a6
		c11 += d4 * a7
		c10 += a5 * a5
		c11 += d5 * a6

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		a0 = c0
		a1 = c1
		a2 = c2
		a3 = c3
		a4 = c4
		a5 = c5
		a6 = c6
		a7 = c7
		a8 = c8
		a9 = c9
		a10 = c10
		a11 = c11
	end
	writef64(out, 0, a0)
	writef64(out, 8, a1)
	writef64(out, 16, a2)
	writef64(out, 24, a3)
	writef64(out, 32, a4)
	writef64(out, 40, a5)
	writef64(out, 48, a6)
	writef64(out, 56, a7)
	writef64(out, 64, a8)
	writef64(out, 72, a9)
	writef64(out, 80, a10)
	writef64(out, 88, a11)
end

local function square(out: buffer, a: buffer)
	squareTimes(out, a, 1)
end

-- out = a factor, for a small integer `factor`. A factor of 1 only carries.
local function scale(out: buffer, a: buffer, factor: number)
	local c0 = readf64(a, 0) * factor
	local c1 = readf64(a, 8) * factor
	local c2 = readf64(a, 16) * factor
	local c3 = readf64(a, 24) * factor
	local c4 = readf64(a, 32) * factor
	local c5 = readf64(a, 40) * factor
	local c6 = readf64(a, 48) * factor
	local c7 = readf64(a, 56) * factor
	local c8 = readf64(a, 64) * factor
	local c9 = readf64(a, 72) * factor
	local c10 = readf64(a, 80) * factor
	local c11 = readf64(a, 88) * factor

	local carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD
	carry = (c0 + ROUND_1) - ROUND_1
	c0 -= carry
	c1 += carry
	carry = (c6 + ROUND_7) - ROUND_7
	c6 -= carry
	c7 += carry
	carry = (c1 + ROUND_2) - ROUND_2
	c1 -= carry
	c2 += carry
	carry = (c7 + ROUND_8) - ROUND_8
	c7 -= carry
	c8 += carry
	carry = (c2 + ROUND_3) - ROUND_3
	c2 -= carry
	c3 += carry
	carry = (c8 + ROUND_9) - ROUND_9
	c8 -= carry
	c9 += carry
	carry = (c3 + ROUND_4) - ROUND_4
	c3 -= carry
	c4 += carry
	carry = (c9 + ROUND_10) - ROUND_10
	c9 -= carry
	c10 += carry
	carry = (c4 + ROUND_5) - ROUND_5
	c4 -= carry
	c5 += carry
	carry = (c10 + ROUND_11) - ROUND_11
	c10 -= carry
	c11 += carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD

	writef64(out, 0, c0)
	writef64(out, 8, c1)
	writef64(out, 16, c2)
	writef64(out, 24, c3)
	writef64(out, 32, c4)
	writef64(out, 40, c5)
	writef64(out, 48, c6)
	writef64(out, 56, c7)
	writef64(out, 64, c8)
	writef64(out, 72, c9)
	writef64(out, 80, c10)
	writef64(out, 88, c11)
end

-- fence is the dedicated byte after the 17 field elements.
-- RFC 7748. The scalar is clamped, so its final bit and final swap are zero.
local function ladder(scalar: buffer, peer: buffer, x: buffer, z: buffer, fence: number)
	local w = buffer.create(1633)
	buffer.copy(w, 0, peer, 0, 96)
	buffer.copy(w, 288, peer, 0, 96)
	writef64(w, 96, 1)
	writef64(w, 384, 1)
	local previous = 0
	for bitIndex = 254, 0, -1 do
		local bit = bit32.band(bit32.rshift(buffer.readu8(scalar, bitIndex // 8), bitIndex % 8), 1)
		local swap = bit32.bxor(previous, bit)
		previous = bit
		do
			local p, q, r, s = readf64(w, 96), readf64(w, 192), readf64(w, 288), readf64(w, 384)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 480, a)
			writef64(w, 576, b)
			writef64(w, 672, c)
			writef64(w, 768, d)
			writef64(w, 864, a + swap * (c - a))
			writef64(w, 960, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 104), readf64(w, 200), readf64(w, 296), readf64(w, 392)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 488, a)
			writef64(w, 584, b)
			writef64(w, 680, c)
			writef64(w, 776, d)
			writef64(w, 872, a + swap * (c - a))
			writef64(w, 968, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 112), readf64(w, 208), readf64(w, 304), readf64(w, 400)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 496, a)
			writef64(w, 592, b)
			writef64(w, 688, c)
			writef64(w, 784, d)
			writef64(w, 880, a + swap * (c - a))
			writef64(w, 976, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 120), readf64(w, 216), readf64(w, 312), readf64(w, 408)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 504, a)
			writef64(w, 600, b)
			writef64(w, 696, c)
			writef64(w, 792, d)
			writef64(w, 888, a + swap * (c - a))
			writef64(w, 984, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 128), readf64(w, 224), readf64(w, 320), readf64(w, 416)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 512, a)
			writef64(w, 608, b)
			writef64(w, 704, c)
			writef64(w, 800, d)
			writef64(w, 896, a + swap * (c - a))
			writef64(w, 992, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 136), readf64(w, 232), readf64(w, 328), readf64(w, 424)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 520, a)
			writef64(w, 616, b)
			writef64(w, 712, c)
			writef64(w, 808, d)
			writef64(w, 904, a + swap * (c - a))
			writef64(w, 1000, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 144), readf64(w, 240), readf64(w, 336), readf64(w, 432)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 528, a)
			writef64(w, 624, b)
			writef64(w, 720, c)
			writef64(w, 816, d)
			writef64(w, 912, a + swap * (c - a))
			writef64(w, 1008, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 152), readf64(w, 248), readf64(w, 344), readf64(w, 440)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 536, a)
			writef64(w, 632, b)
			writef64(w, 728, c)
			writef64(w, 824, d)
			writef64(w, 920, a + swap * (c - a))
			writef64(w, 1016, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 160), readf64(w, 256), readf64(w, 352), readf64(w, 448)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 544, a)
			writef64(w, 640, b)
			writef64(w, 736, c)
			writef64(w, 832, d)
			writef64(w, 928, a + swap * (c - a))
			writef64(w, 1024, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 168), readf64(w, 264), readf64(w, 360), readf64(w, 456)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 552, a)
			writef64(w, 648, b)
			writef64(w, 744, c)
			writef64(w, 840, d)
			writef64(w, 936, a + swap * (c - a))
			writef64(w, 1032, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 176), readf64(w, 272), readf64(w, 368), readf64(w, 464)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 560, a)
			writef64(w, 656, b)
			writef64(w, 752, c)
			writef64(w, 848, d)
			writef64(w, 944, a + swap * (c - a))
			writef64(w, 1040, b + swap * (d - b))
		end
		do
			local p, q, r, s = readf64(w, 184), readf64(w, 280), readf64(w, 376), readf64(w, 472)
			local a, b, c, d = p + q, p - q, r + s, r - s
			writef64(w, 568, a)
			writef64(w, 664, b)
			writef64(w, 760, c)
			writef64(w, 856, d)
			writef64(w, 952, a + swap * (c - a))
			writef64(w, 1048, b + swap * (d - b))
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 768)
			local a1 = readf64(w, 776)
			local a2 = readf64(w, 784)
			local a3 = readf64(w, 792)
			local a4 = readf64(w, 800)
			local a5 = readf64(w, 808)
			local a6 = readf64(w, 816)
			local a7 = readf64(w, 824)
			local a8 = readf64(w, 832)
			local a9 = readf64(w, 840)
			local a10 = readf64(w, 848)
			local a11 = readf64(w, 856)
			local b0 = readf64(w, 480)
			local b1 = readf64(w, 488)
			local b2 = readf64(w, 496)
			local b3 = readf64(w, 504)
			local b4 = readf64(w, 512)
			local b5 = readf64(w, 520)
			local b6 = readf64(w, 528)
			local b7 = readf64(w, 536)
			local b8 = readf64(w, 544)
			local b9 = readf64(w, 552)
			local b10 = readf64(w, 560)
			local b11 = readf64(w, 568)
			local c0 = a1 * b11
			c0 += a2 * b10
			local c1 = a2 * b11
			c0 += a3 * b9
			c1 += a3 * b10
			local c2 = a3 * b11
			c0 += a4 * b8
			c1 += a4 * b9
			c2 += a4 * b10
			local c3 = a4 * b11
			c0 += a5 * b7
			c1 += a5 * b8
			c2 += a5 * b9
			c3 += a5 * b10
			c0 += a6 * b6
			c1 += a6 * b7
			c2 += a6 * b8
			c3 += a6 * b9
			c0 += a7 * b5
			c1 += a7 * b6
			c2 += a7 * b7
			c3 += a7 * b8
			c0 += a8 * b4
			c1 += a8 * b5
			c2 += a8 * b6
			c3 += a8 * b7
			c0 += a9 * b3
			c1 += a9 * b4
			c2 += a9 * b5
			c3 += a9 * b6
			c0 += a10 * b2
			c1 += a10 * b3
			c2 += a10 * b4
			c3 += a10 * b5
			c0 += a11 * b1
			c1 += a11 * b2
			c2 += a11 * b3
			c3 += a11 * b4
			c0 = c0 * FOLD + a0 * b0
			c1 = c1 * FOLD + a0 * b1
			c2 = c2 * FOLD + a0 * b2
			c3 = c3 * FOLD + a0 * b3
			c1 += a1 * b0
			c2 += a1 * b1
			c3 += a1 * b2
			c2 += a2 * b0
			c3 += a2 * b1
			c3 += a3 * b0
			local c4 = a5 * b11
			c4 += a6 * b10
			local c5 = a6 * b11
			c4 += a7 * b9
			c5 += a7 * b10
			local c6 = a7 * b11
			c4 += a8 * b8
			c5 += a8 * b9
			c6 += a8 * b10
			local c7 = a8 * b11
			c4 += a9 * b7
			c5 += a9 * b8
			c6 += a9 * b9
			c7 += a9 * b10
			c4 += a10 * b6
			c5 += a10 * b7
			c6 += a10 * b8
			c7 += a10 * b9
			c4 += a11 * b5
			c5 += a11 * b6
			c6 += a11 * b7
			c7 += a11 * b8
			c4 = c4 * FOLD + a0 * b4
			c5 = c5 * FOLD + a0 * b5
			c6 = c6 * FOLD + a0 * b6
			c7 = c7 * FOLD + a0 * b7
			c4 += a1 * b3
			c5 += a1 * b4
			c6 += a1 * b5
			c7 += a1 * b6
			c4 += a2 * b2
			c5 += a2 * b3
			c6 += a2 * b4
			c7 += a2 * b5
			c4 += a3 * b1
			c5 += a3 * b2
			c6 += a3 * b3
			c7 += a3 * b4
			c4 += a4 * b0
			c5 += a4 * b1
			c6 += a4 * b2
			c7 += a4 * b3
			c5 += a5 * b0
			c6 += a5 * b1
			c7 += a5 * b2
			c6 += a6 * b0
			c7 += a6 * b1
			c7 += a7 * b0
			local c8 = a9 * b11
			c8 += a10 * b10
			local c9 = a10 * b11
			c8 += a11 * b9
			c9 += a11 * b10
			local c10 = a11 * b11
			c8 = c8 * FOLD + a0 * b8
			c9 = c9 * FOLD + a0 * b9
			c10 = c10 * FOLD + a0 * b10
			local c11 = a0 * b11
			c8 += a1 * b7
			c9 += a1 * b8
			c10 += a1 * b9
			c11 += a1 * b10
			c8 += a2 * b6
			c9 += a2 * b7
			c10 += a2 * b8
			c11 += a2 * b9
			c8 += a3 * b5
			c9 += a3 * b6
			c10 += a3 * b7
			c11 += a3 * b8
			c8 += a4 * b4
			c9 += a4 * b5
			c10 += a4 * b6
			c11 += a4 * b7
			c8 += a5 * b3
			c9 += a5 * b4
			c10 += a5 * b5
			c11 += a5 * b6
			c8 += a6 * b2
			c9 += a6 * b3
			c10 += a6 * b4
			c11 += a6 * b5
			c8 += a7 * b1
			c9 += a7 * b2
			c10 += a7 * b3
			c11 += a7 * b4
			c8 += a8 * b0
			c9 += a8 * b1
			c10 += a8 * b2
			c11 += a8 * b3
			c9 += a9 * b0
			c10 += a9 * b1
			c11 += a9 * b2
			c10 += a10 * b0
			c11 += a10 * b1
			c11 += a11 * b0

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1248, c0)
			writef64(w, 1256, c1)
			writef64(w, 1264, c2)
			writef64(w, 1272, c3)
			writef64(w, 1280, c4)
			writef64(w, 1288, c5)
			writef64(w, 1296, c6)
			writef64(w, 1304, c7)
			writef64(w, 1312, c8)
			writef64(w, 1320, c9)
			writef64(w, 1328, c10)
			writef64(w, 1336, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 672)
			local a1 = readf64(w, 680)
			local a2 = readf64(w, 688)
			local a3 = readf64(w, 696)
			local a4 = readf64(w, 704)
			local a5 = readf64(w, 712)
			local a6 = readf64(w, 720)
			local a7 = readf64(w, 728)
			local a8 = readf64(w, 736)
			local a9 = readf64(w, 744)
			local a10 = readf64(w, 752)
			local a11 = readf64(w, 760)
			local b0 = readf64(w, 576)
			local b1 = readf64(w, 584)
			local b2 = readf64(w, 592)
			local b3 = readf64(w, 600)
			local b4 = readf64(w, 608)
			local b5 = readf64(w, 616)
			local b6 = readf64(w, 624)
			local b7 = readf64(w, 632)
			local b8 = readf64(w, 640)
			local b9 = readf64(w, 648)
			local b10 = readf64(w, 656)
			local b11 = readf64(w, 664)
			local c0 = a1 * b11
			c0 += a2 * b10
			local c1 = a2 * b11
			c0 += a3 * b9
			c1 += a3 * b10
			local c2 = a3 * b11
			c0 += a4 * b8
			c1 += a4 * b9
			c2 += a4 * b10
			local c3 = a4 * b11
			c0 += a5 * b7
			c1 += a5 * b8
			c2 += a5 * b9
			c3 += a5 * b10
			c0 += a6 * b6
			c1 += a6 * b7
			c2 += a6 * b8
			c3 += a6 * b9
			c0 += a7 * b5
			c1 += a7 * b6
			c2 += a7 * b7
			c3 += a7 * b8
			c0 += a8 * b4
			c1 += a8 * b5
			c2 += a8 * b6
			c3 += a8 * b7
			c0 += a9 * b3
			c1 += a9 * b4
			c2 += a9 * b5
			c3 += a9 * b6
			c0 += a10 * b2
			c1 += a10 * b3
			c2 += a10 * b4
			c3 += a10 * b5
			c0 += a11 * b1
			c1 += a11 * b2
			c2 += a11 * b3
			c3 += a11 * b4
			c0 = c0 * FOLD + a0 * b0
			c1 = c1 * FOLD + a0 * b1
			c2 = c2 * FOLD + a0 * b2
			c3 = c3 * FOLD + a0 * b3
			c1 += a1 * b0
			c2 += a1 * b1
			c3 += a1 * b2
			c2 += a2 * b0
			c3 += a2 * b1
			c3 += a3 * b0
			local c4 = a5 * b11
			c4 += a6 * b10
			local c5 = a6 * b11
			c4 += a7 * b9
			c5 += a7 * b10
			local c6 = a7 * b11
			c4 += a8 * b8
			c5 += a8 * b9
			c6 += a8 * b10
			local c7 = a8 * b11
			c4 += a9 * b7
			c5 += a9 * b8
			c6 += a9 * b9
			c7 += a9 * b10
			c4 += a10 * b6
			c5 += a10 * b7
			c6 += a10 * b8
			c7 += a10 * b9
			c4 += a11 * b5
			c5 += a11 * b6
			c6 += a11 * b7
			c7 += a11 * b8
			c4 = c4 * FOLD + a0 * b4
			c5 = c5 * FOLD + a0 * b5
			c6 = c6 * FOLD + a0 * b6
			c7 = c7 * FOLD + a0 * b7
			c4 += a1 * b3
			c5 += a1 * b4
			c6 += a1 * b5
			c7 += a1 * b6
			c4 += a2 * b2
			c5 += a2 * b3
			c6 += a2 * b4
			c7 += a2 * b5
			c4 += a3 * b1
			c5 += a3 * b2
			c6 += a3 * b3
			c7 += a3 * b4
			c4 += a4 * b0
			c5 += a4 * b1
			c6 += a4 * b2
			c7 += a4 * b3
			c5 += a5 * b0
			c6 += a5 * b1
			c7 += a5 * b2
			c6 += a6 * b0
			c7 += a6 * b1
			c7 += a7 * b0
			local c8 = a9 * b11
			c8 += a10 * b10
			local c9 = a10 * b11
			c8 += a11 * b9
			c9 += a11 * b10
			local c10 = a11 * b11
			c8 = c8 * FOLD + a0 * b8
			c9 = c9 * FOLD + a0 * b9
			c10 = c10 * FOLD + a0 * b10
			local c11 = a0 * b11
			c8 += a1 * b7
			c9 += a1 * b8
			c10 += a1 * b9
			c11 += a1 * b10
			c8 += a2 * b6
			c9 += a2 * b7
			c10 += a2 * b8
			c11 += a2 * b9
			c8 += a3 * b5
			c9 += a3 * b6
			c10 += a3 * b7
			c11 += a3 * b8
			c8 += a4 * b4
			c9 += a4 * b5
			c10 += a4 * b6
			c11 += a4 * b7
			c8 += a5 * b3
			c9 += a5 * b4
			c10 += a5 * b5
			c11 += a5 * b6
			c8 += a6 * b2
			c9 += a6 * b3
			c10 += a6 * b4
			c11 += a6 * b5
			c8 += a7 * b1
			c9 += a7 * b2
			c10 += a7 * b3
			c11 += a7 * b4
			c8 += a8 * b0
			c9 += a8 * b1
			c10 += a8 * b2
			c11 += a8 * b3
			c9 += a9 * b0
			c10 += a9 * b1
			c11 += a9 * b2
			c10 += a10 * b0
			c11 += a10 * b1
			c11 += a11 * b0

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1344, c0)
			writef64(w, 1352, c1)
			writef64(w, 1360, c2)
			writef64(w, 1368, c3)
			writef64(w, 1376, c4)
			writef64(w, 1384, c5)
			writef64(w, 1392, c6)
			writef64(w, 1400, c7)
			writef64(w, 1408, c8)
			writef64(w, 1416, c9)
			writef64(w, 1424, c10)
			writef64(w, 1432, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 864)
			local a1 = readf64(w, 872)
			local a2 = readf64(w, 880)
			local a3 = readf64(w, 888)
			local a4 = readf64(w, 896)
			local a5 = readf64(w, 904)
			local a6 = readf64(w, 912)
			local a7 = readf64(w, 920)
			local a8 = readf64(w, 928)
			local a9 = readf64(w, 936)
			local a10 = readf64(w, 944)
			local a11 = readf64(w, 952)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1056, c0)
			writef64(w, 1064, c1)
			writef64(w, 1072, c2)
			writef64(w, 1080, c3)
			writef64(w, 1088, c4)
			writef64(w, 1096, c5)
			writef64(w, 1104, c6)
			writef64(w, 1112, c7)
			writef64(w, 1120, c8)
			writef64(w, 1128, c9)
			writef64(w, 1136, c10)
			writef64(w, 1144, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 960)
			local a1 = readf64(w, 968)
			local a2 = readf64(w, 976)
			local a3 = readf64(w, 984)
			local a4 = readf64(w, 992)
			local a5 = readf64(w, 1000)
			local a6 = readf64(w, 1008)
			local a7 = readf64(w, 1016)
			local a8 = readf64(w, 1024)
			local a9 = readf64(w, 1032)
			local a10 = readf64(w, 1040)
			local a11 = readf64(w, 1048)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1152, c0)
			writef64(w, 1160, c1)
			writef64(w, 1168, c2)
			writef64(w, 1176, c3)
			writef64(w, 1184, c4)
			writef64(w, 1192, c5)
			writef64(w, 1200, c6)
			writef64(w, 1208, c7)
			writef64(w, 1216, c8)
			writef64(w, 1224, c9)
			writef64(w, 1232, c10)
			writef64(w, 1240, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 1248) + readf64(w, 1344)
			local a1 = readf64(w, 1256) + readf64(w, 1352)
			local a2 = readf64(w, 1264) + readf64(w, 1360)
			local a3 = readf64(w, 1272) + readf64(w, 1368)
			local a4 = readf64(w, 1280) + readf64(w, 1376)
			local a5 = readf64(w, 1288) + readf64(w, 1384)
			local a6 = readf64(w, 1296) + readf64(w, 1392)
			local a7 = readf64(w, 1304) + readf64(w, 1400)
			local a8 = readf64(w, 1312) + readf64(w, 1408)
			local a9 = readf64(w, 1320) + readf64(w, 1416)
			local a10 = readf64(w, 1328) + readf64(w, 1424)
			local a11 = readf64(w, 1336) + readf64(w, 1432)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 288, c0)
			writef64(w, 296, c1)
			writef64(w, 304, c2)
			writef64(w, 312, c3)
			writef64(w, 320, c4)
			writef64(w, 328, c5)
			writef64(w, 336, c6)
			writef64(w, 344, c7)
			writef64(w, 352, c8)
			writef64(w, 360, c9)
			writef64(w, 368, c10)
			writef64(w, 376, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 1248) - readf64(w, 1344)
			local a1 = readf64(w, 1256) - readf64(w, 1352)
			local a2 = readf64(w, 1264) - readf64(w, 1360)
			local a3 = readf64(w, 1272) - readf64(w, 1368)
			local a4 = readf64(w, 1280) - readf64(w, 1376)
			local a5 = readf64(w, 1288) - readf64(w, 1384)
			local a6 = readf64(w, 1296) - readf64(w, 1392)
			local a7 = readf64(w, 1304) - readf64(w, 1400)
			local a8 = readf64(w, 1312) - readf64(w, 1408)
			local a9 = readf64(w, 1320) - readf64(w, 1416)
			local a10 = readf64(w, 1328) - readf64(w, 1424)
			local a11 = readf64(w, 1336) - readf64(w, 1432)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1440, c0)
			writef64(w, 1448, c1)
			writef64(w, 1456, c2)
			writef64(w, 1464, c3)
			writef64(w, 1472, c4)
			writef64(w, 1480, c5)
			writef64(w, 1488, c6)
			writef64(w, 1496, c7)
			writef64(w, 1504, c8)
			writef64(w, 1512, c9)
			writef64(w, 1520, c10)
			writef64(w, 1528, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 1440)
			local a1 = readf64(w, 1448)
			local a2 = readf64(w, 1456)
			local a3 = readf64(w, 1464)
			local a4 = readf64(w, 1472)
			local a5 = readf64(w, 1480)
			local a6 = readf64(w, 1488)
			local a7 = readf64(w, 1496)
			local a8 = readf64(w, 1504)
			local a9 = readf64(w, 1512)
			local a10 = readf64(w, 1520)
			local a11 = readf64(w, 1528)
			local b0 = readf64(w, 0)
			local b1 = readf64(w, 8)
			local b2 = readf64(w, 16)
			local b3 = readf64(w, 24)
			local b4 = readf64(w, 32)
			local b5 = readf64(w, 40)
			local b6 = readf64(w, 48)
			local b7 = readf64(w, 56)
			local b8 = readf64(w, 64)
			local b9 = readf64(w, 72)
			local b10 = readf64(w, 80)
			local b11 = readf64(w, 88)
			local c0 = a1 * b11
			c0 += a2 * b10
			local c1 = a2 * b11
			c0 += a3 * b9
			c1 += a3 * b10
			local c2 = a3 * b11
			c0 += a4 * b8
			c1 += a4 * b9
			c2 += a4 * b10
			local c3 = a4 * b11
			c0 += a5 * b7
			c1 += a5 * b8
			c2 += a5 * b9
			c3 += a5 * b10
			c0 += a6 * b6
			c1 += a6 * b7
			c2 += a6 * b8
			c3 += a6 * b9
			c0 += a7 * b5
			c1 += a7 * b6
			c2 += a7 * b7
			c3 += a7 * b8
			c0 += a8 * b4
			c1 += a8 * b5
			c2 += a8 * b6
			c3 += a8 * b7
			c0 += a9 * b3
			c1 += a9 * b4
			c2 += a9 * b5
			c3 += a9 * b6
			c0 += a10 * b2
			c1 += a10 * b3
			c2 += a10 * b4
			c3 += a10 * b5
			c0 += a11 * b1
			c1 += a11 * b2
			c2 += a11 * b3
			c3 += a11 * b4
			c0 = c0 * FOLD + a0 * b0
			c1 = c1 * FOLD + a0 * b1
			c2 = c2 * FOLD + a0 * b2
			c3 = c3 * FOLD + a0 * b3
			c1 += a1 * b0
			c2 += a1 * b1
			c3 += a1 * b2
			c2 += a2 * b0
			c3 += a2 * b1
			c3 += a3 * b0
			local c4 = a5 * b11
			c4 += a6 * b10
			local c5 = a6 * b11
			c4 += a7 * b9
			c5 += a7 * b10
			local c6 = a7 * b11
			c4 += a8 * b8
			c5 += a8 * b9
			c6 += a8 * b10
			local c7 = a8 * b11
			c4 += a9 * b7
			c5 += a9 * b8
			c6 += a9 * b9
			c7 += a9 * b10
			c4 += a10 * b6
			c5 += a10 * b7
			c6 += a10 * b8
			c7 += a10 * b9
			c4 += a11 * b5
			c5 += a11 * b6
			c6 += a11 * b7
			c7 += a11 * b8
			c4 = c4 * FOLD + a0 * b4
			c5 = c5 * FOLD + a0 * b5
			c6 = c6 * FOLD + a0 * b6
			c7 = c7 * FOLD + a0 * b7
			c4 += a1 * b3
			c5 += a1 * b4
			c6 += a1 * b5
			c7 += a1 * b6
			c4 += a2 * b2
			c5 += a2 * b3
			c6 += a2 * b4
			c7 += a2 * b5
			c4 += a3 * b1
			c5 += a3 * b2
			c6 += a3 * b3
			c7 += a3 * b4
			c4 += a4 * b0
			c5 += a4 * b1
			c6 += a4 * b2
			c7 += a4 * b3
			c5 += a5 * b0
			c6 += a5 * b1
			c7 += a5 * b2
			c6 += a6 * b0
			c7 += a6 * b1
			c7 += a7 * b0
			local c8 = a9 * b11
			c8 += a10 * b10
			local c9 = a10 * b11
			c8 += a11 * b9
			c9 += a11 * b10
			local c10 = a11 * b11
			c8 = c8 * FOLD + a0 * b8
			c9 = c9 * FOLD + a0 * b9
			c10 = c10 * FOLD + a0 * b10
			local c11 = a0 * b11
			c8 += a1 * b7
			c9 += a1 * b8
			c10 += a1 * b9
			c11 += a1 * b10
			c8 += a2 * b6
			c9 += a2 * b7
			c10 += a2 * b8
			c11 += a2 * b9
			c8 += a3 * b5
			c9 += a3 * b6
			c10 += a3 * b7
			c11 += a3 * b8
			c8 += a4 * b4
			c9 += a4 * b5
			c10 += a4 * b6
			c11 += a4 * b7
			c8 += a5 * b3
			c9 += a5 * b4
			c10 += a5 * b5
			c11 += a5 * b6
			c8 += a6 * b2
			c9 += a6 * b3
			c10 += a6 * b4
			c11 += a6 * b5
			c8 += a7 * b1
			c9 += a7 * b2
			c10 += a7 * b3
			c11 += a7 * b4
			c8 += a8 * b0
			c9 += a8 * b1
			c10 += a8 * b2
			c11 += a8 * b3
			c9 += a9 * b0
			c10 += a9 * b1
			c11 += a9 * b2
			c10 += a10 * b0
			c11 += a10 * b1
			c11 += a11 * b0

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 384, c0)
			writef64(w, 392, c1)
			writef64(w, 400, c2)
			writef64(w, 408, c3)
			writef64(w, 416, c4)
			writef64(w, 424, c5)
			writef64(w, 432, c6)
			writef64(w, 440, c7)
			writef64(w, 448, c8)
			writef64(w, 456, c9)
			writef64(w, 464, c10)
			writef64(w, 472, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 1056)
			local a1 = readf64(w, 1064)
			local a2 = readf64(w, 1072)
			local a3 = readf64(w, 1080)
			local a4 = readf64(w, 1088)
			local a5 = readf64(w, 1096)
			local a6 = readf64(w, 1104)
			local a7 = readf64(w, 1112)
			local a8 = readf64(w, 1120)
			local a9 = readf64(w, 1128)
			local a10 = readf64(w, 1136)
			local a11 = readf64(w, 1144)
			local b0 = readf64(w, 1152)
			local b1 = readf64(w, 1160)
			local b2 = readf64(w, 1168)
			local b3 = readf64(w, 1176)
			local b4 = readf64(w, 1184)
			local b5 = readf64(w, 1192)
			local b6 = readf64(w, 1200)
			local b7 = readf64(w, 1208)
			local b8 = readf64(w, 1216)
			local b9 = readf64(w, 1224)
			local b10 = readf64(w, 1232)
			local b11 = readf64(w, 1240)
			local c0 = a1 * b11
			c0 += a2 * b10
			local c1 = a2 * b11
			c0 += a3 * b9
			c1 += a3 * b10
			local c2 = a3 * b11
			c0 += a4 * b8
			c1 += a4 * b9
			c2 += a4 * b10
			local c3 = a4 * b11
			c0 += a5 * b7
			c1 += a5 * b8
			c2 += a5 * b9
			c3 += a5 * b10
			c0 += a6 * b6
			c1 += a6 * b7
			c2 += a6 * b8
			c3 += a6 * b9
			c0 += a7 * b5
			c1 += a7 * b6
			c2 += a7 * b7
			c3 += a7 * b8
			c0 += a8 * b4
			c1 += a8 * b5
			c2 += a8 * b6
			c3 += a8 * b7
			c0 += a9 * b3
			c1 += a9 * b4
			c2 += a9 * b5
			c3 += a9 * b6
			c0 += a10 * b2
			c1 += a10 * b3
			c2 += a10 * b4
			c3 += a10 * b5
			c0 += a11 * b1
			c1 += a11 * b2
			c2 += a11 * b3
			c3 += a11 * b4
			c0 = c0 * FOLD + a0 * b0
			c1 = c1 * FOLD + a0 * b1
			c2 = c2 * FOLD + a0 * b2
			c3 = c3 * FOLD + a0 * b3
			c1 += a1 * b0
			c2 += a1 * b1
			c3 += a1 * b2
			c2 += a2 * b0
			c3 += a2 * b1
			c3 += a3 * b0
			local c4 = a5 * b11
			c4 += a6 * b10
			local c5 = a6 * b11
			c4 += a7 * b9
			c5 += a7 * b10
			local c6 = a7 * b11
			c4 += a8 * b8
			c5 += a8 * b9
			c6 += a8 * b10
			local c7 = a8 * b11
			c4 += a9 * b7
			c5 += a9 * b8
			c6 += a9 * b9
			c7 += a9 * b10
			c4 += a10 * b6
			c5 += a10 * b7
			c6 += a10 * b8
			c7 += a10 * b9
			c4 += a11 * b5
			c5 += a11 * b6
			c6 += a11 * b7
			c7 += a11 * b8
			c4 = c4 * FOLD + a0 * b4
			c5 = c5 * FOLD + a0 * b5
			c6 = c6 * FOLD + a0 * b6
			c7 = c7 * FOLD + a0 * b7
			c4 += a1 * b3
			c5 += a1 * b4
			c6 += a1 * b5
			c7 += a1 * b6
			c4 += a2 * b2
			c5 += a2 * b3
			c6 += a2 * b4
			c7 += a2 * b5
			c4 += a3 * b1
			c5 += a3 * b2
			c6 += a3 * b3
			c7 += a3 * b4
			c4 += a4 * b0
			c5 += a4 * b1
			c6 += a4 * b2
			c7 += a4 * b3
			c5 += a5 * b0
			c6 += a5 * b1
			c7 += a5 * b2
			c6 += a6 * b0
			c7 += a6 * b1
			c7 += a7 * b0
			local c8 = a9 * b11
			c8 += a10 * b10
			local c9 = a10 * b11
			c8 += a11 * b9
			c9 += a11 * b10
			local c10 = a11 * b11
			c8 = c8 * FOLD + a0 * b8
			c9 = c9 * FOLD + a0 * b9
			c10 = c10 * FOLD + a0 * b10
			local c11 = a0 * b11
			c8 += a1 * b7
			c9 += a1 * b8
			c10 += a1 * b9
			c11 += a1 * b10
			c8 += a2 * b6
			c9 += a2 * b7
			c10 += a2 * b8
			c11 += a2 * b9
			c8 += a3 * b5
			c9 += a3 * b6
			c10 += a3 * b7
			c11 += a3 * b8
			c8 += a4 * b4
			c9 += a4 * b5
			c10 += a4 * b6
			c11 += a4 * b7
			c8 += a5 * b3
			c9 += a5 * b4
			c10 += a5 * b5
			c11 += a5 * b6
			c8 += a6 * b2
			c9 += a6 * b3
			c10 += a6 * b4
			c11 += a6 * b5
			c8 += a7 * b1
			c9 += a7 * b2
			c10 += a7 * b3
			c11 += a7 * b4
			c8 += a8 * b0
			c9 += a8 * b1
			c10 += a8 * b2
			c11 += a8 * b3
			c9 += a9 * b0
			c10 += a9 * b1
			c11 += a9 * b2
			c10 += a10 * b0
			c11 += a10 * b1
			c11 += a11 * b0

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 96, c0)
			writef64(w, 104, c1)
			writef64(w, 112, c2)
			writef64(w, 120, c3)
			writef64(w, 128, c4)
			writef64(w, 136, c5)
			writef64(w, 144, c6)
			writef64(w, 152, c7)
			writef64(w, 160, c8)
			writef64(w, 168, c9)
			writef64(w, 176, c10)
			writef64(w, 184, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local c0 = (readf64(w, 1056) - readf64(w, 1152)) * 121665
			local c1 = (readf64(w, 1064) - readf64(w, 1160)) * 121665
			local c2 = (readf64(w, 1072) - readf64(w, 1168)) * 121665
			local c3 = (readf64(w, 1080) - readf64(w, 1176)) * 121665
			local c4 = (readf64(w, 1088) - readf64(w, 1184)) * 121665
			local c5 = (readf64(w, 1096) - readf64(w, 1192)) * 121665
			local c6 = (readf64(w, 1104) - readf64(w, 1200)) * 121665
			local c7 = (readf64(w, 1112) - readf64(w, 1208)) * 121665
			local c8 = (readf64(w, 1120) - readf64(w, 1216)) * 121665
			local c9 = (readf64(w, 1128) - readf64(w, 1224)) * 121665
			local c10 = (readf64(w, 1136) - readf64(w, 1232)) * 121665
			local c11 = (readf64(w, 1144) - readf64(w, 1240)) * 121665

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 1536, c0 + readf64(w, 1056))
			writef64(w, 1544, c1 + readf64(w, 1064))
			writef64(w, 1552, c2 + readf64(w, 1072))
			writef64(w, 1560, c3 + readf64(w, 1080))
			writef64(w, 1568, c4 + readf64(w, 1088))
			writef64(w, 1576, c5 + readf64(w, 1096))
			writef64(w, 1584, c6 + readf64(w, 1104))
			writef64(w, 1592, c7 + readf64(w, 1112))
			writef64(w, 1600, c8 + readf64(w, 1120))
			writef64(w, 1608, c9 + readf64(w, 1128))
			writef64(w, 1616, c10 + readf64(w, 1136))
			writef64(w, 1624, c11 + readf64(w, 1144))
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 1056) - readf64(w, 1152)
			local a1 = readf64(w, 1064) - readf64(w, 1160)
			local a2 = readf64(w, 1072) - readf64(w, 1168)
			local a3 = readf64(w, 1080) - readf64(w, 1176)
			local a4 = readf64(w, 1088) - readf64(w, 1184)
			local a5 = readf64(w, 1096) - readf64(w, 1192)
			local a6 = readf64(w, 1104) - readf64(w, 1200)
			local a7 = readf64(w, 1112) - readf64(w, 1208)
			local a8 = readf64(w, 1120) - readf64(w, 1216)
			local a9 = readf64(w, 1128) - readf64(w, 1224)
			local a10 = readf64(w, 1136) - readf64(w, 1232)
			local a11 = readf64(w, 1144) - readf64(w, 1240)
			local b0 = readf64(w, 1536)
			local b1 = readf64(w, 1544)
			local b2 = readf64(w, 1552)
			local b3 = readf64(w, 1560)
			local b4 = readf64(w, 1568)
			local b5 = readf64(w, 1576)
			local b6 = readf64(w, 1584)
			local b7 = readf64(w, 1592)
			local b8 = readf64(w, 1600)
			local b9 = readf64(w, 1608)
			local b10 = readf64(w, 1616)
			local b11 = readf64(w, 1624)
			local c0 = a1 * b11
			c0 += a2 * b10
			local c1 = a2 * b11
			c0 += a3 * b9
			c1 += a3 * b10
			local c2 = a3 * b11
			c0 += a4 * b8
			c1 += a4 * b9
			c2 += a4 * b10
			local c3 = a4 * b11
			c0 += a5 * b7
			c1 += a5 * b8
			c2 += a5 * b9
			c3 += a5 * b10
			c0 += a6 * b6
			c1 += a6 * b7
			c2 += a6 * b8
			c3 += a6 * b9
			c0 += a7 * b5
			c1 += a7 * b6
			c2 += a7 * b7
			c3 += a7 * b8
			c0 += a8 * b4
			c1 += a8 * b5
			c2 += a8 * b6
			c3 += a8 * b7
			c0 += a9 * b3
			c1 += a9 * b4
			c2 += a9 * b5
			c3 += a9 * b6
			c0 += a10 * b2
			c1 += a10 * b3
			c2 += a10 * b4
			c3 += a10 * b5
			c0 += a11 * b1
			c1 += a11 * b2
			c2 += a11 * b3
			c3 += a11 * b4
			c0 = c0 * FOLD + a0 * b0
			c1 = c1 * FOLD + a0 * b1
			c2 = c2 * FOLD + a0 * b2
			c3 = c3 * FOLD + a0 * b3
			c1 += a1 * b0
			c2 += a1 * b1
			c3 += a1 * b2
			c2 += a2 * b0
			c3 += a2 * b1
			c3 += a3 * b0
			local c4 = a5 * b11
			c4 += a6 * b10
			local c5 = a6 * b11
			c4 += a7 * b9
			c5 += a7 * b10
			local c6 = a7 * b11
			c4 += a8 * b8
			c5 += a8 * b9
			c6 += a8 * b10
			local c7 = a8 * b11
			c4 += a9 * b7
			c5 += a9 * b8
			c6 += a9 * b9
			c7 += a9 * b10
			c4 += a10 * b6
			c5 += a10 * b7
			c6 += a10 * b8
			c7 += a10 * b9
			c4 += a11 * b5
			c5 += a11 * b6
			c6 += a11 * b7
			c7 += a11 * b8
			c4 = c4 * FOLD + a0 * b4
			c5 = c5 * FOLD + a0 * b5
			c6 = c6 * FOLD + a0 * b6
			c7 = c7 * FOLD + a0 * b7
			c4 += a1 * b3
			c5 += a1 * b4
			c6 += a1 * b5
			c7 += a1 * b6
			c4 += a2 * b2
			c5 += a2 * b3
			c6 += a2 * b4
			c7 += a2 * b5
			c4 += a3 * b1
			c5 += a3 * b2
			c6 += a3 * b3
			c7 += a3 * b4
			c4 += a4 * b0
			c5 += a4 * b1
			c6 += a4 * b2
			c7 += a4 * b3
			c5 += a5 * b0
			c6 += a5 * b1
			c7 += a5 * b2
			c6 += a6 * b0
			c7 += a6 * b1
			c7 += a7 * b0
			local c8 = a9 * b11
			c8 += a10 * b10
			local c9 = a10 * b11
			c8 += a11 * b9
			c9 += a11 * b10
			local c10 = a11 * b11
			c8 = c8 * FOLD + a0 * b8
			c9 = c9 * FOLD + a0 * b9
			c10 = c10 * FOLD + a0 * b10
			local c11 = a0 * b11
			c8 += a1 * b7
			c9 += a1 * b8
			c10 += a1 * b9
			c11 += a1 * b10
			c8 += a2 * b6
			c9 += a2 * b7
			c10 += a2 * b8
			c11 += a2 * b9
			c8 += a3 * b5
			c9 += a3 * b6
			c10 += a3 * b7
			c11 += a3 * b8
			c8 += a4 * b4
			c9 += a4 * b5
			c10 += a4 * b6
			c11 += a4 * b7
			c8 += a5 * b3
			c9 += a5 * b4
			c10 += a5 * b5
			c11 += a5 * b6
			c8 += a6 * b2
			c9 += a6 * b3
			c10 += a6 * b4
			c11 += a6 * b5
			c8 += a7 * b1
			c9 += a7 * b2
			c10 += a7 * b3
			c11 += a7 * b4
			c8 += a8 * b0
			c9 += a8 * b1
			c10 += a8 * b2
			c11 += a8 * b3
			c9 += a9 * b0
			c10 += a9 * b1
			c11 += a9 * b2
			c10 += a10 * b0
			c11 += a10 * b1
			c11 += a11 * b0

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 192, c0)
			writef64(w, 200, c1)
			writef64(w, 208, c2)
			writef64(w, 216, c3)
			writef64(w, 224, c4)
			writef64(w, 232, c5)
			writef64(w, 240, c6)
			writef64(w, 248, c7)
			writef64(w, 256, c8)
			writef64(w, 264, c9)
			writef64(w, 272, c10)
			writef64(w, 280, c11)
		end
	end
	buffer.copy(x, 0, w, 96, 96)
	buffer.copy(z, 0, w, 192, 96)
	buffer.fill(w, 0, 0)
end

local function exchange(scalar: buffer, peer: buffer, x: buffer, z: buffer)
	ladder(scalar, peer, x, z, 1632)
end

local function workspaceMul(w: buffer, dst: number, u: number, other: buffer, v: number)
	local a0 = readf64(w, u + 0)
	local a1 = readf64(w, u + 8)
	local a2 = readf64(w, u + 16)
	local a3 = readf64(w, u + 24)
	local a4 = readf64(w, u + 32)
	local a5 = readf64(w, u + 40)
	local a6 = readf64(w, u + 48)
	local a7 = readf64(w, u + 56)
	local a8 = readf64(w, u + 64)
	local a9 = readf64(w, u + 72)
	local a10 = readf64(w, u + 80)
	local a11 = readf64(w, u + 88)
	local b0 = readf64(other, v + 0)
	local b1 = readf64(other, v + 8)
	local b2 = readf64(other, v + 16)
	local b3 = readf64(other, v + 24)
	local b4 = readf64(other, v + 32)
	local b5 = readf64(other, v + 40)
	local b6 = readf64(other, v + 48)
	local b7 = readf64(other, v + 56)
	local b8 = readf64(other, v + 64)
	local b9 = readf64(other, v + 72)
	local b10 = readf64(other, v + 80)
	local b11 = readf64(other, v + 88)
	local c0 = a1 * b11
	c0 += a2 * b10
	local c1 = a2 * b11
	c0 += a3 * b9
	c1 += a3 * b10
	local c2 = a3 * b11
	c0 += a4 * b8
	c1 += a4 * b9
	c2 += a4 * b10
	local c3 = a4 * b11
	c0 += a5 * b7
	c1 += a5 * b8
	c2 += a5 * b9
	c3 += a5 * b10
	c0 += a6 * b6
	c1 += a6 * b7
	c2 += a6 * b8
	c3 += a6 * b9
	c0 += a7 * b5
	c1 += a7 * b6
	c2 += a7 * b7
	c3 += a7 * b8
	c0 += a8 * b4
	c1 += a8 * b5
	c2 += a8 * b6
	c3 += a8 * b7
	c0 += a9 * b3
	c1 += a9 * b4
	c2 += a9 * b5
	c3 += a9 * b6
	c0 += a10 * b2
	c1 += a10 * b3
	c2 += a10 * b4
	c3 += a10 * b5
	c0 += a11 * b1
	c1 += a11 * b2
	c2 += a11 * b3
	c3 += a11 * b4
	c0 = c0 * FOLD + a0 * b0
	c1 = c1 * FOLD + a0 * b1
	c2 = c2 * FOLD + a0 * b2
	c3 = c3 * FOLD + a0 * b3
	c1 += a1 * b0
	c2 += a1 * b1
	c3 += a1 * b2
	c2 += a2 * b0
	c3 += a2 * b1
	c3 += a3 * b0
	local c4 = a5 * b11
	c4 += a6 * b10
	local c5 = a6 * b11
	c4 += a7 * b9
	c5 += a7 * b10
	local c6 = a7 * b11
	c4 += a8 * b8
	c5 += a8 * b9
	c6 += a8 * b10
	local c7 = a8 * b11
	c4 += a9 * b7
	c5 += a9 * b8
	c6 += a9 * b9
	c7 += a9 * b10
	c4 += a10 * b6
	c5 += a10 * b7
	c6 += a10 * b8
	c7 += a10 * b9
	c4 += a11 * b5
	c5 += a11 * b6
	c6 += a11 * b7
	c7 += a11 * b8
	c4 = c4 * FOLD + a0 * b4
	c5 = c5 * FOLD + a0 * b5
	c6 = c6 * FOLD + a0 * b6
	c7 = c7 * FOLD + a0 * b7
	c4 += a1 * b3
	c5 += a1 * b4
	c6 += a1 * b5
	c7 += a1 * b6
	c4 += a2 * b2
	c5 += a2 * b3
	c6 += a2 * b4
	c7 += a2 * b5
	c4 += a3 * b1
	c5 += a3 * b2
	c6 += a3 * b3
	c7 += a3 * b4
	c4 += a4 * b0
	c5 += a4 * b1
	c6 += a4 * b2
	c7 += a4 * b3
	c5 += a5 * b0
	c6 += a5 * b1
	c7 += a5 * b2
	c6 += a6 * b0
	c7 += a6 * b1
	c7 += a7 * b0
	local c8 = a9 * b11
	c8 += a10 * b10
	local c9 = a10 * b11
	c8 += a11 * b9
	c9 += a11 * b10
	local c10 = a11 * b11
	c8 = c8 * FOLD + a0 * b8
	c9 = c9 * FOLD + a0 * b9
	c10 = c10 * FOLD + a0 * b10
	local c11 = a0 * b11
	c8 += a1 * b7
	c9 += a1 * b8
	c10 += a1 * b9
	c11 += a1 * b10
	c8 += a2 * b6
	c9 += a2 * b7
	c10 += a2 * b8
	c11 += a2 * b9
	c8 += a3 * b5
	c9 += a3 * b6
	c10 += a3 * b7
	c11 += a3 * b8
	c8 += a4 * b4
	c9 += a4 * b5
	c10 += a4 * b6
	c11 += a4 * b7
	c8 += a5 * b3
	c9 += a5 * b4
	c10 += a5 * b5
	c11 += a5 * b6
	c8 += a6 * b2
	c9 += a6 * b3
	c10 += a6 * b4
	c11 += a6 * b5
	c8 += a7 * b1
	c9 += a7 * b2
	c10 += a7 * b3
	c11 += a7 * b4
	c8 += a8 * b0
	c9 += a8 * b1
	c10 += a8 * b2
	c11 += a8 * b3
	c9 += a9 * b0
	c10 += a9 * b1
	c11 += a9 * b2
	c10 += a10 * b0
	c11 += a10 * b1
	c11 += a11 * b0

	local carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD
	carry = (c0 + ROUND_1) - ROUND_1
	c0 -= carry
	c1 += carry
	carry = (c6 + ROUND_7) - ROUND_7
	c6 -= carry
	c7 += carry
	carry = (c1 + ROUND_2) - ROUND_2
	c1 -= carry
	c2 += carry
	carry = (c7 + ROUND_8) - ROUND_8
	c7 -= carry
	c8 += carry
	carry = (c2 + ROUND_3) - ROUND_3
	c2 -= carry
	c3 += carry
	carry = (c8 + ROUND_9) - ROUND_9
	c8 -= carry
	c9 += carry
	carry = (c3 + ROUND_4) - ROUND_4
	c3 -= carry
	c4 += carry
	carry = (c9 + ROUND_10) - ROUND_10
	c9 -= carry
	c10 += carry
	carry = (c4 + ROUND_5) - ROUND_5
	c4 -= carry
	c5 += carry
	carry = (c10 + ROUND_11) - ROUND_11
	c10 -= carry
	c11 += carry
	carry = (c5 + ROUND_6) - ROUND_6
	c5 -= carry
	c6 += carry
	carry = (c11 + ROUND_12) - ROUND_12
	c11 -= carry
	c0 += carry * FOLD

	writef64(w, dst + 0, c0)
	writef64(w, dst + 8, c1)
	writef64(w, dst + 16, c2)
	writef64(w, dst + 24, c3)
	writef64(w, dst + 32, c4)
	writef64(w, dst + 40, c5)
	writef64(w, dst + 48, c6)
	writef64(w, dst + 56, c7)
	writef64(w, dst + 64, c8)
	writef64(w, dst + 72, c9)
	writef64(w, dst + 80, c10)
	writef64(w, dst + 88, c11)
end

local function doublePoint(w: buffer, keepT: boolean, fence: number, count: number)
	for step = 1, count do
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 0)
			local a1 = readf64(w, 8)
			local a2 = readf64(w, 16)
			local a3 = readf64(w, 24)
			local a4 = readf64(w, 32)
			local a5 = readf64(w, 40)
			local a6 = readf64(w, 48)
			local a7 = readf64(w, 56)
			local a8 = readf64(w, 64)
			local a9 = readf64(w, 72)
			local a10 = readf64(w, 80)
			local a11 = readf64(w, 88)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 384, c0)
			writef64(w, 392, c1)
			writef64(w, 400, c2)
			writef64(w, 408, c3)
			writef64(w, 416, c4)
			writef64(w, 424, c5)
			writef64(w, 432, c6)
			writef64(w, 440, c7)
			writef64(w, 448, c8)
			writef64(w, 456, c9)
			writef64(w, 464, c10)
			writef64(w, 472, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 96)
			local a1 = readf64(w, 104)
			local a2 = readf64(w, 112)
			local a3 = readf64(w, 120)
			local a4 = readf64(w, 128)
			local a5 = readf64(w, 136)
			local a6 = readf64(w, 144)
			local a7 = readf64(w, 152)
			local a8 = readf64(w, 160)
			local a9 = readf64(w, 168)
			local a10 = readf64(w, 176)
			local a11 = readf64(w, 184)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 480, c0)
			writef64(w, 488, c1)
			writef64(w, 496, c2)
			writef64(w, 504, c3)
			writef64(w, 512, c4)
			writef64(w, 520, c5)
			writef64(w, 528, c6)
			writef64(w, 536, c7)
			writef64(w, 544, c8)
			writef64(w, 552, c9)
			writef64(w, 560, c10)
			writef64(w, 568, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 192)
			local a1 = readf64(w, 200)
			local a2 = readf64(w, 208)
			local a3 = readf64(w, 216)
			local a4 = readf64(w, 224)
			local a5 = readf64(w, 232)
			local a6 = readf64(w, 240)
			local a7 = readf64(w, 248)
			local a8 = readf64(w, 256)
			local a9 = readf64(w, 264)
			local a10 = readf64(w, 272)
			local a11 = readf64(w, 280)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 576, c0)
			writef64(w, 584, c1)
			writef64(w, 592, c2)
			writef64(w, 600, c3)
			writef64(w, 608, c4)
			writef64(w, 616, c5)
			writef64(w, 624, c6)
			writef64(w, 632, c7)
			writef64(w, 640, c8)
			writef64(w, 648, c9)
			writef64(w, 656, c10)
			writef64(w, 664, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a0 = readf64(w, 0) + readf64(w, 96)
			local a1 = readf64(w, 8) + readf64(w, 104)
			local a2 = readf64(w, 16) + readf64(w, 112)
			local a3 = readf64(w, 24) + readf64(w, 120)
			local a4 = readf64(w, 32) + readf64(w, 128)
			local a5 = readf64(w, 40) + readf64(w, 136)
			local a6 = readf64(w, 48) + readf64(w, 144)
			local a7 = readf64(w, 56) + readf64(w, 152)
			local a8 = readf64(w, 64) + readf64(w, 160)
			local a9 = readf64(w, 72) + readf64(w, 168)
			local a10 = readf64(w, 80) + readf64(w, 176)
			local a11 = readf64(w, 88) + readf64(w, 184)
			local d0 = a0 * 2
			local d1 = a1 * 2
			local d2 = a2 * 2
			local d3 = a3 * 2
			local d4 = a4 * 2
			local d5 = a5 * 2
			local d6 = a6 * 2
			local d7 = a7 * 2
			local d8 = a8 * 2
			local d9 = a9 * 2
			local d10 = a10 * 2
			local c0 = d1 * a11
			c0 += d2 * a10
			local c1 = d2 * a11
			c0 += d3 * a9
			c1 += d3 * a10
			local c2 = d3 * a11
			c0 += d4 * a8
			c1 += d4 * a9
			c2 += d4 * a10
			local c3 = d4 * a11
			c0 += d5 * a7
			c1 += d5 * a8
			c2 += d5 * a9
			c3 += d5 * a10
			c0 += a6 * a6
			c1 += d6 * a7
			c2 += d6 * a8
			c3 += d6 * a9
			c2 += a7 * a7
			c3 += d7 * a8
			c0 = c0 * FOLD + a0 * a0
			c1 = c1 * FOLD + d0 * a1
			c2 = c2 * FOLD + d0 * a2
			c3 = c3 * FOLD + d0 * a3
			c2 += a1 * a1
			c3 += d1 * a2
			local c4 = d5 * a11
			c4 += d6 * a10
			local c5 = d6 * a11
			c4 += d7 * a9
			c5 += d7 * a10
			local c6 = d7 * a11
			c4 += a8 * a8
			c5 += d8 * a9
			c6 += d8 * a10
			local c7 = d8 * a11
			c6 += a9 * a9
			c7 += d9 * a10
			c4 = c4 * FOLD + d0 * a4
			c5 = c5 * FOLD + d0 * a5
			c6 = c6 * FOLD + d0 * a6
			c7 = c7 * FOLD + d0 * a7
			c4 += d1 * a3
			c5 += d1 * a4
			c6 += d1 * a5
			c7 += d1 * a6
			c4 += a2 * a2
			c5 += d2 * a3
			c6 += d2 * a4
			c7 += d2 * a5
			c6 += a3 * a3
			c7 += d3 * a4
			local c8 = d9 * a11
			c8 += a10 * a10
			local c9 = d10 * a11
			local c10 = a11 * a11
			c8 = c8 * FOLD + d0 * a8
			c9 = c9 * FOLD + d0 * a9
			c10 = c10 * FOLD + d0 * a10
			local c11 = d0 * a11
			c8 += d1 * a7
			c9 += d1 * a8
			c10 += d1 * a9
			c11 += d1 * a10
			c8 += d2 * a6
			c9 += d2 * a7
			c10 += d2 * a8
			c11 += d2 * a9
			c8 += d3 * a5
			c9 += d3 * a6
			c10 += d3 * a7
			c11 += d3 * a8
			c8 += a4 * a4
			c9 += d4 * a5
			c10 += d4 * a6
			c11 += d4 * a7
			c10 += a5 * a5
			c11 += d5 * a6

			local carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD
			carry = (c0 + ROUND_1) - ROUND_1
			c0 -= carry
			c1 += carry
			carry = (c6 + ROUND_7) - ROUND_7
			c6 -= carry
			c7 += carry
			carry = (c1 + ROUND_2) - ROUND_2
			c1 -= carry
			c2 += carry
			carry = (c7 + ROUND_8) - ROUND_8
			c7 -= carry
			c8 += carry
			carry = (c2 + ROUND_3) - ROUND_3
			c2 -= carry
			c3 += carry
			carry = (c8 + ROUND_9) - ROUND_9
			c8 -= carry
			c9 += carry
			carry = (c3 + ROUND_4) - ROUND_4
			c3 -= carry
			c4 += carry
			carry = (c9 + ROUND_10) - ROUND_10
			c9 -= carry
			c10 += carry
			carry = (c4 + ROUND_5) - ROUND_5
			c4 -= carry
			c5 += carry
			carry = (c10 + ROUND_11) - ROUND_11
			c10 -= carry
			c11 += carry
			carry = (c5 + ROUND_6) - ROUND_6
			c5 -= carry
			c6 += carry
			carry = (c11 + ROUND_12) - ROUND_12
			c11 -= carry
			c0 += carry * FOLD

			writef64(w, 768, c0)
			writef64(w, 776, c1)
			writef64(w, 784, c2)
			writef64(w, 792, c3)
			writef64(w, 800, c4)
			writef64(w, 808, c5)
			writef64(w, 816, c6)
			writef64(w, 824, c7)
			writef64(w, 832, c8)
			writef64(w, 840, c9)
			writef64(w, 848, c10)
			writef64(w, 856, c11)
		end
		buffer.writeu8(w, fence, 0)
		do
			local a, b = readf64(w, 384), readf64(w, 480)
			local sum, difference = a + b, a - b
			writef64(w, 1056, sum)
			writef64(w, 960, difference)
			writef64(w, 768, sum - readf64(w, 768))
			writef64(w, 864, 2 * readf64(w, 576) + difference)
		end
		do
			local a, b = readf64(w, 392), readf64(w, 488)
			local sum, difference = a + b, a - b
			writef64(w, 1064, sum)
			writef64(w, 968, difference)
			writef64(w, 776, sum - readf64(w, 776))
			writef64(w, 872, 2 * readf64(w, 584) + difference)
		end
		do
			local a, b = readf64(w, 400), readf64(w, 496)
			local sum, difference = a + b, a - b
			writef64(w, 1072, sum)
			writef64(w, 976, difference)
			writef64(w, 784, sum - readf64(w, 784))
			writef64(w, 880, 2 * readf64(w, 592) + difference)
		end
		do
			local a, b = readf64(w, 408), readf64(w, 504)
			local sum, difference = a + b, a - b
			writef64(w, 1080, sum)
			writef64(w, 984, difference)
			writef64(w, 792, sum - readf64(w, 792))
			writef64(w, 888, 2 * readf64(w, 600) + difference)
		end
		do
			local a, b = readf64(w, 416), readf64(w, 512)
			local sum, difference = a + b, a - b
			writef64(w, 1088, sum)
			writef64(w, 992, difference)
			writef64(w, 800, sum - readf64(w, 800))
			writef64(w, 896, 2 * readf64(w, 608) + difference)
		end
		do
			local a, b = readf64(w, 424), readf64(w, 520)
			local sum, difference = a + b, a - b
			writef64(w, 1096, sum)
			writef64(w, 1000, difference)
			writef64(w, 808, sum - readf64(w, 808))
			writef64(w, 904, 2 * readf64(w, 616) + difference)
		end
		do
			local a, b = readf64(w, 432), readf64(w, 528)
			local sum, difference = a + b, a - b
			writef64(w, 1104, sum)
			writef64(w, 1008, difference)
			writef64(w, 816, sum - readf64(w, 816))
			writef64(w, 912, 2 * readf64(w, 624) + difference)
		end
		do
			local a, b = readf64(w, 440), readf64(w, 536)
			local sum, difference = a + b, a - b
			writef64(w, 1112, sum)
			writef64(w, 1016, difference)
			writef64(w, 824, sum - readf64(w, 824))
			writef64(w, 920, 2 * readf64(w, 632) + difference)
		end
		do
			local a, b = readf64(w, 448), readf64(w, 544)
			local sum, difference = a + b, a - b
			writef64(w, 1120, sum)
			writef64(w, 1024, difference)
			writef64(w, 832, sum - readf64(w, 832))
			writef64(w, 928, 2 * readf64(w, 640) + difference)
		end
		do
			local a, b = readf64(w, 456), readf64(w, 552)
			local sum, difference = a + b, a - b
			writef64(w, 1128, sum)
			writef64(w, 1032, difference)
			writef64(w, 840, sum - readf64(w, 840))
			writef64(w, 936, 2 * readf64(w, 648) + difference)
		end
		do
			local a, b = readf64(w, 464), readf64(w, 560)
			local sum, difference = a + b, a - b
			writef64(w, 1136, sum)
			writef64(w, 1040, difference)
			writef64(w, 848, sum - readf64(w, 848))
			writef64(w, 944, 2 * readf64(w, 656) + difference)
		end
		do
			local a, b = readf64(w, 472), readf64(w, 568)
			local sum, difference = a + b, a - b
			writef64(w, 1144, sum)
			writef64(w, 1048, difference)
			writef64(w, 856, sum - readf64(w, 856))
			writef64(w, 952, 2 * readf64(w, 664) + difference)
		end
		workspaceMul(w, 0, 768, w, 864)
		workspaceMul(w, 96, 960, w, 1056)
		workspaceMul(w, 192, 864, w, 960)
		if keepT and step == count then
			workspaceMul(w, 288, 768, w, 1056)
		end
	end
end

local function addPoint(
	w: buffer,
	minus: buffer,
	plus: buffer,
	t2d: buffer,
	z2: buffer?,
	negative: boolean,
	keepT: boolean,
	fence: number
)
	buffer.writeu8(w, fence, 0)
	do
		local a0 = readf64(w, 96) - readf64(w, 0)
		local a1 = readf64(w, 104) - readf64(w, 8)
		local a2 = readf64(w, 112) - readf64(w, 16)
		local a3 = readf64(w, 120) - readf64(w, 24)
		local a4 = readf64(w, 128) - readf64(w, 32)
		local a5 = readf64(w, 136) - readf64(w, 40)
		local a6 = readf64(w, 144) - readf64(w, 48)
		local a7 = readf64(w, 152) - readf64(w, 56)
		local a8 = readf64(w, 160) - readf64(w, 64)
		local a9 = readf64(w, 168) - readf64(w, 72)
		local a10 = readf64(w, 176) - readf64(w, 80)
		local a11 = readf64(w, 184) - readf64(w, 88)
		local b0 = readf64(minus, 0)
		local b1 = readf64(minus, 8)
		local b2 = readf64(minus, 16)
		local b3 = readf64(minus, 24)
		local b4 = readf64(minus, 32)
		local b5 = readf64(minus, 40)
		local b6 = readf64(minus, 48)
		local b7 = readf64(minus, 56)
		local b8 = readf64(minus, 64)
		local b9 = readf64(minus, 72)
		local b10 = readf64(minus, 80)
		local b11 = readf64(minus, 88)
		local c0 = a1 * b11
		c0 += a2 * b10
		local c1 = a2 * b11
		c0 += a3 * b9
		c1 += a3 * b10
		local c2 = a3 * b11
		c0 += a4 * b8
		c1 += a4 * b9
		c2 += a4 * b10
		local c3 = a4 * b11
		c0 += a5 * b7
		c1 += a5 * b8
		c2 += a5 * b9
		c3 += a5 * b10
		c0 += a6 * b6
		c1 += a6 * b7
		c2 += a6 * b8
		c3 += a6 * b9
		c0 += a7 * b5
		c1 += a7 * b6
		c2 += a7 * b7
		c3 += a7 * b8
		c0 += a8 * b4
		c1 += a8 * b5
		c2 += a8 * b6
		c3 += a8 * b7
		c0 += a9 * b3
		c1 += a9 * b4
		c2 += a9 * b5
		c3 += a9 * b6
		c0 += a10 * b2
		c1 += a10 * b3
		c2 += a10 * b4
		c3 += a10 * b5
		c0 += a11 * b1
		c1 += a11 * b2
		c2 += a11 * b3
		c3 += a11 * b4
		c0 = c0 * FOLD + a0 * b0
		c1 = c1 * FOLD + a0 * b1
		c2 = c2 * FOLD + a0 * b2
		c3 = c3 * FOLD + a0 * b3
		c1 += a1 * b0
		c2 += a1 * b1
		c3 += a1 * b2
		c2 += a2 * b0
		c3 += a2 * b1
		c3 += a3 * b0
		local c4 = a5 * b11
		c4 += a6 * b10
		local c5 = a6 * b11
		c4 += a7 * b9
		c5 += a7 * b10
		local c6 = a7 * b11
		c4 += a8 * b8
		c5 += a8 * b9
		c6 += a8 * b10
		local c7 = a8 * b11
		c4 += a9 * b7
		c5 += a9 * b8
		c6 += a9 * b9
		c7 += a9 * b10
		c4 += a10 * b6
		c5 += a10 * b7
		c6 += a10 * b8
		c7 += a10 * b9
		c4 += a11 * b5
		c5 += a11 * b6
		c6 += a11 * b7
		c7 += a11 * b8
		c4 = c4 * FOLD + a0 * b4
		c5 = c5 * FOLD + a0 * b5
		c6 = c6 * FOLD + a0 * b6
		c7 = c7 * FOLD + a0 * b7
		c4 += a1 * b3
		c5 += a1 * b4
		c6 += a1 * b5
		c7 += a1 * b6
		c4 += a2 * b2
		c5 += a2 * b3
		c6 += a2 * b4
		c7 += a2 * b5
		c4 += a3 * b1
		c5 += a3 * b2
		c6 += a3 * b3
		c7 += a3 * b4
		c4 += a4 * b0
		c5 += a4 * b1
		c6 += a4 * b2
		c7 += a4 * b3
		c5 += a5 * b0
		c6 += a5 * b1
		c7 += a5 * b2
		c6 += a6 * b0
		c7 += a6 * b1
		c7 += a7 * b0
		local c8 = a9 * b11
		c8 += a10 * b10
		local c9 = a10 * b11
		c8 += a11 * b9
		c9 += a11 * b10
		local c10 = a11 * b11
		c8 = c8 * FOLD + a0 * b8
		c9 = c9 * FOLD + a0 * b9
		c10 = c10 * FOLD + a0 * b10
		local c11 = a0 * b11
		c8 += a1 * b7
		c9 += a1 * b8
		c10 += a1 * b9
		c11 += a1 * b10
		c8 += a2 * b6
		c9 += a2 * b7
		c10 += a2 * b8
		c11 += a2 * b9
		c8 += a3 * b5
		c9 += a3 * b6
		c10 += a3 * b7
		c11 += a3 * b8
		c8 += a4 * b4
		c9 += a4 * b5
		c10 += a4 * b6
		c11 += a4 * b7
		c8 += a5 * b3
		c9 += a5 * b4
		c10 += a5 * b5
		c11 += a5 * b6
		c8 += a6 * b2
		c9 += a6 * b3
		c10 += a6 * b4
		c11 += a6 * b5
		c8 += a7 * b1
		c9 += a7 * b2
		c10 += a7 * b3
		c11 += a7 * b4
		c8 += a8 * b0
		c9 += a8 * b1
		c10 += a8 * b2
		c11 += a8 * b3
		c9 += a9 * b0
		c10 += a9 * b1
		c11 += a9 * b2
		c10 += a10 * b0
		c11 += a10 * b1
		c11 += a11 * b0

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		writef64(w, 384, c0)
		writef64(w, 392, c1)
		writef64(w, 400, c2)
		writef64(w, 408, c3)
		writef64(w, 416, c4)
		writef64(w, 424, c5)
		writef64(w, 432, c6)
		writef64(w, 440, c7)
		writef64(w, 448, c8)
		writef64(w, 456, c9)
		writef64(w, 464, c10)
		writef64(w, 472, c11)
	end
	buffer.writeu8(w, fence, 0)
	do
		local a0 = readf64(w, 96) + readf64(w, 0)
		local a1 = readf64(w, 104) + readf64(w, 8)
		local a2 = readf64(w, 112) + readf64(w, 16)
		local a3 = readf64(w, 120) + readf64(w, 24)
		local a4 = readf64(w, 128) + readf64(w, 32)
		local a5 = readf64(w, 136) + readf64(w, 40)
		local a6 = readf64(w, 144) + readf64(w, 48)
		local a7 = readf64(w, 152) + readf64(w, 56)
		local a8 = readf64(w, 160) + readf64(w, 64)
		local a9 = readf64(w, 168) + readf64(w, 72)
		local a10 = readf64(w, 176) + readf64(w, 80)
		local a11 = readf64(w, 184) + readf64(w, 88)
		local b0 = readf64(plus, 0)
		local b1 = readf64(plus, 8)
		local b2 = readf64(plus, 16)
		local b3 = readf64(plus, 24)
		local b4 = readf64(plus, 32)
		local b5 = readf64(plus, 40)
		local b6 = readf64(plus, 48)
		local b7 = readf64(plus, 56)
		local b8 = readf64(plus, 64)
		local b9 = readf64(plus, 72)
		local b10 = readf64(plus, 80)
		local b11 = readf64(plus, 88)
		local c0 = a1 * b11
		c0 += a2 * b10
		local c1 = a2 * b11
		c0 += a3 * b9
		c1 += a3 * b10
		local c2 = a3 * b11
		c0 += a4 * b8
		c1 += a4 * b9
		c2 += a4 * b10
		local c3 = a4 * b11
		c0 += a5 * b7
		c1 += a5 * b8
		c2 += a5 * b9
		c3 += a5 * b10
		c0 += a6 * b6
		c1 += a6 * b7
		c2 += a6 * b8
		c3 += a6 * b9
		c0 += a7 * b5
		c1 += a7 * b6
		c2 += a7 * b7
		c3 += a7 * b8
		c0 += a8 * b4
		c1 += a8 * b5
		c2 += a8 * b6
		c3 += a8 * b7
		c0 += a9 * b3
		c1 += a9 * b4
		c2 += a9 * b5
		c3 += a9 * b6
		c0 += a10 * b2
		c1 += a10 * b3
		c2 += a10 * b4
		c3 += a10 * b5
		c0 += a11 * b1
		c1 += a11 * b2
		c2 += a11 * b3
		c3 += a11 * b4
		c0 = c0 * FOLD + a0 * b0
		c1 = c1 * FOLD + a0 * b1
		c2 = c2 * FOLD + a0 * b2
		c3 = c3 * FOLD + a0 * b3
		c1 += a1 * b0
		c2 += a1 * b1
		c3 += a1 * b2
		c2 += a2 * b0
		c3 += a2 * b1
		c3 += a3 * b0
		local c4 = a5 * b11
		c4 += a6 * b10
		local c5 = a6 * b11
		c4 += a7 * b9
		c5 += a7 * b10
		local c6 = a7 * b11
		c4 += a8 * b8
		c5 += a8 * b9
		c6 += a8 * b10
		local c7 = a8 * b11
		c4 += a9 * b7
		c5 += a9 * b8
		c6 += a9 * b9
		c7 += a9 * b10
		c4 += a10 * b6
		c5 += a10 * b7
		c6 += a10 * b8
		c7 += a10 * b9
		c4 += a11 * b5
		c5 += a11 * b6
		c6 += a11 * b7
		c7 += a11 * b8
		c4 = c4 * FOLD + a0 * b4
		c5 = c5 * FOLD + a0 * b5
		c6 = c6 * FOLD + a0 * b6
		c7 = c7 * FOLD + a0 * b7
		c4 += a1 * b3
		c5 += a1 * b4
		c6 += a1 * b5
		c7 += a1 * b6
		c4 += a2 * b2
		c5 += a2 * b3
		c6 += a2 * b4
		c7 += a2 * b5
		c4 += a3 * b1
		c5 += a3 * b2
		c6 += a3 * b3
		c7 += a3 * b4
		c4 += a4 * b0
		c5 += a4 * b1
		c6 += a4 * b2
		c7 += a4 * b3
		c5 += a5 * b0
		c6 += a5 * b1
		c7 += a5 * b2
		c6 += a6 * b0
		c7 += a6 * b1
		c7 += a7 * b0
		local c8 = a9 * b11
		c8 += a10 * b10
		local c9 = a10 * b11
		c8 += a11 * b9
		c9 += a11 * b10
		local c10 = a11 * b11
		c8 = c8 * FOLD + a0 * b8
		c9 = c9 * FOLD + a0 * b9
		c10 = c10 * FOLD + a0 * b10
		local c11 = a0 * b11
		c8 += a1 * b7
		c9 += a1 * b8
		c10 += a1 * b9
		c11 += a1 * b10
		c8 += a2 * b6
		c9 += a2 * b7
		c10 += a2 * b8
		c11 += a2 * b9
		c8 += a3 * b5
		c9 += a3 * b6
		c10 += a3 * b7
		c11 += a3 * b8
		c8 += a4 * b4
		c9 += a4 * b5
		c10 += a4 * b6
		c11 += a4 * b7
		c8 += a5 * b3
		c9 += a5 * b4
		c10 += a5 * b5
		c11 += a5 * b6
		c8 += a6 * b2
		c9 += a6 * b3
		c10 += a6 * b4
		c11 += a6 * b5
		c8 += a7 * b1
		c9 += a7 * b2
		c10 += a7 * b3
		c11 += a7 * b4
		c8 += a8 * b0
		c9 += a8 * b1
		c10 += a8 * b2
		c11 += a8 * b3
		c9 += a9 * b0
		c10 += a9 * b1
		c11 += a9 * b2
		c10 += a10 * b0
		c11 += a10 * b1
		c11 += a11 * b0

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		writef64(w, 480, c0)
		writef64(w, 488, c1)
		writef64(w, 496, c2)
		writef64(w, 504, c3)
		writef64(w, 512, c4)
		writef64(w, 520, c5)
		writef64(w, 528, c6)
		writef64(w, 536, c7)
		writef64(w, 544, c8)
		writef64(w, 552, c9)
		writef64(w, 560, c10)
		writef64(w, 568, c11)
	end
	buffer.writeu8(w, fence, 0)
	do
		local a0 = readf64(w, 288)
		local a1 = readf64(w, 296)
		local a2 = readf64(w, 304)
		local a3 = readf64(w, 312)
		local a4 = readf64(w, 320)
		local a5 = readf64(w, 328)
		local a6 = readf64(w, 336)
		local a7 = readf64(w, 344)
		local a8 = readf64(w, 352)
		local a9 = readf64(w, 360)
		local a10 = readf64(w, 368)
		local a11 = readf64(w, 376)
		local b0 = readf64(t2d, 0)
		local b1 = readf64(t2d, 8)
		local b2 = readf64(t2d, 16)
		local b3 = readf64(t2d, 24)
		local b4 = readf64(t2d, 32)
		local b5 = readf64(t2d, 40)
		local b6 = readf64(t2d, 48)
		local b7 = readf64(t2d, 56)
		local b8 = readf64(t2d, 64)
		local b9 = readf64(t2d, 72)
		local b10 = readf64(t2d, 80)
		local b11 = readf64(t2d, 88)
		local c0 = a1 * b11
		c0 += a2 * b10
		local c1 = a2 * b11
		c0 += a3 * b9
		c1 += a3 * b10
		local c2 = a3 * b11
		c0 += a4 * b8
		c1 += a4 * b9
		c2 += a4 * b10
		local c3 = a4 * b11
		c0 += a5 * b7
		c1 += a5 * b8
		c2 += a5 * b9
		c3 += a5 * b10
		c0 += a6 * b6
		c1 += a6 * b7
		c2 += a6 * b8
		c3 += a6 * b9
		c0 += a7 * b5
		c1 += a7 * b6
		c2 += a7 * b7
		c3 += a7 * b8
		c0 += a8 * b4
		c1 += a8 * b5
		c2 += a8 * b6
		c3 += a8 * b7
		c0 += a9 * b3
		c1 += a9 * b4
		c2 += a9 * b5
		c3 += a9 * b6
		c0 += a10 * b2
		c1 += a10 * b3
		c2 += a10 * b4
		c3 += a10 * b5
		c0 += a11 * b1
		c1 += a11 * b2
		c2 += a11 * b3
		c3 += a11 * b4
		c0 = c0 * FOLD + a0 * b0
		c1 = c1 * FOLD + a0 * b1
		c2 = c2 * FOLD + a0 * b2
		c3 = c3 * FOLD + a0 * b3
		c1 += a1 * b0
		c2 += a1 * b1
		c3 += a1 * b2
		c2 += a2 * b0
		c3 += a2 * b1
		c3 += a3 * b0
		local c4 = a5 * b11
		c4 += a6 * b10
		local c5 = a6 * b11
		c4 += a7 * b9
		c5 += a7 * b10
		local c6 = a7 * b11
		c4 += a8 * b8
		c5 += a8 * b9
		c6 += a8 * b10
		local c7 = a8 * b11
		c4 += a9 * b7
		c5 += a9 * b8
		c6 += a9 * b9
		c7 += a9 * b10
		c4 += a10 * b6
		c5 += a10 * b7
		c6 += a10 * b8
		c7 += a10 * b9
		c4 += a11 * b5
		c5 += a11 * b6
		c6 += a11 * b7
		c7 += a11 * b8
		c4 = c4 * FOLD + a0 * b4
		c5 = c5 * FOLD + a0 * b5
		c6 = c6 * FOLD + a0 * b6
		c7 = c7 * FOLD + a0 * b7
		c4 += a1 * b3
		c5 += a1 * b4
		c6 += a1 * b5
		c7 += a1 * b6
		c4 += a2 * b2
		c5 += a2 * b3
		c6 += a2 * b4
		c7 += a2 * b5
		c4 += a3 * b1
		c5 += a3 * b2
		c6 += a3 * b3
		c7 += a3 * b4
		c4 += a4 * b0
		c5 += a4 * b1
		c6 += a4 * b2
		c7 += a4 * b3
		c5 += a5 * b0
		c6 += a5 * b1
		c7 += a5 * b2
		c6 += a6 * b0
		c7 += a6 * b1
		c7 += a7 * b0
		local c8 = a9 * b11
		c8 += a10 * b10
		local c9 = a10 * b11
		c8 += a11 * b9
		c9 += a11 * b10
		local c10 = a11 * b11
		c8 = c8 * FOLD + a0 * b8
		c9 = c9 * FOLD + a0 * b9
		c10 = c10 * FOLD + a0 * b10
		local c11 = a0 * b11
		c8 += a1 * b7
		c9 += a1 * b8
		c10 += a1 * b9
		c11 += a1 * b10
		c8 += a2 * b6
		c9 += a2 * b7
		c10 += a2 * b8
		c11 += a2 * b9
		c8 += a3 * b5
		c9 += a3 * b6
		c10 += a3 * b7
		c11 += a3 * b8
		c8 += a4 * b4
		c9 += a4 * b5
		c10 += a4 * b6
		c11 += a4 * b7
		c8 += a5 * b3
		c9 += a5 * b4
		c10 += a5 * b5
		c11 += a5 * b6
		c8 += a6 * b2
		c9 += a6 * b3
		c10 += a6 * b4
		c11 += a6 * b5
		c8 += a7 * b1
		c9 += a7 * b2
		c10 += a7 * b3
		c11 += a7 * b4
		c8 += a8 * b0
		c9 += a8 * b1
		c10 += a8 * b2
		c11 += a8 * b3
		c9 += a9 * b0
		c10 += a9 * b1
		c11 += a9 * b2
		c10 += a10 * b0
		c11 += a10 * b1
		c11 += a11 * b0

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		writef64(w, 576, c0)
		writef64(w, 584, c1)
		writef64(w, 592, c2)
		writef64(w, 600, c3)
		writef64(w, 608, c4)
		writef64(w, 616, c5)
		writef64(w, 624, c6)
		writef64(w, 632, c7)
		writef64(w, 640, c8)
		writef64(w, 648, c9)
		writef64(w, 656, c10)
		writef64(w, 664, c11)
	end
	if not z2 then
		writef64(w, 672, 2 * readf64(w, 192))
		writef64(w, 680, 2 * readf64(w, 200))
		writef64(w, 688, 2 * readf64(w, 208))
		writef64(w, 696, 2 * readf64(w, 216))
		writef64(w, 704, 2 * readf64(w, 224))
		writef64(w, 712, 2 * readf64(w, 232))
		writef64(w, 720, 2 * readf64(w, 240))
		writef64(w, 728, 2 * readf64(w, 248))
		writef64(w, 736, 2 * readf64(w, 256))
		writef64(w, 744, 2 * readf64(w, 264))
		writef64(w, 752, 2 * readf64(w, 272))
		writef64(w, 760, 2 * readf64(w, 280))
	else
		workspaceMul(w, 672, 192, z2, 0)
	end
	buffer.writeu8(w, fence, 0)
	local sign = if negative then -1 else 1
	do
		local a, b, c, d = readf64(w, 384), readf64(w, 480), sign * readf64(w, 576), readf64(w, 672)
		writef64(w, 768, b - a)
		writef64(w, 1056, b + a)
		writef64(w, 864, d - c)
		writef64(w, 960, d + c)
	end
	do
		local a, b, c, d = readf64(w, 392), readf64(w, 488), sign * readf64(w, 584), readf64(w, 680)
		writef64(w, 776, b - a)
		writef64(w, 1064, b + a)
		writef64(w, 872, d - c)
		writef64(w, 968, d + c)
	end
	do
		local a, b, c, d = readf64(w, 400), readf64(w, 496), sign * readf64(w, 592), readf64(w, 688)
		writef64(w, 784, b - a)
		writef64(w, 1072, b + a)
		writef64(w, 880, d - c)
		writef64(w, 976, d + c)
	end
	do
		local a, b, c, d = readf64(w, 408), readf64(w, 504), sign * readf64(w, 600), readf64(w, 696)
		writef64(w, 792, b - a)
		writef64(w, 1080, b + a)
		writef64(w, 888, d - c)
		writef64(w, 984, d + c)
	end
	do
		local a, b, c, d = readf64(w, 416), readf64(w, 512), sign * readf64(w, 608), readf64(w, 704)
		writef64(w, 800, b - a)
		writef64(w, 1088, b + a)
		writef64(w, 896, d - c)
		writef64(w, 992, d + c)
	end
	do
		local a, b, c, d = readf64(w, 424), readf64(w, 520), sign * readf64(w, 616), readf64(w, 712)
		writef64(w, 808, b - a)
		writef64(w, 1096, b + a)
		writef64(w, 904, d - c)
		writef64(w, 1000, d + c)
	end
	do
		local a, b, c, d = readf64(w, 432), readf64(w, 528), sign * readf64(w, 624), readf64(w, 720)
		writef64(w, 816, b - a)
		writef64(w, 1104, b + a)
		writef64(w, 912, d - c)
		writef64(w, 1008, d + c)
	end
	do
		local a, b, c, d = readf64(w, 440), readf64(w, 536), sign * readf64(w, 632), readf64(w, 728)
		writef64(w, 824, b - a)
		writef64(w, 1112, b + a)
		writef64(w, 920, d - c)
		writef64(w, 1016, d + c)
	end
	do
		local a, b, c, d = readf64(w, 448), readf64(w, 544), sign * readf64(w, 640), readf64(w, 736)
		writef64(w, 832, b - a)
		writef64(w, 1120, b + a)
		writef64(w, 928, d - c)
		writef64(w, 1024, d + c)
	end
	do
		local a, b, c, d = readf64(w, 456), readf64(w, 552), sign * readf64(w, 648), readf64(w, 744)
		writef64(w, 840, b - a)
		writef64(w, 1128, b + a)
		writef64(w, 936, d - c)
		writef64(w, 1032, d + c)
	end
	do
		local a, b, c, d = readf64(w, 464), readf64(w, 560), sign * readf64(w, 656), readf64(w, 752)
		writef64(w, 848, b - a)
		writef64(w, 1136, b + a)
		writef64(w, 944, d - c)
		writef64(w, 1040, d + c)
	end
	do
		local a, b, c, d = readf64(w, 472), readf64(w, 568), sign * readf64(w, 664), readf64(w, 760)
		writef64(w, 856, b - a)
		writef64(w, 1144, b + a)
		writef64(w, 952, d - c)
		writef64(w, 1048, d + c)
	end
	buffer.writeu8(w, fence, 0)
	do
		local a0 = readf64(w, 768)
		local a1 = readf64(w, 776)
		local a2 = readf64(w, 784)
		local a3 = readf64(w, 792)
		local a4 = readf64(w, 800)
		local a5 = readf64(w, 808)
		local a6 = readf64(w, 816)
		local a7 = readf64(w, 824)
		local a8 = readf64(w, 832)
		local a9 = readf64(w, 840)
		local a10 = readf64(w, 848)
		local a11 = readf64(w, 856)
		local b0 = readf64(w, 864)
		local b1 = readf64(w, 872)
		local b2 = readf64(w, 880)
		local b3 = readf64(w, 888)
		local b4 = readf64(w, 896)
		local b5 = readf64(w, 904)
		local b6 = readf64(w, 912)
		local b7 = readf64(w, 920)
		local b8 = readf64(w, 928)
		local b9 = readf64(w, 936)
		local b10 = readf64(w, 944)
		local b11 = readf64(w, 952)
		local c0 = a1 * b11
		c0 += a2 * b10
		local c1 = a2 * b11
		c0 += a3 * b9
		c1 += a3 * b10
		local c2 = a3 * b11
		c0 += a4 * b8
		c1 += a4 * b9
		c2 += a4 * b10
		local c3 = a4 * b11
		c0 += a5 * b7
		c1 += a5 * b8
		c2 += a5 * b9
		c3 += a5 * b10
		c0 += a6 * b6
		c1 += a6 * b7
		c2 += a6 * b8
		c3 += a6 * b9
		c0 += a7 * b5
		c1 += a7 * b6
		c2 += a7 * b7
		c3 += a7 * b8
		c0 += a8 * b4
		c1 += a8 * b5
		c2 += a8 * b6
		c3 += a8 * b7
		c0 += a9 * b3
		c1 += a9 * b4
		c2 += a9 * b5
		c3 += a9 * b6
		c0 += a10 * b2
		c1 += a10 * b3
		c2 += a10 * b4
		c3 += a10 * b5
		c0 += a11 * b1
		c1 += a11 * b2
		c2 += a11 * b3
		c3 += a11 * b4
		c0 = c0 * FOLD + a0 * b0
		c1 = c1 * FOLD + a0 * b1
		c2 = c2 * FOLD + a0 * b2
		c3 = c3 * FOLD + a0 * b3
		c1 += a1 * b0
		c2 += a1 * b1
		c3 += a1 * b2
		c2 += a2 * b0
		c3 += a2 * b1
		c3 += a3 * b0
		local c4 = a5 * b11
		c4 += a6 * b10
		local c5 = a6 * b11
		c4 += a7 * b9
		c5 += a7 * b10
		local c6 = a7 * b11
		c4 += a8 * b8
		c5 += a8 * b9
		c6 += a8 * b10
		local c7 = a8 * b11
		c4 += a9 * b7
		c5 += a9 * b8
		c6 += a9 * b9
		c7 += a9 * b10
		c4 += a10 * b6
		c5 += a10 * b7
		c6 += a10 * b8
		c7 += a10 * b9
		c4 += a11 * b5
		c5 += a11 * b6
		c6 += a11 * b7
		c7 += a11 * b8
		c4 = c4 * FOLD + a0 * b4
		c5 = c5 * FOLD + a0 * b5
		c6 = c6 * FOLD + a0 * b6
		c7 = c7 * FOLD + a0 * b7
		c4 += a1 * b3
		c5 += a1 * b4
		c6 += a1 * b5
		c7 += a1 * b6
		c4 += a2 * b2
		c5 += a2 * b3
		c6 += a2 * b4
		c7 += a2 * b5
		c4 += a3 * b1
		c5 += a3 * b2
		c6 += a3 * b3
		c7 += a3 * b4
		c4 += a4 * b0
		c5 += a4 * b1
		c6 += a4 * b2
		c7 += a4 * b3
		c5 += a5 * b0
		c6 += a5 * b1
		c7 += a5 * b2
		c6 += a6 * b0
		c7 += a6 * b1
		c7 += a7 * b0
		local c8 = a9 * b11
		c8 += a10 * b10
		local c9 = a10 * b11
		c8 += a11 * b9
		c9 += a11 * b10
		local c10 = a11 * b11
		c8 = c8 * FOLD + a0 * b8
		c9 = c9 * FOLD + a0 * b9
		c10 = c10 * FOLD + a0 * b10
		local c11 = a0 * b11
		c8 += a1 * b7
		c9 += a1 * b8
		c10 += a1 * b9
		c11 += a1 * b10
		c8 += a2 * b6
		c9 += a2 * b7
		c10 += a2 * b8
		c11 += a2 * b9
		c8 += a3 * b5
		c9 += a3 * b6
		c10 += a3 * b7
		c11 += a3 * b8
		c8 += a4 * b4
		c9 += a4 * b5
		c10 += a4 * b6
		c11 += a4 * b7
		c8 += a5 * b3
		c9 += a5 * b4
		c10 += a5 * b5
		c11 += a5 * b6
		c8 += a6 * b2
		c9 += a6 * b3
		c10 += a6 * b4
		c11 += a6 * b5
		c8 += a7 * b1
		c9 += a7 * b2
		c10 += a7 * b3
		c11 += a7 * b4
		c8 += a8 * b0
		c9 += a8 * b1
		c10 += a8 * b2
		c11 += a8 * b3
		c9 += a9 * b0
		c10 += a9 * b1
		c11 += a9 * b2
		c10 += a10 * b0
		c11 += a10 * b1
		c11 += a11 * b0

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		writef64(w, 0, c0)
		writef64(w, 8, c1)
		writef64(w, 16, c2)
		writef64(w, 24, c3)
		writef64(w, 32, c4)
		writef64(w, 40, c5)
		writef64(w, 48, c6)
		writef64(w, 56, c7)
		writef64(w, 64, c8)
		writef64(w, 72, c9)
		writef64(w, 80, c10)
		writef64(w, 88, c11)
	end
	buffer.writeu8(w, fence, 0)
	do
		local a0 = readf64(w, 960)
		local a1 = readf64(w, 968)
		local a2 = readf64(w, 976)
		local a3 = readf64(w, 984)
		local a4 = readf64(w, 992)
		local a5 = readf64(w, 1000)
		local a6 = readf64(w, 1008)
		local a7 = readf64(w, 1016)
		local a8 = readf64(w, 1024)
		local a9 = readf64(w, 1032)
		local a10 = readf64(w, 1040)
		local a11 = readf64(w, 1048)
		local b0 = readf64(w, 1056)
		local b1 = readf64(w, 1064)
		local b2 = readf64(w, 1072)
		local b3 = readf64(w, 1080)
		local b4 = readf64(w, 1088)
		local b5 = readf64(w, 1096)
		local b6 = readf64(w, 1104)
		local b7 = readf64(w, 1112)
		local b8 = readf64(w, 1120)
		local b9 = readf64(w, 1128)
		local b10 = readf64(w, 1136)
		local b11 = readf64(w, 1144)
		local c0 = a1 * b11
		c0 += a2 * b10
		local c1 = a2 * b11
		c0 += a3 * b9
		c1 += a3 * b10
		local c2 = a3 * b11
		c0 += a4 * b8
		c1 += a4 * b9
		c2 += a4 * b10
		local c3 = a4 * b11
		c0 += a5 * b7
		c1 += a5 * b8
		c2 += a5 * b9
		c3 += a5 * b10
		c0 += a6 * b6
		c1 += a6 * b7
		c2 += a6 * b8
		c3 += a6 * b9
		c0 += a7 * b5
		c1 += a7 * b6
		c2 += a7 * b7
		c3 += a7 * b8
		c0 += a8 * b4
		c1 += a8 * b5
		c2 += a8 * b6
		c3 += a8 * b7
		c0 += a9 * b3
		c1 += a9 * b4
		c2 += a9 * b5
		c3 += a9 * b6
		c0 += a10 * b2
		c1 += a10 * b3
		c2 += a10 * b4
		c3 += a10 * b5
		c0 += a11 * b1
		c1 += a11 * b2
		c2 += a11 * b3
		c3 += a11 * b4
		c0 = c0 * FOLD + a0 * b0
		c1 = c1 * FOLD + a0 * b1
		c2 = c2 * FOLD + a0 * b2
		c3 = c3 * FOLD + a0 * b3
		c1 += a1 * b0
		c2 += a1 * b1
		c3 += a1 * b2
		c2 += a2 * b0
		c3 += a2 * b1
		c3 += a3 * b0
		local c4 = a5 * b11
		c4 += a6 * b10
		local c5 = a6 * b11
		c4 += a7 * b9
		c5 += a7 * b10
		local c6 = a7 * b11
		c4 += a8 * b8
		c5 += a8 * b9
		c6 += a8 * b10
		local c7 = a8 * b11
		c4 += a9 * b7
		c5 += a9 * b8
		c6 += a9 * b9
		c7 += a9 * b10
		c4 += a10 * b6
		c5 += a10 * b7
		c6 += a10 * b8
		c7 += a10 * b9
		c4 += a11 * b5
		c5 += a11 * b6
		c6 += a11 * b7
		c7 += a11 * b8
		c4 = c4 * FOLD + a0 * b4
		c5 = c5 * FOLD + a0 * b5
		c6 = c6 * FOLD + a0 * b6
		c7 = c7 * FOLD + a0 * b7
		c4 += a1 * b3
		c5 += a1 * b4
		c6 += a1 * b5
		c7 += a1 * b6
		c4 += a2 * b2
		c5 += a2 * b3
		c6 += a2 * b4
		c7 += a2 * b5
		c4 += a3 * b1
		c5 += a3 * b2
		c6 += a3 * b3
		c7 += a3 * b4
		c4 += a4 * b0
		c5 += a4 * b1
		c6 += a4 * b2
		c7 += a4 * b3
		c5 += a5 * b0
		c6 += a5 * b1
		c7 += a5 * b2
		c6 += a6 * b0
		c7 += a6 * b1
		c7 += a7 * b0
		local c8 = a9 * b11
		c8 += a10 * b10
		local c9 = a10 * b11
		c8 += a11 * b9
		c9 += a11 * b10
		local c10 = a11 * b11
		c8 = c8 * FOLD + a0 * b8
		c9 = c9 * FOLD + a0 * b9
		c10 = c10 * FOLD + a0 * b10
		local c11 = a0 * b11
		c8 += a1 * b7
		c9 += a1 * b8
		c10 += a1 * b9
		c11 += a1 * b10
		c8 += a2 * b6
		c9 += a2 * b7
		c10 += a2 * b8
		c11 += a2 * b9
		c8 += a3 * b5
		c9 += a3 * b6
		c10 += a3 * b7
		c11 += a3 * b8
		c8 += a4 * b4
		c9 += a4 * b5
		c10 += a4 * b6
		c11 += a4 * b7
		c8 += a5 * b3
		c9 += a5 * b4
		c10 += a5 * b5
		c11 += a5 * b6
		c8 += a6 * b2
		c9 += a6 * b3
		c10 += a6 * b4
		c11 += a6 * b5
		c8 += a7 * b1
		c9 += a7 * b2
		c10 += a7 * b3
		c11 += a7 * b4
		c8 += a8 * b0
		c9 += a8 * b1
		c10 += a8 * b2
		c11 += a8 * b3
		c9 += a9 * b0
		c10 += a9 * b1
		c11 += a9 * b2
		c10 += a10 * b0
		c11 += a10 * b1
		c11 += a11 * b0

		local carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD
		carry = (c0 + ROUND_1) - ROUND_1
		c0 -= carry
		c1 += carry
		carry = (c6 + ROUND_7) - ROUND_7
		c6 -= carry
		c7 += carry
		carry = (c1 + ROUND_2) - ROUND_2
		c1 -= carry
		c2 += carry
		carry = (c7 + ROUND_8) - ROUND_8
		c7 -= carry
		c8 += carry
		carry = (c2 + ROUND_3) - ROUND_3
		c2 -= carry
		c3 += carry
		carry = (c8 + ROUND_9) - ROUND_9
		c8 -= carry
		c9 += carry
		carry = (c3 + ROUND_4) - ROUND_4
		c3 -= carry
		c4 += carry
		carry = (c9 + ROUND_10) - ROUND_10
		c9 -= carry
		c10 += carry
		carry = (c4 + ROUND_5) - ROUND_5
		c4 -= carry
		c5 += carry
		carry = (c10 + ROUND_11) - ROUND_11
		c10 -= carry
		c11 += carry
		carry = (c5 + ROUND_6) - ROUND_6
		c5 -= carry
		c6 += carry
		carry = (c11 + ROUND_12) - ROUND_12
		c11 -= carry
		c0 += carry * FOLD

		writef64(w, 96, c0)
		writef64(w, 104, c1)
		writef64(w, 112, c2)
		writef64(w, 120, c3)
		writef64(w, 128, c4)
		writef64(w, 136, c5)
		writef64(w, 144, c6)
		writef64(w, 152, c7)
		writef64(w, 160, c8)
		writef64(w, 168, c9)
		writef64(w, 176, c10)
		writef64(w, 184, c11)
	end
	workspaceMul(w, 192, 864, w, 960)
	if keepT then
		workspaceMul(w, 288, 768, w, 1056)
	end
end

-- Scan every entry, then negate by exchanging plus and minus and flipping T.
local function choosePoint(minus: buffer, plus: buffer, t2d: buffer, comb: buffer, digit: number, negative: number)
	local f0 = bit32.rshift(bit32.bxor(0, digit) - 1, 31)
	local f1 = bit32.rshift(bit32.bxor(1, digit) - 1, 31)
	local f2 = bit32.rshift(bit32.bxor(2, digit) - 1, 31)
	local f3 = bit32.rshift(bit32.bxor(3, digit) - 1, 31)
	local f4 = bit32.rshift(bit32.bxor(4, digit) - 1, 31)
	local f5 = bit32.rshift(bit32.bxor(5, digit) - 1, 31)
	local f6 = bit32.rshift(bit32.bxor(6, digit) - 1, 31)
	local f7 = bit32.rshift(bit32.bxor(7, digit) - 1, 31)
	local f8 = bit32.rshift(bit32.bxor(8, digit) - 1, 31)
	local f9 = bit32.rshift(bit32.bxor(9, digit) - 1, 31)
	local f10 = bit32.rshift(bit32.bxor(10, digit) - 1, 31)
	local f11 = bit32.rshift(bit32.bxor(11, digit) - 1, 31)
	local f12 = bit32.rshift(bit32.bxor(12, digit) - 1, 31)
	local f13 = bit32.rshift(bit32.bxor(13, digit) - 1, 31)
	local f14 = bit32.rshift(bit32.bxor(14, digit) - 1, 31)
	local f15 = bit32.rshift(bit32.bxor(15, digit) - 1, 31)
	local p0 = f0 * readf64(comb, 0)
	local p1 = f0 * readf64(comb, 8)
	local p2 = f0 * readf64(comb, 16)
	local p3 = f0 * readf64(comb, 24)
	local p4 = f0 * readf64(comb, 32)
	local p5 = f0 * readf64(comb, 40)
	p0 += f1 * readf64(comb, 144)
	p1 += f1 * readf64(comb, 152)
	p2 += f1 * readf64(comb, 160)
	p3 += f1 * readf64(comb, 168)
	p4 += f1 * readf64(comb, 176)
	p5 += f1 * readf64(comb, 184)
	p0 += f2 * readf64(comb, 288)
	p1 += f2 * readf64(comb, 296)
	p2 += f2 * readf64(comb, 304)
	p3 += f2 * readf64(comb, 312)
	p4 += f2 * readf64(comb, 320)
	p5 += f2 * readf64(comb, 328)
	p0 += f3 * readf64(comb, 432)
	p1 += f3 * readf64(comb, 440)
	p2 += f3 * readf64(comb, 448)
	p3 += f3 * readf64(comb, 456)
	p4 += f3 * readf64(comb, 464)
	p5 += f3 * readf64(comb, 472)
	p0 += f4 * readf64(comb, 576)
	p1 += f4 * readf64(comb, 584)
	p2 += f4 * readf64(comb, 592)
	p3 += f4 * readf64(comb, 600)
	p4 += f4 * readf64(comb, 608)
	p5 += f4 * readf64(comb, 616)
	p0 += f5 * readf64(comb, 720)
	p1 += f5 * readf64(comb, 728)
	p2 += f5 * readf64(comb, 736)
	p3 += f5 * readf64(comb, 744)
	p4 += f5 * readf64(comb, 752)
	p5 += f5 * readf64(comb, 760)
	p0 += f6 * readf64(comb, 864)
	p1 += f6 * readf64(comb, 872)
	p2 += f6 * readf64(comb, 880)
	p3 += f6 * readf64(comb, 888)
	p4 += f6 * readf64(comb, 896)
	p5 += f6 * readf64(comb, 904)
	p0 += f7 * readf64(comb, 1008)
	p1 += f7 * readf64(comb, 1016)
	p2 += f7 * readf64(comb, 1024)
	p3 += f7 * readf64(comb, 1032)
	p4 += f7 * readf64(comb, 1040)
	p5 += f7 * readf64(comb, 1048)
	p0 += f8 * readf64(comb, 1152)
	p1 += f8 * readf64(comb, 1160)
	p2 += f8 * readf64(comb, 1168)
	p3 += f8 * readf64(comb, 1176)
	p4 += f8 * readf64(comb, 1184)
	p5 += f8 * readf64(comb, 1192)
	p0 += f9 * readf64(comb, 1296)
	p1 += f9 * readf64(comb, 1304)
	p2 += f9 * readf64(comb, 1312)
	p3 += f9 * readf64(comb, 1320)
	p4 += f9 * readf64(comb, 1328)
	p5 += f9 * readf64(comb, 1336)
	p0 += f10 * readf64(comb, 1440)
	p1 += f10 * readf64(comb, 1448)
	p2 += f10 * readf64(comb, 1456)
	p3 += f10 * readf64(comb, 1464)
	p4 += f10 * readf64(comb, 1472)
	p5 += f10 * readf64(comb, 1480)
	p0 += f11 * readf64(comb, 1584)
	p1 += f11 * readf64(comb, 1592)
	p2 += f11 * readf64(comb, 1600)
	p3 += f11 * readf64(comb, 1608)
	p4 += f11 * readf64(comb, 1616)
	p5 += f11 * readf64(comb, 1624)
	p0 += f12 * readf64(comb, 1728)
	p1 += f12 * readf64(comb, 1736)
	p2 += f12 * readf64(comb, 1744)
	p3 += f12 * readf64(comb, 1752)
	p4 += f12 * readf64(comb, 1760)
	p5 += f12 * readf64(comb, 1768)
	p0 += f13 * readf64(comb, 1872)
	p1 += f13 * readf64(comb, 1880)
	p2 += f13 * readf64(comb, 1888)
	p3 += f13 * readf64(comb, 1896)
	p4 += f13 * readf64(comb, 1904)
	p5 += f13 * readf64(comb, 1912)
	p0 += f14 * readf64(comb, 2016)
	p1 += f14 * readf64(comb, 2024)
	p2 += f14 * readf64(comb, 2032)
	p3 += f14 * readf64(comb, 2040)
	p4 += f14 * readf64(comb, 2048)
	p5 += f14 * readf64(comb, 2056)
	p0 += f15 * readf64(comb, 2160)
	p1 += f15 * readf64(comb, 2168)
	p2 += f15 * readf64(comb, 2176)
	p3 += f15 * readf64(comb, 2184)
	p4 += f15 * readf64(comb, 2192)
	p5 += f15 * readf64(comb, 2200)
	local m0 = f0 * readf64(comb, 48)
	local m1 = f0 * readf64(comb, 56)
	local m2 = f0 * readf64(comb, 64)
	local m3 = f0 * readf64(comb, 72)
	local m4 = f0 * readf64(comb, 80)
	local m5 = f0 * readf64(comb, 88)
	m0 += f1 * readf64(comb, 192)
	m1 += f1 * readf64(comb, 200)
	m2 += f1 * readf64(comb, 208)
	m3 += f1 * readf64(comb, 216)
	m4 += f1 * readf64(comb, 224)
	m5 += f1 * readf64(comb, 232)
	m0 += f2 * readf64(comb, 336)
	m1 += f2 * readf64(comb, 344)
	m2 += f2 * readf64(comb, 352)
	m3 += f2 * readf64(comb, 360)
	m4 += f2 * readf64(comb, 368)
	m5 += f2 * readf64(comb, 376)
	m0 += f3 * readf64(comb, 480)
	m1 += f3 * readf64(comb, 488)
	m2 += f3 * readf64(comb, 496)
	m3 += f3 * readf64(comb, 504)
	m4 += f3 * readf64(comb, 512)
	m5 += f3 * readf64(comb, 520)
	m0 += f4 * readf64(comb, 624)
	m1 += f4 * readf64(comb, 632)
	m2 += f4 * readf64(comb, 640)
	m3 += f4 * readf64(comb, 648)
	m4 += f4 * readf64(comb, 656)
	m5 += f4 * readf64(comb, 664)
	m0 += f5 * readf64(comb, 768)
	m1 += f5 * readf64(comb, 776)
	m2 += f5 * readf64(comb, 784)
	m3 += f5 * readf64(comb, 792)
	m4 += f5 * readf64(comb, 800)
	m5 += f5 * readf64(comb, 808)
	m0 += f6 * readf64(comb, 912)
	m1 += f6 * readf64(comb, 920)
	m2 += f6 * readf64(comb, 928)
	m3 += f6 * readf64(comb, 936)
	m4 += f6 * readf64(comb, 944)
	m5 += f6 * readf64(comb, 952)
	m0 += f7 * readf64(comb, 1056)
	m1 += f7 * readf64(comb, 1064)
	m2 += f7 * readf64(comb, 1072)
	m3 += f7 * readf64(comb, 1080)
	m4 += f7 * readf64(comb, 1088)
	m5 += f7 * readf64(comb, 1096)
	m0 += f8 * readf64(comb, 1200)
	m1 += f8 * readf64(comb, 1208)
	m2 += f8 * readf64(comb, 1216)
	m3 += f8 * readf64(comb, 1224)
	m4 += f8 * readf64(comb, 1232)
	m5 += f8 * readf64(comb, 1240)
	m0 += f9 * readf64(comb, 1344)
	m1 += f9 * readf64(comb, 1352)
	m2 += f9 * readf64(comb, 1360)
	m3 += f9 * readf64(comb, 1368)
	m4 += f9 * readf64(comb, 1376)
	m5 += f9 * readf64(comb, 1384)
	m0 += f10 * readf64(comb, 1488)
	m1 += f10 * readf64(comb, 1496)
	m2 += f10 * readf64(comb, 1504)
	m3 += f10 * readf64(comb, 1512)
	m4 += f10 * readf64(comb, 1520)
	m5 += f10 * readf64(comb, 1528)
	m0 += f11 * readf64(comb, 1632)
	m1 += f11 * readf64(comb, 1640)
	m2 += f11 * readf64(comb, 1648)
	m3 += f11 * readf64(comb, 1656)
	m4 += f11 * readf64(comb, 1664)
	m5 += f11 * readf64(comb, 1672)
	m0 += f12 * readf64(comb, 1776)
	m1 += f12 * readf64(comb, 1784)
	m2 += f12 * readf64(comb, 1792)
	m3 += f12 * readf64(comb, 1800)
	m4 += f12 * readf64(comb, 1808)
	m5 += f12 * readf64(comb, 1816)
	m0 += f13 * readf64(comb, 1920)
	m1 += f13 * readf64(comb, 1928)
	m2 += f13 * readf64(comb, 1936)
	m3 += f13 * readf64(comb, 1944)
	m4 += f13 * readf64(comb, 1952)
	m5 += f13 * readf64(comb, 1960)
	m0 += f14 * readf64(comb, 2064)
	m1 += f14 * readf64(comb, 2072)
	m2 += f14 * readf64(comb, 2080)
	m3 += f14 * readf64(comb, 2088)
	m4 += f14 * readf64(comb, 2096)
	m5 += f14 * readf64(comb, 2104)
	m0 += f15 * readf64(comb, 2208)
	m1 += f15 * readf64(comb, 2216)
	m2 += f15 * readf64(comb, 2224)
	m3 += f15 * readf64(comb, 2232)
	m4 += f15 * readf64(comb, 2240)
	m5 += f15 * readf64(comb, 2248)
	local t0 = f0 * readf64(comb, 96)
	local t1 = f0 * readf64(comb, 104)
	local t2 = f0 * readf64(comb, 112)
	local t3 = f0 * readf64(comb, 120)
	local t4 = f0 * readf64(comb, 128)
	local t5 = f0 * readf64(comb, 136)
	t0 += f1 * readf64(comb, 240)
	t1 += f1 * readf64(comb, 248)
	t2 += f1 * readf64(comb, 256)
	t3 += f1 * readf64(comb, 264)
	t4 += f1 * readf64(comb, 272)
	t5 += f1 * readf64(comb, 280)
	t0 += f2 * readf64(comb, 384)
	t1 += f2 * readf64(comb, 392)
	t2 += f2 * readf64(comb, 400)
	t3 += f2 * readf64(comb, 408)
	t4 += f2 * readf64(comb, 416)
	t5 += f2 * readf64(comb, 424)
	t0 += f3 * readf64(comb, 528)
	t1 += f3 * readf64(comb, 536)
	t2 += f3 * readf64(comb, 544)
	t3 += f3 * readf64(comb, 552)
	t4 += f3 * readf64(comb, 560)
	t5 += f3 * readf64(comb, 568)
	t0 += f4 * readf64(comb, 672)
	t1 += f4 * readf64(comb, 680)
	t2 += f4 * readf64(comb, 688)
	t3 += f4 * readf64(comb, 696)
	t4 += f4 * readf64(comb, 704)
	t5 += f4 * readf64(comb, 712)
	t0 += f5 * readf64(comb, 816)
	t1 += f5 * readf64(comb, 824)
	t2 += f5 * readf64(comb, 832)
	t3 += f5 * readf64(comb, 840)
	t4 += f5 * readf64(comb, 848)
	t5 += f5 * readf64(comb, 856)
	t0 += f6 * readf64(comb, 960)
	t1 += f6 * readf64(comb, 968)
	t2 += f6 * readf64(comb, 976)
	t3 += f6 * readf64(comb, 984)
	t4 += f6 * readf64(comb, 992)
	t5 += f6 * readf64(comb, 1000)
	t0 += f7 * readf64(comb, 1104)
	t1 += f7 * readf64(comb, 1112)
	t2 += f7 * readf64(comb, 1120)
	t3 += f7 * readf64(comb, 1128)
	t4 += f7 * readf64(comb, 1136)
	t5 += f7 * readf64(comb, 1144)
	t0 += f8 * readf64(comb, 1248)
	t1 += f8 * readf64(comb, 1256)
	t2 += f8 * readf64(comb, 1264)
	t3 += f8 * readf64(comb, 1272)
	t4 += f8 * readf64(comb, 1280)
	t5 += f8 * readf64(comb, 1288)
	t0 += f9 * readf64(comb, 1392)
	t1 += f9 * readf64(comb, 1400)
	t2 += f9 * readf64(comb, 1408)
	t3 += f9 * readf64(comb, 1416)
	t4 += f9 * readf64(comb, 1424)
	t5 += f9 * readf64(comb, 1432)
	t0 += f10 * readf64(comb, 1536)
	t1 += f10 * readf64(comb, 1544)
	t2 += f10 * readf64(comb, 1552)
	t3 += f10 * readf64(comb, 1560)
	t4 += f10 * readf64(comb, 1568)
	t5 += f10 * readf64(comb, 1576)
	t0 += f11 * readf64(comb, 1680)
	t1 += f11 * readf64(comb, 1688)
	t2 += f11 * readf64(comb, 1696)
	t3 += f11 * readf64(comb, 1704)
	t4 += f11 * readf64(comb, 1712)
	t5 += f11 * readf64(comb, 1720)
	t0 += f12 * readf64(comb, 1824)
	t1 += f12 * readf64(comb, 1832)
	t2 += f12 * readf64(comb, 1840)
	t3 += f12 * readf64(comb, 1848)
	t4 += f12 * readf64(comb, 1856)
	t5 += f12 * readf64(comb, 1864)
	t0 += f13 * readf64(comb, 1968)
	t1 += f13 * readf64(comb, 1976)
	t2 += f13 * readf64(comb, 1984)
	t3 += f13 * readf64(comb, 1992)
	t4 += f13 * readf64(comb, 2000)
	t5 += f13 * readf64(comb, 2008)
	t0 += f14 * readf64(comb, 2112)
	t1 += f14 * readf64(comb, 2120)
	t2 += f14 * readf64(comb, 2128)
	t3 += f14 * readf64(comb, 2136)
	t4 += f14 * readf64(comb, 2144)
	t5 += f14 * readf64(comb, 2152)
	t0 += f15 * readf64(comb, 2256)
	t1 += f15 * readf64(comb, 2264)
	t2 += f15 * readf64(comb, 2272)
	t3 += f15 * readf64(comb, 2280)
	t4 += f15 * readf64(comb, 2288)
	t5 += f15 * readf64(comb, 2296)
	local sign = 1 - 2 * negative
	do
		local delta = negative * (p0 - m0)
		do
			local pair = p0 - delta
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(plus, 0, pair - high)
			writef64(plus, 8, high * 0.125)
		end
		do
			local pair = m0 + delta
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(minus, 0, pair - high)
			writef64(minus, 8, high * 0.125)
		end
		do
			local pair = t0 * sign
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(t2d, 0, pair - high)
			writef64(t2d, 8, high * 0.125)
		end
	end
	do
		local delta = negative * (p1 - m1)
		do
			local pair = p1 - delta
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(plus, 16, pair - high)
			writef64(plus, 24, high * 0.125)
		end
		do
			local pair = m1 + delta
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(minus, 16, pair - high)
			writef64(minus, 24, high * 0.125)
		end
		do
			local pair = t1 * sign
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(t2d, 16, pair - high)
			writef64(t2d, 24, high * 0.125)
		end
	end
	do
		local delta = negative * (p2 - m2)
		do
			local pair = p2 - delta
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(plus, 32, pair - high)
			writef64(plus, 40, high * 0.125)
		end
		do
			local pair = m2 + delta
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(minus, 32, pair - high)
			writef64(minus, 40, high * 0.125)
		end
		do
			local pair = t2 * sign
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(t2d, 32, pair - high)
			writef64(t2d, 40, high * 0.125)
		end
	end
	do
		local delta = negative * (p3 - m3)
		do
			local pair = p3 - delta
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(plus, 48, pair - high)
			writef64(plus, 56, high * 0.125)
		end
		do
			local pair = m3 + delta
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(minus, 48, pair - high)
			writef64(minus, 56, high * 0.125)
		end
		do
			local pair = t3 * sign
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(t2d, 48, pair - high)
			writef64(t2d, 56, high * 0.125)
		end
	end
	do
		local delta = negative * (p4 - m4)
		do
			local pair = p4 - delta
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(plus, 64, pair - high)
			writef64(plus, 72, high * 0.125)
		end
		do
			local pair = m4 + delta
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(minus, 64, pair - high)
			writef64(minus, 72, high * 0.125)
		end
		do
			local pair = t4 * sign
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(t2d, 64, pair - high)
			writef64(t2d, 72, high * 0.125)
		end
	end
	do
		local delta = negative * (p5 - m5)
		do
			local pair = p5 - delta
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(plus, 80, pair - high)
			writef64(plus, 88, high * 0.125)
		end
		do
			local pair = m5 + delta
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(minus, 80, pair - high)
			writef64(minus, 88, high * 0.125)
		end
		do
			local pair = t5 * sign
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(t2d, 80, pair - high)
			writef64(t2d, 88, high * 0.125)
		end
	end
end

-- Direct indexing is only for public signature verification digits.
local function takeEntry(minus: buffer, plus: buffer, t2d: buffer, comb: buffer, at: number, negative: number)
	local p0 = readf64(comb, at + 0)
	local p1 = readf64(comb, at + 8)
	local p2 = readf64(comb, at + 16)
	local p3 = readf64(comb, at + 24)
	local p4 = readf64(comb, at + 32)
	local p5 = readf64(comb, at + 40)
	local m0 = readf64(comb, at + 48)
	local m1 = readf64(comb, at + 56)
	local m2 = readf64(comb, at + 64)
	local m3 = readf64(comb, at + 72)
	local m4 = readf64(comb, at + 80)
	local m5 = readf64(comb, at + 88)
	local t0 = readf64(comb, at + 96)
	local t1 = readf64(comb, at + 104)
	local t2 = readf64(comb, at + 112)
	local t3 = readf64(comb, at + 120)
	local t4 = readf64(comb, at + 128)
	local t5 = readf64(comb, at + 136)
	local sign = 1 - 2 * negative
	do
		local delta = negative * (p0 - m0)
		do
			local pair = p0 - delta
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(plus, 0, pair - high)
			writef64(plus, 8, high * 0.125)
		end
		do
			local pair = m0 + delta
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(minus, 0, pair - high)
			writef64(minus, 8, high * 0.125)
		end
		do
			local pair = t0 * sign
			local high = (pair + (1.5 * 2 ^ 77)) - (1.5 * 2 ^ 77)
			writef64(t2d, 0, pair - high)
			writef64(t2d, 8, high * 0.125)
		end
	end
	do
		local delta = negative * (p1 - m1)
		do
			local pair = p1 - delta
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(plus, 16, pair - high)
			writef64(plus, 24, high * 0.125)
		end
		do
			local pair = m1 + delta
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(minus, 16, pair - high)
			writef64(minus, 24, high * 0.125)
		end
		do
			local pair = t1 * sign
			local high = (pair + (1.5 * 2 ^ 119)) - (1.5 * 2 ^ 119)
			writef64(t2d, 16, pair - high)
			writef64(t2d, 24, high * 0.125)
		end
	end
	do
		local delta = negative * (p2 - m2)
		do
			local pair = p2 - delta
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(plus, 32, pair - high)
			writef64(plus, 40, high * 0.125)
		end
		do
			local pair = m2 + delta
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(minus, 32, pair - high)
			writef64(minus, 40, high * 0.125)
		end
		do
			local pair = t2 * sign
			local high = (pair + (1.5 * 2 ^ 162)) - (1.5 * 2 ^ 162)
			writef64(t2d, 32, pair - high)
			writef64(t2d, 40, high * 0.125)
		end
	end
	do
		local delta = negative * (p3 - m3)
		do
			local pair = p3 - delta
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(plus, 48, pair - high)
			writef64(plus, 56, high * 0.125)
		end
		do
			local pair = m3 + delta
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(minus, 48, pair - high)
			writef64(minus, 56, high * 0.125)
		end
		do
			local pair = t3 * sign
			local high = (pair + (1.5 * 2 ^ 204)) - (1.5 * 2 ^ 204)
			writef64(t2d, 48, pair - high)
			writef64(t2d, 56, high * 0.125)
		end
	end
	do
		local delta = negative * (p4 - m4)
		do
			local pair = p4 - delta
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(plus, 64, pair - high)
			writef64(plus, 72, high * 0.125)
		end
		do
			local pair = m4 + delta
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(minus, 64, pair - high)
			writef64(minus, 72, high * 0.125)
		end
		do
			local pair = t4 * sign
			local high = (pair + (1.5 * 2 ^ 247)) - (1.5 * 2 ^ 247)
			writef64(t2d, 64, pair - high)
			writef64(t2d, 72, high * 0.125)
		end
	end
	do
		local delta = negative * (p5 - m5)
		do
			local pair = p5 - delta
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(plus, 80, pair - high)
			writef64(plus, 88, high * 0.125)
		end
		do
			local pair = m5 + delta
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(minus, 80, pair - high)
			writef64(minus, 88, high * 0.125)
		end
		do
			local pair = t5 * sign
			local high = (pair + (1.5 * 2 ^ 289)) - (1.5 * 2 ^ 289)
			writef64(t2d, 80, pair - high)
			writef64(t2d, 88, high * 0.125)
		end
	end
end

-- Decode the low 255 bits, then balance the limbs around zero.
local function decode(bytes: buffer): buffer
	local out = element()
	writef64(out, 0, bit32.extract(buffer.readu32(bytes, 0), 0, 22) * 2 ^ 0)
	writef64(out, 8, bit32.extract(buffer.readu32(bytes, 2), 6, 21) * 2 ^ 22)
	writef64(out, 16, bit32.extract(buffer.readu32(bytes, 5), 3, 21) * 2 ^ 43)
	writef64(out, 24, bit32.extract(buffer.readu32(bytes, 8), 0, 21) * 2 ^ 64)
	writef64(out, 32, bit32.extract(buffer.readu32(bytes, 10), 5, 22) * 2 ^ 85)
	writef64(out, 40, bit32.extract(buffer.readu32(bytes, 13), 3, 21) * 2 ^ 107)
	writef64(out, 48, bit32.extract(buffer.readu32(bytes, 16), 0, 21) * 2 ^ 128)
	writef64(out, 56, bit32.extract(buffer.readu32(bytes, 18), 5, 21) * 2 ^ 149)
	writef64(out, 64, bit32.extract(buffer.readu32(bytes, 21), 2, 22) * 2 ^ 170)
	writef64(out, 72, bit32.extract(buffer.readu32(bytes, 24), 0, 21) * 2 ^ 192)
	writef64(out, 80, bit32.extract(buffer.readu32(bytes, 26), 5, 21) * 2 ^ 213)
	writef64(out, 88, bit32.extract(buffer.readu32(bytes, 28), 10, 21) * 2 ^ 234)
	scale(out, out, 1)
	return out
end

-- Canonical little-endian encoding. Keep the twelve digits in locals.
local function encode(a: buffer): buffer
	local a0 = readf64(a, 0) * 2 ^ -0
	local a1 = readf64(a, 8) * 2 ^ -22
	local a2 = readf64(a, 16) * 2 ^ -43
	local a3 = readf64(a, 24) * 2 ^ -64
	local a4 = readf64(a, 32) * 2 ^ -85
	local a5 = readf64(a, 40) * 2 ^ -107
	local a6 = readf64(a, 48) * 2 ^ -128
	local a7 = readf64(a, 56) * 2 ^ -149
	local a8 = readf64(a, 64) * 2 ^ -170
	local a9 = readf64(a, 72) * 2 ^ -192
	local a10 = readf64(a, 80) * 2 ^ -213
	local a11 = readf64(a, 88) * 2 ^ -234
	local carry = 0
	a0 += carry
	carry = math.floor(a0 * 2 ^ -22)
	a0 -= carry * 2 ^ 22
	a1 += carry
	carry = math.floor(a1 * 2 ^ -21)
	a1 -= carry * 2 ^ 21
	a2 += carry
	carry = math.floor(a2 * 2 ^ -21)
	a2 -= carry * 2 ^ 21
	a3 += carry
	carry = math.floor(a3 * 2 ^ -21)
	a3 -= carry * 2 ^ 21
	a4 += carry
	carry = math.floor(a4 * 2 ^ -22)
	a4 -= carry * 2 ^ 22
	a5 += carry
	carry = math.floor(a5 * 2 ^ -21)
	a5 -= carry * 2 ^ 21
	a6 += carry
	carry = math.floor(a6 * 2 ^ -21)
	a6 -= carry * 2 ^ 21
	a7 += carry
	carry = math.floor(a7 * 2 ^ -21)
	a7 -= carry * 2 ^ 21
	a8 += carry
	carry = math.floor(a8 * 2 ^ -22)
	a8 -= carry * 2 ^ 22
	a9 += carry
	carry = math.floor(a9 * 2 ^ -21)
	a9 -= carry * 2 ^ 21
	a10 += carry
	carry = math.floor(a10 * 2 ^ -21)
	a10 -= carry * 2 ^ 21
	a11 += carry
	carry = math.floor(a11 * 2 ^ -21)
	a11 -= carry * 2 ^ 21
	a0 += carry * 19
	carry = 0
	a0 += carry
	carry = math.floor(a0 * 2 ^ -22)
	a0 -= carry * 2 ^ 22
	a1 += carry
	carry = math.floor(a1 * 2 ^ -21)
	a1 -= carry * 2 ^ 21
	a2 += carry
	carry = math.floor(a2 * 2 ^ -21)
	a2 -= carry * 2 ^ 21
	a3 += carry
	carry = math.floor(a3 * 2 ^ -21)
	a3 -= carry * 2 ^ 21
	a4 += carry
	carry = math.floor(a4 * 2 ^ -22)
	a4 -= carry * 2 ^ 22
	a5 += carry
	carry = math.floor(a5 * 2 ^ -21)
	a5 -= carry * 2 ^ 21
	a6 += carry
	carry = math.floor(a6 * 2 ^ -21)
	a6 -= carry * 2 ^ 21
	a7 += carry
	carry = math.floor(a7 * 2 ^ -21)
	a7 -= carry * 2 ^ 21
	a8 += carry
	carry = math.floor(a8 * 2 ^ -22)
	a8 -= carry * 2 ^ 22
	a9 += carry
	carry = math.floor(a9 * 2 ^ -21)
	a9 -= carry * 2 ^ 21
	a10 += carry
	carry = math.floor(a10 * 2 ^ -21)
	a10 -= carry * 2 ^ 21
	a11 += carry
	carry = math.floor(a11 * 2 ^ -21)
	a11 -= carry * 2 ^ 21
	a0 += carry * 19
	-- Adding 19 overflows exactly for representatives at least p.
	carry = 19
	carry = math.floor((a0 + carry) * 2 ^ -22)
	carry = math.floor((a1 + carry) * 2 ^ -21)
	carry = math.floor((a2 + carry) * 2 ^ -21)
	carry = math.floor((a3 + carry) * 2 ^ -21)
	carry = math.floor((a4 + carry) * 2 ^ -22)
	carry = math.floor((a5 + carry) * 2 ^ -21)
	carry = math.floor((a6 + carry) * 2 ^ -21)
	carry = math.floor((a7 + carry) * 2 ^ -21)
	carry = math.floor((a8 + carry) * 2 ^ -22)
	carry = math.floor((a9 + carry) * 2 ^ -21)
	carry = math.floor((a10 + carry) * 2 ^ -21)
	carry = math.floor((a11 + carry) * 2 ^ -21)
	carry *= 19
	a0 += carry
	carry = math.floor(a0 * 2 ^ -22)
	a0 -= carry * 2 ^ 22
	a1 += carry
	carry = math.floor(a1 * 2 ^ -21)
	a1 -= carry * 2 ^ 21
	a2 += carry
	carry = math.floor(a2 * 2 ^ -21)
	a2 -= carry * 2 ^ 21
	a3 += carry
	carry = math.floor(a3 * 2 ^ -21)
	a3 -= carry * 2 ^ 21
	a4 += carry
	carry = math.floor(a4 * 2 ^ -22)
	a4 -= carry * 2 ^ 22
	a5 += carry
	carry = math.floor(a5 * 2 ^ -21)
	a5 -= carry * 2 ^ 21
	a6 += carry
	carry = math.floor(a6 * 2 ^ -21)
	a6 -= carry * 2 ^ 21
	a7 += carry
	carry = math.floor(a7 * 2 ^ -21)
	a7 -= carry * 2 ^ 21
	a8 += carry
	carry = math.floor(a8 * 2 ^ -22)
	a8 -= carry * 2 ^ 22
	a9 += carry
	carry = math.floor(a9 * 2 ^ -21)
	a9 -= carry * 2 ^ 21
	a10 += carry
	carry = math.floor(a10 * 2 ^ -21)
	a10 -= carry * 2 ^ 21
	a11 += carry
	carry = math.floor(a11 * 2 ^ -21)
	a11 -= carry * 2 ^ 21
	local bytes = buffer.create(KEY_SIZE)
	buffer.writeu32(bytes, 0, bit32.bor(bit32.lshift(a0, 0), bit32.lshift(a1, 22)))
	buffer.writeu32(bytes, 4, bit32.bor(bit32.rshift(a1, 10), bit32.lshift(a2, 11)))
	buffer.writeu32(bytes, 8, bit32.bor(bit32.lshift(a3, 0), bit32.lshift(a4, 21)))
	buffer.writeu32(bytes, 12, bit32.bor(bit32.rshift(a4, 11), bit32.lshift(a5, 11)))
	buffer.writeu32(bytes, 16, bit32.bor(bit32.lshift(a6, 0), bit32.lshift(a7, 21)))
	buffer.writeu32(bytes, 20, bit32.bor(bit32.rshift(a7, 11), bit32.lshift(a8, 10)))
	buffer.writeu32(bytes, 24, bit32.bor(bit32.lshift(a9, 0), bit32.lshift(a10, 21)))
	buffer.writeu32(bytes, 28, bit32.bor(bit32.rshift(a10, 11), bit32.lshift(a11, 10)))
	return bytes
end
-- END GENERATED

-- Returns a^(2^250 - 1) for the square-root exponentiation.
-- Scratch for powRoot, whose callers pass public values only. The result is fresh.
local CHAIN_A11, CHAIN_U, CHAIN_V = element(), element(), element()

local function powChain(a: buffer): buffer
	local a11, t, u, v = CHAIN_A11, element(), CHAIN_U, CHAIN_V
	square(t, a) -- 2
	squareTimes(u, t, 2) -- 8
	mul(u, u, a) -- 9
	mul(a11, u, t) -- 11
	square(t, a11) -- 22
	mul(u, u, t) -- 2^5 - 1
	squareTimes(t, u, 5)
	mul(u, t, u) -- 2^10 - 1
	squareTimes(t, u, 10)
	mul(v, t, u) -- 2^20 - 1
	squareTimes(t, v, 20)
	mul(t, t, v) -- 2^40 - 1
	squareTimes(t, t, 10)
	mul(u, t, u) -- 2^50 - 1
	squareTimes(t, u, 50)
	mul(v, t, u) -- 2^100 - 1
	squareTimes(t, v, 100)
	mul(t, t, v) -- 2^200 - 1
	squareTimes(t, t, 50)
	mul(t, t, u) -- 2^250 - 1
	buffer.fill(u, 0, 0)
	buffer.fill(v, 0, 0)
	return t
end

local function invert(out: buffer, a: buffer)
	Invert.invert(out, 0, a, 0)
end

-- a^((p - 5) / 8), used for square roots.
local function powRoot(out: buffer, a: buffer)
	local t = powChain(a)
	squareTimes(t, t, 2)
	mul(out, t, a)
end

local function isZero(a: buffer): boolean
	local bytes = encode(a)
	local bits = 0
	for offset = 0, KEY_SIZE - 4, 4 do
		bits = bit32.bor(bits, buffer.readu32(bytes, offset))
	end
	return bits == 0
end

return table.freeze({
	element = element,
	one = one,
	add = add,
	sub = sub,
	negate = negate,
	mul = mul,
	square = square,
	scale = scale,
	invert = invert,
	powRoot = powRoot,
	decode = decode,
	encode = encode,
	isZero = isZero,
	ladder = exchange,
	doublePoint = doublePoint,
	addPoint = addPoint,
	choosePoint = choosePoint,
	takeEntry = takeEntry,
})

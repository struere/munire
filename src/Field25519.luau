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

local KEY_SIZE = 32
local ELEMENT_SIZE = 96
local LIMBS = 12
local FOLD = 19 * 2 ^ -255

local readf64, writef64 = buffer.readf64, buffer.writef64

-- Bit position of each limb, then the end of the last one.
local WEIGHT: { number } = { 0, 22, 43, 64, 85, 107, 128, 149, 170, 192, 213, 234, 255 }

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

-- Exchanges `a` and `b` when `swap` is 1 and leaves them unchanged when it is 0.
local function conditionalSwap(swap: number, a: buffer, b: buffer)
	local x, y, delta
	x, y = readf64(a, 0), readf64(b, 0)
	delta = swap * (x - y)
	writef64(a, 0, x - delta)
	writef64(b, 0, y + delta)
	x, y = readf64(a, 8), readf64(b, 8)
	delta = swap * (x - y)
	writef64(a, 8, x - delta)
	writef64(b, 8, y + delta)
	x, y = readf64(a, 16), readf64(b, 16)
	delta = swap * (x - y)
	writef64(a, 16, x - delta)
	writef64(b, 16, y + delta)
	x, y = readf64(a, 24), readf64(b, 24)
	delta = swap * (x - y)
	writef64(a, 24, x - delta)
	writef64(b, 24, y + delta)
	x, y = readf64(a, 32), readf64(b, 32)
	delta = swap * (x - y)
	writef64(a, 32, x - delta)
	writef64(b, 32, y + delta)
	x, y = readf64(a, 40), readf64(b, 40)
	delta = swap * (x - y)
	writef64(a, 40, x - delta)
	writef64(b, 40, y + delta)
	x, y = readf64(a, 48), readf64(b, 48)
	delta = swap * (x - y)
	writef64(a, 48, x - delta)
	writef64(b, 48, y + delta)
	x, y = readf64(a, 56), readf64(b, 56)
	delta = swap * (x - y)
	writef64(a, 56, x - delta)
	writef64(b, 56, y + delta)
	x, y = readf64(a, 64), readf64(b, 64)
	delta = swap * (x - y)
	writef64(a, 64, x - delta)
	writef64(b, 64, y + delta)
	x, y = readf64(a, 72), readf64(b, 72)
	delta = swap * (x - y)
	writef64(a, 72, x - delta)
	writef64(b, 72, y + delta)
	x, y = readf64(a, 80), readf64(b, 80)
	delta = swap * (x - y)
	writef64(a, 80, x - delta)
	writef64(b, 80, y + delta)
	x, y = readf64(a, 88), readf64(b, 88)
	delta = swap * (x - y)
	writef64(a, 88, x - delta)
	writef64(b, 88, y + delta)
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

-- out = a b.
local function mul(out: buffer, a: buffer, b: buffer)
	local a0, a1, a2 = readf64(a, 0), readf64(a, 8), readf64(a, 16)
	local a3, a4, a5 = readf64(a, 24), readf64(a, 32), readf64(a, 40)
	local a6, a7, a8 = readf64(a, 48), readf64(a, 56), readf64(a, 64)
	local a9, a10, a11 = readf64(a, 72), readf64(a, 80), readf64(a, 88)
	local b0, b1, b2 = readf64(b, 0), readf64(b, 8), readf64(b, 16)
	local b3, b4, b5 = readf64(b, 24), readf64(b, 32), readf64(b, 40)
	local b6, b7, b8 = readf64(b, 48), readf64(b, 56), readf64(b, 64)
	local b9, b10, b11 = readf64(b, 72), readf64(b, 80), readf64(b, 88)
	local c0 = a0 * b0
		+ (
				a1 * b11
				+ a2 * b10
				+ a3 * b9
				+ a4 * b8
				+ a5 * b7
				+ a6 * b6
				+ a7 * b5
				+ a8 * b4
				+ a9 * b3
				+ a10 * b2
				+ a11 * b1
			)
			* FOLD
	local c1 = a0 * b1
		+ a1 * b0
		+ (a2 * b11 + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + a10 * b3 + a11 * b2)
			* FOLD
	local c2 = a0 * b2
		+ a1 * b1
		+ a2 * b0
		+ (a3 * b11 + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + a10 * b4 + a11 * b3) * FOLD
	local c3 = a0 * b3
		+ a1 * b2
		+ a2 * b1
		+ a3 * b0
		+ (a4 * b11 + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + a10 * b5 + a11 * b4) * FOLD
	local c4 = a0 * b4
		+ a1 * b3
		+ a2 * b2
		+ a3 * b1
		+ a4 * b0
		+ (a5 * b11 + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7 + a10 * b6 + a11 * b5) * FOLD
	local c5 = a0 * b5
		+ a1 * b4
		+ a2 * b3
		+ a3 * b2
		+ a4 * b1
		+ a5 * b0
		+ (a6 * b11 + a7 * b10 + a8 * b9 + a9 * b8 + a10 * b7 + a11 * b6) * FOLD
	local c6 = a0 * b6
		+ a1 * b5
		+ a2 * b4
		+ a3 * b3
		+ a4 * b2
		+ a5 * b1
		+ a6 * b0
		+ (a7 * b11 + a8 * b10 + a9 * b9 + a10 * b8 + a11 * b7) * FOLD
	local c7 = a0 * b7
		+ a1 * b6
		+ a2 * b5
		+ a3 * b4
		+ a4 * b3
		+ a5 * b2
		+ a6 * b1
		+ a7 * b0
		+ (a8 * b11 + a9 * b10 + a10 * b9 + a11 * b8) * FOLD
	local c8 = a0 * b8
		+ a1 * b7
		+ a2 * b6
		+ a3 * b5
		+ a4 * b4
		+ a5 * b3
		+ a6 * b2
		+ a7 * b1
		+ a8 * b0
		+ (a9 * b11 + a10 * b10 + a11 * b9) * FOLD
	local c9 = a0 * b9
		+ a1 * b8
		+ a2 * b7
		+ a3 * b6
		+ a4 * b5
		+ a5 * b4
		+ a6 * b3
		+ a7 * b2
		+ a8 * b1
		+ a9 * b0
		+ (a10 * b11 + a11 * b10) * FOLD
	local c10 = a0 * b10
		+ a1 * b9
		+ a2 * b8
		+ a3 * b7
		+ a4 * b6
		+ a5 * b5
		+ a6 * b4
		+ a7 * b3
		+ a8 * b2
		+ a9 * b1
		+ a10 * b0
		+ (a11 * b11) * FOLD
	local c11 = a0 * b11
		+ a1 * b10
		+ a2 * b9
		+ a3 * b8
		+ a4 * b7
		+ a5 * b6
		+ a6 * b5
		+ a7 * b4
		+ a8 * b3
		+ a9 * b2
		+ a10 * b1
		+ a11 * b0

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

-- out = a^2.
local function square(out: buffer, a: buffer)
	local a0, a1, a2 = readf64(a, 0), readf64(a, 8), readf64(a, 16)
	local a3, a4, a5 = readf64(a, 24), readf64(a, 32), readf64(a, 40)
	local a6, a7, a8 = readf64(a, 48), readf64(a, 56), readf64(a, 64)
	local a9, a10, a11 = readf64(a, 72), readf64(a, 80), readf64(a, 88)
	local c0 = a0 * a0 + ((a1 * a11 + a2 * a10 + a3 * a9 + a4 * a8 + a5 * a7) * 2 + a6 * a6) * FOLD
	local c1 = (a0 * a1) * 2 + ((a2 * a11 + a3 * a10 + a4 * a9 + a5 * a8 + a6 * a7) * 2) * FOLD
	local c2 = (a0 * a2) * 2 + a1 * a1 + ((a3 * a11 + a4 * a10 + a5 * a9 + a6 * a8) * 2 + a7 * a7) * FOLD
	local c3 = (a0 * a3 + a1 * a2) * 2 + ((a4 * a11 + a5 * a10 + a6 * a9 + a7 * a8) * 2) * FOLD
	local c4 = (a0 * a4 + a1 * a3) * 2 + a2 * a2 + ((a5 * a11 + a6 * a10 + a7 * a9) * 2 + a8 * a8) * FOLD
	local c5 = (a0 * a5 + a1 * a4 + a2 * a3) * 2 + ((a6 * a11 + a7 * a10 + a8 * a9) * 2) * FOLD
	local c6 = (a0 * a6 + a1 * a5 + a2 * a4) * 2 + a3 * a3 + ((a7 * a11 + a8 * a10) * 2 + a9 * a9) * FOLD
	local c7 = (a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4) * 2 + ((a8 * a11 + a9 * a10) * 2) * FOLD
	local c8 = (a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) * 2 + a4 * a4 + ((a9 * a11) * 2 + a10 * a10) * FOLD
	local c9 = (a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5) * 2 + ((a10 * a11) * 2) * FOLD
	local c10 = (a0 * a10 + a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) * 2 + a5 * a5 + (a11 * a11) * FOLD
	local c11 = (a0 * a11 + a1 * a10 + a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6) * 2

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
-- END GENERATED

-- Squares `a` `count` times.
local function squareTimes(out: buffer, a: buffer, count: number)
	square(out, a)
	for _ = 2, count do
		square(out, out)
	end
end

-- Returns a^(2^250 - 1) and a^11, the common part of both exponentiations below.
local function powChain(a: buffer): (buffer, buffer)
	local a11, t, u, v = element(), element(), element(), element()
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
	return t, a11
end

-- a^(p - 2), the inverse of `a`, or zero for zero.
local function invert(out: buffer, a: buffer)
	local t, a11 = powChain(a)
	squareTimes(t, t, 5)
	mul(out, t, a11)
	buffer.fill(t, 0, 0)
	buffer.fill(a11, 0, 0)
end

-- a^((p - 5) / 8), used for square roots.
local function powRoot(out: buffer, a: buffer)
	local t = powChain(a)
	squareTimes(t, t, 2)
	mul(out, t, a)
end

-- Decodes 32 little-endian bytes, ignoring the top bit. Accepts values of p and above.
local function decode(bytes: buffer): buffer
	local out = element()
	for i = 1, LIMBS do
		local position = WEIGHT[i]
		local digits = buffer.readbits(bytes, position, WEIGHT[i + 1] - position)
		writef64(out, (i - 1) * 8, digits * 2 ^ position)
	end
	-- Balance the limbs around zero, which the proof relies on.
	scale(out, out, 1)
	return out
end

-- Encodes the unique representative below p as 32 little-endian bytes.
local function encode(a: buffer): buffer
	-- From here on, limbs are plain integers rather than multiples of their weight.
	local limbs = element()
	for i = 1, LIMBS do
		writef64(limbs, (i - 1) * 8, readf64(a, (i - 1) * 8) / 2 ^ WEIGHT[i])
	end

	-- Two passes bring the value into [0, 2^255), whatever the signs of the limbs.
	for _ = 1, 2 do
		local carry = 0
		for i = 1, LIMBS do
			local radix = 2 ^ (WEIGHT[i + 1] - WEIGHT[i])
			local limb = readf64(limbs, (i - 1) * 8) + carry
			carry = limb // radix
			writef64(limbs, (i - 1) * 8, limb - carry * radix)
		end
		writef64(limbs, 0, readf64(limbs, 0) + carry * 19)
	end

	-- The value is at least p exactly when adding 19 reaches 2^255.
	local carry = 19
	for i = 1, LIMBS do
		carry = (readf64(limbs, (i - 1) * 8) + carry) // 2 ^ (WEIGHT[i + 1] - WEIGHT[i])
	end
	carry *= 19

	-- Dropping the last carry subtracts 2^255, which completes the subtraction of p.
	local bytes = buffer.create(KEY_SIZE)
	for i = 1, LIMBS do
		local width = WEIGHT[i + 1] - WEIGHT[i]
		local limb = readf64(limbs, (i - 1) * 8) + carry
		carry = limb // 2 ^ width
		buffer.writebits(bytes, WEIGHT[i], width, limb - carry * 2 ^ width)
	end
	buffer.fill(limbs, 0, 0)
	return bytes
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
	conditionalSwap = conditionalSwap,
})

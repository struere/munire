--!strict
--!native
--!optimize 2

-- AES-GCM authenticated encryption (FIPS 197, NIST SP 800-38D) with AES-128, AES-192 and
-- AES-256, 12-byte nonces and 16-byte tags.
-- Table lookups depend on secret data (8-bit S-box/T-table indices, 4-bit GHASH indices),
-- so this is not constant time. Module-level scratch buffers hold secrets only inside a
-- single non-yielding call and are wiped before returning.

local TAG_SIZE = 16
local BLOCK_SIZE = 16

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, rrotate, byteswap = bit32.lshift, bit32.rshift, bit32.rrotate, bit32.byteswap
local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu32, writeu32, writef64 = buffer.readu32, buffer.writeu32, buffer.writef64

-- The S-box, and combined SubBytes and MixColumns tables for each byte of a word.
local SBOX = buffer.create(256)
local T0 = buffer.create(256 * 4)
local T1 = buffer.create(256 * 4)
local T2 = buffer.create(256 * 4)
local T3 = buffer.create(256 * 4)

do
	local function double(x: number): number
		return if x < 0x80 then x * 2 else bxor(x * 2, 0x11b)
	end

	-- Powers of the generator 3 in GF(2^8), used to invert elements.
	local power: { number } = {}
	local logarithm: { number } = {}
	local x = 1
	for i = 0, 254 do
		power[i] = x
		logarithm[x] = i
		x = bxor(x, double(x))
	end

	for i = 0, 255 do
		local inverse = if i == 0 then 0 else power[(255 - logarithm[i]) % 255]
		local s = 0x63
		for shift = 0, 4 do
			s = bxor(s, band(bor(lshift(inverse, shift), rshift(inverse, 8 - shift)), 0xff))
		end
		writeu8(SBOX, i, s)

		local s2 = double(s)
		local word = bor(lshift(s2, 24), lshift(s, 16), lshift(s, 8), bxor(s2, s))
		writeu32(T0, i * 4, word)
		writeu32(T1, i * 4, rrotate(word, 8))
		writeu32(T2, i * 4, rrotate(word, 16))
		writeu32(T3, i * 4, rrotate(word, 24))
	end
end

-- Public read-only zero buffers (never written with secrets).
local ZERO12 = buffer.create(12)
local BAR_ZERO = buffer.create(4)

-- Single-call scratch buffers, wiped before returning.
-- Byte 240 of RK_SCRATCH is the dummy barrier target used by xorBlocks*.
local RK_SCRATCH = buffer.create(244)
local BLOCK_SCRATCH = buffer.create(BLOCK_SIZE)
local TAG_SCRATCH = buffer.create(TAG_SIZE)
local PRODUCTS_SCRATCH = buffer.create(32 * 256)
-- 32 KiB byte table for the first eight GHASH bytes, filled on large calls and wiped after.
local BYTE_SCRATCH = buffer.create(8 * 256 * 16)

local function subRot(word: number): number
	local sbox = SBOX
	return bor(
		lshift(readu8(sbox, band(rshift(word, 16), 0xff)), 24),
		lshift(readu8(sbox, band(rshift(word, 8), 0xff)), 16),
		lshift(readu8(sbox, band(word, 0xff)), 8),
		readu8(sbox, rshift(word, 24))
	)
end

local function substitute(word: number): number
	local sbox = SBOX
	return bor(
		lshift(readu8(sbox, rshift(word, 24)), 24),
		lshift(readu8(sbox, band(rshift(word, 16), 0xff)), 16),
		lshift(readu8(sbox, band(rshift(word, 8), 0xff)), 8),
		readu8(sbox, band(word, 0xff))
	)
end

-- Expands a 16-, 24- or 32-byte key into RK_SCRATCH and returns its last round offset.
local function expandKey(key: buffer): number
	local rk = RK_SCRATCH
	local length = buffer.len(key)
	local w0 = byteswap(readu32(key, 0))
	local w1 = byteswap(readu32(key, 4))
	local w2 = byteswap(readu32(key, 8))
	local w3 = byteswap(readu32(key, 12))
	writeu32(rk, 0, w0)
	writeu32(rk, 4, w1)
	writeu32(rk, 8, w2)
	writeu32(rk, 12, w3)

	if length == 32 then
		local w4 = byteswap(readu32(key, 16))
		local w5 = byteswap(readu32(key, 20))
		local w6 = byteswap(readu32(key, 24))
		local w7 = byteswap(readu32(key, 28))
		writeu32(rk, 16, w4)
		writeu32(rk, 20, w5)
		writeu32(rk, 24, w6)
		writeu32(rk, 28, w7)
		local rcon = 1
		for off = 32, 224, 32 do
			w0 = bxor(w0, subRot(w7), lshift(rcon, 24))
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, off + 4, w1)
			writeu32(rk, off + 8, w2)
			writeu32(rk, off + 12, w3)
			if off == 224 then
				break
			end
			w4 = bxor(w4, substitute(w3))
			w5 = bxor(w5, w4)
			w6 = bxor(w6, w5)
			w7 = bxor(w7, w6)
			writeu32(rk, off + 16, w4)
			writeu32(rk, off + 20, w5)
			writeu32(rk, off + 24, w6)
			writeu32(rk, off + 28, w7)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 224
	elseif length == 16 then
		local rcon = 1
		for off = 16, 160, 16 do
			w0 = bxor(w0, subRot(w3), lshift(rcon, 24))
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, off + 4, w1)
			writeu32(rk, off + 8, w2)
			writeu32(rk, off + 12, w3)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 160
	else
		local w4 = byteswap(readu32(key, 16))
		local w5 = byteswap(readu32(key, 20))
		writeu32(rk, 16, w4)
		writeu32(rk, 20, w5)
		local rcon = 1
		for off = 24, 192, 24 do
			w0 = bxor(w0, subRot(w5), lshift(rcon, 24))
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, off + 4, w1)
			writeu32(rk, off + 8, w2)
			writeu32(rk, off + 12, w3)
			if off == 192 then
				break
			end
			w4 = bxor(w4, w3)
			w5 = bxor(w5, w4)
			writeu32(rk, off + 16, w4)
			writeu32(rk, off + 20, w5)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 192
	end
end

-- BEGIN GENERATED: tools/gen_aes.py
local function xorBlocks128(
	rk: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	inOffset: number,
	output: buffer,
	outOffset: number,
	blocks: number
)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local l0, l1 = byteswap(readu32(rk, 160)), byteswap(readu32(rk, 164))
	local l2, l3 = byteswap(readu32(rk, 168)), byteswap(readu32(rk, 172))
	local n0 = bxor(byteswap(readu32(nonce, 0)), readu32(rk, 0))
	local n1 = bxor(byteswap(readu32(nonce, 4)), readu32(rk, 4))
	local n2 = bxor(byteswap(readu32(nonce, 8)), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3low = band(k3, 0xff)
	local bar = 240 + readu8(BAR_ZERO, 0)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- Within a 256-block page only the low byte of s3 changes, so round 1 columns
		-- p1..p3 and 12 of the 16 round 2 lookups stay constant for the whole page.
		local s3p = bxor(k3, band(block, 0xffffff00))
		local p0base = bxor(
			readu32(t0, band(rshift(n0, 22), 0x3fc)),
			readu32(t1, band(rshift(n1, 14), 0x3fc)),
			readu32(t2, band(rshift(n2, 6), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(rshift(n1, 22), 0x3fc)),
			readu32(t1, band(rshift(n2, 14), 0x3fc)),
			readu32(t2, band(rshift(s3p, 6), 0x3fc)),
			readu32(t3, band(lshift(n0, 2), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(rshift(n2, 22), 0x3fc)),
			readu32(t1, band(rshift(s3p, 14), 0x3fc)),
			readu32(t2, band(rshift(n0, 6), 0x3fc)),
			readu32(t3, band(lshift(n1, 2), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(rshift(s3p, 22), 0x3fc)),
			readu32(t1, band(rshift(n0, 14), 0x3fc)),
			readu32(t2, band(rshift(n1, 6), 0x3fc)),
			readu32(t3, band(lshift(n2, 2), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 14), 0x3fc)),
			readu32(t2, band(rshift(p2, 6), 0x3fc)),
			readu32(t3, band(lshift(p3, 2), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(rshift(p1, 22), 0x3fc)),
			readu32(t1, band(rshift(p2, 14), 0x3fc)),
			readu32(t2, band(rshift(p3, 6), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(rshift(p2, 22), 0x3fc)),
			readu32(t1, band(rshift(p3, 14), 0x3fc)),
			readu32(t3, band(lshift(p1, 2), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(rshift(p3, 22), 0x3fc)),
			readu32(t2, band(rshift(p1, 6), 0x3fc)),
			readu32(t3, band(lshift(p2, 2), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3low, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			local s0 = bxor(q0base, readu32(t0, band(rshift(r0, 22), 0x3fc)))
			local s1 = bxor(q1base, readu32(t3, band(lshift(r0, 2), 0x3fc)))
			local s2 = bxor(q2base, readu32(t2, band(rshift(r0, 6), 0x3fc)))
			local s3 = bxor(q3base, readu32(t1, band(rshift(r0, 14), 0x3fc)))
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 48)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 52)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 56)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 60)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 64)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 68)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 72)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 76)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 80)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 84)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 88)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 92)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 96)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 100)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 104)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 108)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 112)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 116)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 120)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 124)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 128)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 132)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 136)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 140)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 144)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 148)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 152)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 156)
				)
				s0, s1, s2 = r0, r1, r2
			end
			local e0 = bor(
				readu8(sbox, rshift(s0, 24)),
				lshift(readu8(sbox, band(rshift(s1, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s2, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s3, 0xff)), 24)
			)
			local e1 = bor(
				readu8(sbox, rshift(s1, 24)),
				lshift(readu8(sbox, band(rshift(s2, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s3, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s0, 0xff)), 24)
			)
			local e2 = bor(
				readu8(sbox, rshift(s2, 24)),
				lshift(readu8(sbox, band(rshift(s3, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s0, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s1, 0xff)), 24)
			)
			local e3 = bor(
				readu8(sbox, rshift(s3, 24)),
				lshift(readu8(sbox, band(rshift(s0, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s1, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s2, 0xff)), 24)
			)
			writeu32(output, outOffset, bxor(readu32(input, inOffset), e0, l0))
			writeu32(output, outOffset + 4, bxor(readu32(input, inOffset + 4), e1, l1))
			writeu32(output, outOffset + 8, bxor(readu32(input, inOffset + 8), e2, l2))
			writeu32(output, outOffset + 12, bxor(readu32(input, inOffset + 12), e3, l3))
			inOffset += 16
			outOffset += 16
		end
		block = pageEnd
	end
end

local function xorBlocks192(
	rk: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	inOffset: number,
	output: buffer,
	outOffset: number,
	blocks: number
)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local l0, l1 = byteswap(readu32(rk, 192)), byteswap(readu32(rk, 196))
	local l2, l3 = byteswap(readu32(rk, 200)), byteswap(readu32(rk, 204))
	local n0 = bxor(byteswap(readu32(nonce, 0)), readu32(rk, 0))
	local n1 = bxor(byteswap(readu32(nonce, 4)), readu32(rk, 4))
	local n2 = bxor(byteswap(readu32(nonce, 8)), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3low = band(k3, 0xff)
	local bar = 240 + readu8(BAR_ZERO, 0)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- Within a 256-block page only the low byte of s3 changes, so round 1 columns
		-- p1..p3 and 12 of the 16 round 2 lookups stay constant for the whole page.
		local s3p = bxor(k3, band(block, 0xffffff00))
		local p0base = bxor(
			readu32(t0, band(rshift(n0, 22), 0x3fc)),
			readu32(t1, band(rshift(n1, 14), 0x3fc)),
			readu32(t2, band(rshift(n2, 6), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(rshift(n1, 22), 0x3fc)),
			readu32(t1, band(rshift(n2, 14), 0x3fc)),
			readu32(t2, band(rshift(s3p, 6), 0x3fc)),
			readu32(t3, band(lshift(n0, 2), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(rshift(n2, 22), 0x3fc)),
			readu32(t1, band(rshift(s3p, 14), 0x3fc)),
			readu32(t2, band(rshift(n0, 6), 0x3fc)),
			readu32(t3, band(lshift(n1, 2), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(rshift(s3p, 22), 0x3fc)),
			readu32(t1, band(rshift(n0, 14), 0x3fc)),
			readu32(t2, band(rshift(n1, 6), 0x3fc)),
			readu32(t3, band(lshift(n2, 2), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 14), 0x3fc)),
			readu32(t2, band(rshift(p2, 6), 0x3fc)),
			readu32(t3, band(lshift(p3, 2), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(rshift(p1, 22), 0x3fc)),
			readu32(t1, band(rshift(p2, 14), 0x3fc)),
			readu32(t2, band(rshift(p3, 6), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(rshift(p2, 22), 0x3fc)),
			readu32(t1, band(rshift(p3, 14), 0x3fc)),
			readu32(t3, band(lshift(p1, 2), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(rshift(p3, 22), 0x3fc)),
			readu32(t2, band(rshift(p1, 6), 0x3fc)),
			readu32(t3, band(lshift(p2, 2), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3low, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			local s0 = bxor(q0base, readu32(t0, band(rshift(r0, 22), 0x3fc)))
			local s1 = bxor(q1base, readu32(t3, band(lshift(r0, 2), 0x3fc)))
			local s2 = bxor(q2base, readu32(t2, band(rshift(r0, 6), 0x3fc)))
			local s3 = bxor(q3base, readu32(t1, band(rshift(r0, 14), 0x3fc)))
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 48)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 52)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 56)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 60)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 64)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 68)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 72)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 76)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 80)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 84)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 88)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 92)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 96)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 100)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 104)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 108)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 112)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 116)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 120)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 124)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 128)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 132)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 136)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 140)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 144)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 148)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 152)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 156)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 160)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 164)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 168)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 172)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 176)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 180)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 184)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 188)
				)
				s0, s1, s2 = r0, r1, r2
			end
			local e0 = bor(
				readu8(sbox, rshift(s0, 24)),
				lshift(readu8(sbox, band(rshift(s1, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s2, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s3, 0xff)), 24)
			)
			local e1 = bor(
				readu8(sbox, rshift(s1, 24)),
				lshift(readu8(sbox, band(rshift(s2, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s3, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s0, 0xff)), 24)
			)
			local e2 = bor(
				readu8(sbox, rshift(s2, 24)),
				lshift(readu8(sbox, band(rshift(s3, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s0, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s1, 0xff)), 24)
			)
			local e3 = bor(
				readu8(sbox, rshift(s3, 24)),
				lshift(readu8(sbox, band(rshift(s0, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s1, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s2, 0xff)), 24)
			)
			writeu32(output, outOffset, bxor(readu32(input, inOffset), e0, l0))
			writeu32(output, outOffset + 4, bxor(readu32(input, inOffset + 4), e1, l1))
			writeu32(output, outOffset + 8, bxor(readu32(input, inOffset + 8), e2, l2))
			writeu32(output, outOffset + 12, bxor(readu32(input, inOffset + 12), e3, l3))
			inOffset += 16
			outOffset += 16
		end
		block = pageEnd
	end
end

local function xorBlocks256(
	rk: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	inOffset: number,
	output: buffer,
	outOffset: number,
	blocks: number
)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local l0, l1 = byteswap(readu32(rk, 224)), byteswap(readu32(rk, 228))
	local l2, l3 = byteswap(readu32(rk, 232)), byteswap(readu32(rk, 236))
	local n0 = bxor(byteswap(readu32(nonce, 0)), readu32(rk, 0))
	local n1 = bxor(byteswap(readu32(nonce, 4)), readu32(rk, 4))
	local n2 = bxor(byteswap(readu32(nonce, 8)), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3low = band(k3, 0xff)
	local bar = 240 + readu8(BAR_ZERO, 0)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- Within a 256-block page only the low byte of s3 changes, so round 1 columns
		-- p1..p3 and 12 of the 16 round 2 lookups stay constant for the whole page.
		local s3p = bxor(k3, band(block, 0xffffff00))
		local p0base = bxor(
			readu32(t0, band(rshift(n0, 22), 0x3fc)),
			readu32(t1, band(rshift(n1, 14), 0x3fc)),
			readu32(t2, band(rshift(n2, 6), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(rshift(n1, 22), 0x3fc)),
			readu32(t1, band(rshift(n2, 14), 0x3fc)),
			readu32(t2, band(rshift(s3p, 6), 0x3fc)),
			readu32(t3, band(lshift(n0, 2), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(rshift(n2, 22), 0x3fc)),
			readu32(t1, band(rshift(s3p, 14), 0x3fc)),
			readu32(t2, band(rshift(n0, 6), 0x3fc)),
			readu32(t3, band(lshift(n1, 2), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(rshift(s3p, 22), 0x3fc)),
			readu32(t1, band(rshift(n0, 14), 0x3fc)),
			readu32(t2, band(rshift(n1, 6), 0x3fc)),
			readu32(t3, band(lshift(n2, 2), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 14), 0x3fc)),
			readu32(t2, band(rshift(p2, 6), 0x3fc)),
			readu32(t3, band(lshift(p3, 2), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(rshift(p1, 22), 0x3fc)),
			readu32(t1, band(rshift(p2, 14), 0x3fc)),
			readu32(t2, band(rshift(p3, 6), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(rshift(p2, 22), 0x3fc)),
			readu32(t1, band(rshift(p3, 14), 0x3fc)),
			readu32(t3, band(lshift(p1, 2), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(rshift(p3, 22), 0x3fc)),
			readu32(t2, band(rshift(p1, 6), 0x3fc)),
			readu32(t3, band(lshift(p2, 2), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3low, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			local s0 = bxor(q0base, readu32(t0, band(rshift(r0, 22), 0x3fc)))
			local s1 = bxor(q1base, readu32(t3, band(lshift(r0, 2), 0x3fc)))
			local s2 = bxor(q2base, readu32(t2, band(rshift(r0, 6), 0x3fc)))
			local s3 = bxor(q3base, readu32(t1, band(rshift(r0, 14), 0x3fc)))
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 48)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 52)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 56)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 60)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 64)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 68)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 72)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 76)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 80)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 84)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 88)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 92)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 96)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 100)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 104)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 108)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 112)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 116)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 120)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 124)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 128)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 132)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 136)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 140)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 144)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 148)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 152)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 156)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 160)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 164)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 168)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 172)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 176)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 180)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 184)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 188)
				)
				s0, s1, s2 = r0, r1, r2
			end
			writeu8(rk, bar, 0)
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 192)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 196)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 200)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 204)
				)
				s0, s1, s2 = r0, r1, r2
			end
			do
				local r0 = bxor(
					readu32(t0, band(rshift(s0, 22), 0x3fc)),
					readu32(t1, band(rshift(s1, 14), 0x3fc)),
					readu32(t2, band(rshift(s2, 6), 0x3fc)),
					readu32(t3, band(lshift(s3, 2), 0x3fc)),
					readu32(rk, 208)
				)
				local r1 = bxor(
					readu32(t0, band(rshift(s1, 22), 0x3fc)),
					readu32(t1, band(rshift(s2, 14), 0x3fc)),
					readu32(t2, band(rshift(s3, 6), 0x3fc)),
					readu32(t3, band(lshift(s0, 2), 0x3fc)),
					readu32(rk, 212)
				)
				local r2 = bxor(
					readu32(t0, band(rshift(s2, 22), 0x3fc)),
					readu32(t1, band(rshift(s3, 14), 0x3fc)),
					readu32(t2, band(rshift(s0, 6), 0x3fc)),
					readu32(t3, band(lshift(s1, 2), 0x3fc)),
					readu32(rk, 216)
				)
				s3 = bxor(
					readu32(t0, band(rshift(s3, 22), 0x3fc)),
					readu32(t1, band(rshift(s0, 14), 0x3fc)),
					readu32(t2, band(rshift(s1, 6), 0x3fc)),
					readu32(t3, band(lshift(s2, 2), 0x3fc)),
					readu32(rk, 220)
				)
				s0, s1, s2 = r0, r1, r2
			end
			local e0 = bor(
				readu8(sbox, rshift(s0, 24)),
				lshift(readu8(sbox, band(rshift(s1, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s2, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s3, 0xff)), 24)
			)
			local e1 = bor(
				readu8(sbox, rshift(s1, 24)),
				lshift(readu8(sbox, band(rshift(s2, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s3, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s0, 0xff)), 24)
			)
			local e2 = bor(
				readu8(sbox, rshift(s2, 24)),
				lshift(readu8(sbox, band(rshift(s3, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s0, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s1, 0xff)), 24)
			)
			local e3 = bor(
				readu8(sbox, rshift(s3, 24)),
				lshift(readu8(sbox, band(rshift(s0, 16), 0xff)), 8),
				lshift(readu8(sbox, band(rshift(s1, 8), 0xff)), 16),
				lshift(readu8(sbox, band(s2, 0xff)), 24)
			)
			writeu32(output, outOffset, bxor(readu32(input, inOffset), e0, l0))
			writeu32(output, outOffset + 4, bxor(readu32(input, inOffset + 4), e1, l1))
			writeu32(output, outOffset + 8, bxor(readu32(input, inOffset + 8), e2, l2))
			writeu32(output, outOffset + 12, bxor(readu32(input, inOffset + 12), e3, l3))
			inOffset += 16
			outOffset += 16
		end
		block = pageEnd
	end
end
-- END GENERATED

local function xorBlocks(
	rk: buffer,
	last: number,
	nonce: buffer,
	counter: number,
	input: buffer,
	inOffset: number,
	output: buffer,
	outOffset: number,
	blocks: number
)
	if last == 224 then
		xorBlocks256(rk, nonce, counter, input, inOffset, output, outOffset, blocks)
	elseif last == 160 then
		xorBlocks128(rk, nonce, counter, input, inOffset, output, outOffset, blocks)
	else
		xorBlocks192(rk, nonce, counter, input, inOffset, output, outOffset, blocks)
	end
end

-- XORs `length` bytes from the start of `input` into `output`. Block counter 1 is reserved
-- for the tag, so data starts at 2. Buffer size limits keep the counter far below 2^32.
local function xorStream(rk: buffer, last: number, nonce: buffer, input: buffer, output: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	if blocks > 0 then
		xorBlocks(rk, last, nonce, 2, input, 0, output, 0, blocks)
	end

	local done = blocks * BLOCK_SIZE
	if done < length then
		local scratch = BLOCK_SCRATCH
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
		buffer.copy(scratch, 0, input, done, length - done)
		xorBlocks(rk, last, nonce, 2 + blocks, scratch, 0, scratch, 0, 1)
		buffer.copy(output, done, scratch, 0, length - done)
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
	end
end

-- GHASH elements are four big-endian words, most significant first, which hold the lowest
-- powers of x. This multiplies one by x in the bit-reflected field used by GCM.
local function mulX(v0: number, v1: number, v2: number, v3: number): (number, number, number, number)
	local reduce = band(v3, 1) * 0xe1000000
	return bxor(rshift(v0, 1), reduce),
		bor(rshift(v1, 1), lshift(v0, 31)),
		bor(rshift(v2, 1), lshift(v1, 31)),
		bor(rshift(v3, 1), lshift(v2, 31))
end

-- The top word produced by reducing the four bits shifted out by x^4.
local REDUCE = buffer.create(16 * 4)
for i = 0, 15 do
	local v0, v1, v2, v3 = 0, 0, 0, i
	for _ = 1, 4 do
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
	end
	writeu32(REDUCE, i * 4, v0)
end

-- Multiples of the hash key are stored in groups of sixteen 16-byte entries, one for each
-- value of a nibble. Group g holds them multiplied by x^(4 g).
local GROUP_SIZE = 256
local GROUPS = 32
-- Measured crossover between 1-group Shoup and the 32-group nibble table with fast build.
local WIDE_THRESHOLD = 128
-- From this many bytes on, an extra 32 KiB byte table for the first eight positions pays for itself.
local BYTE_THRESHOLD = 4096

local function buildMultiples(products: buffer, h0: number, h1: number, h2: number, h3: number, groups: number)
	local v0, v1, v2, v3 = h0, h1, h2, h3
	for group = 0, (groups - 1) * GROUP_SIZE, GROUP_SIZE do
		local b8_0, b8_1, b8_2, b8_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b4_0, b4_1, b4_2, b4_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b2_0, b2_1, b2_2, b2_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b1_0, b1_1, b1_2, b1_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local t0, t1, t2, t3 = bxor(b2_0, b1_0), bxor(b2_1, b1_1), bxor(b2_2, b1_2), bxor(b2_3, b1_3)
		local u0, u1, u2, u3 = bxor(b8_0, b4_0), bxor(b8_1, b4_1), bxor(b8_2, b4_2), bxor(b8_3, b4_3)
		writeu32(products, group, 0)
		writeu32(products, group + 4, 0)
		writeu32(products, group + 8, 0)
		writeu32(products, group + 12, 0)
		writeu32(products, group + 16, b1_0)
		writeu32(products, group + 20, b1_1)
		writeu32(products, group + 24, b1_2)
		writeu32(products, group + 28, b1_3)
		writeu32(products, group + 32, b2_0)
		writeu32(products, group + 36, b2_1)
		writeu32(products, group + 40, b2_2)
		writeu32(products, group + 44, b2_3)
		writeu32(products, group + 48, t0)
		writeu32(products, group + 52, t1)
		writeu32(products, group + 56, t2)
		writeu32(products, group + 60, t3)
		writeu32(products, group + 64, b4_0)
		writeu32(products, group + 68, b4_1)
		writeu32(products, group + 72, b4_2)
		writeu32(products, group + 76, b4_3)
		writeu32(products, group + 80, bxor(b4_0, b1_0))
		writeu32(products, group + 84, bxor(b4_1, b1_1))
		writeu32(products, group + 88, bxor(b4_2, b1_2))
		writeu32(products, group + 92, bxor(b4_3, b1_3))
		writeu32(products, group + 96, bxor(b4_0, b2_0))
		writeu32(products, group + 100, bxor(b4_1, b2_1))
		writeu32(products, group + 104, bxor(b4_2, b2_2))
		writeu32(products, group + 108, bxor(b4_3, b2_3))
		writeu32(products, group + 112, bxor(b4_0, t0))
		writeu32(products, group + 116, bxor(b4_1, t1))
		writeu32(products, group + 120, bxor(b4_2, t2))
		writeu32(products, group + 124, bxor(b4_3, t3))
		writeu32(products, group + 128, b8_0)
		writeu32(products, group + 132, b8_1)
		writeu32(products, group + 136, b8_2)
		writeu32(products, group + 140, b8_3)
		writeu32(products, group + 144, bxor(b8_0, b1_0))
		writeu32(products, group + 148, bxor(b8_1, b1_1))
		writeu32(products, group + 152, bxor(b8_2, b1_2))
		writeu32(products, group + 156, bxor(b8_3, b1_3))
		writeu32(products, group + 160, bxor(b8_0, b2_0))
		writeu32(products, group + 164, bxor(b8_1, b2_1))
		writeu32(products, group + 168, bxor(b8_2, b2_2))
		writeu32(products, group + 172, bxor(b8_3, b2_3))
		writeu32(products, group + 176, bxor(b8_0, t0))
		writeu32(products, group + 180, bxor(b8_1, t1))
		writeu32(products, group + 184, bxor(b8_2, t2))
		writeu32(products, group + 188, bxor(b8_3, t3))
		writeu32(products, group + 192, u0)
		writeu32(products, group + 196, u1)
		writeu32(products, group + 200, u2)
		writeu32(products, group + 204, u3)
		writeu32(products, group + 208, bxor(u0, b1_0))
		writeu32(products, group + 212, bxor(u1, b1_1))
		writeu32(products, group + 216, bxor(u2, b1_2))
		writeu32(products, group + 220, bxor(u3, b1_3))
		writeu32(products, group + 224, bxor(u0, b2_0))
		writeu32(products, group + 228, bxor(u1, b2_1))
		writeu32(products, group + 232, bxor(u2, b2_2))
		writeu32(products, group + 236, bxor(u3, b2_3))
		writeu32(products, group + 240, bxor(u0, t0))
		writeu32(products, group + 244, bxor(u1, t1))
		writeu32(products, group + 248, bxor(u2, t2))
		writeu32(products, group + 252, bxor(u3, t3))
	end
end

-- Builds 8 * 256 GHASH products for the first eight bytes from the nibble table.
local function buildByteHalf(nibbles: buffer, bytes: buffer)
	for position = 0, 7 do
		local highBase = position * 512
		local lowBase = highBase + 256
		local outBase = position * 4096
		for value = 0, 255 do
			local high = band(value, 0xf0)
			local low = lshift(band(value, 0x0f), 4)
			local out = outBase + value * 16
			writeu32(bytes, out, bxor(readu32(nibbles, highBase + high), readu32(nibbles, lowBase + low)))
			writeu32(bytes, out + 4, bxor(readu32(nibbles, highBase + high + 4), readu32(nibbles, lowBase + low + 4)))
			writeu32(bytes, out + 8, bxor(readu32(nibbles, highBase + high + 8), readu32(nibbles, lowBase + low + 8)))
			writeu32(
				bytes,
				out + 12,
				bxor(readu32(nibbles, highBase + high + 12), readu32(nibbles, lowBase + low + 12))
			)
		end
	end
end

local function absorbWide(
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	p: buffer,
	data: buffer,
	offset: number,
	blocks: number
): (number, number, number, number)
	for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local w0 = bxor(y0, byteswap(readu32(data, at)))
		local w1 = bxor(y1, byteswap(readu32(data, at + 4)))
		local w2 = bxor(y2, byteswap(readu32(data, at + 8)))
		local w3 = bxor(y3, byteswap(readu32(data, at + 12)))
		local a, b = band(rshift(w0, 24), 0xf0), bor(band(rshift(w0, 20), 0xf0), 256)
		local c, d = bor(band(rshift(w0, 16), 0xf0), 512), bor(band(rshift(w0, 12), 0xf0), 768)
		local z0 = bxor(readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		local z1 = bxor(readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		local z2 = bxor(readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		local z3 = bxor(readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w0, 8), 0xf0), 1024), bor(band(rshift(w0, 4), 0xf0), 1280)
		c, d = bor(band(w0, 0xf0), 1536), bor(band(lshift(w0, 4), 0xf0), 1792)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))

		a, b = bor(band(rshift(w1, 24), 0xf0), 2048), bor(band(rshift(w1, 20), 0xf0), 2304)
		c, d = bor(band(rshift(w1, 16), 0xf0), 2560), bor(band(rshift(w1, 12), 0xf0), 2816)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w1, 8), 0xf0), 3072), bor(band(rshift(w1, 4), 0xf0), 3328)
		c, d = bor(band(w1, 0xf0), 3584), bor(band(lshift(w1, 4), 0xf0), 3840)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))

		a, b = bor(band(rshift(w2, 24), 0xf0), 4096), bor(band(rshift(w2, 20), 0xf0), 4352)
		c, d = bor(band(rshift(w2, 16), 0xf0), 4608), bor(band(rshift(w2, 12), 0xf0), 4864)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w2, 8), 0xf0), 5120), bor(band(rshift(w2, 4), 0xf0), 5376)
		c, d = bor(band(w2, 0xf0), 5632), bor(band(lshift(w2, 4), 0xf0), 5888)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))

		a, b = bor(band(rshift(w3, 24), 0xf0), 6144), bor(band(rshift(w3, 20), 0xf0), 6400)
		c, d = bor(band(rshift(w3, 16), 0xf0), 6656), bor(band(rshift(w3, 12), 0xf0), 6912)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w3, 8), 0xf0), 7168), bor(band(rshift(w3, 4), 0xf0), 7424)
		c, d = bor(band(w3, 0xf0), 7680), bor(band(lshift(w3, 4), 0xf0), 7936)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		y0, y1, y2, y3 = z0, z1, z2, z3
	end
	return y0, y1, y2, y3
end

-- First eight bytes use the 32 KiB byte table; the last eight stay on nibble tables.
local function absorbHybrid(
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	p: buffer,
	bytes: buffer,
	data: buffer,
	offset: number,
	blocks: number
): (number, number, number, number)
	for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local w0 = bxor(y0, byteswap(readu32(data, at)))
		local w1 = bxor(y1, byteswap(readu32(data, at + 4)))
		local w2 = bxor(y2, byteswap(readu32(data, at + 8)))
		local w3 = bxor(y3, byteswap(readu32(data, at + 12)))
		local e = lshift(rshift(w0, 24), 4)
		local z0 = readu32(bytes, e)
		local z1 = readu32(bytes, e + 4)
		local z2 = readu32(bytes, e + 8)
		local z3 = readu32(bytes, e + 12)
		e = bor(lshift(band(rshift(w0, 16), 0xff), 4), 4096)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(band(rshift(w0, 8), 0xff), 4), 8192)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(band(w0, 0xff), 4), 12288)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(rshift(w1, 24), 4), 16384)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(band(rshift(w1, 16), 0xff), 4), 20480)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(band(rshift(w1, 8), 0xff), 4), 24576)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))
		e = bor(lshift(band(w1, 0xff), 4), 28672)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, e + 4))
		z2 = bxor(z2, readu32(bytes, e + 8))
		z3 = bxor(z3, readu32(bytes, e + 12))

		local a, b = bor(band(rshift(w2, 24), 0xf0), 4096), bor(band(rshift(w2, 20), 0xf0), 4352)
		local c, d = bor(band(rshift(w2, 16), 0xf0), 4608), bor(band(rshift(w2, 12), 0xf0), 4864)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w2, 8), 0xf0), 5120), bor(band(rshift(w2, 4), 0xf0), 5376)
		c, d = bor(band(w2, 0xf0), 5632), bor(band(lshift(w2, 4), 0xf0), 5888)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))

		a, b = bor(band(rshift(w3, 24), 0xf0), 6144), bor(band(rshift(w3, 20), 0xf0), 6400)
		c, d = bor(band(rshift(w3, 16), 0xf0), 6656), bor(band(rshift(w3, 12), 0xf0), 6912)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		a, b = bor(band(rshift(w3, 8), 0xf0), 7168), bor(band(rshift(w3, 4), 0xf0), 7424)
		c, d = bor(band(w3, 0xf0), 7680), bor(band(lshift(w3, 4), 0xf0), 7936)
		z0 = bxor(z0, readu32(p, a), readu32(p, b), readu32(p, c), readu32(p, d))
		z1 = bxor(z1, readu32(p, a + 4), readu32(p, b + 4), readu32(p, c + 4), readu32(p, d + 4))
		z2 = bxor(z2, readu32(p, a + 8), readu32(p, b + 8), readu32(p, c + 8), readu32(p, d + 8))
		z3 = bxor(z3, readu32(p, a + 12), readu32(p, b + 12), readu32(p, c + 12), readu32(p, d + 12))
		y0, y1, y2, y3 = z0, z1, z2, z3
	end
	return y0, y1, y2, y3
end

local function absorbShoup(
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	products: buffer,
	data: buffer,
	offset: number,
	blocks: number
): (number, number, number, number)
	local reduceTable = REDUCE
	for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local w0 = bxor(y0, byteswap(readu32(data, at)))
		local w1 = bxor(y1, byteswap(readu32(data, at + 4)))
		local w2 = bxor(y2, byteswap(readu32(data, at + 8)))
		local w3 = bxor(y3, byteswap(readu32(data, at + 12)))
		local z0, z1, z2, z3 = 0, 0, 0, 0
		for shift = 0, 28, 4 do
			local entry = lshift(band(rshift(w3, shift), 15), 4)
			local reduction = readu32(reduceTable, lshift(band(z3, 15), 2))
			z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), readu32(products, entry + 12))
			z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), readu32(products, entry + 8))
			z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), readu32(products, entry + 4))
			z0 = bxor(rshift(z0, 4), reduction, readu32(products, entry))
		end
		for shift = 0, 28, 4 do
			local entry = lshift(band(rshift(w2, shift), 15), 4)
			local reduction = readu32(reduceTable, lshift(band(z3, 15), 2))
			z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), readu32(products, entry + 12))
			z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), readu32(products, entry + 8))
			z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), readu32(products, entry + 4))
			z0 = bxor(rshift(z0, 4), reduction, readu32(products, entry))
		end
		for shift = 0, 28, 4 do
			local entry = lshift(band(rshift(w1, shift), 15), 4)
			local reduction = readu32(reduceTable, lshift(band(z3, 15), 2))
			z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), readu32(products, entry + 12))
			z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), readu32(products, entry + 8))
			z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), readu32(products, entry + 4))
			z0 = bxor(rshift(z0, 4), reduction, readu32(products, entry))
		end
		for shift = 0, 28, 4 do
			local entry = lshift(band(rshift(w0, shift), 15), 4)
			local reduction = readu32(reduceTable, lshift(band(z3, 15), 2))
			z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), readu32(products, entry + 12))
			z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), readu32(products, entry + 8))
			z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), readu32(products, entry + 4))
			z0 = bxor(rshift(z0, 4), reduction, readu32(products, entry))
		end
		y0, y1, y2, y3 = z0, z1, z2, z3
	end
	return y0, y1, y2, y3
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block.
local function absorbPadded(
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	products: buffer,
	wide: boolean,
	data: buffer,
	length: number,
	halfBytes: boolean
): (number, number, number, number)
	local blocks = length // BLOCK_SIZE
	if blocks > 0 then
		if halfBytes then
			y0, y1, y2, y3 = absorbHybrid(y0, y1, y2, y3, products, BYTE_SCRATCH, data, 0, blocks)
		elseif wide then
			y0, y1, y2, y3 = absorbWide(y0, y1, y2, y3, products, data, 0, blocks)
		else
			y0, y1, y2, y3 = absorbShoup(y0, y1, y2, y3, products, data, 0, blocks)
		end
	end

	local done = blocks * BLOCK_SIZE
	if done < length then
		local scratch = BLOCK_SCRATCH
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
		buffer.copy(scratch, 0, data, done, length - done)
		if halfBytes then
			y0, y1, y2, y3 = absorbHybrid(y0, y1, y2, y3, products, BYTE_SCRATCH, scratch, 0, 1)
		elseif wide then
			y0, y1, y2, y3 = absorbWide(y0, y1, y2, y3, products, scratch, 0, 1)
		else
			y0, y1, y2, y3 = absorbShoup(y0, y1, y2, y3, products, scratch, 0, 1)
		end
	end
	return y0, y1, y2, y3
end

-- Computes the 16-byte tag over `aad` and the first `length` bytes of `ciphertext`,
-- writing it straight into `tagOut` at `tagOffset`.
local function authenticateInto(
	rk: buffer,
	last: number,
	nonce: buffer,
	aad: buffer,
	ciphertext: buffer,
	length: number,
	tagOut: buffer,
	tagOffset: number
)
	-- The hash key is the encryption of the zero block.
	local scratch = BLOCK_SCRATCH
	writef64(scratch, 0, 0)
	writef64(scratch, 8, 0)
	xorBlocks(rk, last, ZERO12, 0, scratch, 0, scratch, 0, 1)

	local aadLength = buffer.len(aad)
	local wide = aadLength + length >= WIDE_THRESHOLD
	local products = PRODUCTS_SCRATCH
	local groups = if wide then GROUPS else 1
	buildMultiples(
		products,
		byteswap(readu32(scratch, 0)),
		byteswap(readu32(scratch, 4)),
		byteswap(readu32(scratch, 8)),
		byteswap(readu32(scratch, 12)),
		groups
	)

	local halfBytes = wide and aadLength + length >= BYTE_THRESHOLD
	if halfBytes then
		buildByteHalf(products, BYTE_SCRATCH)
	end

	local y0, y1, y2, y3 = absorbPadded(0, 0, 0, 0, products, wide, aad, aadLength, halfBytes)
	y0, y1, y2, y3 = absorbPadded(y0, y1, y2, y3, products, wide, ciphertext, length, halfBytes)
	-- Both lengths in bits, as big-endian 64-bit integers.
	writeu32(scratch, 0, byteswap(aadLength // 0x20000000))
	writeu32(scratch, 4, byteswap(aadLength % 0x20000000 * 8))
	writeu32(scratch, 8, byteswap(length // 0x20000000))
	writeu32(scratch, 12, byteswap(length % 0x20000000 * 8))
	if halfBytes then
		y0, y1, y2, y3 = absorbHybrid(y0, y1, y2, y3, products, BYTE_SCRATCH, scratch, 0, 1)
	elseif wide then
		y0, y1, y2, y3 = absorbWide(y0, y1, y2, y3, products, scratch, 0, 1)
	else
		y0, y1, y2, y3 = absorbShoup(y0, y1, y2, y3, products, scratch, 0, 1)
	end

	-- Encrypt the result with the reserved counter value 1 straight into tagOut.
	writeu32(scratch, 0, byteswap(y0))
	writeu32(scratch, 4, byteswap(y1))
	writeu32(scratch, 8, byteswap(y2))
	writeu32(scratch, 12, byteswap(y3))
	xorBlocks(rk, last, nonce, 1, scratch, 0, tagOut, tagOffset, 1)

	buffer.fill(products, 0, 0, groups * GROUP_SIZE)
	if halfBytes then
		buffer.fill(BYTE_SCRATCH, 0, 0)
	end
	writef64(scratch, 0, 0)
	writef64(scratch, 8, 0)
end

-- Encrypts `plaintext` with a 16, 24 or 32-byte key and 12-byte nonce, and returns the
-- ciphertext followed by the 16-byte tag. A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local rk = RK_SCRATCH
	local last = expandKey(key)
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	xorStream(rk, last, nonce, plaintext, sealed, length)
	authenticateInto(rk, last, nonce, aad, sealed, length, sealed, length)
	buffer.fill(rk, 0, 0, last + 16)
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic. Nothing is
-- decrypted until the tag has been verified.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end

	local rk = RK_SCRATCH
	local last = expandKey(key)
	local tag = TAG_SCRATCH
	authenticateInto(rk, last, nonce, aad, sealed, length, tag, 0)
	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local difference = bor(
		bxor(readu32(tag, 0), readu32(sealed, length)),
		bxor(readu32(tag, 4), readu32(sealed, length + 4)),
		bxor(readu32(tag, 8), readu32(sealed, length + 8)),
		bxor(readu32(tag, 12), readu32(sealed, length + 12))
	)
	writef64(tag, 0, 0)
	writef64(tag, 8, 0)

	local plaintext = nil
	if difference == 0 then
		plaintext = buffer.create(length)
		xorStream(rk, last, nonce, sealed, plaintext, length)
	end
	buffer.fill(rk, 0, 0, last + 16)
	return plaintext
end

return table.freeze({ seal = seal, open = open })

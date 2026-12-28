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

local band, bor, bxor, extract = bit32.band, bit32.bor, bit32.bxor, bit32.extract
local lshift, rshift, rrotate, byteswap = bit32.lshift, bit32.rshift, bit32.rrotate, bit32.byteswap
local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu32, writeu32, writef64 = buffer.readu32, buffer.writeu32, buffer.writef64

-- The S-box and four little-endian SubBytes/MixColumns tables.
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
		local word = bor(s2, lshift(s, 8), lshift(s, 16), lshift(bxor(s2, s), 24))
		writeu32(T0, i * 4, word)
		writeu32(T1, i * 4, rrotate(word, 24))
		writeu32(T2, i * 4, rrotate(word, 16))
		writeu32(T3, i * 4, rrotate(word, 8))
	end
end

-- Public read-only zero buffers (never written with secrets).
local ZERO12 = buffer.create(12)
local BAR_ZERO = buffer.create(4)

-- Single-call scratch buffers, wiped before returning.
-- Each half of STATE_SCRATCH holds one round. Byte 32 is a dummy write target.
local STATE_SCRATCH = buffer.create(36)
local RK_SCRATCH = buffer.create(240)
local BLOCK_SCRATCH = buffer.create(BLOCK_SIZE)
local TAG_SCRATCH = buffer.create(TAG_SIZE)
-- Short GHASH stores a pair of nibble tables with one plane per word.
local SHORT_PRODUCT0 = buffer.create(128)
local SHORT_PRODUCT1 = buffer.create(128)
local SHORT_PRODUCT2 = buffer.create(128)
local SHORT_PRODUCT3 = buffer.create(128)
local PRODUCTS_SCRATCH = buffer.create(32 * 256)
-- 32 KiB byte table for the first eight GHASH bytes, filled on large calls and wiped after.
local BYTE_SCRATCH = buffer.create(8 * 256 * 16)

local function subRot(word: number): number
	local sbox = SBOX
	return bor(
		readu8(sbox, extract(word, 8, 8)),
		lshift(readu8(sbox, extract(word, 16, 8)), 8),
		lshift(readu8(sbox, rshift(word, 24)), 16),
		lshift(readu8(sbox, band(word, 0xff)), 24)
	)
end

local function substitute(word: number): number
	local sbox = SBOX
	return bor(
		readu8(sbox, band(word, 0xff)),
		lshift(readu8(sbox, extract(word, 8, 8)), 8),
		lshift(readu8(sbox, extract(word, 16, 8)), 16),
		lshift(readu8(sbox, rshift(word, 24)), 24)
	)
end

-- Expands a 16-, 24- or 32-byte key into little-endian words in RK_SCRATCH and returns its last round offset.
local function expandKey(key: buffer): number
	local rk = RK_SCRATCH
	local length = buffer.len(key)
	local w0 = readu32(key, 0)
	local w1 = readu32(key, 4)
	local w2 = readu32(key, 8)
	local w3 = readu32(key, 12)
	writeu32(rk, 0, w0)
	writeu32(rk, 4, w1)
	writeu32(rk, 8, w2)
	writeu32(rk, 12, w3)

	if length == 32 then
		local w4 = readu32(key, 16)
		local w5 = readu32(key, 20)
		local w6 = readu32(key, 24)
		local w7 = readu32(key, 28)
		writeu32(rk, 16, w4)
		writeu32(rk, 20, w5)
		writeu32(rk, 24, w6)
		writeu32(rk, 28, w7)
		local rcon = 1
		for off = 32, 224, 32 do
			w0 = bxor(w0, subRot(w7), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, bor(off + 4, 0), w1)
			writeu32(rk, bor(off + 8, 0), w2)
			writeu32(rk, bor(off + 12, 0), w3)
			if off == 224 then
				break
			end
			w4 = bxor(w4, substitute(w3))
			w5 = bxor(w5, w4)
			w6 = bxor(w6, w5)
			w7 = bxor(w7, w6)
			writeu32(rk, bor(off + 16, 0), w4)
			writeu32(rk, bor(off + 20, 0), w5)
			writeu32(rk, bor(off + 24, 0), w6)
			writeu32(rk, bor(off + 28, 0), w7)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 224
	elseif length == 16 then
		local rcon = 1
		for off = 16, 160, 16 do
			w0 = bxor(w0, subRot(w3), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, bor(off + 4, 0), w1)
			writeu32(rk, bor(off + 8, 0), w2)
			writeu32(rk, bor(off + 12, 0), w3)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 160
	else
		local w4 = readu32(key, 16)
		local w5 = readu32(key, 20)
		writeu32(rk, 16, w4)
		writeu32(rk, 20, w5)
		local rcon = 1
		for off = 24, 192, 24 do
			w0 = bxor(w0, subRot(w5), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(rk, off, w0)
			writeu32(rk, bor(off + 4, 0), w1)
			writeu32(rk, bor(off + 8, 0), w2)
			writeu32(rk, bor(off + 12, 0), w3)
			if off == 192 then
				break
			end
			w4 = bxor(w4, w3)
			w5 = bxor(w5, w4)
			writeu32(rk, bor(off + 16, 0), w4)
			writeu32(rk, bor(off + 20, 0), w5)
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
	local state = STATE_SCRATCH
	-- A write beyond both round states limits live loads in Luau's native compiler.
	local barrier = 32 + readu8(BAR_ZERO, 0)
	local l0, l1 = readu32(rk, 160), readu32(rk, 164)
	local l2, l3 = readu32(rk, 168), readu32(rk, 172)
	local n0 = bxor(readu32(nonce, 0), readu32(rk, 0))
	local n1 = bxor(readu32(nonce, 4), readu32(rk, 4))
	local n2 = bxor(readu32(nonce, 8), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3top = rshift(k3, 24)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3top, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(state, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(state, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(state, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(state, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 48)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 52)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 56)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 60)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 64)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 68)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 72)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 76)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 80)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 84)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 88)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 92)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 96)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 100)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 104)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 108)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 112)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 116)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 120)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 124)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 128)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 132)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 136)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 140)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 144)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 148)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 152)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 156)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(state, 16)),
				lshift(readu8(sbox, readu8(state, 21)), 8),
				lshift(readu8(sbox, readu8(state, 26)), 16),
				lshift(readu8(sbox, readu8(state, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(state, 20)),
				lshift(readu8(sbox, readu8(state, 25)), 8),
				lshift(readu8(sbox, readu8(state, 30)), 16),
				lshift(readu8(sbox, readu8(state, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(state, 24)),
				lshift(readu8(sbox, readu8(state, 29)), 8),
				lshift(readu8(sbox, readu8(state, 18)), 16),
				lshift(readu8(sbox, readu8(state, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(state, 28)),
				lshift(readu8(sbox, readu8(state, 17)), 8),
				lshift(readu8(sbox, readu8(state, 22)), 16),
				lshift(readu8(sbox, readu8(state, 27)), 24)
			)
			local c0 = bxor(readu32(input, inOffset), e0, l0)
			local c1 = bxor(readu32(input, bor(inOffset + 4, 0)), e1, l1)
			local c2 = bxor(readu32(input, bor(inOffset + 8, 0)), e2, l2)
			local c3 = bxor(readu32(input, bor(inOffset + 12, 0)), e3, l3)
			writeu32(output, outOffset, c0)
			writeu32(output, bor(outOffset + 4, 0), c1)
			writeu32(output, bor(outOffset + 8, 0), c2)
			writeu32(output, bor(outOffset + 12, 0), c3)
			inOffset = bor(inOffset + 16, 0)
			outOffset = bor(outOffset + 16, 0)
		end
		block = pageEnd
	end
	buffer.fill(state, 0, 0)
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
	local state = STATE_SCRATCH
	-- A write beyond both round states limits live loads in Luau's native compiler.
	local barrier = 32 + readu8(BAR_ZERO, 0)
	local l0, l1 = readu32(rk, 192), readu32(rk, 196)
	local l2, l3 = readu32(rk, 200), readu32(rk, 204)
	local n0 = bxor(readu32(nonce, 0), readu32(rk, 0))
	local n1 = bxor(readu32(nonce, 4), readu32(rk, 4))
	local n2 = bxor(readu32(nonce, 8), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3top = rshift(k3, 24)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3top, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(state, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(state, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(state, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(state, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 48)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 52)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 56)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 60)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 64)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 68)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 72)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 76)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 80)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 84)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 88)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 92)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 96)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 100)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 104)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 108)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 112)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 116)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 120)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 124)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 128)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 132)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 136)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 140)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 144)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 148)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 152)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 156)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 160)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 164)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 168)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 172)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 176)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 180)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 184)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 188)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(state, 16)),
				lshift(readu8(sbox, readu8(state, 21)), 8),
				lshift(readu8(sbox, readu8(state, 26)), 16),
				lshift(readu8(sbox, readu8(state, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(state, 20)),
				lshift(readu8(sbox, readu8(state, 25)), 8),
				lshift(readu8(sbox, readu8(state, 30)), 16),
				lshift(readu8(sbox, readu8(state, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(state, 24)),
				lshift(readu8(sbox, readu8(state, 29)), 8),
				lshift(readu8(sbox, readu8(state, 18)), 16),
				lshift(readu8(sbox, readu8(state, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(state, 28)),
				lshift(readu8(sbox, readu8(state, 17)), 8),
				lshift(readu8(sbox, readu8(state, 22)), 16),
				lshift(readu8(sbox, readu8(state, 27)), 24)
			)
			local c0 = bxor(readu32(input, inOffset), e0, l0)
			local c1 = bxor(readu32(input, bor(inOffset + 4, 0)), e1, l1)
			local c2 = bxor(readu32(input, bor(inOffset + 8, 0)), e2, l2)
			local c3 = bxor(readu32(input, bor(inOffset + 12, 0)), e3, l3)
			writeu32(output, outOffset, c0)
			writeu32(output, bor(outOffset + 4, 0), c1)
			writeu32(output, bor(outOffset + 8, 0), c2)
			writeu32(output, bor(outOffset + 12, 0), c3)
			inOffset = bor(inOffset + 16, 0)
			outOffset = bor(outOffset + 16, 0)
		end
		block = pageEnd
	end
	buffer.fill(state, 0, 0)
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
	local state = STATE_SCRATCH
	-- A write beyond both round states limits live loads in Luau's native compiler.
	local barrier = 32 + readu8(BAR_ZERO, 0)
	local l0, l1 = readu32(rk, 224), readu32(rk, 228)
	local l2, l3 = readu32(rk, 232), readu32(rk, 236)
	local n0 = bxor(readu32(nonce, 0), readu32(rk, 0))
	local n1 = bxor(readu32(nonce, 4), readu32(rk, 4))
	local n2 = bxor(readu32(nonce, 8), readu32(rk, 8))
	local k3 = readu32(rk, 12)
	local k3top = rshift(k3, 24)
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(rk, 16)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(rk, 20)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(rk, 24)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(rk, 28)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(rk, 32)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(rk, 36)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(rk, 40)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(rk, 44)
		)
		for ctr = block, pageEnd - 1 do
			local lo = lshift(bxor(k3top, band(ctr, 0xff)), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(state, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(state, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(state, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(state, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 48)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 52)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 56)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 60)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 64)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 68)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 72)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 76)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 80)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 84)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 88)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 92)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 96)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 100)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 104)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 108)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 112)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 116)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 120)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 124)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 128)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 132)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 136)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 140)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 144)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 148)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 152)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 156)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 160)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 164)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 168)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 172)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 176)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 180)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 184)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 188)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				0,
				bxor(
					readu32(t0, lshift(readu8(state, 16), 2)),
					readu32(t1, lshift(readu8(state, 21), 2)),
					readu32(t2, lshift(readu8(state, 26), 2)),
					readu32(t3, lshift(readu8(state, 31), 2)),
					readu32(rk, 192)
				)
			)
			writeu32(
				state,
				4,
				bxor(
					readu32(t0, lshift(readu8(state, 20), 2)),
					readu32(t1, lshift(readu8(state, 25), 2)),
					readu32(t2, lshift(readu8(state, 30), 2)),
					readu32(t3, lshift(readu8(state, 19), 2)),
					readu32(rk, 196)
				)
			)
			writeu32(
				state,
				8,
				bxor(
					readu32(t0, lshift(readu8(state, 24), 2)),
					readu32(t1, lshift(readu8(state, 29), 2)),
					readu32(t2, lshift(readu8(state, 18), 2)),
					readu32(t3, lshift(readu8(state, 23), 2)),
					readu32(rk, 200)
				)
			)
			writeu32(
				state,
				12,
				bxor(
					readu32(t0, lshift(readu8(state, 28), 2)),
					readu32(t1, lshift(readu8(state, 17), 2)),
					readu32(t2, lshift(readu8(state, 22), 2)),
					readu32(t3, lshift(readu8(state, 27), 2)),
					readu32(rk, 204)
				)
			)
			writeu8(state, barrier, 0)
			writeu32(
				state,
				16,
				bxor(
					readu32(t0, lshift(readu8(state, 0), 2)),
					readu32(t1, lshift(readu8(state, 5), 2)),
					readu32(t2, lshift(readu8(state, 10), 2)),
					readu32(t3, lshift(readu8(state, 15), 2)),
					readu32(rk, 208)
				)
			)
			writeu32(
				state,
				20,
				bxor(
					readu32(t0, lshift(readu8(state, 4), 2)),
					readu32(t1, lshift(readu8(state, 9), 2)),
					readu32(t2, lshift(readu8(state, 14), 2)),
					readu32(t3, lshift(readu8(state, 3), 2)),
					readu32(rk, 212)
				)
			)
			writeu32(
				state,
				24,
				bxor(
					readu32(t0, lshift(readu8(state, 8), 2)),
					readu32(t1, lshift(readu8(state, 13), 2)),
					readu32(t2, lshift(readu8(state, 2), 2)),
					readu32(t3, lshift(readu8(state, 7), 2)),
					readu32(rk, 216)
				)
			)
			writeu32(
				state,
				28,
				bxor(
					readu32(t0, lshift(readu8(state, 12), 2)),
					readu32(t1, lshift(readu8(state, 1), 2)),
					readu32(t2, lshift(readu8(state, 6), 2)),
					readu32(t3, lshift(readu8(state, 11), 2)),
					readu32(rk, 220)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(state, 16)),
				lshift(readu8(sbox, readu8(state, 21)), 8),
				lshift(readu8(sbox, readu8(state, 26)), 16),
				lshift(readu8(sbox, readu8(state, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(state, 20)),
				lshift(readu8(sbox, readu8(state, 25)), 8),
				lshift(readu8(sbox, readu8(state, 30)), 16),
				lshift(readu8(sbox, readu8(state, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(state, 24)),
				lshift(readu8(sbox, readu8(state, 29)), 8),
				lshift(readu8(sbox, readu8(state, 18)), 16),
				lshift(readu8(sbox, readu8(state, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(state, 28)),
				lshift(readu8(sbox, readu8(state, 17)), 8),
				lshift(readu8(sbox, readu8(state, 22)), 16),
				lshift(readu8(sbox, readu8(state, 27)), 24)
			)
			local c0 = bxor(readu32(input, inOffset), e0, l0)
			local c1 = bxor(readu32(input, bor(inOffset + 4, 0)), e1, l1)
			local c2 = bxor(readu32(input, bor(inOffset + 8, 0)), e2, l2)
			local c3 = bxor(readu32(input, bor(inOffset + 12, 0)), e3, l3)
			writeu32(output, outOffset, c0)
			writeu32(output, bor(outOffset + 4, 0), c1)
			writeu32(output, bor(outOffset + 8, 0), c2)
			writeu32(output, bor(outOffset + 12, 0), c3)
			inOffset = bor(inOffset + 16, 0)
			outOffset = bor(outOffset + 16, 0)
		end
		block = pageEnd
	end
	buffer.fill(state, 0, 0)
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
-- Group four products per word and keep the table sub-offsets integral for native code.
-- BEGIN GENERATED: tools/gen_ghash.py (hybrid)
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
		local w = bxor(y0, byteswap(readu32(data, at)))
		local e0 = band(rshift(w, 20), 0xff0)
		local e1 = bor(band(rshift(w, 12), 0xff0), 4096)
		local e2 = bor(band(rshift(w, 4), 0xff0), 8192)
		local e3 = bor(band(lshift(w, 4), 0xff0), 12288)
		local z0 = bxor(readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
		local z1 = bxor(
			readu32(bytes, bor(e0 + 4, 0)),
			readu32(bytes, bor(e1 + 4, 0)),
			readu32(bytes, bor(e2 + 4, 0)),
			readu32(bytes, bor(e3 + 4, 0))
		)
		local z2 = bxor(
			readu32(bytes, bor(e0 + 8, 0)),
			readu32(bytes, bor(e1 + 8, 0)),
			readu32(bytes, bor(e2 + 8, 0)),
			readu32(bytes, bor(e3 + 8, 0))
		)
		local z3 = bxor(
			readu32(bytes, bor(e0 + 12, 0)),
			readu32(bytes, bor(e1 + 12, 0)),
			readu32(bytes, bor(e2 + 12, 0)),
			readu32(bytes, bor(e3 + 12, 0))
		)
		local w = bxor(y1, byteswap(readu32(data, at + 4)))
		local e0 = bor(band(rshift(w, 20), 0xff0), 16384)
		local e1 = bor(band(rshift(w, 12), 0xff0), 20480)
		local e2 = bor(band(rshift(w, 4), 0xff0), 24576)
		local e3 = bor(band(lshift(w, 4), 0xff0), 28672)
		z0 = bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
		z1 = bxor(
			z1,
			readu32(bytes, bor(e0 + 4, 0)),
			readu32(bytes, bor(e1 + 4, 0)),
			readu32(bytes, bor(e2 + 4, 0)),
			readu32(bytes, bor(e3 + 4, 0))
		)
		z2 = bxor(
			z2,
			readu32(bytes, bor(e0 + 8, 0)),
			readu32(bytes, bor(e1 + 8, 0)),
			readu32(bytes, bor(e2 + 8, 0)),
			readu32(bytes, bor(e3 + 8, 0))
		)
		z3 = bxor(
			z3,
			readu32(bytes, bor(e0 + 12, 0)),
			readu32(bytes, bor(e1 + 12, 0)),
			readu32(bytes, bor(e2 + 12, 0)),
			readu32(bytes, bor(e3 + 12, 0))
		)
		local w = bxor(y2, byteswap(readu32(data, at + 8)))
		local e0 = bor(band(rshift(w, 24), 0xf0), 4096)
		local e1 = bor(band(rshift(w, 20), 0xf0), 4352)
		local e2 = bor(band(rshift(w, 16), 0xf0), 4608)
		local e3 = bor(band(rshift(w, 12), 0xf0), 4864)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(
			z1,
			readu32(p, bor(e0 + 4, 0)),
			readu32(p, bor(e1 + 4, 0)),
			readu32(p, bor(e2 + 4, 0)),
			readu32(p, bor(e3 + 4, 0))
		)
		z2 = bxor(
			z2,
			readu32(p, bor(e0 + 8, 0)),
			readu32(p, bor(e1 + 8, 0)),
			readu32(p, bor(e2 + 8, 0)),
			readu32(p, bor(e3 + 8, 0))
		)
		z3 = bxor(
			z3,
			readu32(p, bor(e0 + 12, 0)),
			readu32(p, bor(e1 + 12, 0)),
			readu32(p, bor(e2 + 12, 0)),
			readu32(p, bor(e3 + 12, 0))
		)
		local e0 = bor(band(rshift(w, 8), 0xf0), 5120)
		local e1 = bor(band(rshift(w, 4), 0xf0), 5376)
		local e2 = bor(band(w, 0xf0), 5632)
		local e3 = bor(band(lshift(w, 4), 0xf0), 5888)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(
			z1,
			readu32(p, bor(e0 + 4, 0)),
			readu32(p, bor(e1 + 4, 0)),
			readu32(p, bor(e2 + 4, 0)),
			readu32(p, bor(e3 + 4, 0))
		)
		z2 = bxor(
			z2,
			readu32(p, bor(e0 + 8, 0)),
			readu32(p, bor(e1 + 8, 0)),
			readu32(p, bor(e2 + 8, 0)),
			readu32(p, bor(e3 + 8, 0))
		)
		z3 = bxor(
			z3,
			readu32(p, bor(e0 + 12, 0)),
			readu32(p, bor(e1 + 12, 0)),
			readu32(p, bor(e2 + 12, 0)),
			readu32(p, bor(e3 + 12, 0))
		)
		local w = bxor(y3, byteswap(readu32(data, at + 12)))
		local e0 = bor(band(rshift(w, 24), 0xf0), 6144)
		local e1 = bor(band(rshift(w, 20), 0xf0), 6400)
		local e2 = bor(band(rshift(w, 16), 0xf0), 6656)
		local e3 = bor(band(rshift(w, 12), 0xf0), 6912)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(
			z1,
			readu32(p, bor(e0 + 4, 0)),
			readu32(p, bor(e1 + 4, 0)),
			readu32(p, bor(e2 + 4, 0)),
			readu32(p, bor(e3 + 4, 0))
		)
		z2 = bxor(
			z2,
			readu32(p, bor(e0 + 8, 0)),
			readu32(p, bor(e1 + 8, 0)),
			readu32(p, bor(e2 + 8, 0)),
			readu32(p, bor(e3 + 8, 0))
		)
		z3 = bxor(
			z3,
			readu32(p, bor(e0 + 12, 0)),
			readu32(p, bor(e1 + 12, 0)),
			readu32(p, bor(e2 + 12, 0)),
			readu32(p, bor(e3 + 12, 0))
		)
		local e0 = bor(band(rshift(w, 8), 0xf0), 7168)
		local e1 = bor(band(rshift(w, 4), 0xf0), 7424)
		local e2 = bor(band(w, 0xf0), 7680)
		local e3 = bor(band(lshift(w, 4), 0xf0), 7936)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(
			z1,
			readu32(p, bor(e0 + 4, 0)),
			readu32(p, bor(e1 + 4, 0)),
			readu32(p, bor(e2 + 4, 0)),
			readu32(p, bor(e3 + 4, 0))
		)
		z2 = bxor(
			z2,
			readu32(p, bor(e0 + 8, 0)),
			readu32(p, bor(e1 + 8, 0)),
			readu32(p, bor(e2 + 8, 0)),
			readu32(p, bor(e3 + 8, 0))
		)
		z3 = bxor(
			z3,
			readu32(p, bor(e0 + 12, 0)),
			readu32(p, bor(e1 + 12, 0)),
			readu32(p, bor(e2 + 12, 0)),
			readu32(p, bor(e3 + 12, 0))
		)
		y0, y1, y2, y3 = z0, z1, z2, z3
	end
	return y0, y1, y2, y3
end
-- END GENERATED: tools/gen_ghash.py (hybrid)

-- Each Shoup step consumes a pair of nibbles. The table at offset 64 holds
-- the low-nibble products shifted by x^4. The same REDUCE table is read
-- twice to reduce the eight shifted-out bits without an 8-bit lookup.
-- BEGIN GENERATED: tools/gen_ghash.py (short)
local function buildShortMultiples(
	p0: buffer,
	p1: buffer,
	p2: buffer,
	p3: buffer,
	h0: number,
	h1: number,
	h2: number,
	h3: number,
	groups: number
)
	local v0, v1, v2, v3 = h0, h1, h2, h3
	for group = 0, (groups - 1) * 64, 64 do
		local b8_0, b8_1, b8_2, b8_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b4_0, b4_1, b4_2, b4_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b2_0, b2_1, b2_2, b2_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b1_0, b1_1, b1_2, b1_3 = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		writeu32(p0, group + 4, b1_0)
		writeu32(p0, group + 8, b2_0)
		writeu32(p0, group + 12, bxor(b2_0, b1_0))
		writeu32(p0, group + 16, b4_0)
		writeu32(p0, group + 20, bxor(b4_0, b1_0))
		writeu32(p0, group + 24, bxor(b4_0, b2_0))
		writeu32(p0, group + 28, bxor(b4_0, b2_0, b1_0))
		writeu32(p0, group + 32, b8_0)
		writeu32(p0, group + 36, bxor(b8_0, b1_0))
		writeu32(p0, group + 40, bxor(b8_0, b2_0))
		writeu32(p0, group + 44, bxor(b8_0, b2_0, b1_0))
		writeu32(p0, group + 48, bxor(b8_0, b4_0))
		writeu32(p0, group + 52, bxor(b8_0, b4_0, b1_0))
		writeu32(p0, group + 56, bxor(b8_0, b4_0, b2_0))
		writeu32(p0, group + 60, bxor(b8_0, b4_0, b2_0, b1_0))
		writeu32(p1, group + 4, b1_1)
		writeu32(p1, group + 8, b2_1)
		writeu32(p1, group + 12, bxor(b2_1, b1_1))
		writeu32(p1, group + 16, b4_1)
		writeu32(p1, group + 20, bxor(b4_1, b1_1))
		writeu32(p1, group + 24, bxor(b4_1, b2_1))
		writeu32(p1, group + 28, bxor(b4_1, b2_1, b1_1))
		writeu32(p1, group + 32, b8_1)
		writeu32(p1, group + 36, bxor(b8_1, b1_1))
		writeu32(p1, group + 40, bxor(b8_1, b2_1))
		writeu32(p1, group + 44, bxor(b8_1, b2_1, b1_1))
		writeu32(p1, group + 48, bxor(b8_1, b4_1))
		writeu32(p1, group + 52, bxor(b8_1, b4_1, b1_1))
		writeu32(p1, group + 56, bxor(b8_1, b4_1, b2_1))
		writeu32(p1, group + 60, bxor(b8_1, b4_1, b2_1, b1_1))
		writeu32(p2, group + 4, b1_2)
		writeu32(p2, group + 8, b2_2)
		writeu32(p2, group + 12, bxor(b2_2, b1_2))
		writeu32(p2, group + 16, b4_2)
		writeu32(p2, group + 20, bxor(b4_2, b1_2))
		writeu32(p2, group + 24, bxor(b4_2, b2_2))
		writeu32(p2, group + 28, bxor(b4_2, b2_2, b1_2))
		writeu32(p2, group + 32, b8_2)
		writeu32(p2, group + 36, bxor(b8_2, b1_2))
		writeu32(p2, group + 40, bxor(b8_2, b2_2))
		writeu32(p2, group + 44, bxor(b8_2, b2_2, b1_2))
		writeu32(p2, group + 48, bxor(b8_2, b4_2))
		writeu32(p2, group + 52, bxor(b8_2, b4_2, b1_2))
		writeu32(p2, group + 56, bxor(b8_2, b4_2, b2_2))
		writeu32(p2, group + 60, bxor(b8_2, b4_2, b2_2, b1_2))
		writeu32(p3, group + 4, b1_3)
		writeu32(p3, group + 8, b2_3)
		writeu32(p3, group + 12, bxor(b2_3, b1_3))
		writeu32(p3, group + 16, b4_3)
		writeu32(p3, group + 20, bxor(b4_3, b1_3))
		writeu32(p3, group + 24, bxor(b4_3, b2_3))
		writeu32(p3, group + 28, bxor(b4_3, b2_3, b1_3))
		writeu32(p3, group + 32, b8_3)
		writeu32(p3, group + 36, bxor(b8_3, b1_3))
		writeu32(p3, group + 40, bxor(b8_3, b2_3))
		writeu32(p3, group + 44, bxor(b8_3, b2_3, b1_3))
		writeu32(p3, group + 48, bxor(b8_3, b4_3))
		writeu32(p3, group + 52, bxor(b8_3, b4_3, b1_3))
		writeu32(p3, group + 56, bxor(b8_3, b4_3, b2_3))
		writeu32(p3, group + 60, bxor(b8_3, b4_3, b2_3, b1_3))
	end
end

local function absorbShoup(
	p0: buffer,
	p1: buffer,
	p2: buffer,
	p3: buffer,
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	data: buffer,
	offset: number,
	blocks: number
): (number, number, number, number)
	local reduce = REDUCE
	for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local z0, z1, z2, z3 = 0, 0, 0, 0
		local w = bxor(y3, byteswap(readu32(data, at + 12)))
		for shift = 0, 24, 8 do
			local byte = rshift(w, shift)
			local hi = band(rshift(byte, 2), 0x3c)
			local lo = band(lshift(byte, 2), 0x3c) + 64
			local highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))
			local lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))
			z3 = bxor(rshift(z3, 8), lshift(z2, 24), readu32(p3, hi), readu32(p3, lo))
			z2 = bxor(rshift(z2, 8), lshift(z1, 24), readu32(p2, hi), readu32(p2, lo))
			z1 = bxor(rshift(z1, 8), lshift(z0, 24), readu32(p1, hi), readu32(p1, lo))
			z0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))
		end
		local w = bxor(y2, byteswap(readu32(data, at + 8)))
		for shift = 0, 24, 8 do
			local byte = rshift(w, shift)
			local hi = band(rshift(byte, 2), 0x3c)
			local lo = band(lshift(byte, 2), 0x3c) + 64
			local highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))
			local lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))
			z3 = bxor(rshift(z3, 8), lshift(z2, 24), readu32(p3, hi), readu32(p3, lo))
			z2 = bxor(rshift(z2, 8), lshift(z1, 24), readu32(p2, hi), readu32(p2, lo))
			z1 = bxor(rshift(z1, 8), lshift(z0, 24), readu32(p1, hi), readu32(p1, lo))
			z0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))
		end
		local w = bxor(y1, byteswap(readu32(data, at + 4)))
		for shift = 0, 24, 8 do
			local byte = rshift(w, shift)
			local hi = band(rshift(byte, 2), 0x3c)
			local lo = band(lshift(byte, 2), 0x3c) + 64
			local highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))
			local lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))
			z3 = bxor(rshift(z3, 8), lshift(z2, 24), readu32(p3, hi), readu32(p3, lo))
			z2 = bxor(rshift(z2, 8), lshift(z1, 24), readu32(p2, hi), readu32(p2, lo))
			z1 = bxor(rshift(z1, 8), lshift(z0, 24), readu32(p1, hi), readu32(p1, lo))
			z0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))
		end
		local w = bxor(y0, byteswap(readu32(data, at)))
		for shift = 0, 24, 8 do
			local byte = rshift(w, shift)
			local hi = band(rshift(byte, 2), 0x3c)
			local lo = band(lshift(byte, 2), 0x3c) + 64
			local highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))
			local lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))
			z3 = bxor(rshift(z3, 8), lshift(z2, 24), readu32(p3, hi), readu32(p3, lo))
			z2 = bxor(rshift(z2, 8), lshift(z1, 24), readu32(p2, hi), readu32(p2, lo))
			z1 = bxor(rshift(z1, 8), lshift(z0, 24), readu32(p1, hi), readu32(p1, lo))
			z0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))
		end
		y0, y1, y2, y3 = z0, z1, z2, z3
	end
	return y0, y1, y2, y3
end
-- END GENERATED: tools/gen_ghash.py (short)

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
			y0, y1, y2, y3 = absorbShoup(
				SHORT_PRODUCT0,
				SHORT_PRODUCT1,
				SHORT_PRODUCT2,
				SHORT_PRODUCT3,
				y0,
				y1,
				y2,
				y3,
				data,
				0,
				blocks
			)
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
			y0, y1, y2, y3 = absorbShoup(
				SHORT_PRODUCT0,
				SHORT_PRODUCT1,
				SHORT_PRODUCT2,
				SHORT_PRODUCT3,
				y0,
				y1,
				y2,
				y3,
				scratch,
				0,
				1
			)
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
	local aadLength = buffer.len(aad)
	local scratch = BLOCK_SCRATCH
	writef64(scratch, 0, 0)
	writef64(scratch, 8, 0)
	-- With no AAD or ciphertext, the length block and GHASH result are zero.
	if aadLength == 0 and length == 0 then
		xorBlocks(rk, last, nonce, 1, scratch, 0, tagOut, tagOffset, 1)
		return
	end

	-- The hash key is the encryption of the zero block.
	xorBlocks(rk, last, ZERO12, 0, scratch, 0, scratch, 0, 1)

	local wide = aadLength + length >= WIDE_THRESHOLD
	local products = PRODUCTS_SCRATCH
	local h0, h1, h2, h3 =
		byteswap(readu32(scratch, 0)),
		byteswap(readu32(scratch, 4)),
		byteswap(readu32(scratch, 8)),
		byteswap(readu32(scratch, 12))
	if wide then
		buildMultiples(products, h0, h1, h2, h3, GROUPS)
	else
		buildShortMultiples(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, h0, h1, h2, h3, 2)
	end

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
		y0, y1, y2, y3 =
			absorbShoup(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, y0, y1, y2, y3, scratch, 0, 1)
	end

	-- Encrypt the result with the reserved counter value 1 straight into tagOut.
	writeu32(scratch, 0, byteswap(y0))
	writeu32(scratch, 4, byteswap(y1))
	writeu32(scratch, 8, byteswap(y2))
	writeu32(scratch, 12, byteswap(y3))
	xorBlocks(rk, last, nonce, 1, scratch, 0, tagOut, tagOffset, 1)

	if wide then
		buffer.fill(products, 0, 0)
	else
		buffer.fill(SHORT_PRODUCT0, 0, 0)
		buffer.fill(SHORT_PRODUCT1, 0, 0)
		buffer.fill(SHORT_PRODUCT2, 0, 0)
		buffer.fill(SHORT_PRODUCT3, 0, 0)
	end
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

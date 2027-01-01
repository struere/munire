--!strict
--!native
--!optimize 2

-- AES-GCM authenticated encryption (FIPS 197, NIST SP 800-38D) with AES-128, AES-192 and
-- AES-256, 12-byte nonces and 16-byte tags.
-- Table lookups depend on secret data (8-bit S-box/T-table indices, 4-bit and 8-bit GHASH
-- indices), so this is not constant time. Module-level scratch buffers hold secrets only inside
-- a single non-yielding call and are wiped before returning.

local Interpreted = require("./AesGcmInterpreted")
local xorBlocks128Interpreted = Interpreted.xorBlocks128
local xorBlocks192Interpreted = Interpreted.xorBlocks192
local xorBlocks256Interpreted = Interpreted.xorBlocks256
local absorbNibblesInterpreted = Interpreted.absorbNibbles
local absorbHalfInterpreted = Interpreted.absorbHalfShoup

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

-- Single-call scratch buffers, wiped before returning.
-- W_SCRATCH holds alternating round states (0..31), expanded round keys (32..271) and the
-- six native page-context words (272..295).
local W_SCRATCH = buffer.create(296)
local BLOCK_SCRATCH = buffer.create(BLOCK_SIZE)
local TAG_SCRATCH = buffer.create(TAG_SIZE)
local GHASH_ST = buffer.create(BLOCK_SIZE)
-- Short GHASH stores a pair of nibble tables with one plane per word.
local SHORT_PRODUCT0 = buffer.create(128)
local SHORT_PRODUCT1 = buffer.create(128)
local SHORT_PRODUCT2 = buffer.create(128)
local SHORT_PRODUCT3 = buffer.create(128)
-- 8 KiB nibble table (32 groups of 16 LE entries) for medium calls.
local PRODUCTS_SCRATCH = buffer.create(32 * 256)
-- 32 KiB 8-group LE byte table for Half-Shoup GHASH on large calls.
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

-- Expands a 16-, 24- or 32-byte key into little-endian words in W_SCRATCH[32..] and returns
-- the last round offset relative to byte 32 (160, 192 or 224).
local function expandKey(key: buffer): number
	local w = W_SCRATCH
	local length = buffer.len(key)
	local w0 = readu32(key, 0)
	local w1 = readu32(key, 4)
	local w2 = readu32(key, 8)
	local w3 = readu32(key, 12)
	writeu32(w, 32, w0)
	writeu32(w, 36, w1)
	writeu32(w, 40, w2)
	writeu32(w, 44, w3)

	if length == 32 then
		local w4 = readu32(key, 16)
		local w5 = readu32(key, 20)
		local w6 = readu32(key, 24)
		local w7 = readu32(key, 28)
		writeu32(w, 48, w4)
		writeu32(w, 52, w5)
		writeu32(w, 56, w6)
		writeu32(w, 60, w7)
		local rcon = 1
		for off = 64, 256, 32 do
			w0 = bxor(w0, subRot(w7), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(w, off, w0)
			writeu32(w, bor(off + 4, 0), w1)
			writeu32(w, bor(off + 8, 0), w2)
			writeu32(w, bor(off + 12, 0), w3)
			if off == 256 then
				break
			end
			w4 = bxor(w4, substitute(w3))
			w5 = bxor(w5, w4)
			w6 = bxor(w6, w5)
			w7 = bxor(w7, w6)
			writeu32(w, bor(off + 16, 0), w4)
			writeu32(w, bor(off + 20, 0), w5)
			writeu32(w, bor(off + 24, 0), w6)
			writeu32(w, bor(off + 28, 0), w7)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 224
	elseif length == 16 then
		local rcon = 1
		for off = 48, 192, 16 do
			w0 = bxor(w0, subRot(w3), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(w, off, w0)
			writeu32(w, bor(off + 4, 0), w1)
			writeu32(w, bor(off + 8, 0), w2)
			writeu32(w, bor(off + 12, 0), w3)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 160
	else
		local w4 = readu32(key, 16)
		local w5 = readu32(key, 20)
		writeu32(w, 48, w4)
		writeu32(w, 52, w5)
		local rcon = 1
		for off = 56, 224, 24 do
			w0 = bxor(w0, subRot(w5), rcon)
			w1 = bxor(w1, w0)
			w2 = bxor(w2, w1)
			w3 = bxor(w3, w2)
			writeu32(w, off, w0)
			writeu32(w, bor(off + 4, 0), w1)
			writeu32(w, bor(off + 8, 0), w2)
			writeu32(w, bor(off + 12, 0), w3)
			if off == 224 then
				break
			end
			w4 = bxor(w4, w3)
			w5 = bxor(w5, w4)
			writeu32(w, bor(off + 16, 0), w4)
			writeu32(w, bor(off + 20, 0), w5)
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		end
		return 192
	end
end

-- Encrypts one 16-byte block given as four little-endian words without touching W_SCRATCH[0..31].
local function aesEncryptBlock(
	w: buffer,
	last: number,
	s0: number,
	s1: number,
	s2: number,
	s3: number
): (number, number, number, number)
	local t0, t1, t2, t3 = T0, T1, T2, T3
	local a0 = bxor(s0, readu32(w, 32))
	local a1 = bxor(s1, readu32(w, 36))
	local a2 = bxor(s2, readu32(w, 40))
	local a3 = bxor(s3, readu32(w, 44))
	for off = 48, last + 16, 16 do
		local b0 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, off), readu32(t0, band(lshift(a0, 2), 0x3fc))),
					readu32(t1, band(rshift(a1, 6), 0x3fc))
				),
				readu32(t2, band(rshift(a2, 14), 0x3fc))
			),
			readu32(t3, band(rshift(a3, 22), 0x3fc))
		)
		local b1 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, bor(off + 4, 0)), readu32(t0, band(lshift(a1, 2), 0x3fc))),
					readu32(t1, band(rshift(a2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(a3, 14), 0x3fc))
			),
			readu32(t3, band(rshift(a0, 22), 0x3fc))
		)
		local b2 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, bor(off + 8, 0)), readu32(t0, band(lshift(a2, 2), 0x3fc))),
					readu32(t1, band(rshift(a3, 6), 0x3fc))
				),
				readu32(t2, band(rshift(a0, 14), 0x3fc))
			),
			readu32(t3, band(rshift(a1, 22), 0x3fc))
		)
		local b3 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, bor(off + 12, 0)), readu32(t0, band(lshift(a3, 2), 0x3fc))),
					readu32(t1, band(rshift(a0, 6), 0x3fc))
				),
				readu32(t2, band(rshift(a1, 14), 0x3fc))
			),
			readu32(t3, band(rshift(a2, 22), 0x3fc))
		)
		a0, a1, a2, a3 = b0, b1, b2, b3
	end
	local sbox = SBOX
	local endOff = last + 32
	local c0 = bxor(
		readu32(w, endOff),
		bor(
			bor(
				bor(readu8(sbox, band(a0, 0xff)), lshift(readu8(sbox, band(rshift(a1, 8), 0xff)), 8)),
				lshift(readu8(sbox, band(rshift(a2, 16), 0xff)), 16)
			),
			lshift(readu8(sbox, rshift(a3, 24)), 24)
		)
	)
	local c1 = bxor(
		readu32(w, bor(endOff + 4, 0)),
		bor(
			bor(
				bor(readu8(sbox, band(a1, 0xff)), lshift(readu8(sbox, band(rshift(a2, 8), 0xff)), 8)),
				lshift(readu8(sbox, band(rshift(a3, 16), 0xff)), 16)
			),
			lshift(readu8(sbox, rshift(a0, 24)), 24)
		)
	)
	local c2 = bxor(
		readu32(w, bor(endOff + 8, 0)),
		bor(
			bor(
				bor(readu8(sbox, band(a2, 0xff)), lshift(readu8(sbox, band(rshift(a3, 8), 0xff)), 8)),
				lshift(readu8(sbox, band(rshift(a0, 16), 0xff)), 16)
			),
			lshift(readu8(sbox, rshift(a1, 24)), 24)
		)
	)
	local c3 = bxor(
		readu32(w, bor(endOff + 12, 0)),
		bor(
			bor(
				bor(readu8(sbox, band(a3, 0xff)), lshift(readu8(sbox, band(rshift(a0, 8), 0xff)), 8)),
				lshift(readu8(sbox, band(rshift(a1, 16), 0xff)), 16)
			),
			lshift(readu8(sbox, rshift(a2, 24)), 24)
		)
	)
	return c0, c1, c2, c3
end

-- BEGIN GENERATED: tools/gen_aes.py
local function xorBlocks128(w: buffer, nonce: buffer, counter: number, input: buffer, output: buffer, blocks: number)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	writeu32(w, 292, rshift(k3, 24))
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			bxor(bxor(readu32(w, 48), readu32(t0, band(lshift(n0, 2), 0x3fc))), readu32(t1, band(rshift(n1, 6), 0x3fc))),
			readu32(t2, band(rshift(n2, 14), 0x3fc))
		)
		local p1 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 52), readu32(t0, band(lshift(n1, 2), 0x3fc))),
					readu32(t1, band(rshift(n2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(s3p, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n0, 22), 0x3fc))
		)
		local p2 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 56), readu32(t0, band(lshift(n2, 2), 0x3fc))),
					readu32(t1, band(rshift(s3p, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n0, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n1, 22), 0x3fc))
		)
		local p3 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 60), readu32(t0, band(lshift(s3p, 2), 0x3fc))),
					readu32(t1, band(rshift(n0, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n1, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n2, 22), 0x3fc))
		)
		writeu32(w, 272, p0base)
		writeu32(
			w,
			276,
			bxor(
				bxor(
					bxor(readu32(w, 64), readu32(t1, band(rshift(p1, 6), 0x3fc))),
					readu32(t2, band(rshift(p2, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p3, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			280,
			bxor(
				bxor(
					bxor(readu32(w, 68), readu32(t0, band(lshift(p1, 2), 0x3fc))),
					readu32(t1, band(rshift(p2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(p3, 14), 0x3fc))
			)
		)
		writeu32(
			w,
			284,
			bxor(
				bxor(
					bxor(readu32(w, 72), readu32(t0, band(lshift(p2, 2), 0x3fc))),
					readu32(t1, band(rshift(p3, 6), 0x3fc))
				),
				readu32(t3, band(rshift(p1, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			288,
			bxor(
				bxor(
					bxor(readu32(w, 76), readu32(t0, band(lshift(p3, 2), 0x3fc))),
					readu32(t2, band(rshift(p1, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p2, 22), 0x3fc))
			)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(readu32(w, 292), low), 2)
			local r0 = bxor(readu32(w, 272), readu32(t3, lo))
			writeu32(w, 0, bxor(readu32(w, 276), readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(readu32(w, 280), readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(readu32(w, 284), readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(readu32(w, 288), readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 80), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 84), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 88), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 92), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 96), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 100), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 104), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 108), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 112), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 116), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 120), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 124), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 128), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 132), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 136), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 140), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 144), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 148), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 152), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 156), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 160), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 164), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 168), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 172), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 176), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 180), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 184), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 188), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				output,
				offset,
				bxor(
					bxor(readu32(input, offset), readu32(w, 192)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 16)), lshift(readu8(sbox, readu8(w, 21)), 8)),
							lshift(readu8(sbox, readu8(w, 26)), 16)
						),
						lshift(readu8(sbox, readu8(w, 31)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 4, 0),
				bxor(
					bxor(readu32(input, bor(offset + 4, 0)), readu32(w, 196)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 20)), lshift(readu8(sbox, readu8(w, 25)), 8)),
							lshift(readu8(sbox, readu8(w, 30)), 16)
						),
						lshift(readu8(sbox, readu8(w, 19)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 8, 0),
				bxor(
					bxor(readu32(input, bor(offset + 8, 0)), readu32(w, 200)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 24)), lshift(readu8(sbox, readu8(w, 29)), 8)),
							lshift(readu8(sbox, readu8(w, 18)), 16)
						),
						lshift(readu8(sbox, readu8(w, 23)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 12, 0),
				bxor(
					bxor(readu32(input, bor(offset + 12, 0)), readu32(w, 204)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 28)), lshift(readu8(sbox, readu8(w, 17)), 8)),
							lshift(readu8(sbox, readu8(w, 22)), 16)
						),
						lshift(readu8(sbox, readu8(w, 27)), 24)
					)
				)
			)
			offset = bor(offset + 16, 0)
		end
		block = pageEnd
	end
	writef64(w, 0, 0)
	writef64(w, 8, 0)
	writef64(w, 16, 0)
	writef64(w, 24, 0)
	writef64(w, 272, 0)
	writef64(w, 280, 0)
	writef64(w, 288, 0)
end

local function xorBlocks192(w: buffer, nonce: buffer, counter: number, input: buffer, output: buffer, blocks: number)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	writeu32(w, 292, rshift(k3, 24))
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			bxor(bxor(readu32(w, 48), readu32(t0, band(lshift(n0, 2), 0x3fc))), readu32(t1, band(rshift(n1, 6), 0x3fc))),
			readu32(t2, band(rshift(n2, 14), 0x3fc))
		)
		local p1 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 52), readu32(t0, band(lshift(n1, 2), 0x3fc))),
					readu32(t1, band(rshift(n2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(s3p, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n0, 22), 0x3fc))
		)
		local p2 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 56), readu32(t0, band(lshift(n2, 2), 0x3fc))),
					readu32(t1, band(rshift(s3p, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n0, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n1, 22), 0x3fc))
		)
		local p3 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 60), readu32(t0, band(lshift(s3p, 2), 0x3fc))),
					readu32(t1, band(rshift(n0, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n1, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n2, 22), 0x3fc))
		)
		writeu32(w, 272, p0base)
		writeu32(
			w,
			276,
			bxor(
				bxor(
					bxor(readu32(w, 64), readu32(t1, band(rshift(p1, 6), 0x3fc))),
					readu32(t2, band(rshift(p2, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p3, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			280,
			bxor(
				bxor(
					bxor(readu32(w, 68), readu32(t0, band(lshift(p1, 2), 0x3fc))),
					readu32(t1, band(rshift(p2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(p3, 14), 0x3fc))
			)
		)
		writeu32(
			w,
			284,
			bxor(
				bxor(
					bxor(readu32(w, 72), readu32(t0, band(lshift(p2, 2), 0x3fc))),
					readu32(t1, band(rshift(p3, 6), 0x3fc))
				),
				readu32(t3, band(rshift(p1, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			288,
			bxor(
				bxor(
					bxor(readu32(w, 76), readu32(t0, band(lshift(p3, 2), 0x3fc))),
					readu32(t2, band(rshift(p1, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p2, 22), 0x3fc))
			)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(readu32(w, 292), low), 2)
			local r0 = bxor(readu32(w, 272), readu32(t3, lo))
			writeu32(w, 0, bxor(readu32(w, 276), readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(readu32(w, 280), readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(readu32(w, 284), readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(readu32(w, 288), readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 80), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 84), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 88), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 92), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 96), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 100), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 104), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 108), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 112), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 116), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 120), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 124), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 128), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 132), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 136), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 140), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 144), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 148), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 152), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 156), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 160), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 164), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 168), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 172), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 176), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 180), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 184), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 188), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 192), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 196), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 200), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 204), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 208), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 212), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 216), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 220), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				output,
				offset,
				bxor(
					bxor(readu32(input, offset), readu32(w, 224)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 16)), lshift(readu8(sbox, readu8(w, 21)), 8)),
							lshift(readu8(sbox, readu8(w, 26)), 16)
						),
						lshift(readu8(sbox, readu8(w, 31)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 4, 0),
				bxor(
					bxor(readu32(input, bor(offset + 4, 0)), readu32(w, 228)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 20)), lshift(readu8(sbox, readu8(w, 25)), 8)),
							lshift(readu8(sbox, readu8(w, 30)), 16)
						),
						lshift(readu8(sbox, readu8(w, 19)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 8, 0),
				bxor(
					bxor(readu32(input, bor(offset + 8, 0)), readu32(w, 232)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 24)), lshift(readu8(sbox, readu8(w, 29)), 8)),
							lshift(readu8(sbox, readu8(w, 18)), 16)
						),
						lshift(readu8(sbox, readu8(w, 23)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 12, 0),
				bxor(
					bxor(readu32(input, bor(offset + 12, 0)), readu32(w, 236)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 28)), lshift(readu8(sbox, readu8(w, 17)), 8)),
							lshift(readu8(sbox, readu8(w, 22)), 16)
						),
						lshift(readu8(sbox, readu8(w, 27)), 24)
					)
				)
			)
			offset = bor(offset + 16, 0)
		end
		block = pageEnd
	end
	writef64(w, 0, 0)
	writef64(w, 8, 0)
	writef64(w, 16, 0)
	writef64(w, 24, 0)
	writef64(w, 272, 0)
	writef64(w, 280, 0)
	writef64(w, 288, 0)
end

local function xorBlocks256(w: buffer, nonce: buffer, counter: number, input: buffer, output: buffer, blocks: number)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	writeu32(w, 292, rshift(k3, 24))
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		-- The low counter byte is the high byte of the little-endian word.
		-- Only p0 and one term in each q column depend on that byte.
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			bxor(bxor(readu32(w, 48), readu32(t0, band(lshift(n0, 2), 0x3fc))), readu32(t1, band(rshift(n1, 6), 0x3fc))),
			readu32(t2, band(rshift(n2, 14), 0x3fc))
		)
		local p1 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 52), readu32(t0, band(lshift(n1, 2), 0x3fc))),
					readu32(t1, band(rshift(n2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(s3p, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n0, 22), 0x3fc))
		)
		local p2 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 56), readu32(t0, band(lshift(n2, 2), 0x3fc))),
					readu32(t1, band(rshift(s3p, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n0, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n1, 22), 0x3fc))
		)
		local p3 = bxor(
			bxor(
				bxor(
					bxor(readu32(w, 60), readu32(t0, band(lshift(s3p, 2), 0x3fc))),
					readu32(t1, band(rshift(n0, 6), 0x3fc))
				),
				readu32(t2, band(rshift(n1, 14), 0x3fc))
			),
			readu32(t3, band(rshift(n2, 22), 0x3fc))
		)
		writeu32(w, 272, p0base)
		writeu32(
			w,
			276,
			bxor(
				bxor(
					bxor(readu32(w, 64), readu32(t1, band(rshift(p1, 6), 0x3fc))),
					readu32(t2, band(rshift(p2, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p3, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			280,
			bxor(
				bxor(
					bxor(readu32(w, 68), readu32(t0, band(lshift(p1, 2), 0x3fc))),
					readu32(t1, band(rshift(p2, 6), 0x3fc))
				),
				readu32(t2, band(rshift(p3, 14), 0x3fc))
			)
		)
		writeu32(
			w,
			284,
			bxor(
				bxor(
					bxor(readu32(w, 72), readu32(t0, band(lshift(p2, 2), 0x3fc))),
					readu32(t1, band(rshift(p3, 6), 0x3fc))
				),
				readu32(t3, band(rshift(p1, 22), 0x3fc))
			)
		)
		writeu32(
			w,
			288,
			bxor(
				bxor(
					bxor(readu32(w, 76), readu32(t0, band(lshift(p3, 2), 0x3fc))),
					readu32(t2, band(rshift(p1, 14), 0x3fc))
				),
				readu32(t3, band(rshift(p2, 22), 0x3fc))
			)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(readu32(w, 292), low), 2)
			local r0 = bxor(readu32(w, 272), readu32(t3, lo))
			writeu32(w, 0, bxor(readu32(w, 276), readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(readu32(w, 280), readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(readu32(w, 284), readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(readu32(w, 288), readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 80), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 84), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 88), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 92), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 96), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 100), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 104), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 108), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 112), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 116), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 120), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 124), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 128), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 132), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 136), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 140), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 144), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 148), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 152), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 156), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 160), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 164), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 168), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 172), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 176), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 180), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 184), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 188), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 192), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 196), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 200), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 204), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 208), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 212), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 216), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 220), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				w,
				0,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 224), readu32(t0, lshift(readu8(w, 16), 2))),
							readu32(t1, lshift(readu8(w, 21), 2))
						),
						readu32(t2, lshift(readu8(w, 26), 2))
					),
					readu32(t3, lshift(readu8(w, 31), 2))
				)
			)
			writeu32(
				w,
				4,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 228), readu32(t0, lshift(readu8(w, 20), 2))),
							readu32(t1, lshift(readu8(w, 25), 2))
						),
						readu32(t2, lshift(readu8(w, 30), 2))
					),
					readu32(t3, lshift(readu8(w, 19), 2))
				)
			)
			writeu32(
				w,
				8,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 232), readu32(t0, lshift(readu8(w, 24), 2))),
							readu32(t1, lshift(readu8(w, 29), 2))
						),
						readu32(t2, lshift(readu8(w, 18), 2))
					),
					readu32(t3, lshift(readu8(w, 23), 2))
				)
			)
			writeu32(
				w,
				12,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 236), readu32(t0, lshift(readu8(w, 28), 2))),
							readu32(t1, lshift(readu8(w, 17), 2))
						),
						readu32(t2, lshift(readu8(w, 22), 2))
					),
					readu32(t3, lshift(readu8(w, 27), 2))
				)
			)
			writeu32(
				w,
				16,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 240), readu32(t0, lshift(readu8(w, 0), 2))),
							readu32(t1, lshift(readu8(w, 5), 2))
						),
						readu32(t2, lshift(readu8(w, 10), 2))
					),
					readu32(t3, lshift(readu8(w, 15), 2))
				)
			)
			writeu32(
				w,
				20,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 244), readu32(t0, lshift(readu8(w, 4), 2))),
							readu32(t1, lshift(readu8(w, 9), 2))
						),
						readu32(t2, lshift(readu8(w, 14), 2))
					),
					readu32(t3, lshift(readu8(w, 3), 2))
				)
			)
			writeu32(
				w,
				24,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 248), readu32(t0, lshift(readu8(w, 8), 2))),
							readu32(t1, lshift(readu8(w, 13), 2))
						),
						readu32(t2, lshift(readu8(w, 2), 2))
					),
					readu32(t3, lshift(readu8(w, 7), 2))
				)
			)
			writeu32(
				w,
				28,
				bxor(
					bxor(
						bxor(
							bxor(readu32(w, 252), readu32(t0, lshift(readu8(w, 12), 2))),
							readu32(t1, lshift(readu8(w, 1), 2))
						),
						readu32(t2, lshift(readu8(w, 6), 2))
					),
					readu32(t3, lshift(readu8(w, 11), 2))
				)
			)
			writeu32(
				output,
				offset,
				bxor(
					bxor(readu32(input, offset), readu32(w, 256)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 16)), lshift(readu8(sbox, readu8(w, 21)), 8)),
							lshift(readu8(sbox, readu8(w, 26)), 16)
						),
						lshift(readu8(sbox, readu8(w, 31)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 4, 0),
				bxor(
					bxor(readu32(input, bor(offset + 4, 0)), readu32(w, 260)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 20)), lshift(readu8(sbox, readu8(w, 25)), 8)),
							lshift(readu8(sbox, readu8(w, 30)), 16)
						),
						lshift(readu8(sbox, readu8(w, 19)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 8, 0),
				bxor(
					bxor(readu32(input, bor(offset + 8, 0)), readu32(w, 264)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 24)), lshift(readu8(sbox, readu8(w, 29)), 8)),
							lshift(readu8(sbox, readu8(w, 18)), 16)
						),
						lshift(readu8(sbox, readu8(w, 23)), 24)
					)
				)
			)
			writeu32(
				output,
				bor(offset + 12, 0),
				bxor(
					bxor(readu32(input, bor(offset + 12, 0)), readu32(w, 268)),
					bor(
						bor(
							bor(readu8(sbox, readu8(w, 28)), lshift(readu8(sbox, readu8(w, 17)), 8)),
							lshift(readu8(sbox, readu8(w, 22)), 16)
						),
						lshift(readu8(sbox, readu8(w, 27)), 24)
					)
				)
			)
			offset = bor(offset + 16, 0)
		end
		block = pageEnd
	end
	writef64(w, 0, 0)
	writef64(w, 8, 0)
	writef64(w, 16, 0)
	writef64(w, 24, 0)
	writef64(w, 272, 0)
	writef64(w, 280, 0)
	writef64(w, 288, 0)
end
-- END GENERATED

local pickedKernel: string? = nil
local useInterpreted = false

local function xorBlocks(
	w: buffer,
	last: number,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	blocks: number
)
	if useInterpreted then
		if last == 224 then
			xorBlocks256Interpreted(w, T0, T1, T2, T3, SBOX, nonce, counter, input, output, blocks)
		elseif last == 160 then
			xorBlocks128Interpreted(w, T0, T1, T2, T3, SBOX, nonce, counter, input, output, blocks)
		else
			xorBlocks192Interpreted(w, T0, T1, T2, T3, SBOX, nonce, counter, input, output, blocks)
		end
	else
		if last == 224 then
			xorBlocks256(w, nonce, counter, input, output, blocks)
		elseif last == 160 then
			xorBlocks128(w, nonce, counter, input, output, blocks)
		else
			xorBlocks192(w, nonce, counter, input, output, blocks)
		end
	end
end

-- XORs `length` bytes from the start of `input` into `output`. Block counter 1 is reserved
-- for the tag, so data starts at 2. Buffer size limits keep the counter far below 2^32.
local function xorStream(w: buffer, last: number, nonce: buffer, input: buffer, output: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	if blocks > 0 then
		xorBlocks(w, last, nonce, 2, input, output, blocks)
	end

	local done = blocks * BLOCK_SIZE
	if done < length then
		local scratch = BLOCK_SCRATCH
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
		buffer.copy(scratch, 0, input, done, length - done)
		local k0, k1, k2, k3 =
			aesEncryptBlock(w, last, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8), byteswap(2 + blocks))
		writeu32(scratch, 0, bxor(readu32(scratch, 0), k0))
		writeu32(scratch, 4, bxor(readu32(scratch, 4), k1))
		writeu32(scratch, 8, bxor(readu32(scratch, 8), k2))
		writeu32(scratch, 12, bxor(readu32(scratch, 12), k3))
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
-- value of a nibble. Group g holds them multiplied by x^(4 g), stored in wire byte order (LE u32).
local GROUP_SIZE = 256
local GROUPS = 32
-- Measured crossover between 1-group Shoup and the 32-group LE nibble table.
local WIDE_THRESHOLD = 128
-- From this many bytes on, the 32 KiB 8-group Half-Shoup byte table pays for itself.
local BYTE_THRESHOLD = 4096

local function buildNibblesLE(products: buffer, h0: number, h1: number, h2: number, h3: number)
	local v0, v1, v2, v3 = h0, h1, h2, h3
	for group = 0, (GROUPS - 1) * GROUP_SIZE, GROUP_SIZE do
		local b8_0, b8_1, b8_2, b8_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b4_0, b4_1, b4_2, b4_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b2_0, b2_1, b2_2, b2_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b1_0, b1_1, b1_2, b1_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local t0, t1, t2, t3 = bxor(b2_0, b1_0), bxor(b2_1, b1_1), bxor(b2_2, b1_2), bxor(b2_3, b1_3)
		local u0, u1, u2, u3 = bxor(b8_0, b4_0), bxor(b8_1, b4_1), bxor(b8_2, b4_2), bxor(b8_3, b4_3)
		writef64(products, group, 0)
		writef64(products, group + 8, 0)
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

-- Builds 8 * 256 GHASH products directly in wire byte order (LE u32) for Half-Shoup.
local function buildByteGroupsLE(out: buffer, h0: number, h1: number, h2: number, h3: number)
	local v0, v1, v2, v3 = h0, h1, h2, h3
	for group = 0, 7 * 4096, 4096 do
		local a0, a1, a2, a3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b0, b1, b2, b3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local c0, c1, c2, c3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local d0, d1, d2, d3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b8_0, b8_1, b8_2, b8_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b4_0, b4_1, b4_2, b4_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b2_0, b2_1, b2_2, b2_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local b1_0, b1_1, b1_2, b1_3 = byteswap(v0), byteswap(v1), byteswap(v2), byteswap(v3)
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		local t0, t1, t2, t3 = bxor(b2_0, b1_0), bxor(b2_1, b1_1), bxor(b2_2, b1_2), bxor(b2_3, b1_3)
		local u0, u1, u2, u3 = bxor(b8_0, b4_0), bxor(b8_1, b4_1), bxor(b8_2, b4_2), bxor(b8_3, b4_3)
		writef64(out, group, 0)
		writef64(out, group + 8, 0)
		writeu32(out, group + 16, b1_0)
		writeu32(out, group + 20, b1_1)
		writeu32(out, group + 24, b1_2)
		writeu32(out, group + 28, b1_3)
		writeu32(out, group + 32, b2_0)
		writeu32(out, group + 36, b2_1)
		writeu32(out, group + 40, b2_2)
		writeu32(out, group + 44, b2_3)
		writeu32(out, group + 48, t0)
		writeu32(out, group + 52, t1)
		writeu32(out, group + 56, t2)
		writeu32(out, group + 60, t3)
		writeu32(out, group + 64, b4_0)
		writeu32(out, group + 68, b4_1)
		writeu32(out, group + 72, b4_2)
		writeu32(out, group + 76, b4_3)
		writeu32(out, group + 80, bxor(b4_0, b1_0))
		writeu32(out, group + 84, bxor(b4_1, b1_1))
		writeu32(out, group + 88, bxor(b4_2, b1_2))
		writeu32(out, group + 92, bxor(b4_3, b1_3))
		writeu32(out, group + 96, bxor(b4_0, b2_0))
		writeu32(out, group + 100, bxor(b4_1, b2_1))
		writeu32(out, group + 104, bxor(b4_2, b2_2))
		writeu32(out, group + 108, bxor(b4_3, b2_3))
		writeu32(out, group + 112, bxor(b4_0, t0))
		writeu32(out, group + 116, bxor(b4_1, t1))
		writeu32(out, group + 120, bxor(b4_2, t2))
		writeu32(out, group + 124, bxor(b4_3, t3))
		writeu32(out, group + 128, b8_0)
		writeu32(out, group + 132, b8_1)
		writeu32(out, group + 136, b8_2)
		writeu32(out, group + 140, b8_3)
		writeu32(out, group + 144, bxor(b8_0, b1_0))
		writeu32(out, group + 148, bxor(b8_1, b1_1))
		writeu32(out, group + 152, bxor(b8_2, b1_2))
		writeu32(out, group + 156, bxor(b8_3, b1_3))
		writeu32(out, group + 160, bxor(b8_0, b2_0))
		writeu32(out, group + 164, bxor(b8_1, b2_1))
		writeu32(out, group + 168, bxor(b8_2, b2_2))
		writeu32(out, group + 172, bxor(b8_3, b2_3))
		writeu32(out, group + 176, bxor(b8_0, t0))
		writeu32(out, group + 180, bxor(b8_1, t1))
		writeu32(out, group + 184, bxor(b8_2, t2))
		writeu32(out, group + 188, bxor(b8_3, t3))
		writeu32(out, group + 192, u0)
		writeu32(out, group + 196, u1)
		writeu32(out, group + 200, u2)
		writeu32(out, group + 204, u3)
		writeu32(out, group + 208, bxor(u0, b1_0))
		writeu32(out, group + 212, bxor(u1, b1_1))
		writeu32(out, group + 216, bxor(u2, b1_2))
		writeu32(out, group + 220, bxor(u3, b1_3))
		writeu32(out, group + 224, bxor(u0, b2_0))
		writeu32(out, group + 228, bxor(u1, b2_1))
		writeu32(out, group + 232, bxor(u2, b2_2))
		writeu32(out, group + 236, bxor(u3, b2_3))
		writeu32(out, group + 240, bxor(u0, t0))
		writeu32(out, group + 244, bxor(u1, t1))
		writeu32(out, group + 248, bxor(u2, t2))
		writeu32(out, group + 252, bxor(u3, t3))
		for j = 0, 240, 16 do
			local src = bor(group + j, 0)
			local dst = bor(src + 256, 0)
			writeu32(out, dst, bxor(readu32(out, src), d0))
			writeu32(out, bor(dst + 4, 0), bxor(readu32(out, bor(src + 4, 0)), d1))
			writeu32(out, bor(dst + 8, 0), bxor(readu32(out, bor(src + 8, 0)), d2))
			writeu32(out, bor(dst + 12, 0), bxor(readu32(out, bor(src + 12, 0)), d3))
		end
		for j = 0, 496, 16 do
			local src = bor(group + j, 0)
			local dst = bor(src + 512, 0)
			writeu32(out, dst, bxor(readu32(out, src), c0))
			writeu32(out, bor(dst + 4, 0), bxor(readu32(out, bor(src + 4, 0)), c1))
			writeu32(out, bor(dst + 8, 0), bxor(readu32(out, bor(src + 8, 0)), c2))
			writeu32(out, bor(dst + 12, 0), bxor(readu32(out, bor(src + 12, 0)), c3))
		end
		for j = 0, 1008, 16 do
			local src = bor(group + j, 0)
			local dst = bor(src + 1024, 0)
			writeu32(out, dst, bxor(readu32(out, src), b0))
			writeu32(out, bor(dst + 4, 0), bxor(readu32(out, bor(src + 4, 0)), b1))
			writeu32(out, bor(dst + 8, 0), bxor(readu32(out, bor(src + 8, 0)), b2))
			writeu32(out, bor(dst + 12, 0), bxor(readu32(out, bor(src + 12, 0)), b3))
		end
		for j = 0, 2032, 16 do
			local src = bor(group + j, 0)
			local dst = bor(src + 2048, 0)
			writeu32(out, dst, bxor(readu32(out, src), a0))
			writeu32(out, bor(dst + 4, 0), bxor(readu32(out, bor(src + 4, 0)), a1))
			writeu32(out, bor(dst + 8, 0), bxor(readu32(out, bor(src + 8, 0)), a2))
			writeu32(out, bor(dst + 12, 0), bxor(readu32(out, bor(src + 12, 0)), a3))
		end
	end
end

-- BEGIN GENERATED: tools/gen_ghash.py (nibbles)
local function absorbNibbles(p: buffer, data: buffer, offset: number, blocks: number)
	local st = GHASH_ST
	writeu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))
	writeu32(st, 4, bxor(readu32(st, 4), readu32(data, bor(offset + 4, 0))))
	writeu32(st, 8, bxor(readu32(st, 8), readu32(data, bor(offset + 8, 0))))
	writeu32(st, 12, bxor(readu32(st, 12), readu32(data, bor(offset + 12, 0))))
	for at = offset + BLOCK_SIZE, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local b = readu8(st, 0)
		local e = band(b, 0xf0)
		local z0 = readu32(p, e)
		local z1 = readu32(p, bor(e + 4, 0))
		local z2 = readu32(p, bor(e + 8, 0))
		local z3 = readu32(p, bor(e + 12, 0))
		e = bor(lshift(band(b, 0x0f), 4), 256)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 1)
		e = bor(band(b, 0xf0), 512)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 768)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 2)
		e = bor(band(b, 0xf0), 1024)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 1280)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 3)
		e = bor(band(b, 0xf0), 1536)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 1792)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 4)
		e = bor(band(b, 0xf0), 2048)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 2304)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 5)
		e = bor(band(b, 0xf0), 2560)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 2816)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 6)
		e = bor(band(b, 0xf0), 3072)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 3328)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 7)
		e = bor(band(b, 0xf0), 3584)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 3840)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 8)
		e = bor(band(b, 0xf0), 4096)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 4352)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 9)
		e = bor(band(b, 0xf0), 4608)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 4864)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 10)
		e = bor(band(b, 0xf0), 5120)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 5376)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 11)
		e = bor(band(b, 0xf0), 5632)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 5888)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 12)
		e = bor(band(b, 0xf0), 6144)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 6400)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 13)
		e = bor(band(b, 0xf0), 6656)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 6912)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 14)
		e = bor(band(b, 0xf0), 7168)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 7424)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		b = readu8(st, 15)
		e = bor(band(b, 0xf0), 7680)
		z0 = bxor(z0, readu32(p, e))
		z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
		e = bor(lshift(band(b, 0x0f), 4), 7936)
		writeu32(st, 0, bxor(bxor(z0, readu32(p, e)), readu32(data, at)))
		writeu32(st, 4, bxor(bxor(z1, readu32(p, bor(e + 4, 0))), readu32(data, at + 4)))
		writeu32(st, 8, bxor(bxor(z2, readu32(p, bor(e + 8, 0))), readu32(data, at + 8)))
		writeu32(st, 12, bxor(bxor(z3, readu32(p, bor(e + 12, 0))), readu32(data, at + 12)))
	end
	local b = readu8(st, 0)
	local e = band(b, 0xf0)
	local z0 = readu32(p, e)
	local z1 = readu32(p, bor(e + 4, 0))
	local z2 = readu32(p, bor(e + 8, 0))
	local z3 = readu32(p, bor(e + 12, 0))
	e = bor(lshift(band(b, 0x0f), 4), 256)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 1)
	e = bor(band(b, 0xf0), 512)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 768)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 2)
	e = bor(band(b, 0xf0), 1024)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 1280)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 3)
	e = bor(band(b, 0xf0), 1536)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 1792)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 4)
	e = bor(band(b, 0xf0), 2048)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 2304)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 5)
	e = bor(band(b, 0xf0), 2560)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 2816)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 6)
	e = bor(band(b, 0xf0), 3072)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 3328)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 7)
	e = bor(band(b, 0xf0), 3584)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 3840)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 8)
	e = bor(band(b, 0xf0), 4096)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 4352)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 9)
	e = bor(band(b, 0xf0), 4608)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 4864)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 10)
	e = bor(band(b, 0xf0), 5120)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 5376)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 11)
	e = bor(band(b, 0xf0), 5632)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 5888)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 12)
	e = bor(band(b, 0xf0), 6144)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 6400)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 13)
	e = bor(band(b, 0xf0), 6656)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 6912)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 14)
	e = bor(band(b, 0xf0), 7168)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 7424)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	b = readu8(st, 15)
	e = bor(band(b, 0xf0), 7680)
	z0 = bxor(z0, readu32(p, e))
	z1 = bxor(z1, readu32(p, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(p, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(p, bor(e + 12, 0)))
	e = bor(lshift(band(b, 0x0f), 4), 7936)
	writeu32(st, 0, bxor(z0, readu32(p, e)))
	writeu32(st, 4, bxor(z1, readu32(p, bor(e + 4, 0))))
	writeu32(st, 8, bxor(z2, readu32(p, bor(e + 8, 0))))
	writeu32(st, 12, bxor(z3, readu32(p, bor(e + 12, 0))))
end
-- END GENERATED: tools/gen_ghash.py (nibbles)

-- BEGIN GENERATED: tools/gen_ghash.py (half)
local function absorbHalfShoup(bytes: buffer, data: buffer, offset: number, blocks: number)
	local st = GHASH_ST
	writeu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))
	writeu32(st, 4, bxor(readu32(st, 4), readu32(data, bor(offset + 4, 0))))
	writeu32(st, 8, bxor(readu32(st, 8), readu32(data, bor(offset + 8, 0))))
	writeu32(st, 12, bxor(readu32(st, 12), readu32(data, bor(offset + 12, 0))))
	for at = offset + BLOCK_SIZE, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		local e = lshift(readu8(st, 8), 4)
		local z0 = readu32(bytes, e)
		local z1 = readu32(bytes, bor(e + 4, 0))
		local z2 = readu32(bytes, bor(e + 8, 0))
		local z3 = readu32(bytes, bor(e + 12, 0))
		e = bor(lshift(readu8(st, 9), 4), 4096)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 10), 4), 8192)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 11), 4), 12288)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 12), 4), 16384)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 13), 4), 20480)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 14), 4), 24576)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 15), 4), 28672)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		local r2, r3 = byteswap(z2), byteswap(z3)
		z3 = z1
		z2 = bxor(z0, byteswap(bxor(bxor(lshift(r3, 31), lshift(r3, 30)), lshift(r3, 25))))
		z1 = byteswap(
			bxor(
				bxor(bxor(r3, rshift(r3, 1)), bxor(rshift(r3, 2), rshift(r3, 7))),
				bxor(bxor(lshift(r2, 31), lshift(r2, 30)), lshift(r2, 25))
			)
		)
		z0 = byteswap(bxor(bxor(r2, rshift(r2, 1)), bxor(rshift(r2, 2), rshift(r2, 7))))
		e = lshift(readu8(st, 0), 4)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 1), 4), 4096)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 2), 4), 8192)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 3), 4), 12288)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 4), 4), 16384)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 5), 4), 20480)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 6), 4), 24576)
		z0 = bxor(z0, readu32(bytes, e))
		z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
		z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
		z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
		e = bor(lshift(readu8(st, 7), 4), 28672)
		writeu32(st, 0, bxor(bxor(z0, readu32(bytes, e)), readu32(data, at)))
		writeu32(st, 4, bxor(bxor(z1, readu32(bytes, bor(e + 4, 0))), readu32(data, at + 4)))
		writeu32(st, 8, bxor(bxor(z2, readu32(bytes, bor(e + 8, 0))), readu32(data, at + 8)))
		writeu32(st, 12, bxor(bxor(z3, readu32(bytes, bor(e + 12, 0))), readu32(data, at + 12)))
	end
	local e = lshift(readu8(st, 8), 4)
	local z0 = readu32(bytes, e)
	local z1 = readu32(bytes, bor(e + 4, 0))
	local z2 = readu32(bytes, bor(e + 8, 0))
	local z3 = readu32(bytes, bor(e + 12, 0))
	e = bor(lshift(readu8(st, 9), 4), 4096)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 10), 4), 8192)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 11), 4), 12288)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 12), 4), 16384)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 13), 4), 20480)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 14), 4), 24576)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 15), 4), 28672)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	local r2, r3 = byteswap(z2), byteswap(z3)
	z3 = z1
	z2 = bxor(z0, byteswap(bxor(bxor(lshift(r3, 31), lshift(r3, 30)), lshift(r3, 25))))
	z1 = byteswap(
		bxor(
			bxor(bxor(r3, rshift(r3, 1)), bxor(rshift(r3, 2), rshift(r3, 7))),
			bxor(bxor(lshift(r2, 31), lshift(r2, 30)), lshift(r2, 25))
		)
	)
	z0 = byteswap(bxor(bxor(r2, rshift(r2, 1)), bxor(rshift(r2, 2), rshift(r2, 7))))
	e = lshift(readu8(st, 0), 4)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 1), 4), 4096)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 2), 4), 8192)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 3), 4), 12288)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 4), 4), 16384)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 5), 4), 20480)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 6), 4), 24576)
	z0 = bxor(z0, readu32(bytes, e))
	z1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))
	z2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))
	z3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))
	e = bor(lshift(readu8(st, 7), 4), 28672)
	writeu32(st, 0, bxor(z0, readu32(bytes, e)))
	writeu32(st, 4, bxor(z1, readu32(bytes, bor(e + 4, 0))))
	writeu32(st, 8, bxor(z2, readu32(bytes, bor(e + 8, 0))))
	writeu32(st, 12, bxor(z3, readu32(bytes, bor(e + 12, 0))))
end
-- END GENERATED: tools/gen_ghash.py (half)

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
		writeu32(p0, group, 0)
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
		writeu32(p1, group, 0)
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
		writeu32(p2, group, 0)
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
		writeu32(p3, group, 0)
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
		w = bxor(y2, byteswap(readu32(data, at + 8)))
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
		w = bxor(y1, byteswap(readu32(data, at + 4)))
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
		w = bxor(y0, byteswap(readu32(data, at)))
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

-- Times both GHASH kernels on the all-zero BYTE_SCRATCH buffer (zero allocations, no secrets)
-- and keeps the faster. Native code favors nested 2-arg bxor by ~3.7x; the interpreter favors
-- multi-arg bxor by ~1.7x.
local function chooseKernel()
	local bytes, st = BYTE_SCRATCH, GHASH_ST
	local nativeTime, interpTime = math.huge, math.huge
	for _ = 1, 3 do
		local start = os.clock()
		absorbHalfShoup(bytes, bytes, 0, 64)
		nativeTime = math.min(nativeTime, os.clock() - start)
		start = os.clock()
		absorbHalfInterpreted(st, bytes, bytes, 0, 64)
		interpTime = math.min(interpTime, os.clock() - start)
	end
	writef64(st, 0, 0)
	writef64(st, 8, 0)
	if interpTime < nativeTime then
		pickedKernel = "interpreted"
		useInterpreted = true
	else
		pickedKernel = "native"
		useInterpreted = false
	end
end

local function absorbNibblesBlocks(products: buffer, data: buffer, offset: number, blocks: number)
	if useInterpreted then
		absorbNibblesInterpreted(GHASH_ST, products, data, offset, blocks)
	else
		absorbNibbles(products, data, offset, blocks)
	end
end

local function absorbHalfBlocks(bytes: buffer, data: buffer, offset: number, blocks: number)
	if useInterpreted then
		absorbHalfInterpreted(GHASH_ST, bytes, data, offset, blocks)
	else
		absorbHalfShoup(bytes, data, offset, blocks)
	end
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block, into GHASH_ST.
local function absorbPaddedWide(products: buffer, halfBytes: boolean, data: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	if blocks > 0 then
		if halfBytes then
			absorbHalfBlocks(BYTE_SCRATCH, data, 0, blocks)
		else
			absorbNibblesBlocks(products, data, 0, blocks)
		end
	end

	local done = blocks * BLOCK_SIZE
	if done < length then
		local scratch = BLOCK_SCRATCH
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
		buffer.copy(scratch, 0, data, done, length - done)
		if halfBytes then
			absorbHalfBlocks(BYTE_SCRATCH, scratch, 0, 1)
		else
			absorbNibblesBlocks(products, scratch, 0, 1)
		end
	end
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block, using 4-bit Shoup.
local function absorbPaddedShort(
	y0: number,
	y1: number,
	y2: number,
	y3: number,
	data: buffer,
	length: number
): (number, number, number, number)
	local blocks = length // BLOCK_SIZE
	if blocks > 0 then
		y0, y1, y2, y3 =
			absorbShoup(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, y0, y1, y2, y3, data, 0, blocks)
	end

	local done = blocks * BLOCK_SIZE
	if done < length then
		local scratch = BLOCK_SCRATCH
		writef64(scratch, 0, 0)
		writef64(scratch, 8, 0)
		buffer.copy(scratch, 0, data, done, length - done)
		y0, y1, y2, y3 =
			absorbShoup(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, y0, y1, y2, y3, scratch, 0, 1)
	end
	return y0, y1, y2, y3
end

-- Computes the 16-byte tag over `aad` and the first `length` bytes of `ciphertext`,
-- writing it straight into `tagOut` at `tagOffset`.
local function authenticateInto(
	w: buffer,
	last: number,
	nonce: buffer,
	aad: buffer,
	ciphertext: buffer,
	length: number,
	tagOut: buffer,
	tagOffset: number
)
	local aadLength = buffer.len(aad)
	-- With no AAD or ciphertext, the length block and GHASH result are zero.
	if aadLength == 0 and length == 0 then
		local j0, j1, j2, j3 =
			aesEncryptBlock(w, last, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8), 0x01000000)
		writeu32(tagOut, tagOffset, j0)
		writeu32(tagOut, bor(tagOffset + 4, 0), j1)
		writeu32(tagOut, bor(tagOffset + 8, 0), j2)
		writeu32(tagOut, bor(tagOffset + 12, 0), j3)
		return
	end

	-- The hash key is the encryption of the zero block.
	local h0, h1, h2, h3 = aesEncryptBlock(w, last, 0, 0, 0, 0)
	h0, h1, h2, h3 = byteswap(h0), byteswap(h1), byteswap(h2), byteswap(h3)

	local scratch = BLOCK_SCRATCH
	local total = aadLength + length
	if total >= WIDE_THRESHOLD then
		local st = GHASH_ST
		writef64(st, 0, 0)
		writef64(st, 8, 0)
		local halfBytes = total >= BYTE_THRESHOLD
		local products = PRODUCTS_SCRATCH
		if halfBytes then
			buildByteGroupsLE(BYTE_SCRATCH, h0, h1, h2, h3)
		else
			buildNibblesLE(products, h0, h1, h2, h3)
		end

		absorbPaddedWide(products, halfBytes, aad, aadLength)
		absorbPaddedWide(products, halfBytes, ciphertext, length)
		-- Both lengths in bits, as big-endian 64-bit integers.
		writeu32(scratch, 0, byteswap(aadLength // 0x20000000))
		writeu32(scratch, 4, byteswap(aadLength % 0x20000000 * 8))
		writeu32(scratch, 8, byteswap(length // 0x20000000))
		writeu32(scratch, 12, byteswap(length % 0x20000000 * 8))
		if halfBytes then
			absorbHalfBlocks(BYTE_SCRATCH, scratch, 0, 1)
		else
			absorbNibblesBlocks(products, scratch, 0, 1)
		end

		local j0, j1, j2, j3 =
			aesEncryptBlock(w, last, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8), 0x01000000)
		writeu32(tagOut, tagOffset, bxor(j0, readu32(st, 0)))
		writeu32(tagOut, bor(tagOffset + 4, 0), bxor(j1, readu32(st, 4)))
		writeu32(tagOut, bor(tagOffset + 8, 0), bxor(j2, readu32(st, 8)))
		writeu32(tagOut, bor(tagOffset + 12, 0), bxor(j3, readu32(st, 12)))

		if halfBytes then
			buffer.fill(BYTE_SCRATCH, 0, 0)
		else
			buffer.fill(products, 0, 0)
		end
		writef64(st, 0, 0)
		writef64(st, 8, 0)
	else
		buildShortMultiples(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, h0, h1, h2, h3, 2)
		local y0, y1, y2, y3 = absorbPaddedShort(0, 0, 0, 0, aad, aadLength)
		y0, y1, y2, y3 = absorbPaddedShort(y0, y1, y2, y3, ciphertext, length)
		writeu32(scratch, 0, byteswap(aadLength // 0x20000000))
		writeu32(scratch, 4, byteswap(aadLength % 0x20000000 * 8))
		writeu32(scratch, 8, byteswap(length // 0x20000000))
		writeu32(scratch, 12, byteswap(length % 0x20000000 * 8))
		y0, y1, y2, y3 =
			absorbShoup(SHORT_PRODUCT0, SHORT_PRODUCT1, SHORT_PRODUCT2, SHORT_PRODUCT3, y0, y1, y2, y3, scratch, 0, 1)

		local j0, j1, j2, j3 =
			aesEncryptBlock(w, last, readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8), 0x01000000)
		writeu32(tagOut, tagOffset, bxor(j0, byteswap(y0)))
		writeu32(tagOut, bor(tagOffset + 4, 0), bxor(j1, byteswap(y1)))
		writeu32(tagOut, bor(tagOffset + 8, 0), bxor(j2, byteswap(y2)))
		writeu32(tagOut, bor(tagOffset + 12, 0), bxor(j3, byteswap(y3)))

		buffer.fill(SHORT_PRODUCT0, 0, 0)
		buffer.fill(SHORT_PRODUCT1, 0, 0)
		buffer.fill(SHORT_PRODUCT2, 0, 0)
		buffer.fill(SHORT_PRODUCT3, 0, 0)
	end
	writef64(scratch, 0, 0)
	writef64(scratch, 8, 0)
end

-- Encrypts `plaintext` with a 16, 24 or 32-byte key and 12-byte nonce, and returns the
-- ciphertext followed by the 16-byte tag. A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	if not pickedKernel then
		chooseKernel()
	end
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	local w = W_SCRATCH
	local last = expandKey(key)
	xorStream(w, last, nonce, plaintext, sealed, length)
	authenticateInto(w, last, nonce, aad, sealed, length, sealed, length)
	buffer.fill(w, 32, 0, last + 16)
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic. Nothing is
-- decrypted until the tag has been verified.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end
	if not pickedKernel then
		chooseKernel()
	end
	local w = W_SCRATCH
	local last = expandKey(key)
	local tag = TAG_SCRATCH
	authenticateInto(w, last, nonce, aad, sealed, length, tag, 0)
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
		xorStream(w, last, nonce, sealed, plaintext, length)
	end
	buffer.fill(w, 32, 0, last + 16)
	return plaintext
end

-- Only for the specs: forces "native" or "interpreted", or with nil picks again on next use.
local function useKernel(name: string?)
	assert(name == nil or name == "native" or name == "interpreted", "unknown AES-GCM kernel")
	pickedKernel = name
	useInterpreted = name == "interpreted"
end

chooseKernel()

return table.freeze({
	seal = seal,
	open = open,
	-- Only for the specs.
	useKernel = useKernel,
	kernel = function(): string?
		return pickedKernel
	end,
})

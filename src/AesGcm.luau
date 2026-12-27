--!strict
--!native
--!optimize 2

-- AES-GCM authenticated encryption (FIPS 197, NIST SP 800-38D) with AES-128, AES-192 and
-- AES-256, 12-byte nonces and 16-byte tags.
-- Table lookups depend on secret data, so this is not constant time.

local TAG_SIZE = 16
local BLOCK_SIZE = 16

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, rrotate, byteswap = bit32.lshift, bit32.rshift, bit32.rrotate, bit32.byteswap
local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32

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
		buffer.writeu8(SBOX, i, s)

		local s2 = double(s)
		local word = bor(lshift(s2, 24), lshift(s, 16), lshift(s, 8), bxor(s2, s))
		writeu32(T0, i * 4, word)
		writeu32(T1, i * 4, rrotate(word, 8))
		writeu32(T2, i * 4, rrotate(word, 16))
		writeu32(T3, i * 4, rrotate(word, 24))
	end
end

local function substitute(word: number): number
	return bor(
		lshift(readu8(SBOX, rshift(word, 24)), 24),
		lshift(readu8(SBOX, band(rshift(word, 16), 0xff)), 16),
		lshift(readu8(SBOX, band(rshift(word, 8), 0xff)), 8),
		readu8(SBOX, band(word, 0xff))
	)
end

-- Returns the round keys as consecutive words, each the big-endian value of its bytes.
local function expandKey(key: buffer): buffer
	local nk = buffer.len(key) // 4
	local total = 4 * (nk + 7)
	local words = buffer.create(total * 4)
	for i = 0, nk - 1 do
		writeu32(words, i * 4, byteswap(readu32(key, i * 4)))
	end

	local rcon = 1
	for i = nk, total - 1 do
		local word = readu32(words, i * 4 - 4)
		if i % nk == 0 then
			word = bxor(substitute(rrotate(word, 24)), lshift(rcon, 24))
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		elseif nk == 8 and i % nk == 4 then
			word = substitute(word)
		end
		writeu32(words, i * 4, bxor(readu32(words, (i - nk) * 4), word))
	end
	return words
end

-- XORs `blocks` whole blocks of `input` with the counter mode keystream into `output`, both
-- starting at `offset`. The first block uses the block counter `counter`.
local function xorBlocks(
	rk: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	offset: number,
	blocks: number
)
	local t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX
	local last = buffer.len(rk) - 16
	local l0, l1 = byteswap(readu32(rk, last)), byteswap(readu32(rk, last + 4))
	local l2, l3 = byteswap(readu32(rk, last + 8)), byteswap(readu32(rk, last + 12))
	-- Only the counter word changes between blocks.
	local n0 = bxor(byteswap(readu32(nonce, 0)), readu32(rk, 0))
	local n1 = bxor(byteswap(readu32(nonce, 4)), readu32(rk, 4))
	local n2 = bxor(byteswap(readu32(nonce, 8)), readu32(rk, 8))
	local k3 = readu32(rk, 12)

	for block = counter, counter + blocks - 1 do
		local s0, s1, s2, s3 = n0, n1, n2, bxor(k3, block)

		-- BEGIN GENERATED: tools/gen_aes.py
		do
			local r0 = bxor(
				readu32(t0, band(rshift(s0, 22), 0x3fc)),
				readu32(t1, band(rshift(s1, 14), 0x3fc)),
				readu32(t2, band(rshift(s2, 6), 0x3fc)),
				readu32(t3, band(lshift(s3, 2), 0x3fc)),
				readu32(rk, 16)
			)
			local r1 = bxor(
				readu32(t0, band(rshift(s1, 22), 0x3fc)),
				readu32(t1, band(rshift(s2, 14), 0x3fc)),
				readu32(t2, band(rshift(s3, 6), 0x3fc)),
				readu32(t3, band(lshift(s0, 2), 0x3fc)),
				readu32(rk, 20)
			)
			local r2 = bxor(
				readu32(t0, band(rshift(s2, 22), 0x3fc)),
				readu32(t1, band(rshift(s3, 14), 0x3fc)),
				readu32(t2, band(rshift(s0, 6), 0x3fc)),
				readu32(t3, band(lshift(s1, 2), 0x3fc)),
				readu32(rk, 24)
			)
			s3 = bxor(
				readu32(t0, band(rshift(s3, 22), 0x3fc)),
				readu32(t1, band(rshift(s0, 14), 0x3fc)),
				readu32(t2, band(rshift(s1, 6), 0x3fc)),
				readu32(t3, band(lshift(s2, 2), 0x3fc)),
				readu32(rk, 28)
			)
			s0, s1, s2 = r0, r1, r2
		end
		do
			local r0 = bxor(
				readu32(t0, band(rshift(s0, 22), 0x3fc)),
				readu32(t1, band(rshift(s1, 14), 0x3fc)),
				readu32(t2, band(rshift(s2, 6), 0x3fc)),
				readu32(t3, band(lshift(s3, 2), 0x3fc)),
				readu32(rk, 32)
			)
			local r1 = bxor(
				readu32(t0, band(rshift(s1, 22), 0x3fc)),
				readu32(t1, band(rshift(s2, 14), 0x3fc)),
				readu32(t2, band(rshift(s3, 6), 0x3fc)),
				readu32(t3, band(lshift(s0, 2), 0x3fc)),
				readu32(rk, 36)
			)
			local r2 = bxor(
				readu32(t0, band(rshift(s2, 22), 0x3fc)),
				readu32(t1, band(rshift(s3, 14), 0x3fc)),
				readu32(t2, band(rshift(s0, 6), 0x3fc)),
				readu32(t3, band(lshift(s1, 2), 0x3fc)),
				readu32(rk, 40)
			)
			s3 = bxor(
				readu32(t0, band(rshift(s3, 22), 0x3fc)),
				readu32(t1, band(rshift(s0, 14), 0x3fc)),
				readu32(t2, band(rshift(s1, 6), 0x3fc)),
				readu32(t3, band(lshift(s2, 2), 0x3fc)),
				readu32(rk, 44)
			)
			s0, s1, s2 = r0, r1, r2
		end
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
		if last > 160 then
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
		end
		if last > 192 then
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
		-- END GENERATED

		writeu32(output, offset, bxor(readu32(input, offset), e0, l0))
		writeu32(output, offset + 4, bxor(readu32(input, offset + 4), e1, l1))
		writeu32(output, offset + 8, bxor(readu32(input, offset + 8), e2, l2))
		writeu32(output, offset + 12, bxor(readu32(input, offset + 12), e3, l3))
		offset += BLOCK_SIZE
	end
end

-- XORs `length` bytes from the start of `input` into `output`. Block counter 1 is reserved
-- for the tag, so data starts at 2. Buffer size limits keep the counter far below 2^32.
local function xorStream(rk: buffer, nonce: buffer, input: buffer, output: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	xorBlocks(rk, nonce, 2, input, output, 0, blocks)

	local done = blocks * BLOCK_SIZE
	if done < length then
		local last = buffer.create(BLOCK_SIZE)
		buffer.copy(last, 0, input, done, length - done)
		xorBlocks(rk, nonce, 2 + blocks, last, last, 0, 1)
		buffer.copy(output, done, last, 0, length - done)
		buffer.fill(last, 0, 0)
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
-- With at least this many bytes, building every group costs less than it saves.
local WIDE_THRESHOLD = 1024

local function multiples(h0: number, h1: number, h2: number, h3: number, groups: number): buffer
	local products = buffer.create(groups * GROUP_SIZE)
	local v0, v1, v2, v3 = h0, h1, h2, h3
	for group = 0, (groups - 1) * GROUP_SIZE, GROUP_SIZE do
		-- The highest bit of a nibble is its lowest power of x.
		for _, entry in { 128, 64, 32, 16 } do
			writeu32(products, group + entry, v0)
			writeu32(products, group + entry + 4, v1)
			writeu32(products, group + entry + 8, v2)
			writeu32(products, group + entry + 12, v3)
			v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
		end
		for _, high in { 32, 64, 128 } do
			for at = group, group + high - 4, 4 do
				writeu32(products, at + high, bxor(readu32(products, group + high + at % 16), readu32(products, at)))
			end
		end
	end
	return products
end

-- Adds each of `blocks` whole blocks of `data` from `offset` to the accumulator `y` and
-- multiplies it by the hash key.
local function absorbBlocks(y: buffer, products: buffer, data: buffer, offset: number, blocks: number)
	local wide = buffer.len(products) > GROUP_SIZE
	for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do
		writeu32(y, 0, bxor(readu32(y, 0), byteswap(readu32(data, at))))
		writeu32(y, 4, bxor(readu32(y, 4), byteswap(readu32(data, at + 4))))
		writeu32(y, 8, bxor(readu32(y, 8), byteswap(readu32(data, at + 8))))
		writeu32(y, 12, bxor(readu32(y, 12), byteswap(readu32(data, at + 12))))

		local z0, z1, z2, z3 = 0, 0, 0, 0
		if wide then
			-- Every nibble has its own group, so the products only need adding.
			for word = 0, 12, 4 do
				local bits, base = readu32(y, word), word * 2 * GROUP_SIZE
				local a = base + band(rshift(bits, 24), 0xf0)
				local b = base + 256 + band(rshift(bits, 20), 0xf0)
				local c = base + 512 + band(rshift(bits, 16), 0xf0)
				local d = base + 768 + band(rshift(bits, 12), 0xf0)
				local e = base + 1024 + band(rshift(bits, 8), 0xf0)
				local f = base + 1280 + band(rshift(bits, 4), 0xf0)
				local g = base + 1536 + band(bits, 0xf0)
				local h = base + 1792 + band(lshift(bits, 4), 0xf0)
				z0 = bxor(
					bxor(z0, readu32(products, a), readu32(products, b)),
					bxor(readu32(products, c), readu32(products, d), readu32(products, e)),
					bxor(readu32(products, f), readu32(products, g), readu32(products, h))
				)
				z1 = bxor(
					bxor(z1, readu32(products, a + 4), readu32(products, b + 4)),
					bxor(readu32(products, c + 4), readu32(products, d + 4), readu32(products, e + 4)),
					bxor(readu32(products, f + 4), readu32(products, g + 4), readu32(products, h + 4))
				)
				z2 = bxor(
					bxor(z2, readu32(products, a + 8), readu32(products, b + 8)),
					bxor(readu32(products, c + 8), readu32(products, d + 8), readu32(products, e + 8)),
					bxor(readu32(products, f + 8), readu32(products, g + 8), readu32(products, h + 8))
				)
				z3 = bxor(
					bxor(z3, readu32(products, a + 12), readu32(products, b + 12)),
					bxor(readu32(products, c + 12), readu32(products, d + 12), readu32(products, e + 12)),
					bxor(readu32(products, f + 12), readu32(products, g + 12), readu32(products, h + 12))
				)
			end
		else
			-- Horner's method from the highest power, which is in the last nibble.
			for word = 12, 0, -4 do
				local bits = readu32(y, word)
				for shift = 0, 28, 4 do
					local entry = band(rshift(bits, shift), 15) * 16
					local reduction = readu32(REDUCE, band(z3, 15) * 4)
					z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), readu32(products, entry + 12))
					z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), readu32(products, entry + 8))
					z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), readu32(products, entry + 4))
					z0 = bxor(rshift(z0, 4), reduction, readu32(products, entry))
				end
			end
		end
		writeu32(y, 0, z0)
		writeu32(y, 4, z1)
		writeu32(y, 8, z2)
		writeu32(y, 12, z3)
	end
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block.
local function absorbPadded(y: buffer, products: buffer, data: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	absorbBlocks(y, products, data, 0, blocks)

	local done = blocks * BLOCK_SIZE
	if done < length then
		local last = buffer.create(BLOCK_SIZE)
		buffer.copy(last, 0, data, done, length - done)
		absorbBlocks(y, products, last, 0, 1)
	end
end

-- Returns the tag over `aad` and the first `length` bytes of `ciphertext`.
local function authenticate(rk: buffer, nonce: buffer, aad: buffer, ciphertext: buffer, length: number): buffer
	-- The hash key is the encryption of the zero block.
	local block = buffer.create(BLOCK_SIZE)
	xorBlocks(rk, buffer.create(12), 0, block, block, 0, 1)
	local aadLength = buffer.len(aad)
	local products = multiples(
		byteswap(readu32(block, 0)),
		byteswap(readu32(block, 4)),
		byteswap(readu32(block, 8)),
		byteswap(readu32(block, 12)),
		if aadLength + length >= WIDE_THRESHOLD then GROUPS else 1
	)

	local y = buffer.create(BLOCK_SIZE)
	absorbPadded(y, products, aad, aadLength)
	absorbPadded(y, products, ciphertext, length)
	-- Both lengths in bits, as big-endian 64-bit integers.
	writeu32(block, 0, byteswap(aadLength // 0x20000000))
	writeu32(block, 4, byteswap(aadLength % 0x20000000 * 8))
	writeu32(block, 8, byteswap(length // 0x20000000))
	writeu32(block, 12, byteswap(length % 0x20000000 * 8))
	absorbBlocks(y, products, block, 0, 1)

	-- Encrypt the result with the reserved counter value 1.
	local tag = buffer.create(TAG_SIZE)
	for offset = 0, 12, 4 do
		writeu32(tag, offset, byteswap(readu32(y, offset)))
	end
	xorBlocks(rk, nonce, 1, tag, tag, 0, 1)
	buffer.fill(products, 0, 0)
	buffer.fill(y, 0, 0)
	return tag
end

-- Encrypts `plaintext` with a 16, 24 or 32-byte key and 12-byte nonce, and returns the
-- ciphertext followed by the 16-byte tag. A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local rk = expandKey(key)
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	xorStream(rk, nonce, plaintext, sealed, length)
	buffer.copy(sealed, length, authenticate(rk, nonce, aad, sealed, length))
	buffer.fill(rk, 0, 0)
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic. Nothing is
-- decrypted until the tag has been verified.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end

	local rk = expandKey(key)
	local tag = authenticate(rk, nonce, aad, sealed, length)
	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local difference = 0
	for offset = 0, 12, 4 do
		difference = bor(difference, bxor(readu32(tag, offset), readu32(sealed, length + offset)))
	end
	buffer.fill(tag, 0, 0)

	local plaintext = nil
	if difference == 0 then
		plaintext = buffer.create(length)
		xorStream(rk, nonce, sealed, plaintext, length)
	end
	buffer.fill(rk, 0, 0)
	return plaintext
end

return table.freeze({ seal = seal, open = open })

--!strict
--!native
--!optimize 2

-- AES-GCM authenticated encryption (FIPS 197, NIST SP 800-38D) over buffers.
-- AES-128, AES-192 and AES-256 with 12-byte nonces and 16-byte tags.
-- Table lookups depend on secret data, so this is not constant time.

local NONCE_SIZE = 12
local TAG_SIZE = 16
local BLOCK_SIZE = 16

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, rrotate, byteswap = bit32.lshift, bit32.rshift, bit32.rrotate, bit32.byteswap
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- The S-box and the combined SubBytes/MixColumns tables are indexed from 0.
local SBOX: { number } = table.create(256, 0)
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
		SBOX[i] = s

		local s2 = double(s)
		local word = bor(lshift(s2, 24), lshift(s, 16), lshift(s, 8), bxor(s2, s))
		writeu32(T0, i * 4, word)
		writeu32(T1, i * 4, rrotate(word, 8))
		writeu32(T2, i * 4, rrotate(word, 16))
		writeu32(T3, i * 4, rrotate(word, 24))
	end
end

-- GHASH elements are four big-endian words, most significant first. This
-- multiplies one by x in the bit-reflected field used by GCM.
local function mulX(v0: number, v1: number, v2: number, v3: number): (number, number, number, number)
	local reduce = band(v3, 1) * 0xe1000000
	return bxor(rshift(v0, 1), reduce),
		bor(rshift(v1, 1), lshift(v0, 31)),
		bor(rshift(v2, 1), lshift(v1, 31)),
		bor(rshift(v3, 1), lshift(v2, 31))
end

-- The top word produced by reducing the four bits shifted out by x^4.
local REDUCE: { number } = table.create(16, 0)
for i = 0, 15 do
	local v0, v1, v2, v3 = 0, 0, 0, i
	for _ = 1, 4 do
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
	end
	REDUCE[i] = v0
end

local function substitute(word: number): number
	return bor(
		lshift(SBOX[rshift(word, 24)], 24),
		lshift(SBOX[band(rshift(word, 16), 0xff)], 16),
		lshift(SBOX[band(rshift(word, 8), 0xff)], 8),
		SBOX[band(word, 0xff)]
	)
end

-- For longer inputs, process a byte per step to amortize the larger key table.
local REDUCE8 = buffer.create(256 * 4)
for i = 0, 255 do
	local a, b, c, d = 0, 0, 0, i
	for _ = 1, 8 do
		a, b, c, d = mulX(a, b, c, d)
	end
	writeu32(REDUCE8, i * 4, a)
end

-- Returns the round keys as big-endian words.
local function expandKey(key: buffer): { number }
	local nk = buffer.len(key) // 4
	local total = 4 * (nk + 7)
	local words: { number } = table.create(total, 0)
	for i = 1, nk do
		words[i] = byteswap(readu32(key, (i - 1) * 4))
	end

	local rcon = 1
	for i = nk, total - 1 do
		local word = words[i]
		if i % nk == 0 then
			word = bxor(substitute(bit32.lrotate(word, 8)), lshift(rcon, 24))
			rcon = if rcon < 0x80 then rcon * 2 else bxor(rcon * 2, 0x11b)
		elseif nk == 8 and i % nk == 4 then
			word = substitute(word)
		end
		words[i + 1] = bxor(words[i + 1 - nk], word)
	end
	return words
end

-- Encrypts one block given and returned as four big-endian words.
local function encrypt(rk: { number }, s0: number, s1: number, s2: number, s3: number): (number, number, number, number)
	s0, s1, s2, s3 = bxor(s0, rk[1]), bxor(s1, rk[2]), bxor(s2, rk[3]), bxor(s3, rk[4])

	-- Shift by two fewer bits to index four-byte entries directly.
	local last = #rk - 3
	for at = 5, last - 4, 4 do
		local t0 = bxor(
			readu32(T0, band(rshift(s0, 22), 0x3fc)),
			readu32(T1, band(rshift(s1, 14), 0x3fc)),
			readu32(T2, band(rshift(s2, 6), 0x3fc)),
			readu32(T3, band(lshift(s3, 2), 0x3fc)),
			rk[at]
		)
		local t1 = bxor(
			readu32(T0, band(rshift(s1, 22), 0x3fc)),
			readu32(T1, band(rshift(s2, 14), 0x3fc)),
			readu32(T2, band(rshift(s3, 6), 0x3fc)),
			readu32(T3, band(lshift(s0, 2), 0x3fc)),
			rk[at + 1]
		)
		local t2 = bxor(
			readu32(T0, band(rshift(s2, 22), 0x3fc)),
			readu32(T1, band(rshift(s3, 14), 0x3fc)),
			readu32(T2, band(rshift(s0, 6), 0x3fc)),
			readu32(T3, band(lshift(s1, 2), 0x3fc)),
			rk[at + 2]
		)
		local t3 = bxor(
			readu32(T0, band(rshift(s3, 22), 0x3fc)),
			readu32(T1, band(rshift(s0, 14), 0x3fc)),
			readu32(T2, band(rshift(s1, 6), 0x3fc)),
			readu32(T3, band(lshift(s2, 2), 0x3fc)),
			rk[at + 3]
		)
		s0, s1, s2, s3 = t0, t1, t2, t3
	end

	-- The final round has no MixColumns.
	local t0 = bor(
		lshift(SBOX[rshift(s0, 24)], 24),
		lshift(SBOX[band(rshift(s1, 16), 0xff)], 16),
		lshift(SBOX[band(rshift(s2, 8), 0xff)], 8),
		SBOX[band(s3, 0xff)]
	)
	local t1 = bor(
		lshift(SBOX[rshift(s1, 24)], 24),
		lshift(SBOX[band(rshift(s2, 16), 0xff)], 16),
		lshift(SBOX[band(rshift(s3, 8), 0xff)], 8),
		SBOX[band(s0, 0xff)]
	)
	local t2 = bor(
		lshift(SBOX[rshift(s2, 24)], 24),
		lshift(SBOX[band(rshift(s3, 16), 0xff)], 16),
		lshift(SBOX[band(rshift(s0, 8), 0xff)], 8),
		SBOX[band(s1, 0xff)]
	)
	local t3 = bor(
		lshift(SBOX[rshift(s3, 24)], 24),
		lshift(SBOX[band(rshift(s0, 16), 0xff)], 16),
		lshift(SBOX[band(rshift(s1, 8), 0xff)], 8),
		SBOX[band(s2, 0xff)]
	)
	return bxor(t0, rk[last]), bxor(t1, rk[last + 1]), bxor(t2, rk[last + 2]), bxor(t3, rk[last + 3])
end

-- XORs the first `length` bytes of `input` with the counter mode keystream into
-- `output`. Block counter 1 is reserved for the tag, so data starts at 2.
local function xorStream(rk: { number }, nonce: buffer, input: buffer, output: buffer, length: number)
	local n0 = byteswap(readu32(nonce, 0))
	local n1 = byteswap(readu32(nonce, 4))
	local n2 = byteswap(readu32(nonce, 8))
	-- Buffer size limits keep the block counter far below 2^32.
	local counter = 2
	local whole = length - length % BLOCK_SIZE
	for at = 0, whole - 1, BLOCK_SIZE do
		local k0, k1, k2, k3 = encrypt(rk, n0, n1, n2, counter)
		writeu32(output, at, bxor(readu32(input, at), byteswap(k0)))
		writeu32(output, at + 4, bxor(readu32(input, at + 4), byteswap(k1)))
		writeu32(output, at + 8, bxor(readu32(input, at + 8), byteswap(k2)))
		writeu32(output, at + 12, bxor(readu32(input, at + 12), byteswap(k3)))
		counter += 1
	end

	if whole < length then
		local last = buffer.create(BLOCK_SIZE)
		buffer.copy(last, 0, input, whole, length - whole)
		local k0, k1, k2, k3 = encrypt(rk, n0, n1, n2, counter)
		writeu32(last, 0, bxor(readu32(last, 0), byteswap(k0)))
		writeu32(last, 4, bxor(readu32(last, 4), byteswap(k1)))
		writeu32(last, 8, bxor(readu32(last, 8), byteswap(k2)))
		writeu32(last, 12, bxor(readu32(last, 12), byteswap(k3)))
		buffer.copy(output, whole, last, 0, length - whole)
	end
end

-- Computes the tag over `aad` and the first `length` bytes of `ciphertext`,
-- returned as four big-endian words.
local function authenticate(
	rk: { number },
	nonce: buffer,
	aad: buffer,
	ciphertext: buffer,
	length: number
): (number, number, number, number)
	-- Multiples of the hash key by every 4-bit value, indexed from 0.
	local m0: { number } = table.create(16, 0)
	local m1: { number } = table.create(16, 0)
	local m2: { number } = table.create(16, 0)
	local m3: { number } = table.create(16, 0)
	m0[0], m1[0], m2[0], m3[0] = 0, 0, 0, 0
	local v0, v1, v2, v3 = encrypt(rk, 0, 0, 0, 0)
	for _, bit in { 8, 4, 2, 1 } do
		m0[bit], m1[bit], m2[bit], m3[bit] = v0, v1, v2, v3
		v0, v1, v2, v3 = mulX(v0, v1, v2, v3)
	end
	for _, high in { 2, 4, 8 } do
		for low = 1, high - 1 do
			local i = high + low
			m0[i] = bxor(m0[high], m0[low])
			m1[i] = bxor(m1[high], m1[low])
			m2[i] = bxor(m2[high], m2[low])
			m3[i] = bxor(m3[high], m3[low])
		end
	end

	-- Amortize the 4 KiB byte table only when enough blocks follow.
	local wide = length + buffer.len(aad) >= 1024
	local products = if wide then buffer.create(4096) else nil
	if products then
		-- In reflected order, the low nibble contributes the shifted multiple.
		for lo = 0, 15 do
			local a, b, c, d = m0[lo], m1[lo], m2[lo], m3[lo]
			for _ = 1, 4 do
				a, b, c, d = mulX(a, b, c, d)
			end
			for hi = 0, 15 do
				local at = (hi * 16 + lo) * 16
				writeu32(products, at, bxor(m0[hi], a))
				writeu32(products, at + 4, bxor(m1[hi], b))
				writeu32(products, at + 8, bxor(m2[hi], c))
				writeu32(products, at + 12, bxor(m3[hi], d))
			end
		end
	end
	local y0, y1, y2, y3 = 0, 0, 0, 0

	-- Adds one block to the accumulator and multiplies it by the hash key.
	local function absorb(b0: number, b1: number, b2: number, b3: number)
		local x0, x1, x2, x3 = bxor(y0, b0), bxor(y1, b1), bxor(y2, b2), bxor(y3, b3)
		local z0, z1, z2, z3 = 0, 0, 0, 0
		-- Horner's method from the highest degree byte or nibble, which is in x3.
		for index = 1, 4 do
			local word = if index == 1 then x3 elseif index == 2 then x2 elseif index == 3 then x1 else x0
			if products then
				for shift = 0, 24, 8 do
					local at = band(rshift(word, shift), 255) * 16
					local carry = readu32(REDUCE8, band(z3, 255) * 4)
					z3 = bxor(rshift(z3, 8), lshift(z2, 24), readu32(products, at + 12))
					z2 = bxor(rshift(z2, 8), lshift(z1, 24), readu32(products, at + 8))
					z1 = bxor(rshift(z1, 8), lshift(z0, 24), readu32(products, at + 4))
					z0 = bxor(rshift(z0, 8), carry, readu32(products, at))
				end
			else
				for shift = 0, 28, 4 do
					local nibble = band(rshift(word, shift), 0xf)
					local carry = REDUCE[band(z3, 0xf)]
					z3 = bxor(bor(rshift(z3, 4), lshift(z2, 28)), m3[nibble])
					z2 = bxor(bor(rshift(z2, 4), lshift(z1, 28)), m2[nibble])
					z1 = bxor(bor(rshift(z1, 4), lshift(z0, 28)), m1[nibble])
					z0 = bxor(rshift(z0, 4), carry, m0[nibble])
				end
			end
		end
		y0, y1, y2, y3 = z0, z1, z2, z3
	end

	local function absorbAt(data: buffer, at: number)
		absorb(
			byteswap(readu32(data, at)),
			byteswap(readu32(data, at + 4)),
			byteswap(readu32(data, at + 8)),
			byteswap(readu32(data, at + 12))
		)
	end

	local function absorbPadded(data: buffer, size: number)
		local whole = size - size % BLOCK_SIZE
		for at = 0, whole - 1, BLOCK_SIZE do
			absorbAt(data, at)
		end
		if whole < size then
			local last = buffer.create(BLOCK_SIZE)
			buffer.copy(last, 0, data, whole, size - whole)
			absorbAt(last, 0)
		end
	end

	local aadLength = buffer.len(aad)
	absorbPadded(aad, aadLength)
	absorbPadded(ciphertext, length)
	-- Both lengths in bits, as big-endian 64-bit integers.
	local aadBits, bits = aadLength * 8, length * 8
	absorb(aadBits // 0x100000000, aadBits % 0x100000000, bits // 0x100000000, bits % 0x100000000)

	local e0, e1, e2, e3 =
		encrypt(rk, byteswap(readu32(nonce, 0)), byteswap(readu32(nonce, 4)), byteswap(readu32(nonce, 8)), 1)
	return bxor(y0, e0), bxor(y1, e1), bxor(y2, e2), bxor(y3, e3)
end

local function validate(key: buffer, nonce: buffer)
	local size = buffer.len(key)
	if size ~= 16 and size ~= 24 and size ~= 32 then
		error("invalid key: expected 16, 24 or 32 bytes", 3)
	end
	if buffer.len(nonce) ~= NONCE_SIZE then
		error("invalid nonce: expected 12 bytes", 3)
	end
end

-- Encrypts `plaintext` and returns the ciphertext followed by the 16-byte tag.
-- A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	validate(key, nonce)
	local rk = expandKey(key)
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	xorStream(rk, nonce, plaintext, sealed, length)

	local t0, t1, t2, t3 = authenticate(rk, nonce, aad, sealed, length)
	writeu32(sealed, length, byteswap(t0))
	writeu32(sealed, length + 4, byteswap(t1))
	writeu32(sealed, length + 8, byteswap(t2))
	writeu32(sealed, length + 12, byteswap(t3))
	return sealed
end

-- Returns the plaintext, or nil if `sealed` is not authentic. Nothing is
-- decrypted until the tag has been verified.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	validate(key, nonce)
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end

	local rk = expandKey(key)
	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local t0, t1, t2, t3 = authenticate(rk, nonce, aad, sealed, length)
	local difference = bor(
		bxor(byteswap(t0), readu32(sealed, length)),
		bxor(byteswap(t1), readu32(sealed, length + 4)),
		bxor(byteswap(t2), readu32(sealed, length + 8)),
		bxor(byteswap(t3), readu32(sealed, length + 12))
	)
	if difference ~= 0 then
		return nil
	end

	local plaintext = buffer.create(length)
	xorStream(rk, nonce, sealed, plaintext, length)
	return plaintext
end

return table.freeze({ seal = seal, open = open })

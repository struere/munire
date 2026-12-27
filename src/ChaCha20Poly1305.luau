--!strict
--!native
--!optimize 2

-- ChaCha20-Poly1305 authenticated encryption (RFC 8439) over buffers.

local KEY_SIZE = 32
local NONCE_SIZE = 12
local TAG_SIZE = 16
local BLOCK_SIZE = 64

-- "expand 32-byte k" as little-endian words.
local C0, C1, C2, C3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574

-- Poly1305 numbers are held as six 22-bit limbs, so that every sum of limb
-- products stays below 2^53 and is exact in a double.
local LIMB = 0x400000
local LIMB_MASK = 0x3fffff

local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lrotate, lshift, rshift = bit32.lrotate, bit32.lshift, bit32.rshift
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- XORs `blocks` whole blocks of `input` with the keystream into `output`.
-- Both start at `offset`. The first block uses the block counter `counter`.
local function xorBlocks(
	key: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	offset: number,
	blocks: number
)
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k4, k5, k6, k7 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
	local n0, n1, n2 = readu32(nonce, 0), readu32(nonce, 4), readu32(nonce, 8)

	local at = offset
	for _ = 1, blocks do
		local x0, x1, x2, x3 = C0, C1, C2, C3
		local x4, x5, x6, x7 = k0, k1, k2, k3
		local x8, x9, x10, x11 = k4, k5, k6, k7
		local x12, x13, x14, x15 = counter, n0, n1, n2

		for _ = 1, 10 do
			x0 = bor(x0 + x4, 0)
			x12 = lrotate(bxor(x12, x0), 16)
			x8 = bor(x8 + x12, 0)
			x4 = lrotate(bxor(x4, x8), 12)
			x0 = bor(x0 + x4, 0)
			x12 = lrotate(bxor(x12, x0), 8)
			x8 = bor(x8 + x12, 0)
			x4 = lrotate(bxor(x4, x8), 7)
			x1 = bor(x1 + x5, 0)
			x13 = lrotate(bxor(x13, x1), 16)
			x9 = bor(x9 + x13, 0)
			x5 = lrotate(bxor(x5, x9), 12)
			x1 = bor(x1 + x5, 0)
			x13 = lrotate(bxor(x13, x1), 8)
			x9 = bor(x9 + x13, 0)
			x5 = lrotate(bxor(x5, x9), 7)
			x2 = bor(x2 + x6, 0)
			x14 = lrotate(bxor(x14, x2), 16)
			x10 = bor(x10 + x14, 0)
			x6 = lrotate(bxor(x6, x10), 12)
			x2 = bor(x2 + x6, 0)
			x14 = lrotate(bxor(x14, x2), 8)
			x10 = bor(x10 + x14, 0)
			x6 = lrotate(bxor(x6, x10), 7)
			x3 = bor(x3 + x7, 0)
			x15 = lrotate(bxor(x15, x3), 16)
			x11 = bor(x11 + x15, 0)
			x7 = lrotate(bxor(x7, x11), 12)
			x3 = bor(x3 + x7, 0)
			x15 = lrotate(bxor(x15, x3), 8)
			x11 = bor(x11 + x15, 0)
			x7 = lrotate(bxor(x7, x11), 7)

			x0 = bor(x0 + x5, 0)
			x15 = lrotate(bxor(x15, x0), 16)
			x10 = bor(x10 + x15, 0)
			x5 = lrotate(bxor(x5, x10), 12)
			x0 = bor(x0 + x5, 0)
			x15 = lrotate(bxor(x15, x0), 8)
			x10 = bor(x10 + x15, 0)
			x5 = lrotate(bxor(x5, x10), 7)
			x1 = bor(x1 + x6, 0)
			x12 = lrotate(bxor(x12, x1), 16)
			x11 = bor(x11 + x12, 0)
			x6 = lrotate(bxor(x6, x11), 12)
			x1 = bor(x1 + x6, 0)
			x12 = lrotate(bxor(x12, x1), 8)
			x11 = bor(x11 + x12, 0)
			x6 = lrotate(bxor(x6, x11), 7)
			x2 = bor(x2 + x7, 0)
			x13 = lrotate(bxor(x13, x2), 16)
			x8 = bor(x8 + x13, 0)
			x7 = lrotate(bxor(x7, x8), 12)
			x2 = bor(x2 + x7, 0)
			x13 = lrotate(bxor(x13, x2), 8)
			x8 = bor(x8 + x13, 0)
			x7 = lrotate(bxor(x7, x8), 7)
			x3 = bor(x3 + x4, 0)
			x14 = lrotate(bxor(x14, x3), 16)
			x9 = bor(x9 + x14, 0)
			x4 = lrotate(bxor(x4, x9), 12)
			x3 = bor(x3 + x4, 0)
			x14 = lrotate(bxor(x14, x3), 8)
			x9 = bor(x9 + x14, 0)
			x4 = lrotate(bxor(x4, x9), 7)
		end

		writeu32(output, at, bxor(readu32(input, at), x0 + C0))
		writeu32(output, at + 4, bxor(readu32(input, at + 4), x1 + C1))
		writeu32(output, at + 8, bxor(readu32(input, at + 8), x2 + C2))
		writeu32(output, at + 12, bxor(readu32(input, at + 12), x3 + C3))
		writeu32(output, at + 16, bxor(readu32(input, at + 16), x4 + k0))
		writeu32(output, at + 20, bxor(readu32(input, at + 20), x5 + k1))
		writeu32(output, at + 24, bxor(readu32(input, at + 24), x6 + k2))
		writeu32(output, at + 28, bxor(readu32(input, at + 28), x7 + k3))
		writeu32(output, at + 32, bxor(readu32(input, at + 32), x8 + k4))
		writeu32(output, at + 36, bxor(readu32(input, at + 36), x9 + k5))
		writeu32(output, at + 40, bxor(readu32(input, at + 40), x10 + k6))
		writeu32(output, at + 44, bxor(readu32(input, at + 44), x11 + k7))
		writeu32(output, at + 48, bxor(readu32(input, at + 48), x12 + counter))
		writeu32(output, at + 52, bxor(readu32(input, at + 52), x13 + n0))
		writeu32(output, at + 56, bxor(readu32(input, at + 56), x14 + n1))
		writeu32(output, at + 60, bxor(readu32(input, at + 60), x15 + n2))

		counter += 1
		at += BLOCK_SIZE
	end
end

-- XORs `length` bytes from the start of `input` into `output`.
local function xorStream(key: buffer, nonce: buffer, input: buffer, output: buffer, length: number)
	local blocks = length // BLOCK_SIZE
	xorBlocks(key, nonce, 1, input, output, 0, blocks)

	local done = blocks * BLOCK_SIZE
	if done < length then
		local last = buffer.create(BLOCK_SIZE)
		buffer.copy(last, 0, input, done, length - done)
		xorBlocks(key, nonce, 1 + blocks, last, last, 0, 1)
		buffer.copy(output, done, last, 0, length - done)
	end
end

-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset` into the
-- Poly1305 accumulator `state`, using the already clamped multiplier in `key`.
local function absorbBlocks(state: { number }, key: buffer, data: buffer, offset: number, blocks: number)
	local t0, t1, t2, t3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local r0 = band(t0, LIMB_MASK)
	local r1 = band(bor(rshift(t0, 22), lshift(t1, 10)), LIMB_MASK)
	local r2 = band(bor(rshift(t1, 12), lshift(t2, 20)), LIMB_MASK)
	local r3 = band(rshift(t2, 2), LIMB_MASK)
	local r4 = band(bor(rshift(t2, 24), lshift(t3, 8)), LIMB_MASK)
	local r5 = rshift(t3, 14)
	-- Limbs that overflow past 2^132 wrap around as 2^132 = 20 (mod 2^130 - 5).
	local w1, w2, w3, w4, w5 = r1 * 20, r2 * 20, r3 * 20, r4 * 20, r5 * 20

	local h0, h1, h2, h3, h4, h5 = state[1], state[2], state[3], state[4], state[5], state[6]
	local at = offset
	for _ = 1, blocks do
		t0, t1, t2, t3 = readu32(data, at), readu32(data, at + 4), readu32(data, at + 8), readu32(data, at + 12)
		h0 += band(t0, LIMB_MASK)
		h1 += band(bor(rshift(t0, 22), lshift(t1, 10)), LIMB_MASK)
		h2 += band(bor(rshift(t1, 12), lshift(t2, 20)), LIMB_MASK)
		h3 += band(rshift(t2, 2), LIMB_MASK)
		h4 += band(bor(rshift(t2, 24), lshift(t3, 8)), LIMB_MASK)
		h5 += rshift(t3, 14) + 0x40000 -- the 2^128 bit marking a whole block

		local d0 = h0 * r0 + h1 * w5 + h2 * w4 + h3 * w3 + h4 * w2 + h5 * w1
		local d1 = h0 * r1 + h1 * r0 + h2 * w5 + h3 * w4 + h4 * w3 + h5 * w2
		local d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * w5 + h4 * w4 + h5 * w3
		local d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * w5 + h5 * w4
		local d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * w5
		local d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0

		local carry = d0 // LIMB
		h0 = d0 - carry * LIMB
		d1 += carry
		carry = d1 // LIMB
		h1 = d1 - carry * LIMB
		d2 += carry
		carry = d2 // LIMB
		h2 = d2 - carry * LIMB
		d3 += carry
		carry = d3 // LIMB
		h3 = d3 - carry * LIMB
		d4 += carry
		carry = d4 // LIMB
		h4 = d4 - carry * LIMB
		d5 += carry
		carry = d5 // LIMB
		h5 = d5 - carry * LIMB
		h0 += carry * 20
		carry = h0 // LIMB
		h0 -= carry * LIMB
		h1 += carry

		at += 16
	end
	state[1], state[2], state[3], state[4], state[5], state[6] = h0, h1, h2, h3, h4, h5
end

-- Absorbs the first `length` bytes of `data`, zero padded to a whole block.
local function absorbPadded(state: { number }, key: buffer, data: buffer, length: number)
	local blocks = length // 16
	absorbBlocks(state, key, data, 0, blocks)

	local done = blocks * 16
	if done < length then
		local last = buffer.create(16)
		buffer.copy(last, 0, data, done, length - done)
		absorbBlocks(state, key, last, 0, 1)
	end
end

-- Fully reduces the accumulator, adds the second half of `key`, and returns the
-- tag as four little-endian words.
local function finish(state: { number }, key: buffer): (number, number, number, number)
	local h0, h1, h2, h3, h4, h5 = state[1], state[2], state[3], state[4], state[5], state[6]
	-- The second pass absorbs any carry out of 2^130 left by the first.
	for _ = 1, 2 do
		h1 += rshift(h0, 22)
		h2 += rshift(h1, 22)
		h3 += rshift(h2, 22)
		h4 += rshift(h3, 22)
		h5 += rshift(h4, 22)
		h0 = band(h0, LIMB_MASK) + rshift(h5, 20) * 5
		h1, h2, h3 = band(h1, LIMB_MASK), band(h2, LIMB_MASK), band(h3, LIMB_MASK)
		h4, h5 = band(h4, LIMB_MASK), band(h5, 0xfffff)
	end
	h1 += rshift(h0, 22)
	h0 = band(h0, LIMB_MASK)

	-- h >= 2^130 - 5 exactly when h + 5 carries out of 2^130. Select the reduced
	-- value without branching on it.
	local g0 = h0 + 5
	local g1 = h1 + rshift(g0, 22)
	local g2 = h2 + rshift(g1, 22)
	local g3 = h3 + rshift(g2, 22)
	local g4 = h4 + rshift(g3, 22)
	local g5 = h5 + rshift(g4, 22)
	local take = band(-rshift(g5, 20), LIMB_MASK)
	local keep = band(bnot(take), LIMB_MASK)
	h0 = bor(band(h0, keep), band(g0, take))
	h1 = bor(band(h1, keep), band(g1, take))
	h2 = bor(band(h2, keep), band(g2, take))
	h3 = bor(band(h3, keep), band(g3, take))
	h4 = bor(band(h4, keep), band(g4, take))
	h5 = bor(band(h5, keep), band(g5, take))

	local s0 = bor(h0, lshift(h1, 22)) + readu32(key, 16)
	local s1 = bor(rshift(h1, 10), lshift(h2, 12)) + readu32(key, 20) + s0 // 0x100000000
	local s2 = bor(rshift(h2, 20), lshift(h3, 2), lshift(h4, 24)) + readu32(key, 24) + s1 // 0x100000000
	local s3 = bor(rshift(h4, 8), lshift(h5, 14)) + readu32(key, 28) + s2 // 0x100000000
	return bor(s0, 0), bor(s1, 0), bor(s2, 0), bor(s3, 0)
end

-- Computes the tag over `aad` and the first `length` bytes of `ciphertext`.
local function authenticate(
	key: buffer,
	nonce: buffer,
	aad: buffer,
	ciphertext: buffer,
	length: number
): (number, number, number, number)
	-- The one-time Poly1305 key is the start of keystream block 0.
	local oneTimeKey = buffer.create(BLOCK_SIZE)
	xorBlocks(key, nonce, 0, oneTimeKey, oneTimeKey, 0, 1)
	writeu32(oneTimeKey, 0, band(readu32(oneTimeKey, 0), 0x0fffffff))
	writeu32(oneTimeKey, 4, band(readu32(oneTimeKey, 4), 0x0ffffffc))
	writeu32(oneTimeKey, 8, band(readu32(oneTimeKey, 8), 0x0ffffffc))
	writeu32(oneTimeKey, 12, band(readu32(oneTimeKey, 12), 0x0ffffffc))

	-- Buffers are far smaller than 2^32 bytes, so the high length words stay zero.
	local lengths = buffer.create(16)
	writeu32(lengths, 0, buffer.len(aad))
	writeu32(lengths, 8, length)

	local state = table.create(6, 0)
	absorbPadded(state, oneTimeKey, aad, buffer.len(aad))
	absorbPadded(state, oneTimeKey, ciphertext, length)
	absorbBlocks(state, oneTimeKey, lengths, 0, 1)
	return finish(state, oneTimeKey)
end

local function validate(key: buffer, nonce: buffer)
	if buffer.len(key) ~= KEY_SIZE then
		error("invalid key: expected 32 bytes", 3)
	end
	if buffer.len(nonce) ~= NONCE_SIZE then
		error("invalid nonce: expected 12 bytes", 3)
	end
end

-- Encrypts `plaintext` and returns the ciphertext followed by the 16-byte tag.
-- A nonce must never be reused with the same key.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	validate(key, nonce)
	local length = buffer.len(plaintext)
	local sealed = buffer.create(length + TAG_SIZE)
	xorStream(key, nonce, plaintext, sealed, length)

	local t0, t1, t2, t3 = authenticate(key, nonce, aad, sealed, length)
	writeu32(sealed, length, t0)
	writeu32(sealed, length + 4, t1)
	writeu32(sealed, length + 8, t2)
	writeu32(sealed, length + 12, t3)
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

	-- Compare every tag word without an early exit. Luau gives no timing guarantee.
	local t0, t1, t2, t3 = authenticate(key, nonce, aad, sealed, length)
	local difference = bor(
		bxor(t0, readu32(sealed, length)),
		bxor(t1, readu32(sealed, length + 4)),
		bxor(t2, readu32(sealed, length + 8)),
		bxor(t3, readu32(sealed, length + 12))
	)
	if difference ~= 0 then
		return nil
	end

	local plaintext = buffer.create(length)
	xorStream(key, nonce, sealed, plaintext, length)
	return plaintext
end

return table.freeze({ seal = seal, open = open })

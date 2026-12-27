--!strict
--!native
--!optimize 2

-- X25519 (RFC 7748), plus the arithmetic modulo p = 2^255 - 19 shared with Ed25519.
--
-- A field element is a buffer of twelve f64 limbs in radix 2^22. Multiplication leaves
-- limbs within about 2^22. Addition and subtraction do not carry, so limbs may
-- be signed and larger. A product stays exact while the two operands' limb bounds multiply to
-- less than 2^49, which allows operands that are sums of up to four products each.
-- Every function reads its inputs before writing, so `out` may alias them.

local KEY_SIZE = 32
local ELEMENT_SIZE = 96
local RADIX = 0x400000
local TOP_RADIX = 0x2000 -- The top limb holds bits 242 to 254 when fully reduced.
local FOLD = 9728 -- 2^264 modulo p.

local readf64, writef64 = buffer.readf64, buffer.writef64

local function element(limbs: { number }?): buffer
	local out = buffer.create(ELEMENT_SIZE)
	if limbs then
		for i, limb in limbs do
			writef64(out, (i - 1) * 8, limb)
		end
	end
	return out
end

local function add(out: buffer, a: buffer, b: buffer)
	for offset = 0, ELEMENT_SIZE - 8, 8 do
		writef64(out, offset, readf64(a, offset) + readf64(b, offset))
	end
end

local function sub(out: buffer, a: buffer, b: buffer)
	for offset = 0, ELEMENT_SIZE - 8, 8 do
		writef64(out, offset, readf64(a, offset) - readf64(b, offset))
	end
end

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
	local c1 = a0 * b1 + a1 * b0
	local c2 = a0 * b2 + a1 * b1 + a2 * b0
	local c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0
	local c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0
	local c5 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0
	local c6 = a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0
	local c7 = a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0
	local c8 = a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0
	local c9 = a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0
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
	local c12 = a1 * b11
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
	local c13 = a2 * b11 + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + a10 * b3 + a11 * b2
	local c14 = a3 * b11 + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + a10 * b4 + a11 * b3
	local c15 = a4 * b11 + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + a10 * b5 + a11 * b4
	local c16 = a5 * b11 + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7 + a10 * b6 + a11 * b5
	local c17 = a6 * b11 + a7 * b10 + a8 * b9 + a9 * b8 + a10 * b7 + a11 * b6
	local c18 = a7 * b11 + a8 * b10 + a9 * b9 + a10 * b8 + a11 * b7
	local c19 = a8 * b11 + a9 * b10 + a10 * b9 + a11 * b8
	local c20 = a9 * b11 + a10 * b10 + a11 * b9
	local c21 = a10 * b11 + a11 * b10
	local c22 = a11 * b11

	-- Carry the high half, then fold it into the low half.
	local carry = c12 // RADIX
	c12 -= carry * RADIX
	c13 += carry
	carry = c13 // RADIX
	c13 -= carry * RADIX
	c14 += carry
	carry = c14 // RADIX
	c14 -= carry * RADIX
	c15 += carry
	carry = c15 // RADIX
	c15 -= carry * RADIX
	c16 += carry
	carry = c16 // RADIX
	c16 -= carry * RADIX
	c17 += carry
	carry = c17 // RADIX
	c17 -= carry * RADIX
	c18 += carry
	carry = c18 // RADIX
	c18 -= carry * RADIX
	c19 += carry
	carry = c19 // RADIX
	c19 -= carry * RADIX
	c20 += carry
	carry = c20 // RADIX
	c20 -= carry * RADIX
	c21 += carry
	carry = c21 // RADIX
	c21 -= carry * RADIX
	c22 += carry
	carry = c22 // RADIX
	c22 -= carry * RADIX

	c0 += c12 * FOLD
	local top = carry
	carry = c0 // RADIX
	c0 -= carry * RADIX
	c1 += c13 * FOLD + carry
	carry = c1 // RADIX
	c1 -= carry * RADIX
	c2 += c14 * FOLD + carry
	carry = c2 // RADIX
	c2 -= carry * RADIX
	c3 += c15 * FOLD + carry
	carry = c3 // RADIX
	c3 -= carry * RADIX
	c4 += c16 * FOLD + carry
	carry = c4 // RADIX
	c4 -= carry * RADIX
	c5 += c17 * FOLD + carry
	carry = c5 // RADIX
	c5 -= carry * RADIX
	c6 += c18 * FOLD + carry
	carry = c6 // RADIX
	c6 -= carry * RADIX
	c7 += c19 * FOLD + carry
	carry = c7 // RADIX
	c7 -= carry * RADIX
	c8 += c20 * FOLD + carry
	carry = c8 // RADIX
	c8 -= carry * RADIX
	c9 += c21 * FOLD + carry
	carry = c9 // RADIX
	c9 -= carry * RADIX
	c10 += c22 * FOLD + carry
	carry = c10 // RADIX
	c10 -= carry * RADIX
	c11 += top * FOLD + carry
	carry = c11 // RADIX
	c11 -= carry * RADIX
	c0 += carry * FOLD
	carry = c0 // RADIX
	c0 -= carry * RADIX
	c1 += carry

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

local function square(out: buffer, a: buffer)
	local a0, a1, a2 = readf64(a, 0), readf64(a, 8), readf64(a, 16)
	local a3, a4, a5 = readf64(a, 24), readf64(a, 32), readf64(a, 40)
	local a6, a7, a8 = readf64(a, 48), readf64(a, 56), readf64(a, 64)
	local a9, a10, a11 = readf64(a, 72), readf64(a, 80), readf64(a, 88)
	local c0 = a0 * a0
	local c1 = (a0 * a1) * 2
	local c2 = (a0 * a2) * 2 + a1 * a1
	local c3 = (a0 * a3 + a1 * a2) * 2
	local c4 = (a0 * a4 + a1 * a3) * 2 + a2 * a2
	local c5 = (a0 * a5 + a1 * a4 + a2 * a3) * 2
	local c6 = (a0 * a6 + a1 * a5 + a2 * a4) * 2 + a3 * a3
	local c7 = (a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4) * 2
	local c8 = (a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) * 2 + a4 * a4
	local c9 = (a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5) * 2
	local c10 = (a0 * a10 + a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) * 2 + a5 * a5
	local c11 = (a0 * a11 + a1 * a10 + a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6) * 2
	local c12 = (a1 * a11 + a2 * a10 + a3 * a9 + a4 * a8 + a5 * a7) * 2 + a6 * a6
	local c13 = (a2 * a11 + a3 * a10 + a4 * a9 + a5 * a8 + a6 * a7) * 2
	local c14 = (a3 * a11 + a4 * a10 + a5 * a9 + a6 * a8) * 2 + a7 * a7
	local c15 = (a4 * a11 + a5 * a10 + a6 * a9 + a7 * a8) * 2
	local c16 = (a5 * a11 + a6 * a10 + a7 * a9) * 2 + a8 * a8
	local c17 = (a6 * a11 + a7 * a10 + a8 * a9) * 2
	local c18 = (a7 * a11 + a8 * a10) * 2 + a9 * a9
	local c19 = (a8 * a11 + a9 * a10) * 2
	local c20 = (a9 * a11) * 2 + a10 * a10
	local c21 = (a10 * a11) * 2
	local c22 = a11 * a11

	-- Carry the high half, then fold it into the low half.
	local carry = c12 // RADIX
	c12 -= carry * RADIX
	c13 += carry
	carry = c13 // RADIX
	c13 -= carry * RADIX
	c14 += carry
	carry = c14 // RADIX
	c14 -= carry * RADIX
	c15 += carry
	carry = c15 // RADIX
	c15 -= carry * RADIX
	c16 += carry
	carry = c16 // RADIX
	c16 -= carry * RADIX
	c17 += carry
	carry = c17 // RADIX
	c17 -= carry * RADIX
	c18 += carry
	carry = c18 // RADIX
	c18 -= carry * RADIX
	c19 += carry
	carry = c19 // RADIX
	c19 -= carry * RADIX
	c20 += carry
	carry = c20 // RADIX
	c20 -= carry * RADIX
	c21 += carry
	carry = c21 // RADIX
	c21 -= carry * RADIX
	c22 += carry
	carry = c22 // RADIX
	c22 -= carry * RADIX

	c0 += c12 * FOLD
	local top = carry
	carry = c0 // RADIX
	c0 -= carry * RADIX
	c1 += c13 * FOLD + carry
	carry = c1 // RADIX
	c1 -= carry * RADIX
	c2 += c14 * FOLD + carry
	carry = c2 // RADIX
	c2 -= carry * RADIX
	c3 += c15 * FOLD + carry
	carry = c3 // RADIX
	c3 -= carry * RADIX
	c4 += c16 * FOLD + carry
	carry = c4 // RADIX
	c4 -= carry * RADIX
	c5 += c17 * FOLD + carry
	carry = c5 // RADIX
	c5 -= carry * RADIX
	c6 += c18 * FOLD + carry
	carry = c6 // RADIX
	c6 -= carry * RADIX
	c7 += c19 * FOLD + carry
	carry = c7 // RADIX
	c7 -= carry * RADIX
	c8 += c20 * FOLD + carry
	carry = c8 // RADIX
	c8 -= carry * RADIX
	c9 += c21 * FOLD + carry
	carry = c9 // RADIX
	c9 -= carry * RADIX
	c10 += c22 * FOLD + carry
	carry = c10 // RADIX
	c10 -= carry * RADIX
	c11 += top * FOLD + carry
	carry = c11 // RADIX
	c11 -= carry * RADIX
	c0 += carry * FOLD
	carry = c0 // RADIX
	c0 -= carry * RADIX
	c1 += carry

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
	return t, a11
end

-- a^(p - 2), the inverse of `a`, or zero for zero.
local function invert(out: buffer, a: buffer)
	local t, a11 = powChain(a)
	squareTimes(t, t, 5)
	mul(out, t, a11)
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
	for i = 0, 10 do
		writef64(out, i * 8, buffer.readbits(bytes, i * 22, 22))
	end
	writef64(out, 88, buffer.readbits(bytes, 242, 13))
	return out
end

-- Encodes the unique representative below p as 32 little-endian bytes.
local function encode(a: buffer): buffer
	local limbs = element()
	buffer.copy(limbs, 0, a)

	-- Two passes bring the value into [0, 2^255), whatever the signs of the limbs.
	for _ = 1, 2 do
		local carry = 0
		for offset = 0, 80, 8 do
			local limb = readf64(limbs, offset) + carry
			carry = limb // RADIX
			writef64(limbs, offset, limb - carry * RADIX)
		end
		local top = readf64(limbs, 88) + carry
		carry = top // TOP_RADIX
		writef64(limbs, 88, top - carry * TOP_RADIX)
		writef64(limbs, 0, readf64(limbs, 0) + carry * 19)
	end

	-- The value is at least p exactly when adding 19 reaches 2^255.
	local carry = 19
	for offset = 0, 80, 8 do
		carry = (readf64(limbs, offset) + carry) // RADIX
	end
	carry = (readf64(limbs, 88) + carry) // TOP_RADIX * 19

	local bytes = buffer.create(KEY_SIZE)
	for i = 0, 10 do
		local limb = readf64(limbs, i * 8) + carry
		carry = limb // RADIX
		buffer.writebits(bytes, i * 22, 22, limb - carry * RADIX)
	end
	buffer.writebits(bytes, 242, 13, (readf64(limbs, 88) + carry) % TOP_RADIX)
	return bytes
end

-- Compares every byte of two 32-byte values.
local function equalBytes(a: buffer, b: buffer): boolean
	local difference = 0
	for offset = 0, KEY_SIZE - 4, 4 do
		difference = bit32.bor(difference, bit32.bxor(buffer.readu32(a, offset), buffer.readu32(b, offset)))
	end
	return difference == 0
end

local ZERO_BYTES = buffer.create(KEY_SIZE)
local A24 = element({ 121665 })
local BASE_U = buffer.create(KEY_SIZE)
buffer.writeu8(BASE_U, 0, 9)

local function isZero(a: buffer): boolean
	return equalBytes(encode(a), ZERO_BYTES)
end

-- Exchanges `a` and `b` when `swap` is 1 and leaves them unchanged when it is 0.
local function conditionalSwap(swap: number, a: buffer, b: buffer)
	for offset = 0, ELEMENT_SIZE - 8, 8 do
		local x, y = readf64(a, offset), readf64(b, offset)
		local delta = swap * (x - y)
		writef64(a, offset, x - delta)
		writef64(b, offset, y + delta)
	end
end

-- The RFC 7748 Montgomery ladder.
local function x25519(privateKey: buffer, peer: buffer): buffer
	assert(buffer.len(privateKey) == KEY_SIZE, "X25519 private key must be 32 bytes")
	assert(buffer.len(peer) == KEY_SIZE, "X25519 public key must be 32 bytes")
	local scalar = buffer.create(KEY_SIZE)
	buffer.copy(scalar, 0, privateKey)
	buffer.writebits(scalar, 0, 3, 0)
	buffer.writebits(scalar, 254, 2, 1)

	local x1 = decode(peer)
	local x2, z2 = element({ 1 }), element()
	local x3, z3 = decode(peer), element({ 1 })
	local a, b, c, d, e = element(), element(), element(), element(), element()
	local previous = 0
	for i = 254, 0, -1 do
		local bit = buffer.readbits(scalar, i, 1)
		local swap = bit32.bxor(previous, bit)
		conditionalSwap(swap, x2, x3)
		conditionalSwap(swap, z2, z3)
		previous = bit

		add(a, x2, z2)
		sub(b, x2, z2)
		add(c, x3, z3)
		sub(d, x3, z3)
		mul(d, d, a)
		mul(c, c, b)
		square(a, a)
		square(b, b)
		sub(e, a, b)
		add(x3, d, c)
		square(x3, x3)
		sub(z3, d, c)
		square(z3, z3)
		mul(z3, z3, x1)
		mul(x2, a, b)
		mul(z2, e, A24)
		add(z2, z2, a)
		mul(z2, z2, e)
	end
	conditionalSwap(previous, x2, x3)
	conditionalSwap(previous, z2, z3)

	invert(z2, z2)
	mul(x2, x2, z2)
	return encode(x2)
end

-- Derives the 32-byte public key for a 32-byte private key.
local function publicKey(privateKey: buffer): buffer
	return x25519(privateKey, BASE_U)
end

-- Returns the 32-byte shared secret, or nil when it is all zero because `peer` has small
-- order. Hash the secret with a KDF before using it as a key.
local function sharedSecret(privateKey: buffer, peer: buffer): buffer?
	local secret = x25519(privateKey, peer)
	return if equalBytes(secret, ZERO_BYTES) then nil else secret
end

return table.freeze({
	publicKey = publicKey,
	sharedSecret = sharedSecret,
	-- Internal field arithmetic for Ed25519. Not part of the public API.
	field = table.freeze({
		element = element,
		add = add,
		sub = sub,
		mul = mul,
		square = square,
		invert = invert,
		powRoot = powRoot,
		decode = decode,
		encode = encode,
		equalBytes = equalBytes,
		isZero = isZero,
	}),
})

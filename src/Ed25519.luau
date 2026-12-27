--!strict
--!native
--!optimize 2

-- Pure Ed25519 signatures (RFC 8032, section 5.1) over buffers.

local Curve25519 = require("./Curve25519")
local Sha512 = require("./Sha512")

local KEY_SIZE = 32
local SIGNATURE_SIZE = 64

local Field = Curve25519.field
local element = Field.element
local ONE = element({ 1 })
local add, sub, mul, square = Field.add, Field.sub, Field.mul, Field.square
local equalBytes, isZero = Field.equalBytes, Field.isZero
local readf64, writef64 = buffer.readf64, buffer.writef64

-- Extended coordinates: x = X/Z, y = Y/Z, xy = T/Z.
type Point = { x: buffer, y: buffer, z: buffer, t: buffer }
-- A point prepared for use as the second operand of an addition.
type Cached = { plus: buffer, minus: buffer, z2: buffer, t2d: buffer }

-- stylua: ignore start
local D = element({ 0x1978a3, 0x37284d, 0x375eb4, 0x10762a, 0xa4d41, 0x2001c0, 0x379e89, 0x101e5d, 0x338cc7, 0x2dbff9, 0x36cee2, 0x1480 })
local D2 = element({ 0x32f159, 0x2e509a, 0x2ebd69, 0x20ec55, 0x149a82, 0x380, 0x2f3d13, 0x203cbb, 0x27198e, 0x1b7ff3, 0x2d9dc5, 0x901 })
local SQRT_MINUS_ONE = element({ 0xea0b0, 0x2c9d28, 0xc4ee1, 0xbf91e, 0x1806ad, 0x1cbd0c, 0x1fbd7a, 0x264f, 0xb2b4d, 0x3f077c, 0x324804, 0xae0 })
local BASE_X = element({ 0x25d51a, 0x35823c, 0x2c9562, 0x969ec, 0x76095, 0x31a4b3, 0x1d6dc5, 0x388c7f, 0x3ec0a4, 0x35b94f, 0x136d3c, 0x85a })
local BASE_Y = element({ 0x266658, 0x199999, 0x266666, 0x199999, 0x266666, 0x199999, 0x266666, 0x199999, 0x266666, 0x199999, 0x266666, 0x1999 })
-- stylua: ignore end

-- The group order L = 2^252 + 27742317777372353535851937790883648493, little-endian.
-- stylua: ignore
local ORDER: { number } = {
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
}
local ORDER_BYTES = buffer.create(KEY_SIZE)
for i, byte in ORDER do
	buffer.writeu8(ORDER_BYTES, i - 1, byte)
end

local function identity(): Point
	return { x = element(), y = element({ 1 }), z = element({ 1 }), t = element() }
end

local function cache(point: Point): Cached
	local cached = { plus = element(), minus = element(), z2 = element(), t2d = element() }
	add(cached.plus, point.y, point.x)
	sub(cached.minus, point.y, point.x)
	add(cached.z2, point.z, point.z)
	mul(cached.t2d, point.t, D2)
	return cached
end

-- Scratch elements. Shared safely because point arithmetic never yields.
local A, B, C = element(), element(), element()
local E, F, G, H = element(), element(), element(), element()

-- Completes an addition or doubling from the scratch elements.
local function finish(point: Point)
	mul(point.x, E, F)
	mul(point.y, G, H)
	mul(point.z, F, G)
	mul(point.t, E, H)
end

-- point += other. The formula is complete, so it also covers doubling and the identity.
local function addCached(point: Point, other: Cached)
	sub(A, point.y, point.x)
	mul(A, A, other.minus)
	add(B, point.y, point.x)
	mul(B, B, other.plus)
	mul(C, point.t, other.t2d)
	mul(H, point.z, other.z2)
	sub(E, B, A)
	sub(F, H, C)
	add(G, H, C)
	add(H, B, A)
	finish(point)
end

-- point += point.
local function double(point: Point)
	square(A, point.x)
	square(B, point.y)
	square(C, point.z)
	add(C, C, C)
	add(H, A, B)
	add(E, point.x, point.y)
	square(E, E)
	sub(E, H, E)
	sub(G, A, B)
	add(F, C, G)
	finish(point)
end

local function encodePoint(point: Point): buffer
	local inverse, x, y = element(), element(), element()
	Field.invert(inverse, point.z)
	mul(x, point.x, inverse)
	mul(y, point.y, inverse)
	local bytes = Field.encode(y)
	buffer.writebits(bytes, 255, 1, buffer.readbits(Field.encode(x), 0, 1))
	return bytes
end

-- Decodes a point, or returns nil if the encoding is not canonical or not on the curve.
local function decodePoint(bytes: buffer): Point?
	local sign = buffer.readbits(bytes, 255, 1)
	local y = Field.decode(bytes)
	local canonical = Field.encode(y)
	buffer.writebits(canonical, 255, 1, sign)
	if not equalBytes(canonical, bytes) then
		return nil
	end

	-- x^2 = u / v, with u = y^2 - 1 and v = d y^2 + 1.
	local u, v, x, t = element(), element(), element(), element()
	square(t, y)
	sub(u, t, ONE)
	mul(v, t, D)
	add(v, v, ONE)

	-- The candidate root is u v^3 (u v^7)^((p - 5) / 8).
	local uv3 = element()
	square(t, v)
	mul(uv3, t, v)
	mul(uv3, uv3, u)
	square(t, t)
	mul(t, t, uv3)
	Field.powRoot(t, t)
	mul(x, t, uv3)

	-- v x^2 is u for a root, or -u for a root after multiplying by sqrt(-1).
	local check = element()
	square(check, x)
	mul(check, check, v)
	sub(t, check, u)
	if not isZero(t) then
		add(t, check, u)
		if not isZero(t) then
			return nil
		end
		mul(x, x, SQRT_MINUS_ONE)
	end

	local xBytes = Field.encode(x)
	if buffer.readbits(xBytes, 0, 1) ~= sign then
		if isZero(x) then
			return nil
		end
		sub(x, element(), x)
	end
	mul(t, x, y)
	return { x = x, y = y, z = element({ 1 }), t = t }
end

local baseTable: { Cached }? = nil

-- Entry j + 1 is the sum of 2^(64 k) B over the set bits k of j. Built on first use.
local function getBaseTable(): { Cached }
	if baseTable then
		return baseTable
	end
	local power: Point = { x = element(), y = element(), z = element({ 1 }), t = element() }
	buffer.copy(power.x, 0, BASE_X)
	buffer.copy(power.y, 0, BASE_Y)
	mul(power.t, BASE_X, BASE_Y)

	local points = { identity() }
	for k = 0, 3 do
		local cached = cache(power)
		for j = 1, 2 ^ k do
			local point = points[j]
			local sum: Point = { x = element(), y = element(), z = element(), t = element() }
			buffer.copy(sum.x, 0, point.x)
			buffer.copy(sum.y, 0, point.y)
			buffer.copy(sum.z, 0, point.z)
			buffer.copy(sum.t, 0, point.t)
			addCached(sum, cached)
			points[2 ^ k + j] = sum
		end
		if k < 3 then
			for _ = 1, 64 do
				double(power)
			end
		end
	end

	local entries: { Cached } = table.create(16)
	for i, point in points do
		entries[i] = cache(point)
	end
	baseTable = entries
	return entries
end

-- Copies entry `index` of `entries` into `out`, reading every entry so that the memory
-- access pattern does not depend on `index`.
local function select(out: Cached, entries: { Cached }, index: number)
	buffer.fill(out.plus, 0, 0)
	buffer.fill(out.minus, 0, 0)
	buffer.fill(out.z2, 0, 0)
	buffer.fill(out.t2d, 0, 0)
	for i, entry in entries do
		-- 1 for the wanted entry, otherwise 0.
		local flag = bit32.rshift(bit32.bxor(i - 1, index) - 1, 31)
		for offset = 0, 88, 8 do
			writef64(out.plus, offset, readf64(out.plus, offset) + flag * readf64(entry.plus, offset))
			writef64(out.minus, offset, readf64(out.minus, offset) + flag * readf64(entry.minus, offset))
			writef64(out.z2, offset, readf64(out.z2, offset) + flag * readf64(entry.z2, offset))
			writef64(out.t2d, offset, readf64(out.t2d, offset) + flag * readf64(entry.t2d, offset))
		end
	end
end

-- Multiplies the base point by a 256-bit scalar, taking one bit from each 64-bit quarter
-- per step. The sequence of operations does not depend on the scalar.
local function multiplyBase(scalar: buffer): Point
	local entries = getBaseTable()
	local selected: Cached = { plus = element(), minus = element(), z2 = element(), t2d = element() }
	local result = identity()
	for i = 63, 0, -1 do
		double(result)
		local index = buffer.readbits(scalar, i, 1)
			+ buffer.readbits(scalar, i + 64, 1) * 2
			+ buffer.readbits(scalar, i + 128, 1) * 4
			+ buffer.readbits(scalar, i + 192, 1) * 8
		select(selected, entries, index)
		addCached(result, selected)
	end
	return result
end

-- Entry j is j times `point`, for j from 1 to 15.
local function multiples(point: Point): { Cached }
	local first = cache(point)
	local entries = { first }
	local sum = identity()
	addCached(sum, first)
	for j = 2, 15 do
		addCached(sum, first)
		entries[j] = cache(sum)
	end
	return entries
end

-- Multiplies the point behind `entries` by a scalar, four bits at a time. Runs in variable
-- time, so it must only see public values.
local function multiplyPublic(scalar: buffer, entries: { Cached }): Point
	local result = identity()
	for i = 252, 0, -4 do
		if i < 252 then
			double(result)
			double(result)
			double(result)
			double(result)
		end
		local digit = buffer.readbits(scalar, i, 4)
		if digit > 0 then
			addCached(result, entries[digit])
		end
	end
	return result
end

-- Reduces 64 little-endian base-256 digits modulo L into 32 bytes, overwriting `digits`.
-- Digits may exceed a byte. Uses 2^252 = 2^252 - L (mod L) to clear one digit at a time.
local function reduce(digits: { number }): buffer
	for i = 64, 33, -1 do
		local high = digits[i] * 16
		local carry = 0
		for j = i - 32, i - 13 do
			local value = digits[j] + carry - high * ORDER[j - i + 33]
			carry = (value + 128) // 256
			digits[j] = value - carry * 256
		end
		digits[i - 12] += carry
		digits[i] = 0
	end

	local quotient = digits[32] // 16
	local carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - quotient * ORDER[j]
		carry = value // 256
		digits[j] = value - carry * 256
	end

	-- The carry is -1 if the subtraction went below zero, in which case L is added back.
	local out = buffer.create(KEY_SIZE)
	local borrow = carry
	carry = 0
	for j = 1, 32 do
		local value = digits[j] + carry - borrow * ORDER[j]
		carry = value // 256
		buffer.writeu8(out, j - 1, value - carry * 256)
	end
	return out
end

-- SHA-512 of the concatenated parts, as a scalar modulo L.
local function hashToScalar(a: buffer, b: buffer, c: buffer?): buffer
	local hasher = Sha512.new()
	hasher:update(a)
	hasher:update(b)
	if c then
		hasher:update(c)
	end
	local digest = hasher:digest()
	local digits: { number } = table.create(64, 0)
	for i = 1, 64 do
		digits[i] = buffer.readu8(digest, i - 1)
	end
	return reduce(digits)
end

-- (a b + c) modulo L.
local function multiplyAdd(a: buffer, b: buffer, c: buffer): buffer
	local digits: { number } = table.create(64, 0)
	for i = 0, 31 do
		digits[i + 1] += buffer.readu8(c, i)
		local digit = buffer.readu8(a, i)
		for j = 0, 31 do
			digits[i + j + 1] += digit * buffer.readu8(b, j)
		end
	end
	return reduce(digits)
end

local function isReducedScalar(scalar: buffer): boolean
	for i = 32, 1, -1 do
		local byte = buffer.readu8(scalar, i - 1)
		if byte ~= ORDER[i] then
			return byte < ORDER[i]
		end
	end
	return false
end

local function slice(source: buffer, offset: number): buffer
	local out = buffer.create(32)
	buffer.copy(out, 0, source, offset, 32)
	return out
end

-- Returns the clamped secret scalar and the nonce prefix.
local function expandSeed(seed: buffer): (buffer, buffer)
	assert(buffer.len(seed) == KEY_SIZE, "Ed25519 seed must be 32 bytes")
	local digest = Sha512.hash(seed)
	buffer.writebits(digest, 0, 3, 0)
	buffer.writebits(digest, 254, 2, 1)
	return slice(digest, 0), slice(digest, 32)
end

-- Derives the 32-byte public key for a 32-byte secret seed.
local function publicKey(seed: buffer): buffer
	local secret = expandSeed(seed)
	return encodePoint(multiplyBase(secret))
end

-- Returns the 64-byte deterministic signature of `message`. The public key is derived from
-- the seed on every call, so a mismatched key can never leak the secret scalar.
local function sign(seed: buffer, message: buffer): buffer
	local secret, prefix = expandSeed(seed)
	local public = encodePoint(multiplyBase(secret))
	local nonce = hashToScalar(prefix, message)
	local commitment = encodePoint(multiplyBase(nonce))
	local challenge = hashToScalar(commitment, public, message)

	local signature = buffer.create(SIGNATURE_SIZE)
	buffer.copy(signature, 0, commitment)
	buffer.copy(signature, 32, multiplyAdd(challenge, secret, nonce))
	return signature
end

-- Checks a signature. Malformed input of any length yields false.
--
-- Stricter than RFC 8032 requires: the public key A and commitment R must be canonical
-- encodings of points of order exactly L, and the equation S B = R + k A is checked without
-- multiplying by the cofactor.
local function verify(public: buffer, message: buffer, signature: buffer): boolean
	if buffer.len(public) ~= KEY_SIZE or buffer.len(signature) ~= SIGNATURE_SIZE then
		return false
	end
	local commitment, response = slice(signature, 0), slice(signature, 32)
	if not isReducedScalar(response) then
		return false
	end
	local point = decodePoint(public)
	if not point or isZero(point.x) then
		return false
	end

	-- Work with -A so that R = S B + k (-A).
	sub(point.x, element(), point.x)
	sub(point.t, element(), point.t)
	local entries = multiples(point)
	local cleared = multiplyPublic(ORDER_BYTES, entries)
	sub(cleared.y, cleared.y, cleared.z)
	if not isZero(cleared.x) or not isZero(cleared.y) then
		return false
	end

	local expected = multiplyPublic(hashToScalar(commitment, public, message), entries)
	addCached(expected, cache(multiplyBase(response)))
	-- `expected` has order dividing L, so x is zero only for the identity. Comparing encodings
	-- rejects every non-canonical R.
	return not isZero(expected.x) and equalBytes(encodePoint(expected), commitment)
end

return table.freeze({
	publicKey = publicKey,
	sign = sign,
	verify = verify,
})

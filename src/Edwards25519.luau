--!strict
--!native
--!optimize 2

-- The edwards25519 group (RFC 8032, section 5.1): -x^2 + y^2 = 1 + d x^2 y^2.

local Encoding = require("./Encoding")
local Field = require("./Field25519")

local KEY_SIZE = 32
local ELEMENT_SIZE = 96

local element, one = Field.element, Field.one
local add, sub, mul, square, negate = Field.add, Field.sub, Field.mul, Field.square, Field.negate
local isZero = Field.isZero
local readf64, writef64 = buffer.readf64, buffer.writef64

-- Extended coordinates: x = X/Z, y = Y/Z, xy = T/Z.
export type Point = { x: buffer, y: buffer, z: buffer, t: buffer }

-- A point prepared as the second operand of an addition: y + x, y - x, 2 d x y, and 2 Z.
-- `z2` is nil when Z is 1.
type Cached = { plus: buffer, minus: buffer, t2d: buffer, z2: buffer? }

local function parse(hex: string): buffer
	return assert(Encoding.unhex(hex))
end

local function constant(hex: string): buffer
	return Field.decode(parse(hex))
end

local ONE = one()
local D = constant("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352")
local D2 = Field.element()
Field.scale(D2, D, 2)
local SQRT_MINUS_ONE = constant("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b")
local BASE_X = constant("1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921")
local BASE_Y = constant("5866666666666666666666666666666666666666666666666666666666666666")

-- The order of the base point, L = 2^252 + 27742317777372353535851937790883648493.
local ORDER = parse("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")

local function identity(): Point
	return { x = element(), y = one(), z = one(), t = element() }
end

local function cache(point: Point): Cached
	local plus, minus, t2d, z2 = element(), element(), element(), element()
	add(plus, point.y, point.x)
	sub(minus, point.y, point.x)
	mul(t2d, point.t, D2)
	add(z2, point.z, point.z)
	return { plus = plus, minus = minus, t2d = t2d, z2 = z2 }
end

-- Scratch elements. Shared safely because point arithmetic never yields. They hold values
-- derived from secrets, so callers that pass secrets finish with `wipe`.
local A, B, C = element(), element(), element()
local E, F, G, H = element(), element(), element(), element()

local function wipe()
	for _, scratch in { A, B, C, E, F, G, H } do
		buffer.fill(scratch, 0, 0)
	end
end

local function wipePoint(point: Point)
	buffer.fill(point.x, 0, 0)
	buffer.fill(point.y, 0, 0)
	buffer.fill(point.z, 0, 0)
	buffer.fill(point.t, 0, 0)
end

-- Completes an addition or doubling from the scratch elements. Only additions read T, so
-- it is left stale unless `keepT` says that one comes next.
local function finish(point: Point, keepT: boolean)
	mul(point.x, E, F)
	mul(point.y, G, H)
	mul(point.z, F, G)
	if keepT then
		mul(point.t, E, H)
	end
end

-- point += other, or point -= other when `negative`. The formula is complete, so it also
-- covers doubling and the identity.
local function addCached(point: Point, other: Cached, negative: boolean, keepT: boolean)
	local plus, minus, z2 = other.plus, other.minus, other.z2
	if negative then
		plus, minus = minus, plus
	end
	sub(A, point.y, point.x)
	mul(A, A, minus)
	add(B, point.y, point.x)
	mul(B, B, plus)
	mul(C, point.t, other.t2d)
	if z2 then
		mul(H, point.z, z2)
	else
		add(H, point.z, point.z)
	end
	sub(E, B, A)
	if negative then
		add(F, H, C)
		sub(G, H, C)
	else
		sub(F, H, C)
		add(G, H, C)
	end
	add(H, B, A)
	finish(point, keepT)
end

-- point += point.
local function double(point: Point, keepT: boolean)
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
	finish(point, keepT)
end

local function copyPoint(point: Point): Point
	local copy = { x = element(), y = element(), z = element(), t = element() }
	buffer.copy(copy.x, 0, point.x)
	buffer.copy(copy.y, 0, point.y)
	buffer.copy(copy.z, 0, point.z)
	buffer.copy(copy.t, 0, point.t)
	return copy
end

local function basePoint(): Point
	local point = { x = element(), y = element(), z = one(), t = element() }
	buffer.copy(point.x, 0, BASE_X)
	buffer.copy(point.y, 0, BASE_Y)
	mul(point.t, BASE_X, BASE_Y)
	return point
end

-- Caches points with Z = 1, sharing one inversion between all of them.
local function cacheAffine(points: { Point }): { Cached }
	-- prefix[i] is the product of the first i - 1 Z coordinates.
	local prefix: { buffer } = table.create(#points)
	local product = one()
	for i, point in points do
		prefix[i] = element()
		buffer.copy(prefix[i], 0, product)
		mul(product, product, point.z)
	end

	local inverse, z = element(), element()
	Field.invert(inverse, product)
	local entries: { Cached } = table.create(#points)
	for i = #points, 1, -1 do
		local point = points[i]
		mul(z, inverse, prefix[i])
		mul(inverse, inverse, point.z)
		mul(point.x, point.x, z)
		mul(point.y, point.y, z)
		mul(point.t, point.x, point.y)
		buffer.copy(point.z, 0, ONE)
		local cached = cache(point)
		cached.z2 = nil
		entries[i] = cached
	end
	return entries
end

-- Tables of base point multiples, built on first use.
-- combs[c + 1] holds, for each j from 0 to 15, the sum of 2^(32 c + 64 k) B over the set
-- bits k of j. An entry takes 36 consecutive limbs: plus, minus, then t2d.
local combs: { buffer }? = nil
-- Entry i is (2 i - 1) B.
local oddBase: { Cached }? = nil

local COMB_ENTRY = 3 * ELEMENT_SIZE

local function getCombs(): { buffer }
	if combs then
		return combs
	end
	local power = basePoint()
	local sums: { { Point } } = { { identity() }, { identity() } }
	for step = 0, 7 do
		local points = sums[step % 2 + 1]
		local cached = cache(power)
		for j = 1, #points do
			local sum = copyPoint(points[j])
			addCached(sum, cached, false, true)
			table.insert(points, sum)
		end
		if step < 7 then
			for _ = 1, 32 do
				double(power, true)
			end
		end
	end

	local built: { buffer } = {}
	for c, points in sums do
		local comb = buffer.create(16 * COMB_ENTRY)
		for i, entry in cacheAffine(points) do
			local offset = (i - 1) * COMB_ENTRY
			buffer.copy(comb, offset, entry.plus)
			buffer.copy(comb, offset + ELEMENT_SIZE, entry.minus)
			buffer.copy(comb, offset + 2 * ELEMENT_SIZE, entry.t2d)
		end
		built[c] = comb
	end
	combs = built
	return built
end

-- Returns the multiples of `point` by 1, 3, 5 and so on.
local function oddMultiples(point: Point, count: number): { Point }
	local doubled = copyPoint(point)
	double(doubled, true)
	local step = cache(doubled)
	local points = { copyPoint(point) }
	for i = 2, count do
		local sum = copyPoint(points[i - 1])
		addCached(sum, step, false, true)
		points[i] = sum
	end
	return points
end

local function getOddBase(): { Cached }
	if oddBase then
		return oddBase
	end
	local entries = cacheAffine(oddMultiples(basePoint(), 16))
	oddBase = entries
	return entries
end

-- Copies one comb entry into `out`, reading every entry so that the memory access pattern
-- does not depend on `index`.
local function select(out: Cached, comb: buffer, index: number)
	-- 1 for the wanted entry, otherwise 0.
	local function flag(i: number): number
		return bit32.rshift(bit32.bxor(i, index) - 1, 31)
	end
	local f0, f1, f2, f3, f4, f5, f6, f7 = flag(0), flag(1), flag(2), flag(3), flag(4), flag(5), flag(6), flag(7)
	local f8, f9, f10, f11 = flag(8), flag(9), flag(10), flag(11)
	local f12, f13, f14, f15 = flag(12), flag(13), flag(14), flag(15)
	local target, at = out.plus, 0
	for coordinate = 1, 3 do
		for offset = 0, ELEMENT_SIZE - 8, 8 do
			writef64(
				target,
				offset,
				f0 * readf64(comb, at)
					+ f1 * readf64(comb, at + 288)
					+ f2 * readf64(comb, at + 576)
					+ f3 * readf64(comb, at + 864)
					+ f4 * readf64(comb, at + 1152)
					+ f5 * readf64(comb, at + 1440)
					+ f6 * readf64(comb, at + 1728)
					+ f7 * readf64(comb, at + 2016)
					+ f8 * readf64(comb, at + 2304)
					+ f9 * readf64(comb, at + 2592)
					+ f10 * readf64(comb, at + 2880)
					+ f11 * readf64(comb, at + 3168)
					+ f12 * readf64(comb, at + 3456)
					+ f13 * readf64(comb, at + 3744)
					+ f14 * readf64(comb, at + 4032)
					+ f15 * readf64(comb, at + 4320)
			)
			at += 8
		end
		target = if coordinate == 1 then out.minus else out.t2d
	end
end

-- Multiplies the base point by a 256-bit scalar. The sequence of operations and memory
-- accesses does not depend on the scalar.
local function multiplyBase(scalar: buffer): Point
	local tables = getCombs()
	local low, high = tables[1], tables[2]
	local selected: Cached = { plus = element(), minus = element(), t2d = element() }
	local result = identity()

	local function digit(position: number): number
		return buffer.readbits(scalar, position, 1)
			+ buffer.readbits(scalar, position + 64, 1) * 2
			+ buffer.readbits(scalar, position + 128, 1) * 4
			+ buffer.readbits(scalar, position + 192, 1) * 8
	end
	for i = 31, 0, -1 do
		if i < 31 then
			double(result, true)
		end
		select(selected, high, digit(i + 32))
		addCached(result, selected, false, true)
		select(selected, low, digit(i))
		addCached(result, selected, false, false)
	end
	buffer.fill(selected.plus, 0, 0)
	buffer.fill(selected.minus, 0, 0)
	buffer.fill(selected.t2d, 0, 0)
	return result
end

-- Rewrites a scalar below 2^253 as signed odd digits, at least `width` bits apart and
-- below 2^(width - 1) in size. Entry i + 1 has weight 2^i.
local function signedDigits(scalar: buffer, width: number): { number }
	local digits: { number } = table.create(256, 0)
	local carry = 0
	local i = 0
	while i < 256 do
		if buffer.readbits(scalar, i, 1) == carry then
			i += 1
			continue
		end
		local digit = buffer.readbits(scalar, i, math.min(width, 256 - i)) + carry
		carry = digit // 2 ^ (width - 1)
		digits[i + 1] = digit - carry * 2 ^ width
		i += width
	end
	return digits
end

local POINT_WIDTH = 5
local BASE_WIDTH = 6
local ORDER_DIGITS = signedDigits(ORDER, POINT_WIDTH)

-- Sums `digits` times the point behind `entries`, plus `baseDigits` times the base point.
-- Runs in variable time, so it must only see public values.
local function multiplyPublic(digits: { number }, entries: { Cached }, baseDigits: { number }?): Point
	local base = if baseDigits then getOddBase() else entries
	local result = identity()
	local started = false
	for i = 256, 1, -1 do
		local digit = digits[i]
		local baseDigit = if baseDigits then baseDigits[i] else 0
		if started then
			double(result, digit ~= 0 or baseDigit ~= 0)
		end
		if digit ~= 0 then
			addCached(result, entries[(math.abs(digit) + 1) // 2], digit < 0, baseDigit ~= 0)
			started = true
		end
		if baseDigit ~= 0 then
			addCached(result, base[(math.abs(baseDigit) + 1) // 2], baseDigit < 0, false)
			started = true
		end
	end
	return result
end

local function encode(point: Point): buffer
	local inverse, x, y = element(), element(), element()
	Field.invert(inverse, point.z)
	mul(x, point.x, inverse)
	mul(y, point.y, inverse)
	local bytes = Field.encode(y)
	buffer.writebits(bytes, 255, 1, buffer.readbits(Field.encode(x), 0, 1))
	-- With the public result, Z would reveal something about how a secret multiple was built.
	buffer.fill(inverse, 0, 0)
	return bytes
end

-- Decodes a point, or returns nil if the encoding is not canonical or not on the curve.
local function decode(bytes: buffer): Point?
	local sign = buffer.readbits(bytes, 255, 1)
	local y = Field.decode(bytes)
	local canonical = Field.encode(y)
	buffer.writebits(canonical, 255, 1, sign)
	for offset = 0, KEY_SIZE - 4, 4 do
		if buffer.readu32(canonical, offset) ~= buffer.readu32(bytes, offset) then
			return nil
		end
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

	if buffer.readbits(Field.encode(x), 0, 1) ~= sign then
		if isZero(x) then
			return nil
		end
		negate(x, x)
	end
	mul(t, x, y)
	return { x = x, y = y, z = one(), t = t }
end

-- Computes S B - k A for public values, or nil unless A has order exactly L.
local function subtractMultiple(response: buffer, challenge: buffer, a: Point): Point?
	if isZero(a.x) then
		return nil
	end
	local entries: { Cached } = table.create(8)
	for i, multiple in oddMultiples(a, 8) do
		entries[i] = cache(multiple)
	end

	-- L A is the identity, x = 0 and y = 1, only when A has no small-order component.
	local cleared = multiplyPublic(ORDER_DIGITS, entries)
	sub(cleared.y, cleared.y, cleared.z)
	if not isZero(cleared.x) or not isZero(cleared.y) then
		return nil
	end

	local digits = signedDigits(challenge, POINT_WIDTH)
	for i, digit in digits do
		digits[i] = -digit
	end
	return multiplyPublic(digits, entries, signedDigits(response, BASE_WIDTH))
end

-- The u-coordinate of the matching point on curve25519, (1 + y) / (1 - y).
local function toMontgomery(point: Point): buffer
	local numerator, denominator = element(), element()
	add(numerator, point.z, point.y)
	sub(denominator, point.z, point.y)
	Field.invert(denominator, denominator)
	mul(numerator, numerator, denominator)
	local bytes = Field.encode(numerator)
	buffer.fill(numerator, 0, 0)
	buffer.fill(denominator, 0, 0)
	return bytes
end

return table.freeze({
	ORDER = ORDER,
	encode = encode,
	decode = decode,
	multiplyBase = multiplyBase,
	subtractMultiple = subtractMultiple,
	toMontgomery = toMontgomery,
	wipe = wipe,
	wipePoint = wipePoint,
})

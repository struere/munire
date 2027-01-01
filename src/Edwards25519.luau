--!strict
--!native
--!optimize 2

-- The edwards25519 group (RFC 8032, section 5.1): -x^2 + y^2 = 1 + d x^2 y^2.

local Encoding = require("./Encoding")
local Field = require("./Field25519")
local Invert = require("./Invert25519")
local Interpreted = require("./Curve25519Interpreted")
local Quartic = require("./Quartic25519")

local ELEMENT_SIZE = 96

local element, one = Field.element, Field.one
local add, sub, mul, square, negate = Field.add, Field.sub, Field.mul, Field.square, Field.negate
local isZero = Field.isZero
local readf64, writef64 = buffer.readf64, buffer.writef64

-- Extended coordinates: x = X/Z, y = Y/Z, xy = T/Z.
export type Point = { x: buffer, y: buffer, z: buffer, t: buffer }
-- Final products have no following addition and therefore no T coordinate.
export type Projective = { x: buffer, y: buffer, z: buffer, t: buffer? }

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
-- 2^127 B, from tests/Spec/split.py, for the upper half of a split verification scalar.
local HIGH_BASE_X = constant("93033681ace42009354c45b21e4c1421e6e98a7b8dfe1ec63ec135fae7704e1d")
local HIGH_BASE_Y = constant("612ec2dd9557d1ab80e86317b548e48a119e72be858d510af29fe01ca907287b")

-- Constants for the subgroup test in `inPrimeOrderSubgroup`. The isogenous curve is
-- y^2 = x (x^2 - 2 A x + A^2 - 4), with A = 486662. Q = (Q_X, Q_Y) is a point of order 4 on it
-- with 2 Q = (A + 2, 0), and TANGENT is the slope of its tangent. TWO_CI is 2 sqrt(-486664) sqrt(-1).
local MONTGOMERY_A = 486662
local TWO_I = Field.element()
Field.scale(TWO_I, SQRT_MINUS_ONE, 2)
local TWO_CI = Field.element()
Field.scale(TWO_CI, constant("d8bb776310b75d169c6cb5d738eea59c10590b288558e03d503d5606680b1b14"), 2)
local Q_X = constant("b8e4f6c6206ebb2c38d96aaf71dc4b3921b216500ab1c07ba07aac0cd0163628")
local Q_Y = constant("7d361272be2389a68f4d2aa11c47688dbd9bd25feb9d7e08bf0aa7e65fd2932f")
local TANGENT = constant("1344889cef48a2e963934a28c7115a63efa6f4d77aa71fc2afc2a9f997f4e46b")

-- The order of the base point, L = 2^252 + 27742317777372353535851937790883648493.
local ORDER = parse("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")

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

local SCRATCH = { A, B, C, E, F, G, H }
local function wipe()
	for _, scratch in SCRATCH do
		buffer.fill(scratch, 0, 0)
	end
end

local function wipePoint(point: Projective)
	buffer.fill(point.x, 0, 0)
	buffer.fill(point.y, 0, 0)
	buffer.fill(point.z, 0, 0)
	if point.t then
		buffer.fill(point.t, 0, 0)
	end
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

-- Consumes private precomputation points. T is no longer needed, so it can
-- hold the product of the preceding Z coordinates for the batch inversion.
local function cacheAffine(points: { Point }): { Cached }
	local product = one()
	for _, point in points do
		buffer.copy(point.t, 0, product)
		mul(product, product, point.z)
	end

	local inverse, z = element(), element()
	Field.invert(inverse, product)
	local entries: { Cached } = table.create(#points)
	for i = #points, 1, -1 do
		local point = points[i]
		mul(z, inverse, point.t)
		mul(inverse, inverse, point.z)
		mul(point.x, point.x, z)
		mul(point.y, point.y, z)
		mul(point.t, point.x, point.y)
		mul(point.t, point.t, D2)
		add(point.z, point.y, point.x)
		sub(point.y, point.y, point.x)
		entries[i] = { plus = point.z, minus = point.y, t2d = point.t }
	end
	return entries
end

-- Tables of base point multiples, built on first use.
-- Each regular table represents five signed bits spaced 50 positions apart.
-- Fixing the top sign to +1 leaves 16 entries. Negation handles the other half.
type Combs = { initial: buffer, packed: { buffer }, vectors: { { vector } }, interpreted: boolean }
local combs: Combs? = nil
-- Width eight stores odd digits up to 127 in a signed byte. Public use only.
local BASE_WIDTH = 8
-- Entry i is (2 i - 1) B.
local oddBase: { Cached }? = nil

-- A packed pair stores lo + 8 * hi. The gap keeps lo strictly below half
-- the high step, including sums and differences of two carried coordinates.
local PACKED = ELEMENT_SIZE / 2
local COMB_ENTRY = 3 * PACKED
local function pack(comb: buffer, at: number, value: buffer)
	for i = 0, PACKED - 8, 8 do
		writef64(comb, at + i, readf64(value, 2 * i) + 8 * readf64(value, 2 * i + 8))
	end
end

-- All points used for table construction are public. The first entry
-- has a positive top tooth and negative lower teeth. Flipping one lower
-- sign adds twice its power, leaving the existing entries untouched.
local function combEntries(point: Point, count: number, spacing: number, teeth: number): { Cached }
	local size = 2 ^ (teeth - 1)
	local starts: { Point } = table.create(count)
	local steps: { Cached } = table.create(count * (teeth - 1))
	-- After each lower tooth, starts[j] holds the sum so far. Save the
	-- doubled power on the way to the next tooth instead of doubling again.
	local power = copyPoint(point)
	for tooth = 0, teeth - 1 do
		for j = 1, count do
			if tooth == 0 then
				starts[j] = copyPoint(power)
			elseif tooth == teeth - 1 then
				local initial = copyPoint(power)
				addCached(initial, cache(starts[j]), true, true)
				starts[j] = initial
			else
				addCached(starts[j], cache(power), false, true)
			end
			if tooth < teeth - 1 or j < count then
				for round = 1, spacing do
					double(power, round == 1 or round == spacing)
					if round == 1 and tooth < teeth - 1 then
						steps[tooth * count + j] = cache(power)
					end
				end
			end
		end
	end

	local points: { Point } = table.create(count * size)
	for j = 1, count do
		local offset = (j - 1) * size
		points[offset + 1] = starts[j]
		local length = 1
		for tooth = 0, teeth - 2 do
			local step = steps[tooth * count + j]
			for i = 1, length do
				local nextPoint = copyPoint(points[offset + i])
				addCached(nextPoint, step, false, true)
				points[offset + length + i] = nextPoint
			end
			length *= 2
		end
	end
	-- Normalize the whole set with one batch inversion.
	return cacheAffine(points)
end

local function packEntry(comb: buffer, at: number, entry: Cached)
	pack(comb, at, entry.plus)
	pack(comb, at + PACKED, entry.minus)
	pack(comb, at + 2 * PACKED, entry.t2d)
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

local function getCombs(): Combs
	local interpreted = Invert.useInterpreted()
	if combs and combs.interpreted == interpreted then
		return combs
	end
	-- The first three signs give +/-1,3,5,7. They initialize the accumulator
	-- directly in extended coordinates, before the one doubling.
	local base = basePoint()
	local initial = buffer.create(4 * 4 * ELEMENT_SIZE)
	for i, point in oddMultiples(base, 4) do
		local at = (i - 1) * 4 * ELEMENT_SIZE
		buffer.copy(initial, at, point.x)
		buffer.copy(initial, at + ELEMENT_SIZE, point.y)
		buffer.copy(initial, at + 2 * ELEMENT_SIZE, point.z)
		buffer.copy(initial, at + 3 * ELEMENT_SIZE, point.t)
	end
	for i = 1, 4 do
		double(base, i == 4)
	end
	local entries = combEntries(base, 25, 2, 5)
	local built: Combs = { initial = initial, packed = {}, vectors = {}, interpreted = interpreted }
	for j = 1, 25 do
		if interpreted then
			local comb: { vector } = table.create(16 * 12)
			for i = 1, 16 do
				local entry = entries[(j - 1) * 16 + i]
				local at = (i - 1) * 12
				Interpreted.pack(comb, at, entry.plus)
				Interpreted.pack(comb, at + 4, entry.minus)
				Interpreted.pack(comb, at + 8, entry.t2d)
			end
			built.vectors[j] = comb
		else
			local comb = buffer.create(16 * COMB_ENTRY)
			for i = 1, 16 do
				packEntry(comb, (i - 1) * COMB_ENTRY, entries[(j - 1) * 16 + i])
			end
			built.packed[j] = comb
		end
	end
	combs = built
	return built
end

local function getOddBase(): { Cached }
	if oddBase then
		return oddBase
	end
	local entries = cacheAffine(oddMultiples(basePoint(), 2 ^ (BASE_WIDTH - 2)))
	oddBase = entries
	return entries
end

-- One private workspace per multiplication. The last byte separates products
-- for native compilation, as in the Montgomery ladder.
local FENCE = 12 * ELEMENT_SIZE
local doublePoint, addPoint, choosePoint = Field.doublePoint, Field.addPoint, Field.choosePoint

-- The caller supplies a new or fully cleared workspace.
local function setIdentity(w: buffer)
	writef64(w, ELEMENT_SIZE, 1)
	writef64(w, 2 * ELEMENT_SIZE, 1)
end

local function workspace(): buffer
	local w = buffer.create(FENCE + 1)
	setIdentity(w)
	return w
end

local function takePoint(w: buffer, x: buffer, y: buffer, z: buffer): Projective
	local point: Projective = { x = x, y = y, z = z }
	buffer.copy(point.x, 0, w, 0, ELEMENT_SIZE)
	buffer.copy(point.y, 0, w, ELEMENT_SIZE, ELEMENT_SIZE)
	buffer.copy(point.z, 0, w, 2 * ELEMENT_SIZE, ELEMENT_SIZE)
	buffer.fill(w, 0, 0)
	return point
end

-- A fixed scan over the four extended points. Negation flips X and T.
local function startPoint(w: buffer, initial: buffer, raw: number)
	local negative = 1 - bit32.rshift(raw, 2)
	local digit = bit32.bxor(bit32.band(raw, 3), 3 * negative)
	local flags = bit32.lshift(1, digit)
	local a, b = bit32.extract(flags, 0, 1), bit32.extract(flags, 1, 1)
	local c, d = bit32.extract(flags, 2, 1), bit32.extract(flags, 3, 1)
	local sign = 1 - 2 * negative
	for at = 0, 88, 8 do
		local x = a * readf64(initial, at)
			+ b * readf64(initial, at + 384)
			+ c * readf64(initial, at + 768)
			+ d * readf64(initial, at + 1152)
		local y = a * readf64(initial, at + 96)
			+ b * readf64(initial, at + 480)
			+ c * readf64(initial, at + 864)
			+ d * readf64(initial, at + 1248)
		local z = a * readf64(initial, at + 192)
			+ b * readf64(initial, at + 576)
			+ c * readf64(initial, at + 960)
			+ d * readf64(initial, at + 1344)
		local t = a * readf64(initial, at + 288)
			+ b * readf64(initial, at + 672)
			+ c * readf64(initial, at + 1056)
			+ d * readf64(initial, at + 1440)
		writef64(w, at, x * sign)
		writef64(w, at + 96, y)
		writef64(w, at + 192, z)
		writef64(w, at + 288, t * sign)
	end
end

local function packedRound(
	w: buffer,
	bits: buffer,
	tables: { buffer },
	i: number,
	minus: buffer,
	plus: buffer,
	t2d: buffer
)
	for j = 25, 1, -1 do
		local pos = (j - 1) * 2 + i + 5
		local at = bit32.rshift(pos, 3)
		local shift = bit32.band(pos, 7)
		local digit = bit32.extract(buffer.readu8(bits, at), shift, 1)
			+ bit32.extract(buffer.readu16(bits, at + 6), shift + 2, 1) * 2
			+ bit32.extract(buffer.readu16(bits, at + 12), shift + 4, 1) * 4
			+ bit32.extract(buffer.readu16(bits, at + 18), shift + 6, 1) * 8
		local negative = 1 - bit32.extract(buffer.readu8(bits, at + 25), shift, 1)
		choosePoint(minus, plus, t2d, tables[j], bit32.bxor(digit, 15 * negative), negative)
		addPoint(w, minus, plus, t2d, nil, false, j ~= 1, FENCE)
	end
end

-- Let h be the high two bits of s, r = (s+2) mod 4 and y = s - (4h+r)L.
-- Since L = 1 mod 4, y = 2 mod 4, and -2^254 < y < 2^254 even for a
-- full-width s. Taking bits 2..254 of y + 2^254 gives m whose 253 signs
-- have value 2m - (2^253 - 1) = y/2. Use twice the base for those signs:
-- the first three enter before the doubling, the next 250 start at 16 B.
local function multiplyIn(w: buffer, bits: buffer, scalar: buffer): Projective
	local tables = getCombs()
	local minus, plus, t2d = element(), element(), element()
	local q = -bit32.band(buffer.readu8(scalar, 0) + 2, 3) - 4 * bit32.rshift(buffer.readu8(scalar, 31), 6)
	local carry = 0
	for at = 0, 28, 4 do
		local value = buffer.readu32(scalar, at) + q * buffer.readu32(ORDER, at) + carry
		carry = math.floor(value * 2 ^ -32)
		buffer.writeu32(bits, at, value - carry * 2 ^ 32)
	end
	-- Only the low 255 bits are read, so adding 2^254 just toggles bit 254.
	buffer.writeu8(bits, 31, bit32.bxor(buffer.readu8(bits, 31), 64))
	startPoint(w, tables.initial, bit32.extract(buffer.readu8(bits, 0), 2, 3))
	for i = 1, 0, -1 do
		if i < 1 then
			doublePoint(w, true, FENCE, 1)
		end
		if tables.interpreted then
			Interpreted.round(w, bits, tables.vectors, i)
		else
			packedRound(w, bits, tables.packed, i, minus, plus, t2d)
		end
	end
	buffer.fill(bits, 0, 0)
	-- All 96 bytes of each selected coordinate are overwritten by the result.
	-- The caller wipes these three private buffers after encoding.
	return takePoint(w, minus, plus, t2d)
end

local function multiplyBase(scalar: buffer): Projective
	return multiplyIn(buffer.create(FENCE + 1), buffer.create(32), scalar)
end

-- Rewrites a scalar below 2^253 as signed odd digits, at least `width` bits apart and
-- below 2^(width - 1) in size. Byte i has weight 2^i.
local function signedDigits(scalar: buffer, width: number, sign: number, into: buffer?): (buffer, number)
	local digits = into or buffer.create(256)
	if into then
		buffer.fill(into, 0, 0)
	end
	local carry = 0
	local i = 0
	local top = 0
	local radix = 2 ^ width
	-- Every bit from `length` up is zero.
	local length = 0
	for at = 31, 0, -1 do
		local byte = buffer.readu8(scalar, at)
		if byte ~= 0 then
			length = 8 * at + 32 - bit32.countlz(byte)
			break
		end
	end
	while i < 256 do
		if i >= length and carry == 0 then
			break
		end
		local at = math.min(i // 8, 30)
		local bits = bit32.rshift(buffer.readu16(scalar, at), i - 8 * at)
		if bit32.band(bits, 1) == carry then
			i += 1
			continue
		end
		local digit = bit32.band(bits, radix - 1) + carry
		carry = digit // (radix / 2)
		buffer.writei8(digits, i, sign * (digit - carry * radix))
		top = i + 1
		i += width
	end
	return digits, top
end

local POINT_WIDTH = 5
local ORDER_DIGITS = signedDigits(ORDER, POINT_WIDTH, 1)

local function addPublic(w: buffer, entry: Cached, negative: boolean, keepT: boolean)
	local minus, plus = entry.minus, entry.plus
	if negative then
		minus, plus = plus, minus
	end
	addPoint(w, minus, plus, entry.t2d, entry.z2, negative, keepT, FENCE)
end

-- Sums `digits` times the point behind `entries`, plus `baseDigits` times the base point.
-- Runs in variable time, so it must only see public values.
local function multiplyPublic(digits: buffer, entries: { Cached }, baseDigits: buffer?): Projective
	local base = if baseDigits then getOddBase() else entries
	local result = workspace()
	local previous = 0
	for i = 256, 1, -1 do
		local digit = buffer.readi8(digits, i - 1)
		local baseDigit = if baseDigits then buffer.readi8(baseDigits, i - 1) else 0
		if digit == 0 and baseDigit == 0 then
			continue
		end
		if previous ~= 0 then
			doublePoint(result, true, FENCE, previous - i)
		end
		previous = i
		if digit ~= 0 then
			addPublic(result, entries[(math.abs(digit) + 1) // 2], digit < 0, baseDigit ~= 0)
		end
		if baseDigit ~= 0 then
			addPublic(result, base[(math.abs(baseDigit) + 1) // 2], baseDigit < 0, false)
		end
	end
	if previous > 1 then
		doublePoint(result, false, FENCE, previous - 1)
	end
	return takePoint(result, element(), element(), element())
end

-- Public verification only. Four tables, each with eight teeth spaced 32 bits
-- apart, cover 256 signed bits in eight rounds. Each table stores 128 entries.
local function buildComb(point: Point): buffer
	local entries = buffer.create(4 * 128 * COMB_ENTRY)
	for i, entry in combEntries(point, 4, 8, 8) do
		packEntry(entries, (i - 1) * COMB_ENTRY, entry)
	end
	return entries
end

-- For reduced k, the odd representative k' (k or k + L) fits in 256 bits.
-- The signs are bits 1..256 of k' + 2^256, as in multiplyBase.
local function combBits(scalar: buffer): buffer
	local bits = buffer.create(33)
	local even = 1 - bit32.band(buffer.readu8(scalar, 0), 1)
	local carry = 0
	for at = 0, 28, 4 do
		local value = buffer.readu32(scalar, at) + even * buffer.readu32(ORDER, at) + carry
		carry = math.floor(value * 2 ^ -32)
		buffer.writeu32(bits, at, value - carry * 2 ^ 32)
	end
	buffer.writeu8(bits, 32, 1)
	return bits
end

local takeEntry = Field.takeEntry
local baseComb: buffer? = nil

-- Compute S B - k A. These digits come exclusively from public inputs.
local function subtractMultipleWithComb(response: buffer, challenge: buffer, comb: buffer): Projective
	local base = baseComb or buildComb(basePoint())
	baseComb = base
	local w = workspace()
	local minus, plus, t2d = element(), element(), element()
	local a, b = combBits(challenge), combBits(response)
	for round = 7, 0, -1 do
		if round < 7 then
			doublePoint(w, true, FENCE, 1)
		end
		for side = 0, 1 do
			local bits = if side == 0 then b else a
			local entries = if side == 0 then base else comb
			for j = 0, 3 do
				local digit = bit32.extract(buffer.readu16(bits, j + 0), round + 1, 1) * 1
					+ bit32.extract(buffer.readu16(bits, j + 4), round + 1, 1) * 2
					+ bit32.extract(buffer.readu16(bits, j + 8), round + 1, 1) * 4
					+ bit32.extract(buffer.readu16(bits, j + 12), round + 1, 1) * 8
					+ bit32.extract(buffer.readu16(bits, j + 16), round + 1, 1) * 16
					+ bit32.extract(buffer.readu16(bits, j + 20), round + 1, 1) * 32
					+ bit32.extract(buffer.readu16(bits, j + 24), round + 1, 1) * 64
				local low = 1 - bit32.extract(buffer.readu16(bits, j + 28), round + 1, 1)
				local at = (128 * j + bit32.bxor(digit, 127 * low)) * COMB_ENTRY
				takeEntry(minus, plus, t2d, entries, at, bit32.bxor(low, side))
				addPoint(w, minus, plus, t2d, nil, false, side == 0 or j < 3, FENCE)
			end
		end
	end
	return takePoint(w, minus, plus, t2d)
end

-- Encode Y and the parity of X, reusing one temporary for both coordinates.
local function encodeWithInverse(point: Projective, inverse: buffer, coordinate: buffer): buffer
	mul(coordinate, point.y, inverse)
	local bytes = Field.encode(coordinate)
	mul(coordinate, point.x, inverse)
	buffer.writebits(bytes, 255, 1, buffer.readbits(Field.encode(coordinate), 0, 1))
	return bytes
end

-- encode, encodeBasePair and toMontgomery hold private values in buffers of their own, so an
-- allocation that fails partway leaves nothing in the module's reused scratch.
local function encode(point: Projective): buffer
	local inverse, coordinate = element(), element()
	Field.invert(inverse, point.z)
	local bytes = encodeWithInverse(point, inverse, coordinate)
	-- The projective scale is private even when the encoding is public.
	buffer.fill(inverse, 0, 0)
	buffer.fill(coordinate, 0, 0)
	return bytes
end

-- Signing needs both encodings before hashing the challenge. Complete
-- fixed-base multiplication gives nonzero Z, even for the identity.
-- Invert Z_A Z_R once and recover each reciprocal with one multiplication.
local function encodeBasePair(secret: buffer, nonce: buffer): (buffer, buffer)
	local w, bits = buffer.create(FENCE + 1), buffer.create(32)
	local product, inverse, coordinate = element(), element(), element()
	local a = multiplyIn(w, bits, secret)
	local r = multiplyIn(w, bits, nonce)
	mul(product, a.z, r.z)
	Field.invert(product, product)
	mul(inverse, product, r.z)
	local public = encodeWithInverse(a, inverse, coordinate)
	mul(inverse, product, a.z)
	local commitment = encodeWithInverse(r, inverse, coordinate)
	buffer.fill(product, 0, 0)
	buffer.fill(inverse, 0, 0)
	buffer.fill(coordinate, 0, 0)
	wipePoint(a)
	wipePoint(r)
	wipe()
	return public, commitment
end

-- Decodes a point, or returns nil if the encoding is not canonical or not on the curve.
-- Whether the low 255 bits are below p = 2^255 - 19, comparing 32-bit words from the top.
local function isCanonical(bytes: buffer): boolean
	if bit32.band(buffer.readu32(bytes, 28), 0x7FFFFFFF) ~= 0x7FFFFFFF then
		return true
	end
	for offset = 24, 4, -4 do
		if buffer.readu32(bytes, offset) ~= 0xFFFFFFFF then
			return true
		end
	end
	return buffer.readu32(bytes, 0) < 0xFFFFFFED
end

-- Scratch for decoding and the subgroup test, which only see public values.
local DECODE_U, DECODE_V, DECODE_CHECK = element(), element(), element()
local SUBGROUP_D, SUBGROUP_N, SUBGROUP_K, SUBGROUP_M = element(), element(), element(), element()
local SUBGROUP_SHIFTED, SUBGROUP_DD = element(), element()

local function decode(bytes: buffer): Point?
	if not isCanonical(bytes) then
		return nil
	end
	local sign = buffer.readbits(bytes, 255, 1)
	local y = Field.decode(bytes)

	-- x^2 = u / v, with u = y^2 - 1 and v = d y^2 + 1.
	local u, v, x, t = DECODE_U, DECODE_V, element(), element()
	square(t, y)
	sub(u, t, ONE)
	mul(v, t, D)
	add(v, v, ONE)

	-- For e = (p - 5) / 8, x = u (u v)^e gives v x^2 = u (u v)^((p - 1) / 4).
	-- A square ratio implies u v is square, so its fourth-power character is +/-1.
	mul(t, u, v)
	Field.powRoot(t, t)
	mul(x, t, u)

	-- v x^2 is u for a root, or -u for a root after multiplying by sqrt(-1).
	local check = DECODE_CHECK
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

-- Shared 2-isogeny lift and Z computation for both subgroup predicates. Returns true if
-- A lifts and writes Z into SUBGROUP_M.
local function subgroupValue(a: Point): boolean
	local x, y = a.x, a.y
	if isZero(x) then
		return false
	end
	local v, t, check = DECODE_U, DECODE_V, DECODE_CHECK
	square(v, y)
	mul(v, v, D)
	add(v, v, ONE)
	-- t = sqrt(1 + d y^2), if it exists.
	Field.powRoot(t, v)
	mul(t, t, v)
	square(check, t)
	sub(check, check, v)
	if not isZero(check) then
		mul(t, t, SQRT_MINUS_ONE)
		square(check, t)
		sub(check, check, v)
		if not isZero(check) then
			return false
		end
	end

	-- x(A') = N / D and y(A') = 2 i x t N / D^2, with D = 1 - y.
	local d, n, k, m = SUBGROUP_D, SUBGROUP_N, SUBGROUP_K, SUBGROUP_M
	sub(d, ONE, y)
	add(n, ONE, y)
	add(n, n, n)
	Field.scale(k, d, MONTGOMERY_A)
	add(n, n, k)
	mul(k, TWO_CI, t)
	add(n, n, k)
	Field.scale(n, n, 1)
	-- N - (A + 2) D = 4 y + 2 c i t.
	local shifted = SUBGROUP_SHIFTED
	add(shifted, y, y)
	add(shifted, shifted, shifted)
	add(shifted, shifted, k)
	Field.scale(shifted, shifted, 1)

	-- M = D^2 l(A') = 2 i x t N - Q_Y D^2 - TANGENT D (N - Q_X D).
	local dd = SUBGROUP_DD
	square(dd, d)
	mul(m, x, t)
	mul(m, m, TWO_I)
	mul(m, m, n)
	mul(k, dd, Q_Y)
	sub(m, m, k)
	mul(k, Q_X, d)
	sub(k, n, k)
	mul(k, k, d)
	mul(k, k, TANGENT)
	sub(m, m, k)

	-- Z = (N - (A + 2) D) M^2 D^3 has the quartic character of (x(A') - x(2 Q)) l(A')^2.
	square(m, m)
	mul(m, m, shifted)
	mul(dd, dd, d)
	mul(m, m, dd)
	return true
end

-- Reference quartic-character test via exponentiation: Z != 0 and Z^((p - 1) / 4) == 1.
local function isQuarticResidueByPow(m: buffer): boolean
	if isZero(m) then
		return false
	end
	local k = SUBGROUP_K
	-- Z^((p - 1) / 4) = (Z^((p - 5) / 8))^2 Z.
	Field.powRoot(k, m)
	square(k, k)
	mul(k, k, m)
	sub(k, k, ONE)
	return isZero(k)
end

-- Whether an affine point from `decode` has order exactly L, from public values in variable time.
-- E(F_p) is Z/8 x Z/L, so this asks whether A is in 8 E. With u = (1 + y) / (1 - y) on the
-- Montgomery curve, A is in 2 E exactly when u is a square, that is when 1 + d y^2 is. The
-- 2-isogeny psi onto curve25519 then has a preimage A' of A, and A is in 8 E exactly when A' is in
-- 4 E' + ker psi. E'(F_p) has the 2-part Z/2 x Z/4, and the reduced 4-Tate pairing with Q decides
-- this: A' qualifies exactly when (x(A') - x(2 Q)) l(A')^2 is a fourth power, where l is the
-- tangent at Q. Both preimages give the same answer. Tests the quartic character using the exact
-- Gaussian-integer quartic residue symbol [Z / pi]_4 in Quartic25519, falling back to
-- exponentiation if a safety guard triggers. See docs/DESIGN.md.
local function inPrimeOrderSubgroup(a: Point): boolean
	if not subgroupValue(a) then
		return false
	end
	local symbol = Quartic.symbolField(SUBGROUP_M)
	if symbol ~= -2 then
		return symbol == 0
	end
	return isQuarticResidueByPow(SUBGROUP_M)
end

-- Reference subgroup predicate using Field.powRoot directly. Kept for specs and fallback testing.
local function inPrimeOrderSubgroupRef(a: Point): boolean
	if not subgroupValue(a) then
		return false
	end
	return isQuarticResidueByPow(SUBGROUP_M)
end

-- The definition: L A is the identity, x = 0 and y = 1. Kept to test the fast check.
local function hasPrimeOrderByMultiplying(a: Point): boolean
	if isZero(a.x) then
		return false
	end
	local entries: { Cached } = table.create(8)
	local multiple = copyPoint(a)
	double(multiple, true)
	local step = cache(multiple)
	entries[1] = cache(a)
	addCached(multiple, entries[1], false, true)
	entries[2] = cache(multiple)
	for i = 3, 8 do
		addCached(multiple, step, false, true)
		entries[i] = cache(multiple)
	end
	local cleared = multiplyPublic(ORDER_DIGITS, entries)
	sub(cleared.y, cleared.y, cleared.z)
	return isZero(cleared.x) and isZero(cleared.y)
end

-- Computes S B - k A for public values, or nil unless A has order exactly L.
local function subtractMultiple(response: buffer, challenge: buffer, a: Point): Projective?
	if not inPrimeOrderSubgroup(a) then
		return nil
	end
	local entries: { Cached } = table.create(8)
	local multiple = copyPoint(a)
	double(multiple, true)
	local step = cache(multiple)
	entries[1] = cache(a)
	addCached(multiple, entries[1], false, true)
	entries[2] = cache(multiple)
	for i = 3, 8 do
		addCached(multiple, step, false, true)
		entries[i] = cache(multiple)
	end

	local digits = signedDigits(challenge, POINT_WIDTH, -1)
	return multiplyPublic(digits, entries, (signedDigits(response, BASE_WIDTH, 1)))
end

-- Scratch for public verification values only. Verification never yields, so one set
-- serves every call. Entry 1 of each table is affine and has no z2.
local function cachedTable(): { Cached }
	local entries: { Cached } = table.create(8)
	for i = 1, 8 do
		entries[i] = { plus = element(), minus = element(), t2d = element(), z2 = if i > 1 then element() else nil }
	end
	return entries
end
local POINT_TABLE, COMMITMENT_TABLE = cachedTable(), cachedTable()
local LOW, HIGH = buffer.create(32), buffer.create(32)
local LOW_DIGITS, HIGH_DIGITS, C_DIGITS, D_DIGITS =
	buffer.create(256), buffer.create(256), buffer.create(256), buffer.create(256)
local VERIFY = buffer.create(FENCE + 1)
local CHECK = element()

-- Writes the workspace point into `entry` as the cached second operand of an addition.
local function cacheWorkspace(w: buffer, entry: Cached)
	local plus, minus, t2d, z2 = entry.plus, entry.minus, entry.t2d, entry.z2 :: buffer
	for i = 0, ELEMENT_SIZE - 8, 8 do
		local x, y = readf64(w, i), readf64(w, ELEMENT_SIZE + i)
		writef64(plus, i, y + x)
		writef64(minus, i, y - x)
		writef64(z2, i, 2 * readf64(w, 2 * ELEMENT_SIZE + i))
	end
	buffer.copy(t2d, 0, w, 3 * ELEMENT_SIZE, ELEMENT_SIZE)
	mul(t2d, t2d, D2)
end

-- Odd multiples 1, 3, ..., 15 of a public affine point from `decode`, written into
-- `entries`. The workspace is left holding 15 times the point.
local function oddCachedInto(a: Point, entries: { Cached }, w: buffer)
	local first = entries[1]
	add(first.plus, a.y, a.x)
	sub(first.minus, a.y, a.x)
	mul(first.t2d, a.t, D2)
	local function load()
		buffer.copy(w, 0, a.x)
		buffer.copy(w, ELEMENT_SIZE, a.y)
		buffer.copy(w, 2 * ELEMENT_SIZE, a.z)
		buffer.copy(w, 3 * ELEMENT_SIZE, a.t)
	end
	load()
	doublePoint(w, true, FENCE, 1)
	-- The last entry doubles as the step until it is overwritten.
	local step = entries[8]
	cacheWorkspace(w, step)
	load()
	for i = 2, 8 do
		addPublic(w, step, false, true)
		cacheWorkspace(w, entries[i])
	end
end

-- Odd multiples of 2^127 B, for the upper half of a split base scalar. Public use only.
local oddHighBase: { Cached }? = nil
local function getOddHighBase(): { Cached }
	if oddHighBase then
		return oddHighBase
	end
	local point = { x = element(), y = element(), z = one(), t = element() }
	buffer.copy(point.x, 0, HIGH_BASE_X)
	buffer.copy(point.y, 0, HIGH_BASE_Y)
	mul(point.t, HIGH_BASE_X, HIGH_BASE_Y)
	local entries = cacheAffine(oddMultiples(point, 2 ^ (BASE_WIDTH - 2)))
	oddHighBase = entries
	return entries
end

-- Adds the multiple of one digit, if any. Runs in variable time on public digits.
local function addDigit(w: buffer, digit: number, entries: { Cached }, keepT: boolean)
	if digit ~= 0 then
		addPublic(w, entries[(math.abs(digit) + 1) // 2], digit < 0, keepT)
	end
end

-- Whether low B + high 2^127 B + c A + d R is the identity, where `c` and `d` hold signed
-- digits of the multipliers of A and R. Every input is public. A projective result
-- (X : Y : Z) is the identity exactly when X = 0 and Y = Z.
local function sumsToIdentity(
	w: buffer,
	top: number,
	low: buffer,
	high: buffer,
	c: buffer,
	a: { Cached },
	d: buffer,
	r: { Cached }
): boolean
	local base, highBase = getOddBase(), getOddHighBase()
	local previous = 0
	for i = top, 1, -1 do
		local x, y = buffer.readi8(low, i - 1), buffer.readi8(high, i - 1)
		local u, v = buffer.readi8(c, i - 1), buffer.readi8(d, i - 1)
		if x == 0 and y == 0 and u == 0 and v == 0 then
			continue
		end
		if previous ~= 0 then
			doublePoint(w, true, FENCE, previous - i)
		end
		previous = i
		addDigit(w, x, base, y ~= 0 or u ~= 0 or v ~= 0)
		addDigit(w, y, highBase, u ~= 0 or v ~= 0)
		addDigit(w, u, a, v ~= 0)
		addDigit(w, v, r, false)
	end
	if previous > 1 then
		doublePoint(w, false, FENCE, previous - 1)
	end
	buffer.copy(CHECK, 0, w, 0, ELEMENT_SIZE)
	if not isZero(CHECK) then
		return false
	end
	for i = 0, ELEMENT_SIZE - 8, 8 do
		writef64(CHECK, i, readf64(w, ELEMENT_SIZE + i) - readf64(w, 2 * ELEMENT_SIZE + i))
	end
	return isZero(CHECK)
end

-- Checks S B = R + k A for public values, given A of order exactly L and k = c / d modulo
-- L with d odd. `scaled` is d S modulo L. Multiplying by d preserves the check: d is a unit
-- modulo L, and an odd multiple of a nonzero point of order 2, 4 or 8 is never the
-- identity. So the 2-power torsion of R must vanish, as in the direct comparison.
local function checkSplit(scaled: buffer, c: buffer, cNegative: boolean, d: buffer, a: Point, r: Point): boolean
	local w = VERIFY
	-- scaled = low + 2^127 high, with low below 2^127 and high below 2^126. The upper 16
	-- bytes of both stay zero.
	buffer.copy(LOW, 0, scaled, 0, 16)
	buffer.writeu8(LOW, 15, bit32.band(buffer.readu8(LOW, 15), 0x7F))
	for at = 0, 12, 4 do
		buffer.writeu32(HIGH, at, buffer.readbits(scaled, 127 + 8 * at, 32))
	end
	oddCachedInto(a, POINT_TABLE, w)
	oddCachedInto(r, COMMITMENT_TABLE, w)
	buffer.fill(w, 0, 0)
	setIdentity(w)
	local low, lowTop = signedDigits(LOW, BASE_WIDTH, 1, LOW_DIGITS)
	local high, highTop = signedDigits(HIGH, BASE_WIDTH, 1, HIGH_DIGITS)
	local cDigits, cTop = signedDigits(c, POINT_WIDTH, if cNegative then 1 else -1, C_DIGITS)
	local dDigits, dTop = signedDigits(d, POINT_WIDTH, -1, D_DIGITS)
	local top = math.max(lowTop, highTop, cTop, dTop)
	return sumsToIdentity(w, top, low, high, cDigits, POINT_TABLE, dDigits, COMMITMENT_TABLE)
end

-- The u-coordinate of the matching point on curve25519, (1 + y) / (1 - y).
local function toMontgomery(point: Projective): buffer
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
	encodeBasePair = encodeBasePair,
	decode = decode,
	multiplyBase = multiplyBase,
	subtractMultiple = subtractMultiple,
	checkSplit = checkSplit,
	inPrimeOrderSubgroup = inPrimeOrderSubgroup,
	inPrimeOrderSubgroupRef = inPrimeOrderSubgroupRef,
	buildComb = buildComb,
	subtractMultipleWithComb = subtractMultipleWithComb,
	hasPrimeOrderByMultiplying = hasPrimeOrderByMultiplying,
	toMontgomery = toMontgomery,
	wipe = wipe,
	wipePoint = wipePoint,
})

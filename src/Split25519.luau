--!strict
--!native
--!optimize 2

-- Splits a public challenge k into c / d modulo L with c and d near sqrt(L) and d odd,
-- for Ed25519 verification with half the doublings (Pornin, ePrint 2020/454).
--
-- The partial extended Euclidean algorithm on (L, k) keeps two vectors (r, t) with
-- r = t k mod L. Every update is an integer combination of the two, so any sequence of
-- quotients, exact or not, keeps that relation. Correct quotients only keep the vectors
-- short. Lehmer's method (TAOCP 4.5.2, algorithm L) batches the leading quotients in
-- double precision. Only public values pass through here, in variable time.

local readf64, writef64 = buffer.readf64, buffer.writef64
local floor = math.floor

-- Eleven limbs of 24 bits hold any value below 2^264. Remainders and the magnitudes of
-- the cofactors t stay below L. Cofactor signs alternate, so they are tracked apart.
local LIMBS = 11
local RADIX = 2 ^ 24
local INV_RADIX = 2 ^ -24
local SIZE = 8 * LIMBS
local U, V, TU, TV = 0, SIZE, 2 * SIZE, 3 * SIZE
-- A saved copy of (u, tu).
local SU, STU = 4 * SIZE, 5 * SIZE
-- Stop once the remainder falls below 2^126, so that both halves have about 127 bits.
local BOUND_LIMB, BOUND_BITS = 5, 6
-- Cofactors in one batch stay below 2^26, so each limb product stays below 2^50.
local CAP = 2 ^ 26

local L_BYTES = buffer.create(32)
do
	local hex = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
	for i = 0, 31 do
		buffer.writeu8(L_BYTES, i, tonumber(string.sub(hex, 2 * i + 1, 2 * i + 2), 16) :: number)
	end
end

local function load(w: buffer, at: number, bytes: buffer)
	for i = 0, 9 do
		writef64(w, at + 8 * i, bit32.band(buffer.readu32(bytes, 3 * i), 0xFFFFFF))
	end
	writef64(w, at + 80, buffer.readu16(bytes, 30))
end

local function store(w: buffer, at: number): buffer
	local bytes = buffer.create(32)
	for i = 0, 9 do
		buffer.writeu32(bytes, 3 * i, readf64(w, at + 8 * i))
	end
	-- Limb 10 holds bits 240 to 263. Values here stay below 2^256.
	buffer.writeu16(bytes, 30, readf64(w, at + 80))
	return bytes
end

local function top(w: buffer, at: number): number
	for i = LIMBS - 1, 1, -1 do
		if readf64(w, at + 8 * i) ~= 0 then
			return i
		end
	end
	return 0
end

local function value(w: buffer, at: number): number
	local total = 0
	for i = LIMBS - 1, 0, -1 do
		total = total * RADIX + readf64(w, at + 8 * i)
	end
	return total
end

local function less(w: buffer, x: number, y: number): boolean
	for i = 8 * (LIMBS - 1), 0, -8 do
		local a, b = readf64(w, x + i), readf64(w, y + i)
		if a ~= b then
			return a < b
		end
	end
	return false
end

local function bitLength(w: buffer, at: number): number
	local i = top(w, at)
	local limb = readf64(w, at + 8 * i)
	if limb == 0 then
		return 0
	end
	return 24 * i + 32 - bit32.countlz(limb)
end

-- (x, y) = (a x + b y, c x + d y) in the lowest `count` limbs, carrying with floor. Both
-- results must be non-negative and fit in those limbs, with zeros above them.
local function combine(w: buffer, x: number, y: number, count: number, a: number, b: number, c: number, d: number)
	local cx, cy = 0, 0
	for i = 0, 8 * (count - 1), 8 do
		local xi, yi = readf64(w, x + i), readf64(w, y + i)
		local nx = a * xi + b * yi + cx
		local ny = c * xi + d * yi + cy
		cx = floor(nx * INV_RADIX)
		cy = floor(ny * INV_RADIX)
		writef64(w, x + i, nx - cx * RADIX)
		writef64(w, y + i, ny - cy * RADIX)
	end
end

-- x += sign * m * 2^(24 shift) * y, for m below 2^24 and a non-negative result.
local function addShifted(w: buffer, x: number, y: number, m: number, shift: number, sign: number)
	local carry = 0
	local factor = sign * m
	for i = shift, LIMBS - 1 do
		local n = readf64(w, x + 8 * i) + factor * readf64(w, y + 8 * (i - shift)) + carry
		carry = floor(n * INV_RADIX)
		writef64(w, x + 8 * i, n - carry * RADIX)
	end
end

local function swap(w: buffer, x: number, y: number)
	for i = 0, 8 * (LIMBS - 1), 8 do
		local a = readf64(w, x + i)
		writef64(w, x + i, readf64(w, y + i))
		writef64(w, y + i, a)
	end
end

-- One full Euclidean step (u, v) = (v, u mod v), with any quotient size. Each partial
-- quotient underestimates the remaining one, so u stays non-negative.
local function slowStep(w: buffer)
	while true do
		local q = floor(value(w, U) / value(w, V) * (1 - 2 ^ -40))
		if q < 1 then
			if less(w, U, V) then
				break
			end
			q = 1
		end
		local shift = 0
		while q >= RADIX do
			q = floor(q * INV_RADIX)
			shift += 1
		end
		addShifted(w, U, V, q, shift, -1)
		addShifted(w, TU, TV, q, shift, 1)
	end
	swap(w, U, V)
	swap(w, TU, TV)
end

local function aboveBound(w: buffer, at: number): boolean
	for i = LIMBS - 1, BOUND_LIMB + 1, -1 do
		if readf64(w, at + 8 * i) ~= 0 then
			return true
		end
	end
	return readf64(w, at + 8 * BOUND_LIMB) >= 2 ^ BOUND_BITS
end

-- Returns |c| and d as 32-byte little-endian scalars, and whether c is negative, such that
-- c = d k modulo L, d is odd and positive, and both are near 2^127 for typical k. The
-- scalar k must be reduced.
local function split(k: buffer): (buffer, boolean, buffer)
	local w = buffer.create(6 * SIZE)
	load(w, U, L_BYTES)
	load(w, V, k)
	writef64(w, TV, 1)
	-- The sign of t for v. The cofactors of consecutive remainders have opposite signs.
	local negative = false
	while aboveBound(w, V) do
		local n = top(w, U)
		local high = readf64(w, U + 8 * n)
		local shift = math.max(0, 28 - bit32.countlz(high))
		local scale = math.ldexp(1, -shift)
		local x = (high * RADIX + readf64(w, U + 8 * (n - 1))) * (RADIX * scale)
			+ floor(readf64(w, U + 8 * (n - 2)) * scale)
		local y = (readf64(w, V + 8 * n) * RADIX + readf64(w, V + 8 * (n - 1))) * (RADIX * scale)
			+ floor(readf64(w, V + 8 * (n - 2)) * scale)
		local stop = math.ldexp(1, 24 * BOUND_LIMB + BOUND_BITS - 24 * (n - 2) - shift)
		local a, b, c, d = 1, 0, 0, 1
		local steps = 0
		while y >= stop do
			local low, high2 = y + c, y + d
			if low <= 0 or high2 <= 0 then
				break
			end
			local numerator = x + a
			local other = x + b
			local q = 1
			-- About 40% of quotients are 1. Avoid the division for them.
			if numerator - low >= low then
				q = floor(numerator / low)
				local rest = numerator - q * low
				if rest < 0 then
					q -= 1
				elseif rest >= low then
					q += 1
				end
			elseif numerator < low then
				break
			end
			if q * high2 > other or (q + 1) * high2 <= other then
				break
			end
			local nc, nd = a - q * c, b - q * d
			if nc >= CAP or nc <= -CAP or nd >= CAP or nd <= -CAP then
				break
			end
			a, b, c, d = c, d, nc, nd
			x, y = y, x - q * y
			steps += 1
		end
		if steps == 0 then
			slowStep(w)
			negative = not negative
		else
			-- Remainders only shrink. Consecutive Euclidean pairs satisfy u |tv| + v |tu| = L,
			-- so |tv| < 2^(253 - 24 n), and one batch multiplies it by less than 2^27.
			combine(w, U, V, n + 1, a, b, c, d)
			-- The cofactor magnitudes add: |tu'| = |a| |tu| + |b| |tv|.
			combine(w, TU, TV, math.min(LIMBS, 15 - n), math.abs(a), math.abs(b), math.abs(c), math.abs(d))
			if steps % 2 == 1 then
				negative = not negative
			end
		end
	end
	-- (u, tu) and (v, tv) form a basis of determinant L, which is odd. So when tv is even,
	-- tu is odd, and so is the cofactor after one more step. Take the shorter of the two.
	local r, t = V, TV
	if readf64(w, TV) % 2 == 0 then
		buffer.copy(w, SU, w, U, SIZE)
		buffer.copy(w, STU, w, TU, SIZE)
		local previous = math.max(bitLength(w, U), bitLength(w, TU))
		slowStep(w)
		if math.max(bitLength(w, V), bitLength(w, TV)) > previous then
			r, t = SU, STU
		end
		-- Either way the cofactor sign is the opposite of tv's.
		negative = not negative
	end
	local c, d = store(w, r), store(w, t)
	local cNegative = negative and bitLength(w, r) > 0
	buffer.fill(w, 0, 0)
	return c, cNegative, d
end

return table.freeze({
	split = split,
})

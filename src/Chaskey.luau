--!strict
--!native
--!optimize 2

-- Chaskey-12 message authentication code (ISO/IEC 29192-6:2019; Mouha et al., SAC 2014).
-- 128-bit key, 128-bit block, 128-bit tag, 12-round ARX permutation.

local arshift, band, bor, bxor = bit32.arshift, bit32.band, bit32.bor, bit32.bxor
local lrotate, lshift, rshift = bit32.lrotate, bit32.lshift, bit32.rshift
local readu32, writeu32, writeu8 = buffer.readu32, buffer.writeu32, buffer.writeu8
local writef64 = buffer.writef64

-- Scratch buffer for padding the final partial block. Used only inside `compute`, which clears
-- it before use, since a stopped call may have left data, and again after loading the words.
local LAST = buffer.create(16)

export type Prepared = {
	k0: number,
	k1: number,
	k2: number,
	k3: number,
	k10: number,
	k11: number,
	k12: number,
	k13: number,
	k20: number,
	k21: number,
	k22: number,
	k23: number,
}

-- Multiplies a 128-bit little-endian key by x in GF(2^128) with the 0x87 reduction polynomial.
local function timestwo(a: number, b: number, c: number, d: number): (number, number, number, number)
	local mask = band(arshift(d, 31), 0x87)
	return bxor(lshift(a, 1), mask),
		bor(lshift(b, 1), rshift(a, 31)),
		bor(lshift(c, 1), rshift(b, 31)),
		bor(lshift(d, 1), rshift(c, 31))
end

-- Computes the 128-bit Chaskey-12 tag as four little-endian 32-bit words with no allocation.
-- Callers must pass a valid buffer.
local function compute(
	k0: number,
	k1: number,
	k2: number,
	k3: number,
	k10: number,
	k11: number,
	k12: number,
	k13: number,
	k20: number,
	k21: number,
	k22: number,
	k23: number,
	message: buffer
): (number, number, number, number)
	local v0, v1, v2, v3 = k0, k1, k2, k3
	local length = buffer.len(message)
	local lastOffset = if length > 0 then ((length - 1) // 16) * 16 else 0
	local isFinal = false
	local offset = 0
	local l0, l1, l2, l3 = 0, 0, 0, 0

	while true do
		if offset < lastOffset then
			v0 = bxor(v0, readu32(message, offset))
			v1 = bxor(v1, readu32(message, offset + 4))
			v2 = bxor(v2, readu32(message, offset + 8))
			v3 = bxor(v3, readu32(message, offset + 12))
		else
			isFinal = true
			local remainder = length - offset
			if remainder == 16 then
				l0, l1, l2, l3 = k10, k11, k12, k13
				v0 = bxor(v0, readu32(message, offset), l0)
				v1 = bxor(v1, readu32(message, offset + 4), l1)
				v2 = bxor(v2, readu32(message, offset + 8), l2)
				v3 = bxor(v3, readu32(message, offset + 12), l3)
			else
				writef64(LAST, 0, 0)
				writef64(LAST, 8, 0)
				if remainder > 0 then
					buffer.copy(LAST, 0, message, offset, remainder)
				end
				writeu8(LAST, remainder, 1)
				local b0, b1, b2, b3 = readu32(LAST, 0), readu32(LAST, 4), readu32(LAST, 8), readu32(LAST, 12)
				buffer.fill(LAST, 0, 0)
				l0, l1, l2, l3 = k20, k21, k22, k23
				v0 = bxor(v0, b0, l0)
				v1 = bxor(v1, b1, l1)
				v2 = bxor(v2, b2, l2)
				v3 = bxor(v3, b3, l3)
			end
		end

		-- BEGIN GENERATED: tools/gen_chaskey.py
		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)

		v0 = bor(v0 + v1, 0)
		v1 = bxor(lrotate(v1, 5), v0)
		v0 = lrotate(v0, 16)
		v2 = bor(v2 + v3, 0)
		v3 = bxor(lrotate(v3, 8), v2)
		v0 = bor(v0 + v3, 0)
		v3 = bxor(lrotate(v3, 13), v0)
		v2 = bor(v2 + v1, 0)
		v1 = bxor(lrotate(v1, 7), v2)
		v2 = lrotate(v2, 16)
		-- END GENERATED

		if isFinal then
			return bxor(v0, l0), bxor(v1, l1), bxor(v2, l2), bxor(v3, l3)
		end
		offset += 16
	end
end

local function writeTag(v0: number, v1: number, v2: number, v3: number): buffer
	local tag = buffer.create(16)
	writeu32(tag, 0, v0)
	writeu32(tag, 4, v1)
	writeu32(tag, 8, v2)
	writeu32(tag, 12, v3)
	return tag
end

local function equalTag(v0: number, v1: number, v2: number, v3: number, tag: buffer): boolean
	if buffer.len(tag) ~= 16 then
		return false
	end
	local diff =
		bor(bxor(v0, readu32(tag, 0)), bxor(v1, readu32(tag, 4)), bxor(v2, readu32(tag, 8)), bxor(v3, readu32(tag, 12)))
	return diff == 0
end

local function prepare(key: buffer): Prepared
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k10, k11, k12, k13 = timestwo(k0, k1, k2, k3)
	local k20, k21, k22, k23 = timestwo(k10, k11, k12, k13)
	return table.freeze({
		k0 = k0,
		k1 = k1,
		k2 = k2,
		k3 = k3,
		k10 = k10,
		k11 = k11,
		k12 = k12,
		k13 = k13,
		k20 = k20,
		k21 = k21,
		k22 = k22,
		k23 = k23,
	})
end

local function macPrepared(p: Prepared, message: buffer): buffer
	local v0, v1, v2, v3 =
		compute(p.k0, p.k1, p.k2, p.k3, p.k10, p.k11, p.k12, p.k13, p.k20, p.k21, p.k22, p.k23, message)
	return writeTag(v0, v1, v2, v3)
end

local function verifyPrepared(p: Prepared, message: buffer, tag: buffer): boolean
	if buffer.len(tag) ~= 16 then
		return false
	end
	local v0, v1, v2, v3 =
		compute(p.k0, p.k1, p.k2, p.k3, p.k10, p.k11, p.k12, p.k13, p.k20, p.k21, p.k22, p.k23, message)
	return equalTag(v0, v1, v2, v3, tag)
end

-- One-shot path: derives K1 and K2 in local numbers only (no subkey buffer is retained), and
-- `compute` zeroes the padding scratch buffer before returning.
local function mac(key: buffer, message: buffer): buffer
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k10, k11, k12, k13 = timestwo(k0, k1, k2, k3)
	local k20, k21, k22, k23 = timestwo(k10, k11, k12, k13)
	local v0, v1, v2, v3 = compute(k0, k1, k2, k3, k10, k11, k12, k13, k20, k21, k22, k23, message)
	return writeTag(v0, v1, v2, v3)
end

local function verify(key: buffer, message: buffer, tag: buffer): boolean
	if buffer.len(tag) ~= 16 then
		return false
	end
	local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
	local k10, k11, k12, k13 = timestwo(k0, k1, k2, k3)
	local k20, k21, k22, k23 = timestwo(k10, k11, k12, k13)
	local v0, v1, v2, v3 = compute(k0, k1, k2, k3, k10, k11, k12, k13, k20, k21, k22, k23, message)
	return equalTag(v0, v1, v2, v3, tag)
end

return table.freeze({
	prepare = prepare,
	macPrepared = macPrepared,
	verifyPrepared = verifyPrepared,
	mac = mac,
	verify = verify,
})

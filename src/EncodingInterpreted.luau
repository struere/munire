--!strict
--!optimize 2

-- Base64 and Base64URL (RFC 4648) kernels for the interpreter, with unrolled loops written by
-- tools/gen_base64.py. Reads bytes and characters in batches with string.byte, reuses the 8 KiB
-- 12-bit encode pair table from src/Encoding.luau with arithmetic indexing, and decodes through
-- four 122-entry array tables (8 KiB per alphabet, 16 KiB total). Native code keeps the buffer
-- kernels in src/Encoding.luau and never runs these functions, so this module is not marked
-- --!native and takes none of Roblox's native code memory.

local band, bor, lshift, rshift = bit32.band, bit32.bor, bit32.lshift, bit32.rshift

local PAD = 61 -- "="
local INVALID = 255
local FLAG_INVALID_INTERP = 0x20000000

-- Built on first use (8 KiB per alphabet). Native runs never populate these.
local stdI0: { number }?, stdI1: { number }?, stdI2: { number }?, stdI3: { number }? = nil, nil, nil, nil
local urlI0: { number }?, urlI1: { number }?, urlI2: { number }?, urlI3: { number }? = nil, nil, nil, nil

-- Four 122-entry array tables (2 KiB each, 8 KiB per alphabet) with no hash part.
-- Every valid Base64/Base64url character is in 43..122. Bytes 0 and 123..255 return nil,
-- caught by pcall in decode to report the exact first bad character.
local function buildDecodeTables(alphabet: string): ({ number }, { number }, { number }, { number })
	local t0 = table.create(122, FLAG_INVALID_INTERP)
	local t1 = table.create(122, FLAG_INVALID_INTERP)
	local t2 = table.create(122, FLAG_INVALID_INTERP)
	local t3 = table.create(122, FLAG_INVALID_INTERP)
	for i = 1, #alphabet do
		local byte = string.byte(alphabet, i)
		local v = i - 1
		t0[byte] = lshift(v, 2)
		t1[byte] = bor(rshift(v, 4), lshift(band(v, 15), 12))
		t2[byte] = bor(lshift(rshift(v, 2), 8), lshift(band(v, 3), 22))
		t3[byte] = lshift(v, 16)
	end
	return t0, t1, t2, t3
end

local function encode(data: buffer, alphabet: buffer, pairs: buffer, padded: boolean): string
	local length = buffer.len(data)
	local remainder = length % 3
	local size = length // 3 * 4
	if remainder > 0 then
		size += if padded then 4 else remainder + 1
	end

	local out = buffer.create(size)
	local i = 0
	local at = 0
	if length >= 12 then
		local str = buffer.tostring(data)
		-- BEGIN GENERATED: tools/gen_base64.py encodeInterpreted
		while i <= length - 48 do
			local b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31, b32, b33, b34, b35, b36, b37, b38, b39, b40, b41, b42, b43, b44, b45, b46, b47 =
				string.byte(str, i + 1, i + 48)
			local q
			q = b1 // 16
			buffer.writeu32(
				out,
				at,
				buffer.readu16(pairs, b0 * 32 + q * 2) + buffer.readu16(pairs, (b1 - q * 16) * 512 + b2 * 2) * 65536
			)
			q = b4 // 16
			buffer.writeu32(
				out,
				at + 4,
				buffer.readu16(pairs, b3 * 32 + q * 2) + buffer.readu16(pairs, (b4 - q * 16) * 512 + b5 * 2) * 65536
			)
			q = b7 // 16
			buffer.writeu32(
				out,
				at + 8,
				buffer.readu16(pairs, b6 * 32 + q * 2) + buffer.readu16(pairs, (b7 - q * 16) * 512 + b8 * 2) * 65536
			)
			q = b10 // 16
			buffer.writeu32(
				out,
				at + 12,
				buffer.readu16(pairs, b9 * 32 + q * 2) + buffer.readu16(pairs, (b10 - q * 16) * 512 + b11 * 2) * 65536
			)
			q = b13 // 16
			buffer.writeu32(
				out,
				at + 16,
				buffer.readu16(pairs, b12 * 32 + q * 2) + buffer.readu16(pairs, (b13 - q * 16) * 512 + b14 * 2) * 65536
			)
			q = b16 // 16
			buffer.writeu32(
				out,
				at + 20,
				buffer.readu16(pairs, b15 * 32 + q * 2) + buffer.readu16(pairs, (b16 - q * 16) * 512 + b17 * 2) * 65536
			)
			q = b19 // 16
			buffer.writeu32(
				out,
				at + 24,
				buffer.readu16(pairs, b18 * 32 + q * 2) + buffer.readu16(pairs, (b19 - q * 16) * 512 + b20 * 2) * 65536
			)
			q = b22 // 16
			buffer.writeu32(
				out,
				at + 28,
				buffer.readu16(pairs, b21 * 32 + q * 2) + buffer.readu16(pairs, (b22 - q * 16) * 512 + b23 * 2) * 65536
			)
			q = b25 // 16
			buffer.writeu32(
				out,
				at + 32,
				buffer.readu16(pairs, b24 * 32 + q * 2) + buffer.readu16(pairs, (b25 - q * 16) * 512 + b26 * 2) * 65536
			)
			q = b28 // 16
			buffer.writeu32(
				out,
				at + 36,
				buffer.readu16(pairs, b27 * 32 + q * 2) + buffer.readu16(pairs, (b28 - q * 16) * 512 + b29 * 2) * 65536
			)
			q = b31 // 16
			buffer.writeu32(
				out,
				at + 40,
				buffer.readu16(pairs, b30 * 32 + q * 2) + buffer.readu16(pairs, (b31 - q * 16) * 512 + b32 * 2) * 65536
			)
			q = b34 // 16
			buffer.writeu32(
				out,
				at + 44,
				buffer.readu16(pairs, b33 * 32 + q * 2) + buffer.readu16(pairs, (b34 - q * 16) * 512 + b35 * 2) * 65536
			)
			q = b37 // 16
			buffer.writeu32(
				out,
				at + 48,
				buffer.readu16(pairs, b36 * 32 + q * 2) + buffer.readu16(pairs, (b37 - q * 16) * 512 + b38 * 2) * 65536
			)
			q = b40 // 16
			buffer.writeu32(
				out,
				at + 52,
				buffer.readu16(pairs, b39 * 32 + q * 2) + buffer.readu16(pairs, (b40 - q * 16) * 512 + b41 * 2) * 65536
			)
			q = b43 // 16
			buffer.writeu32(
				out,
				at + 56,
				buffer.readu16(pairs, b42 * 32 + q * 2) + buffer.readu16(pairs, (b43 - q * 16) * 512 + b44 * 2) * 65536
			)
			q = b46 // 16
			buffer.writeu32(
				out,
				at + 60,
				buffer.readu16(pairs, b45 * 32 + q * 2) + buffer.readu16(pairs, (b46 - q * 16) * 512 + b47 * 2) * 65536
			)
			i += 48
			at += 64
		end
		while i <= length - 12 do
			local b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11 = string.byte(str, i + 1, i + 12)
			local q
			q = b1 // 16
			buffer.writeu32(
				out,
				at,
				buffer.readu16(pairs, b0 * 32 + q * 2) + buffer.readu16(pairs, (b1 - q * 16) * 512 + b2 * 2) * 65536
			)
			q = b4 // 16
			buffer.writeu32(
				out,
				at + 4,
				buffer.readu16(pairs, b3 * 32 + q * 2) + buffer.readu16(pairs, (b4 - q * 16) * 512 + b5 * 2) * 65536
			)
			q = b7 // 16
			buffer.writeu32(
				out,
				at + 8,
				buffer.readu16(pairs, b6 * 32 + q * 2) + buffer.readu16(pairs, (b7 - q * 16) * 512 + b8 * 2) * 65536
			)
			q = b10 // 16
			buffer.writeu32(
				out,
				at + 12,
				buffer.readu16(pairs, b9 * 32 + q * 2) + buffer.readu16(pairs, (b10 - q * 16) * 512 + b11 * 2) * 65536
			)
			i += 12
			at += 16
		end
		-- END GENERATED encodeInterpreted
	end

	while i <= length - 3 do
		local b0, b1, b2 = buffer.readu8(data, i), buffer.readu8(data, i + 1), buffer.readu8(data, i + 2)
		local q = b1 // 16
		buffer.writeu32(
			out,
			at,
			buffer.readu16(pairs, b0 * 32 + q * 2) + buffer.readu16(pairs, (b1 - q * 16) * 512 + b2 * 2) * 65536
		)
		i += 3
		at += 4
	end

	if remainder > 0 then
		local second = if remainder == 2 then buffer.readu8(data, i + 1) else 0
		local bits = bor(lshift(buffer.readu8(data, i), 16), lshift(second, 8))
		buffer.writeu8(out, at, buffer.readu8(alphabet, rshift(bits, 18)))
		buffer.writeu8(out, at + 1, buffer.readu8(alphabet, band(rshift(bits, 12), 63)))
		if remainder == 2 then
			buffer.writeu8(out, at + 2, buffer.readu8(alphabet, band(rshift(bits, 6), 63)))
		end
		for p = at + remainder + 1, size - 1 do
			buffer.writeu8(out, p, PAD)
		end
	end
	return buffer.tostring(out)
end

local function findInvalid(text: string, from: number, to: number, values: buffer): number?
	for p = from, to do
		if buffer.readu8(values, string.byte(text, p)) == INVALID then
			return p
		end
	end
	return nil
end

local function decodeBody(
	text: string,
	out: buffer,
	length: number,
	t0: { number },
	t1: { number },
	t2: { number },
	t3: { number }
): (number, number)
	local i = 0
	-- BEGIN GENERATED: tools/gen_base64.py decodeInterpreted
	for offset = i, length - 65, 64 do
		local c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15, c16, c17, c18, c19, c20, c21, c22, c23, c24, c25, c26, c27, c28, c29, c30, c31, c32, c33, c34, c35, c36, c37, c38, c39, c40, c41, c42, c43, c44, c45, c46, c47, c48, c49, c50, c51, c52, c53, c54, c55, c56, c57, c58, c59, c60, c61, c62, c63 =
			string.byte(text, offset + 1, offset + 64)
		local put = offset * 0.75
		local v0 = t0[c0] + t1[c1] + t2[c2] + t3[c3]
		buffer.writeu32(out, put, v0)
		local v1 = t0[c4] + t1[c5] + t2[c6] + t3[c7]
		buffer.writeu32(out, put + 3, v1)
		local v2 = t0[c8] + t1[c9] + t2[c10] + t3[c11]
		buffer.writeu32(out, put + 6, v2)
		local v3 = t0[c12] + t1[c13] + t2[c14] + t3[c15]
		buffer.writeu32(out, put + 9, v3)
		local v4 = t0[c16] + t1[c17] + t2[c18] + t3[c19]
		buffer.writeu32(out, put + 12, v4)
		local v5 = t0[c20] + t1[c21] + t2[c22] + t3[c23]
		buffer.writeu32(out, put + 15, v5)
		local v6 = t0[c24] + t1[c25] + t2[c26] + t3[c27]
		buffer.writeu32(out, put + 18, v6)
		local v7 = t0[c28] + t1[c29] + t2[c30] + t3[c31]
		buffer.writeu32(out, put + 21, v7)
		local v8 = t0[c32] + t1[c33] + t2[c34] + t3[c35]
		buffer.writeu32(out, put + 24, v8)
		local v9 = t0[c36] + t1[c37] + t2[c38] + t3[c39]
		buffer.writeu32(out, put + 27, v9)
		local v10 = t0[c40] + t1[c41] + t2[c42] + t3[c43]
		buffer.writeu32(out, put + 30, v10)
		local v11 = t0[c44] + t1[c45] + t2[c46] + t3[c47]
		buffer.writeu32(out, put + 33, v11)
		local v12 = t0[c48] + t1[c49] + t2[c50] + t3[c51]
		buffer.writeu32(out, put + 36, v12)
		local v13 = t0[c52] + t1[c53] + t2[c54] + t3[c55]
		buffer.writeu32(out, put + 39, v13)
		local v14 = t0[c56] + t1[c57] + t2[c58] + t3[c59]
		buffer.writeu32(out, put + 42, v14)
		local v15 = t0[c60] + t1[c61] + t2[c62] + t3[c63]
		buffer.writeu32(out, put + 45, v15)
		if
			v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + v11 + v12 + v13 + v14 + v15 >= FLAG_INVALID_INTERP
		then
			return offset, FLAG_INVALID_INTERP
		end
		i = offset + 64
	end
	for offset = i, length - 17, 16 do
		local c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15 =
			string.byte(text, offset + 1, offset + 16)
		local put = offset * 0.75
		local v0 = t0[c0] + t1[c1] + t2[c2] + t3[c3]
		buffer.writeu32(out, put, v0)
		local v1 = t0[c4] + t1[c5] + t2[c6] + t3[c7]
		buffer.writeu32(out, put + 3, v1)
		local v2 = t0[c8] + t1[c9] + t2[c10] + t3[c11]
		buffer.writeu32(out, put + 6, v2)
		local v3 = t0[c12] + t1[c13] + t2[c14] + t3[c15]
		buffer.writeu32(out, put + 9, v3)
		if v0 + v1 + v2 + v3 >= FLAG_INVALID_INTERP then
			return offset, FLAG_INVALID_INTERP
		end
		i = offset + 16
	end
	-- END GENERATED decodeInterpreted
	return i, 0
end

local function decode(
	text: string,
	length: number,
	values: buffer,
	t0: { number },
	t1: { number },
	t2: { number },
	t3: { number }
): (buffer?, string?)
	local remainder = length % 4
	local out = buffer.create(length * 3 // 4)
	local whole = length - remainder
	local i = 0
	local invalid = 0

	if length >= 17 then
		local ok, nextI, bad = pcall(decodeBody, text, out, length, t0, t1, t2, t3)
		if not ok then
			local nilPos = string.find(text, "[%z\123-\255]")
			if nilPos and nilPos <= (length - 1) // 16 * 16 then
				local pos = assert(findInvalid(text, 1, length, values))
				return nil, `bad character at position {pos}`
			end
			error(nextI, 0)
		end
		if bad ~= 0 then
			local pos = assert(findInvalid(text, nextI + 1, length, values))
			return nil, `bad character at position {pos}`
		end
		i = nextI
	end

	local at = i * 0.75
	for offset = i, length - 5, 4 do
		local c0, c1, c2, c3 = string.byte(text, offset + 1, offset + 4)
		local v = (t0[c0] or FLAG_INVALID_INTERP)
			+ (t1[c1] or FLAG_INVALID_INTERP)
			+ (t2[c2] or FLAG_INVALID_INTERP)
			+ (t3[c3] or FLAG_INVALID_INTERP)
		invalid += v
		buffer.writeu32(out, at, v)
		at += 3
	end

	local trailing = 0
	if remainder == 0 then
		local c0, c1, c2, c3 = string.byte(text, whole - 3, whole)
		local v = (t0[c0] or FLAG_INVALID_INTERP)
			+ (t1[c1] or FLAG_INVALID_INTERP)
			+ (t2[c2] or FLAG_INVALID_INTERP)
			+ (t3[c3] or FLAG_INVALID_INTERP)
		invalid += v
		buffer.writeu16(out, at, v)
		buffer.writeu8(out, at + 2, bit32.rshift(v, 16))
	else
		local c0, c1 = string.byte(text, whole + 1, whole + 2)
		local a, b = buffer.readu8(values, c0), buffer.readu8(values, c1)
		local c = if remainder == 3 then buffer.readu8(values, string.byte(text, whole + 3)) else 0
		invalid += if bit32.bor(a, b, c) >= 64 then FLAG_INVALID_INTERP else 0
		buffer.writeu8(out, at, bit32.bor(bit32.lshift(a, 2), bit32.rshift(b, 4)))
		if remainder == 3 then
			buffer.writeu8(out, at + 1, bit32.bor(bit32.lshift(b, 4), bit32.rshift(c, 2)))
			trailing = bit32.band(c, 3)
		else
			trailing = bit32.band(b, 15)
		end
	end

	if invalid >= FLAG_INVALID_INTERP then
		local pos = assert(findInvalid(text, 1, length, values))
		return nil, `bad character at position {pos}`
	end
	if trailing ~= 0 then
		return nil, "noncanonical trailing bits"
	end
	return out
end

local function decodeStd(text: string, length: number, alphabet: string, values: buffer): (buffer?, string?)
	-- The length check in unbase64 leaves at least four bytes, so both reads are in range.
	-- At most two padding characters; any other "=" is a bad character.
	if string.byte(text, length) == PAD then
		length -= if string.byte(text, length - 1) == PAD then 2 else 1
	end
	local t0, t1, t2, t3 = stdI0, stdI1, stdI2, stdI3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(alphabet)
		stdI0, stdI1, stdI2, stdI3 = t0, t1, t2, t3
	end
	return decode(text, length, values, t0 :: { number }, t1 :: { number }, t2 :: { number }, t3 :: { number })
end

local function decodeUrl(text: string, length: number, alphabet: string, values: buffer): (buffer?, string?)
	local t0, t1, t2, t3 = urlI0, urlI1, urlI2, urlI3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(alphabet)
		urlI0, urlI1, urlI2, urlI3 = t0, t1, t2, t3
	end
	return decode(text, length, values, t0 :: { number }, t1 :: { number }, t2 :: { number }, t3 :: { number })
end

return table.freeze({
	encode = encode,
	decodeStd = decodeStd,
	decodeUrl = decodeUrl,
})

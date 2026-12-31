--!strict
--!native
--!optimize 2

-- Hex, Base64 (RFC 4648 section 4) and Base64URL (section 5).
-- Decoders are strict: they reject any input the matching encoder could not have produced,
-- except that unhex also accepts uppercase digits. On bad input they return nil and what is
-- wrong with it.

local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu16, writeu16 = buffer.readu16, buffer.writeu16
local readu32, writeu32 = buffer.readu32, buffer.writeu32
local band, bor, lshift, rshift, byteswap = bit32.band, bit32.bor, bit32.lshift, bit32.rshift, bit32.byteswap

local PAD = 61 -- "="
local INVALID = 255
local FLAG_INVALID = 0x80000000
local FLAG_INVALID_INTERP = 0x20000000

-- Maps each byte to its position in `alphabet`, or INVALID.
local function reverse(alphabet: string): buffer
	local map = buffer.create(256)
	buffer.fill(map, 0, INVALID)
	for i = 1, #alphabet do
		writeu8(map, string.byte(alphabet, i), i - 1)
	end
	return map
end

local HEX = "0123456789abcdef"
local HEX_VALUES = reverse(HEX)
for i = 10, 15 do
	writeu8(HEX_VALUES, string.byte("ABCDEF", i - 9), i)
end
-- Both digits of every byte value.
local HEX_PAIRS = buffer.create(256 * 2)
for i = 0, 255 do
	writeu8(HEX_PAIRS, i * 2, (string.byte(HEX, rshift(i, 4) + 1)))
	writeu8(HEX_PAIRS, i * 2 + 1, (string.byte(HEX, band(i, 15) + 1)))
end

-- Pre-shifted high/low hex digit tables (2 KiB total, ~1.5 us build): FLAG_INVALID flags bad bytes.
local HEX_HI = buffer.create(256 * 4)
local HEX_LO = buffer.create(256 * 4)
for i = 0, 255 do
	local v = readu8(HEX_VALUES, i)
	if v == INVALID then
		writeu32(HEX_HI, i * 4, FLAG_INVALID)
		writeu32(HEX_LO, i * 4, FLAG_INVALID)
	else
		writeu32(HEX_HI, i * 4, lshift(v, 4))
		writeu32(HEX_LO, i * 4, v)
	end
end

local SHARED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
local STANDARD_TEXT = SHARED .. "+/"
local URL_TEXT = SHARED .. "-_"
local STANDARD = buffer.fromstring(STANDARD_TEXT)
local URL = buffer.fromstring(URL_TEXT)
local STANDARD_VALUES = reverse(STANDARD_TEXT)
local URL_VALUES = reverse(URL_TEXT)

-- Built on first use (4 KiB per native decoder, 8 KiB per interpreted decoder).
-- Only the chosen kernel builds its decode tables.
local standardEncodePairs: buffer? = nil
local urlEncodePairs: buffer? = nil
local stdD0: buffer?, stdD1: buffer?, stdD2: buffer?, stdD3: buffer? = nil, nil, nil, nil
local urlD0: buffer?, urlD1: buffer?, urlD2: buffer?, urlD3: buffer? = nil, nil, nil, nil
local stdI0: { number }?, stdI1: { number }?, stdI2: { number }?, stdI3: { number }? = nil, nil, nil, nil
local urlI0: { number }?, urlI1: { number }?, urlI2: { number }?, urlI3: { number }? = nil, nil, nil, nil

local pickedKernel: string? = nil

local function buildEncodePairs(alphabet: buffer): buffer
	-- Maps every 12-bit value to its two output Base64 characters.
	local tableBuf = buffer.create(4096 * 2)
	for i = 0, 63 do
		local c0 = readu8(alphabet, i)
		local base = i * 64
		for j = 0, 63 do
			writeu16(tableBuf, (base + j) * 2, bor(c0, lshift(readu8(alphabet, j), 8)))
		end
	end
	return tableBuf
end

-- Four 256-entry u32 tables pre-shifted into little-endian output byte positions [b0, b1, b2],
-- with FLAG_INVALID in bit 31 so one bor gives the 3 decoded bytes and a single error flag.
local function buildDecodeTables(alphabet: string): (buffer, buffer, buffer, buffer)
	local t0 = buffer.create(256 * 4)
	local t1 = buffer.create(256 * 4)
	local t2 = buffer.create(256 * 4)
	local t3 = buffer.create(256 * 4)
	-- All-ones entries set FLAG_INVALID just like the scalar tail.
	buffer.fill(t0, 0, 0xff)
	buffer.fill(t1, 0, 0xff)
	buffer.fill(t2, 0, 0xff)
	buffer.fill(t3, 0, 0xff)
	for i = 1, #alphabet do
		local byte = string.byte(alphabet, i)
		local v = i - 1
		local offset = byte * 4
		writeu32(t0, offset, lshift(v, 2))
		writeu32(t1, offset, bor(rshift(v, 4), lshift(band(v, 15), 12)))
		writeu32(t2, offset, bor(lshift(rshift(v, 2), 8), lshift(band(v, 3), 22)))
		writeu32(t3, offset, lshift(v, 16))
	end
	return t0, t1, t2, t3
end

-- Four 122-entry array tables (2 KiB each, 8 KiB per alphabet) with no hash part.
-- Every valid Base64/Base64url character is in 43..122. Bytes 0 and 123..255 return nil,
-- caught by pcall in decodeInterpreted to report the exact first bad character.
local function buildInterpDecodeTables(alphabet: string): ({ number }, { number }, { number }, { number })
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

local function hex(data: buffer): string
	local pairs = HEX_PAIRS
	local length = buffer.len(data)
	local out = buffer.create(length * 2)
	local i = 0
	-- Pack two digit pairs per word write with arithmetic so the interpreter avoids bit32 calls.
	while i <= length - 4 do
		local at = i * 2
		local w0 = readu16(pairs, readu8(data, i) * 2) + readu16(pairs, readu8(data, i + 1) * 2) * 65536
		local w1 = readu16(pairs, readu8(data, i + 2) * 2) + readu16(pairs, readu8(data, i + 3) * 2) * 65536
		writeu32(out, at, w0)
		writeu32(out, at + 4, w1)
		i += 4
	end
	while i < length do
		writeu16(out, i * 2, readu16(pairs, readu8(data, i) * 2))
		i += 1
	end
	return buffer.tostring(out)
end

local function unhex(text: string): (buffer?, string?)
	local length = #text
	if length % 2 ~= 0 then
		return nil, "odd length"
	end
	if length == 0 then
		return buffer.create(0)
	end
	local hi, lo = HEX_HI, HEX_LO
	local input = buffer.fromstring(text)
	local outLength = length // 2
	local out = buffer.create(outLength)
	local invalid = 0
	local i = 0
	while i <= outLength - 4 do
		local at = i * 2
		local w0, w1 = readu32(input, at), readu32(input, at + 4)
		local b0 = bor(readu32(hi, lshift(band(w0, 0xff), 2)), readu32(lo, band(rshift(w0, 6), 0x3fc)))
		local b1 = bor(readu32(hi, band(rshift(w0, 14), 0x3fc)), readu32(lo, band(rshift(w0, 22), 0x3fc)))
		local b2 = bor(readu32(hi, lshift(band(w1, 0xff), 2)), readu32(lo, band(rshift(w1, 6), 0x3fc)))
		local b3 = bor(readu32(hi, band(rshift(w1, 14), 0x3fc)), readu32(lo, band(rshift(w1, 22), 0x3fc)))
		invalid = bor(invalid, b0, b1, b2, b3)
		writeu32(out, i, bor(b0, lshift(b1, 8), lshift(b2, 16), lshift(b3, 24)))
		i += 4
	end
	while i < outLength do
		local at = i * 2
		local b = bor(readu32(hi, lshift(readu8(input, at), 2)), readu32(lo, lshift(readu8(input, at + 1), 2)))
		invalid = bor(invalid, b)
		writeu8(out, i, b)
		i += 1
	end
	if invalid >= FLAG_INVALID then
		local values = HEX_VALUES
		for k = 0, length - 1 do
			if readu8(values, readu8(input, k)) == INVALID then
				return nil, `bad character at position {k + 1}`
			end
		end
	end
	return out
end

local function encodeNative(data: buffer, alphabet: buffer, pairs: buffer, padded: boolean): string
	local length = buffer.len(data)
	local remainder = length % 3
	local size = length // 3 * 4
	if remainder > 0 then
		size += if padded then 4 else remainder + 1
	end

	local out = buffer.create(size)
	-- Short inputs keep the original 3-byte loop so the interpreter does not pay for byteswap setup.
	if length < 16 then
		local whole = length - remainder
		local at = 0
		for i = 0, whole - 1, 3 do
			local b0, b1, b2 = readu8(data, i), readu8(data, i + 1), readu8(data, i + 2)
			local hi = bor(lshift(b0, 4), rshift(b1, 4))
			local lo = bor(lshift(band(b1, 15), 8), b2)
			writeu32(out, at, bor(readu16(pairs, hi * 2), lshift(readu16(pairs, lo * 2), 16)))
			at += 4
		end
		if remainder > 0 then
			local second = if remainder == 2 then readu8(data, whole + 1) else 0
			local bits = bor(lshift(readu8(data, whole), 16), lshift(second, 8))
			writeu8(out, at, readu8(alphabet, rshift(bits, 18)))
			writeu8(out, at + 1, readu8(alphabet, band(rshift(bits, 12), 63)))
			if remainder == 2 then
				writeu8(out, at + 2, readu8(alphabet, band(rshift(bits, 6), 63)))
			end
			for i = at + remainder + 1, size - 1 do
				writeu8(out, i, PAD)
			end
		end
		return buffer.tostring(out)
	end

	local i = 0
	local at = 0
	local s = 0
	do
		-- BEGIN GENERATED: tools/gen_base64.py encode
		if length >= 49 then
			local chunks = (length - 1) // 48
			local stop = (chunks - 1) * 64
			for outAt = 0, stop, 64 do
				local inAt = outAt * 0.75
				s = byteswap(readu32(data, inAt))
				writeu16(out, outAt, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 2, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 3))
				writeu16(out, outAt + 4, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 6, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 6))
				writeu16(out, outAt + 8, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 10, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 9))
				writeu16(out, outAt + 12, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 14, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 12))
				writeu16(out, outAt + 16, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 18, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 15))
				writeu16(out, outAt + 20, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 22, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 18))
				writeu16(out, outAt + 24, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 26, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 21))
				writeu16(out, outAt + 28, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 30, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 24))
				writeu16(out, outAt + 32, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 34, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 27))
				writeu16(out, outAt + 36, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 38, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 30))
				writeu16(out, outAt + 40, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 42, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 33))
				writeu16(out, outAt + 44, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 46, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 36))
				writeu16(out, outAt + 48, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 50, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 39))
				writeu16(out, outAt + 52, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 54, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 42))
				writeu16(out, outAt + 56, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 58, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
				s = byteswap(readu32(data, inAt + 45))
				writeu16(out, outAt + 60, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
				writeu16(out, outAt + 62, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			end
			i = chunks * 48
			at = chunks * 64
		end
		while i <= length - 13 do
			s = byteswap(readu32(data, i))
			writeu16(out, at, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
			writeu16(out, at + 2, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			s = byteswap(readu32(data, i + 3))
			writeu16(out, at + 4, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
			writeu16(out, at + 6, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			s = byteswap(readu32(data, i + 6))
			writeu16(out, at + 8, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
			writeu16(out, at + 10, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			s = byteswap(readu32(data, i + 9))
			writeu16(out, at + 12, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
			writeu16(out, at + 14, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			i += 12
			at += 16
		end
		-- END GENERATED encode

		-- A group of 3 needs a fourth readable byte for the u32 load.
		while i <= length - 4 do
			s = byteswap(readu32(data, i))
			writeu16(out, at, readu16(pairs, band(rshift(s, 19), 0x1ffe)))
			writeu16(out, at + 2, readu16(pairs, band(rshift(s, 7), 0x1ffe)))
			i += 3
			at += 4
		end

		if length - i == 3 then
			local b0, b1, b2 = readu8(data, i), readu8(data, i + 1), readu8(data, i + 2)
			local hi = bor(lshift(b0, 4), rshift(b1, 4))
			local lo = bor(lshift(band(b1, 15), 8), b2)
			writeu32(out, at, bor(readu16(pairs, hi * 2), lshift(readu16(pairs, lo * 2), 16)))
			at += 4
			i += 3
		end
	end

	if remainder > 0 then
		local second = if remainder == 2 then readu8(data, i + 1) else 0
		local bits = bor(lshift(readu8(data, i), 16), lshift(second, 8))
		writeu8(out, at, readu8(alphabet, rshift(bits, 18)))
		writeu8(out, at + 1, readu8(alphabet, band(rshift(bits, 12), 63)))
		if remainder == 2 then
			writeu8(out, at + 2, readu8(alphabet, band(rshift(bits, 6), 63)))
		end
		for p = at + remainder + 1, size - 1 do
			writeu8(out, p, PAD)
		end
	end
	return buffer.tostring(out)
end

-- Interpreter-shaped encoder: batches bytes through string.byte and writes packed quartets
-- with writeu32, reusing the 8 KiB 12-bit pair table with zero extra retained tables.
local function encodeInterpreted(data: buffer, alphabet: buffer, pairs: buffer, padded: boolean): string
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

-- `length` is the number of leading characters of `text` that carry data.
-- Both callers have excluded empty input and lengths congruent to 1 modulo 4.
local function decodeNative(
	input: buffer,
	length: number,
	values: buffer,
	t0: buffer,
	t1: buffer,
	t2: buffer,
	t3: buffer
): (buffer?, string?)
	local remainder = length % 4

	-- Any bad character sets bit 31 (FLAG_INVALID).
	local out = buffer.create(length * 3 // 4)
	local invalid = 0
	local whole = length - remainder
	-- The loops leave at least one data character after their last quartet.
	-- The next quartet or partial tail will overwrite the extra byte of each u32 store.
	local i = 0
	-- Decode sixteen or four quartets per block, folding each error flag as it is read.
	-- BEGIN GENERATED: tools/gen_base64.py decode
	for offset = i, length - 65, 64 do
		local put = offset * 0.75
		local v0 = bor(
			readu32(t0, lshift(readu8(input, offset), 2)),
			readu32(t1, lshift(readu8(input, offset + 1), 2)),
			readu32(t2, lshift(readu8(input, offset + 2), 2)),
			readu32(t3, lshift(readu8(input, offset + 3), 2))
		)
		writeu32(out, put, v0)
		invalid = bor(invalid, v0)
		local v1 = bor(
			readu32(t0, lshift(readu8(input, offset + 4), 2)),
			readu32(t1, lshift(readu8(input, offset + 5), 2)),
			readu32(t2, lshift(readu8(input, offset + 6), 2)),
			readu32(t3, lshift(readu8(input, offset + 7), 2))
		)
		writeu32(out, put + 3, v1)
		invalid = bor(invalid, v1)
		local v2 = bor(
			readu32(t0, lshift(readu8(input, offset + 8), 2)),
			readu32(t1, lshift(readu8(input, offset + 9), 2)),
			readu32(t2, lshift(readu8(input, offset + 10), 2)),
			readu32(t3, lshift(readu8(input, offset + 11), 2))
		)
		writeu32(out, put + 6, v2)
		invalid = bor(invalid, v2)
		local v3 = bor(
			readu32(t0, lshift(readu8(input, offset + 12), 2)),
			readu32(t1, lshift(readu8(input, offset + 13), 2)),
			readu32(t2, lshift(readu8(input, offset + 14), 2)),
			readu32(t3, lshift(readu8(input, offset + 15), 2))
		)
		writeu32(out, put + 9, v3)
		invalid = bor(invalid, v3)
		local v4 = bor(
			readu32(t0, lshift(readu8(input, offset + 16), 2)),
			readu32(t1, lshift(readu8(input, offset + 17), 2)),
			readu32(t2, lshift(readu8(input, offset + 18), 2)),
			readu32(t3, lshift(readu8(input, offset + 19), 2))
		)
		writeu32(out, put + 12, v4)
		invalid = bor(invalid, v4)
		local v5 = bor(
			readu32(t0, lshift(readu8(input, offset + 20), 2)),
			readu32(t1, lshift(readu8(input, offset + 21), 2)),
			readu32(t2, lshift(readu8(input, offset + 22), 2)),
			readu32(t3, lshift(readu8(input, offset + 23), 2))
		)
		writeu32(out, put + 15, v5)
		invalid = bor(invalid, v5)
		local v6 = bor(
			readu32(t0, lshift(readu8(input, offset + 24), 2)),
			readu32(t1, lshift(readu8(input, offset + 25), 2)),
			readu32(t2, lshift(readu8(input, offset + 26), 2)),
			readu32(t3, lshift(readu8(input, offset + 27), 2))
		)
		writeu32(out, put + 18, v6)
		invalid = bor(invalid, v6)
		local v7 = bor(
			readu32(t0, lshift(readu8(input, offset + 28), 2)),
			readu32(t1, lshift(readu8(input, offset + 29), 2)),
			readu32(t2, lshift(readu8(input, offset + 30), 2)),
			readu32(t3, lshift(readu8(input, offset + 31), 2))
		)
		writeu32(out, put + 21, v7)
		invalid = bor(invalid, v7)
		local v8 = bor(
			readu32(t0, lshift(readu8(input, offset + 32), 2)),
			readu32(t1, lshift(readu8(input, offset + 33), 2)),
			readu32(t2, lshift(readu8(input, offset + 34), 2)),
			readu32(t3, lshift(readu8(input, offset + 35), 2))
		)
		writeu32(out, put + 24, v8)
		invalid = bor(invalid, v8)
		local v9 = bor(
			readu32(t0, lshift(readu8(input, offset + 36), 2)),
			readu32(t1, lshift(readu8(input, offset + 37), 2)),
			readu32(t2, lshift(readu8(input, offset + 38), 2)),
			readu32(t3, lshift(readu8(input, offset + 39), 2))
		)
		writeu32(out, put + 27, v9)
		invalid = bor(invalid, v9)
		local v10 = bor(
			readu32(t0, lshift(readu8(input, offset + 40), 2)),
			readu32(t1, lshift(readu8(input, offset + 41), 2)),
			readu32(t2, lshift(readu8(input, offset + 42), 2)),
			readu32(t3, lshift(readu8(input, offset + 43), 2))
		)
		writeu32(out, put + 30, v10)
		invalid = bor(invalid, v10)
		local v11 = bor(
			readu32(t0, lshift(readu8(input, offset + 44), 2)),
			readu32(t1, lshift(readu8(input, offset + 45), 2)),
			readu32(t2, lshift(readu8(input, offset + 46), 2)),
			readu32(t3, lshift(readu8(input, offset + 47), 2))
		)
		writeu32(out, put + 33, v11)
		invalid = bor(invalid, v11)
		local v12 = bor(
			readu32(t0, lshift(readu8(input, offset + 48), 2)),
			readu32(t1, lshift(readu8(input, offset + 49), 2)),
			readu32(t2, lshift(readu8(input, offset + 50), 2)),
			readu32(t3, lshift(readu8(input, offset + 51), 2))
		)
		writeu32(out, put + 36, v12)
		invalid = bor(invalid, v12)
		local v13 = bor(
			readu32(t0, lshift(readu8(input, offset + 52), 2)),
			readu32(t1, lshift(readu8(input, offset + 53), 2)),
			readu32(t2, lshift(readu8(input, offset + 54), 2)),
			readu32(t3, lshift(readu8(input, offset + 55), 2))
		)
		writeu32(out, put + 39, v13)
		invalid = bor(invalid, v13)
		local v14 = bor(
			readu32(t0, lshift(readu8(input, offset + 56), 2)),
			readu32(t1, lshift(readu8(input, offset + 57), 2)),
			readu32(t2, lshift(readu8(input, offset + 58), 2)),
			readu32(t3, lshift(readu8(input, offset + 59), 2))
		)
		writeu32(out, put + 42, v14)
		invalid = bor(invalid, v14)
		local v15 = bor(
			readu32(t0, lshift(readu8(input, offset + 60), 2)),
			readu32(t1, lshift(readu8(input, offset + 61), 2)),
			readu32(t2, lshift(readu8(input, offset + 62), 2)),
			readu32(t3, lshift(readu8(input, offset + 63), 2))
		)
		writeu32(out, put + 45, v15)
		invalid = bor(invalid, v15)
		i = offset + 64
	end
	for offset = i, length - 17, 16 do
		local put = offset * 0.75
		local v0 = bor(
			readu32(t0, lshift(readu8(input, offset), 2)),
			readu32(t1, lshift(readu8(input, offset + 1), 2)),
			readu32(t2, lshift(readu8(input, offset + 2), 2)),
			readu32(t3, lshift(readu8(input, offset + 3), 2))
		)
		writeu32(out, put, v0)
		invalid = bor(invalid, v0)
		local v1 = bor(
			readu32(t0, lshift(readu8(input, offset + 4), 2)),
			readu32(t1, lshift(readu8(input, offset + 5), 2)),
			readu32(t2, lshift(readu8(input, offset + 6), 2)),
			readu32(t3, lshift(readu8(input, offset + 7), 2))
		)
		writeu32(out, put + 3, v1)
		invalid = bor(invalid, v1)
		local v2 = bor(
			readu32(t0, lshift(readu8(input, offset + 8), 2)),
			readu32(t1, lshift(readu8(input, offset + 9), 2)),
			readu32(t2, lshift(readu8(input, offset + 10), 2)),
			readu32(t3, lshift(readu8(input, offset + 11), 2))
		)
		writeu32(out, put + 6, v2)
		invalid = bor(invalid, v2)
		local v3 = bor(
			readu32(t0, lshift(readu8(input, offset + 12), 2)),
			readu32(t1, lshift(readu8(input, offset + 13), 2)),
			readu32(t2, lshift(readu8(input, offset + 14), 2)),
			readu32(t3, lshift(readu8(input, offset + 15), 2))
		)
		writeu32(out, put + 9, v3)
		invalid = bor(invalid, v3)
		i = offset + 16
	end
	-- END GENERATED decode
	local at = i * 0.75
	for offset = i, length - 5, 4 do
		local v = bor(
			readu32(t0, readu8(input, offset) * 4),
			readu32(t1, lshift(readu8(input, offset + 1), 2)),
			readu32(t2, lshift(readu8(input, offset + 2), 2)),
			readu32(t3, lshift(readu8(input, offset + 3), 2))
		)
		invalid = bor(invalid, v)
		writeu32(out, at, v)
		at += 3
	end

	local trailing = 0
	if remainder == 0 then
		local v = bor(
			readu32(t0, lshift(readu8(input, whole - 4), 2)),
			readu32(t1, lshift(readu8(input, whole - 3), 2)),
			readu32(t2, lshift(readu8(input, whole - 2), 2)),
			readu32(t3, lshift(readu8(input, whole - 1), 2))
		)
		invalid = bor(invalid, v)
		writeu16(out, at, v)
		writeu8(out, at + 2, rshift(v, 16))
	else
		local a, b = readu8(values, readu8(input, whole)), readu8(values, readu8(input, whole + 1))
		local c = if remainder == 3 then readu8(values, readu8(input, whole + 2)) else 0
		invalid = bor(invalid, if bor(a, b, c) >= 64 then FLAG_INVALID else 0)
		writeu8(out, at, bor(lshift(a, 2), rshift(b, 4)))
		if remainder == 3 then
			writeu8(out, at + 1, bor(lshift(b, 4), rshift(c, 2)))
			trailing = band(c, 3)
		else
			trailing = band(b, 15)
		end
	end

	if invalid >= FLAG_INVALID then
		for i = 0, length - 1 do
			if readu8(values, readu8(input, i)) == INVALID then
				return nil, `bad character at position {i + 1}`
			end
		end
	end
	if trailing ~= 0 then
		return nil, "noncanonical trailing bits"
	end
	return out
end

local function findInvalid(text: string, from: number, to: number, values: buffer): number?
	for p = from, to do
		if buffer.readu8(values, string.byte(text, p)) == INVALID then
			return p
		end
	end
	return nil
end

local function decodeInterpretedBody(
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

local function decodeInterpreted(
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

	if length >= 16 then
		local ok, nextI, bad = pcall(decodeInterpretedBody, text, out, length, t0, t1, t2, t3)
		if not ok then
			local pos = findInvalid(text, 1, length, values)
			if pos then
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

local function decodeStdInterpreted(text: string, length: number): (buffer?, string?)
	-- The length check in unbase64 leaves at least four bytes, so both reads are in range.
	-- At most two padding characters; any other "=" is a bad character.
	if string.byte(text, length) == PAD then
		length -= if string.byte(text, length - 1) == PAD then 2 else 1
	end
	local t0, t1, t2, t3 = stdI0, stdI1, stdI2, stdI3
	if not t0 then
		t0, t1, t2, t3 = buildInterpDecodeTables(STANDARD_TEXT)
		stdI0, stdI1, stdI2, stdI3 = t0, t1, t2, t3
	end
	return decodeInterpreted(
		text,
		length,
		STANDARD_VALUES,
		t0 :: { number },
		t1 :: { number },
		t2 :: { number },
		t3 :: { number }
	)
end

local function decodeUrlInterpreted(text: string, length: number): (buffer?, string?)
	local t0, t1, t2, t3 = urlI0, urlI1, urlI2, urlI3
	if not t0 then
		t0, t1, t2, t3 = buildInterpDecodeTables(URL_TEXT)
		urlI0, urlI1, urlI2, urlI3 = t0, t1, t2, t3
	end
	return decodeInterpreted(
		text,
		length,
		URL_VALUES,
		t0 :: { number },
		t1 :: { number },
		t2 :: { number },
		t3 :: { number }
	)
end

-- Only for the specs: forces "native" or "interpreted", or with nil picks again on next use.
local function useKernel(name: string?)
	assert(name == nil or name == "native" or name == "interpreted", "unknown Base64 kernel")
	pickedKernel = name
end

local function pickKernel()
	local pairs = standardEncodePairs
	if not pairs then
		pairs = buildEncodePairs(STANDARD)
		standardEncodePairs = pairs
	end
	-- Time only a fixed public probe; both kernels give identical results.
	local probe = buffer.create(384)
	for i = 0, 383 do
		writeu8(probe, i, i % 251)
	end
	local nativeTime, interpTime = math.huge, math.huge
	for _ = 1, 3 do
		local start = os.clock()
		encodeNative(probe, STANDARD, pairs :: buffer, true)
		encodeNative(probe, STANDARD, pairs :: buffer, true)
		nativeTime = math.min(nativeTime, os.clock() - start)
		start = os.clock()
		encodeInterpreted(probe, STANDARD, pairs :: buffer, true)
		encodeInterpreted(probe, STANDARD, pairs :: buffer, true)
		interpTime = math.min(interpTime, os.clock() - start)
	end
	pickedKernel = if interpTime < nativeTime then "interpreted" else "native"
end

local function base64(data: buffer): string
	local pairs = standardEncodePairs
	if not pairs then
		pairs = buildEncodePairs(STANDARD)
		standardEncodePairs = pairs
	end
	if not pickedKernel then
		pickKernel()
	end
	if pickedKernel == "interpreted" then
		return encodeInterpreted(data, STANDARD, pairs :: buffer, true)
	end
	return encodeNative(data, STANDARD, pairs :: buffer, true)
end

local function base64url(data: buffer): string
	local pairs = urlEncodePairs
	if not pairs then
		pairs = buildEncodePairs(URL)
		urlEncodePairs = pairs
	end
	if not pickedKernel then
		pickKernel()
	end
	if pickedKernel == "interpreted" then
		return encodeInterpreted(data, URL, pairs :: buffer, false)
	end
	return encodeNative(data, URL, pairs :: buffer, false)
end

local function unbase64(text: string): (buffer?, string?)
	local length = string.len(text)
	if length % 4 ~= 0 then
		return nil, "bad length"
	end
	if length == 0 then
		return buffer.create(0)
	end
	if not pickedKernel then
		pickKernel()
	end
	if pickedKernel == "interpreted" then
		return decodeStdInterpreted(text, length)
	end
	local input = buffer.fromstring(text)
	-- The length check above leaves at least four bytes, so both reads are in range.
	-- At most two padding characters; any other "=" is a bad character.
	if readu8(input, length - 1) == PAD then
		length -= if readu8(input, length - 2) == PAD then 2 else 1
	end
	local t0, t1, t2, t3 = stdD0, stdD1, stdD2, stdD3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(STANDARD_TEXT)
		stdD0, stdD1, stdD2, stdD3 = t0, t1, t2, t3
	end
	return decodeNative(input, length, STANDARD_VALUES, t0 :: buffer, t1 :: buffer, t2 :: buffer, t3 :: buffer)
end

local function unbase64url(text: string): (buffer?, string?)
	local length = string.len(text)
	if length == 0 then
		return buffer.create(0)
	end
	if length % 4 == 1 then
		return nil, "bad length"
	end
	if not pickedKernel then
		pickKernel()
	end
	if pickedKernel == "interpreted" then
		return decodeUrlInterpreted(text, length)
	end
	local t0, t1, t2, t3 = urlD0, urlD1, urlD2, urlD3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(URL_TEXT)
		urlD0, urlD1, urlD2, urlD3 = t0, t1, t2, t3
	end
	return decodeNative(
		buffer.fromstring(text),
		length,
		URL_VALUES,
		t0 :: buffer,
		t1 :: buffer,
		t2 :: buffer,
		t3 :: buffer
	)
end

return table.freeze({
	hex = hex,
	unhex = unhex,
	base64 = base64,
	unbase64 = unbase64,
	base64url = base64url,
	unbase64url = unbase64url,
	-- Only for the specs.
	useKernel = useKernel,
	kernel = function(): string?
		return pickedKernel
	end,
})

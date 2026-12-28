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
local band, bor, lshift, rshift = bit32.band, bit32.bor, bit32.lshift, bit32.rshift

local PAD = 61 -- "="
local INVALID = 255
local FLAG_INVALID = 0x80000000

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

-- Built on first use (4 KiB per decoder, ~9 us native / ~16 us interp) to keep load time tiny.
local standardEncodePairs: buffer? = nil
local urlEncodePairs: buffer? = nil
local stdD0: buffer?, stdD1: buffer?, stdD2: buffer?, stdD3: buffer? = nil, nil, nil, nil
local urlD0: buffer?, urlD1: buffer?, urlD2: buffer?, urlD3: buffer? = nil, nil, nil, nil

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
	for i = 0, 255 do
		local offset = i * 4
		writeu32(t0, offset, FLAG_INVALID)
		writeu32(t1, offset, FLAG_INVALID)
		writeu32(t2, offset, FLAG_INVALID)
		writeu32(t3, offset, FLAG_INVALID)
	end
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

local function encode(data: buffer, alphabet: buffer, pairs: buffer, padded: boolean): string
	local length = buffer.len(data)
	local remainder = length % 3
	local whole = length - remainder
	local size = length // 3 * 4
	if remainder > 0 then
		size += if padded then 4 else remainder + 1
	end

	local out = buffer.create(size)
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

-- `length` is the number of leading characters of `text` that carry data.
local function decode(
	text: string,
	length: number,
	values: buffer,
	t0: buffer,
	t1: buffer,
	t2: buffer,
	t3: buffer
): (buffer?, string?)
	local remainder = length % 4
	if remainder == 1 then
		return nil, "bad length"
	end

	-- Any bad character sets bit 31 (FLAG_INVALID).
	local input = buffer.fromstring(text)
	local out = buffer.create(length * 3 // 4)
	local invalid = 0
	local whole = length - remainder
	local at = 0
	-- Non-final groups may write 4 bytes safely; the next group or tail overwrites the 4th byte.
	local safe = if remainder > 0 then whole else whole - 4
	for i = 0, safe - 1, 4 do
		local w = readu32(input, i)
		local v = bor(
			readu32(t0, lshift(band(w, 0xff), 2)),
			readu32(t1, band(rshift(w, 6), 0x3fc)),
			readu32(t2, band(rshift(w, 14), 0x3fc)),
			readu32(t3, band(rshift(w, 22), 0x3fc))
		)
		invalid = bor(invalid, v)
		writeu32(out, at, v)
		at += 3
	end

	local trailing = 0
	if remainder == 0 and whole >= 4 then
		local w = readu32(input, whole - 4)
		local v = bor(
			readu32(t0, lshift(band(w, 0xff), 2)),
			readu32(t1, band(rshift(w, 6), 0x3fc)),
			readu32(t2, band(rshift(w, 14), 0x3fc)),
			readu32(t3, band(rshift(w, 22), 0x3fc))
		)
		invalid = bor(invalid, v)
		writeu16(out, at, v)
		writeu8(out, at + 2, rshift(v, 16))
	elseif remainder > 0 then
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

local function base64(data: buffer): string
	local pairs = standardEncodePairs
	if not pairs then
		pairs = buildEncodePairs(STANDARD)
		standardEncodePairs = pairs
	end
	return encode(data, STANDARD, pairs :: buffer, true)
end

local function base64url(data: buffer): string
	local pairs = urlEncodePairs
	if not pairs then
		pairs = buildEncodePairs(URL)
		urlEncodePairs = pairs
	end
	return encode(data, URL, pairs :: buffer, false)
end

local function unbase64(text: string): (buffer?, string?)
	local length = #text
	if length % 4 ~= 0 then
		return nil, "bad length"
	end
	-- At most two padding characters; any other "=" is a bad character.
	if length > 0 and string.byte(text, length) == PAD then
		length -= if string.byte(text, length - 1) == PAD then 2 else 1
	end
	if length == 0 then
		return buffer.create(0)
	end
	local t0, t1, t2, t3 = stdD0, stdD1, stdD2, stdD3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(STANDARD_TEXT)
		stdD0, stdD1, stdD2, stdD3 = t0, t1, t2, t3
	end
	return decode(text, length, STANDARD_VALUES, t0 :: buffer, t1 :: buffer, t2 :: buffer, t3 :: buffer)
end

local function unbase64url(text: string): (buffer?, string?)
	local length = #text
	if length == 0 then
		return buffer.create(0)
	end
	if length % 4 == 1 then
		return nil, "bad length"
	end
	local t0, t1, t2, t3 = urlD0, urlD1, urlD2, urlD3
	if not t0 then
		t0, t1, t2, t3 = buildDecodeTables(URL_TEXT)
		urlD0, urlD1, urlD2, urlD3 = t0, t1, t2, t3
	end
	return decode(text, length, URL_VALUES, t0 :: buffer, t1 :: buffer, t2 :: buffer, t3 :: buffer)
end

return table.freeze({
	hex = hex,
	unhex = unhex,
	base64 = base64,
	unbase64 = unbase64,
	base64url = base64url,
	unbase64url = unbase64url,
})

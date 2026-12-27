--!strict
--!native
--!optimize 2

-- Hex, Base64 (RFC 4648 section 4) and Base64URL (section 5).
-- Decoders are strict: they reject any input the matching encoder could not have produced,
-- except that unhex also accepts uppercase digits. On bad input they return nil and what is
-- wrong with it.

local readu8, writeu8 = buffer.readu8, buffer.writeu8
local readu16, writeu16 = buffer.readu16, buffer.writeu16
local band, bor, lshift, rshift = bit32.band, bit32.bor, bit32.lshift, bit32.rshift

local PAD = 61 -- "="
local INVALID = 255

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

local SHARED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
local STANDARD = buffer.fromstring(SHARED .. "+/")
local URL = buffer.fromstring(SHARED .. "-_")
local STANDARD_VALUES = reverse(SHARED .. "+/")
local URL_VALUES = reverse(SHARED .. "-_")

local function hex(data: buffer): string
	local pairs = HEX_PAIRS
	local out = buffer.create(buffer.len(data) * 2)
	for i = 0, buffer.len(data) - 1 do
		writeu16(out, i * 2, readu16(pairs, readu8(data, i) * 2))
	end
	return buffer.tostring(out)
end

local function unhex(text: string): (buffer?, string?)
	if #text % 2 ~= 0 then
		return nil, "odd length"
	end
	local values = HEX_VALUES
	local input = buffer.fromstring(text)
	local out = buffer.create(#text // 2)
	for i = 0, #text // 2 - 1 do
		local high, low = readu8(values, readu8(input, i * 2)), readu8(values, readu8(input, i * 2 + 1))
		if bor(high, low) == INVALID then
			return nil, `bad character at position {i * 2 + (if high == INVALID then 1 else 2)}`
		end
		writeu8(out, i, high * 16 + low)
	end
	return out
end

local function encode(data: buffer, alphabet: buffer, padded: boolean): string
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
		local bits = bor(lshift(readu8(data, i), 16), lshift(readu8(data, i + 1), 8), readu8(data, i + 2))
		writeu8(out, at, readu8(alphabet, rshift(bits, 18)))
		writeu8(out, at + 1, readu8(alphabet, band(rshift(bits, 12), 63)))
		writeu8(out, at + 2, readu8(alphabet, band(rshift(bits, 6), 63)))
		writeu8(out, at + 3, readu8(alphabet, band(bits, 63)))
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
local function decode(text: string, length: number, values: buffer): (buffer?, string?)
	local remainder = length % 4
	if remainder == 1 then
		return nil, "bad length"
	end

	-- A bad character sets the top bit of `invalid`.
	local input = buffer.fromstring(text)
	local out = buffer.create(length * 3 // 4)
	local invalid = 0
	local at = 0
	for i = 0, length - remainder - 1, 4 do
		local a, b = readu8(values, readu8(input, i)), readu8(values, readu8(input, i + 1))
		local c, d = readu8(values, readu8(input, i + 2)), readu8(values, readu8(input, i + 3))
		invalid = bor(invalid, bor(a, b), bor(c, d))
		writeu8(out, at, bor(lshift(a, 2), rshift(b, 4)))
		writeu8(out, at + 1, bor(lshift(b, 4), rshift(c, 2)))
		writeu8(out, at + 2, bor(lshift(c, 6), d))
		at += 3
	end

	local trailing = 0
	if remainder > 0 then
		local i = length - remainder
		local a, b = readu8(values, readu8(input, i)), readu8(values, readu8(input, i + 1))
		local c = if remainder == 3 then readu8(values, readu8(input, i + 2)) else 0
		invalid = bor(invalid, a, b, c)
		writeu8(out, at, bor(lshift(a, 2), rshift(b, 4)))
		if remainder == 3 then
			writeu8(out, at + 1, bor(lshift(b, 4), rshift(c, 2)))
			trailing = band(c, 3)
		else
			trailing = band(b, 15)
		end
	end

	if invalid >= 64 then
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
	return encode(data, STANDARD, true)
end

local function base64url(data: buffer): string
	return encode(data, URL, false)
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
	return decode(text, length, STANDARD_VALUES)
end

local function unbase64url(text: string): (buffer?, string?)
	return decode(text, #text, URL_VALUES)
end

return table.freeze({
	hex = hex,
	unhex = unhex,
	base64 = base64,
	unbase64 = unbase64,
	base64url = base64url,
	unbase64url = unbase64url,
})

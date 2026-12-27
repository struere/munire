--!strict
-- Standalone hex, base64 (RFC 4648 section 4) and base64url (section 5) codecs.
-- Decoders are strict: they error on any input the matching encoder could not
-- have produced, except that unhex also accepts uppercase digits.

local HEX = "0123456789abcdef"
local STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
local PAD = 61 -- "="

local function reverse(alphabet: string): { [number]: number }
	local map: { [number]: number } = {}
	for i = 1, #alphabet do
		map[string.byte(alphabet, i)] = i - 1
	end
	return table.freeze(map)
end

local STANDARD_REVERSE = reverse(STANDARD)
local URL_REVERSE = reverse(URL)

local HEX_REVERSE: { [number]: number } = {}
for i = 1, #HEX do
	HEX_REVERSE[string.byte(HEX, i)] = i - 1
	HEX_REVERSE[string.byte(string.upper(HEX), i)] = i - 1
end
table.freeze(HEX_REVERSE)

local function hex(data: buffer): string
	local length = buffer.len(data)
	local out = buffer.create(length * 2)
	for i = 0, length - 1 do
		local byte = buffer.readu8(data, i)
		buffer.writeu8(out, i * 2, (string.byte(HEX, bit32.rshift(byte, 4) + 1)))
		buffer.writeu8(out, i * 2 + 1, (string.byte(HEX, bit32.band(byte, 15) + 1)))
	end
	return buffer.tostring(out)
end

local function unhex(text: string): buffer
	if #text % 2 ~= 0 then
		error("invalid hex: odd length", 2)
	end
	local out = buffer.create(#text // 2)
	for i = 0, #text // 2 - 1 do
		local high = HEX_REVERSE[string.byte(text, i * 2 + 1)]
		local low = HEX_REVERSE[string.byte(text, i * 2 + 2)]
		if high == nil or low == nil then
			error("invalid hex: bad character", 2)
		end
		buffer.writeu8(out, i, high * 16 + low)
	end
	return out
end

local function encode(data: buffer, alphabet: string, padded: boolean): string
	local length = buffer.len(data)
	local remainder = length % 3
	local size = length // 3 * 4
	if remainder ~= 0 then
		size += if padded then 4 else remainder + 1
	end

	local out = buffer.create(size)
	local position = 0
	local accumulator = 0
	local bits = 0

	local function emit(value: number)
		buffer.writeu8(out, position, (string.byte(alphabet, value + 1)))
		position += 1
	end

	for i = 0, length - 1 do
		accumulator = accumulator * 256 + buffer.readu8(data, i)
		bits += 8
		while bits >= 6 do
			bits -= 6
			emit(accumulator // 2 ^ bits)
			accumulator %= 2 ^ bits
		end
	end
	if bits > 0 then
		emit(accumulator * 2 ^ (6 - bits))
	end
	while position < size do
		buffer.writeu8(out, position, PAD)
		position += 1
	end
	return buffer.tostring(out)
end

-- `length` is the number of leading characters of `text` that carry data.
local function decode(text: string, length: number, map: { [number]: number }, name: string): buffer
	if length % 4 == 1 then
		error(`invalid {name}: bad length`, 3)
	end

	local out = buffer.create(length * 3 // 4)
	local position = 0
	local accumulator = 0
	local bits = 0

	for i = 1, length do
		local value = map[string.byte(text, i)]
		if value == nil then
			error(`invalid {name}: bad character at position {i}`, 3)
		end
		accumulator = accumulator * 64 + value
		bits += 6
		if bits >= 8 then
			bits -= 8
			buffer.writeu8(out, position, accumulator // 2 ^ bits)
			position += 1
			accumulator %= 2 ^ bits
		end
	end
	if accumulator ~= 0 then
		error(`invalid {name}: noncanonical trailing bits`, 3)
	end
	return out
end

local function base64(data: buffer): string
	return encode(data, STANDARD, true)
end

local function base64url(data: buffer): string
	return encode(data, URL, false)
end

local function unbase64(text: string): buffer
	local length = #text
	if length % 4 ~= 0 then
		error("invalid base64: bad length", 2)
	end
	-- At most two padding characters; any other "=" is rejected by decode.
	if length > 0 and string.byte(text, length) == PAD then
		length -= 1
		if string.byte(text, length) == PAD then
			length -= 1
		end
	end
	local out = decode(text, length, STANDARD_REVERSE, "base64")
	return out
end

local function unbase64url(text: string): buffer
	local out = decode(text, #text, URL_REVERSE, "base64url")
	return out
end

return table.freeze({
	hex = hex,
	unhex = unhex,
	base64 = base64,
	unbase64 = unbase64,
	base64url = base64url,
	unbase64url = unbase64url,
})

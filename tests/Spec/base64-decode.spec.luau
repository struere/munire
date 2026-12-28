--!strict

local E = require("../../src").encoding

local function expectError(name: string, decode: (string) -> buffer, text: string, problem: string)
	local ok, result = pcall(decode, text)
	local expected = `Munire.encoding.{name}: {problem}`
	assert(not ok and string.sub(tostring(result), -#expected) == expected, `{name} expected {problem}, got {result}`)
end

local function check(name: string, encode: (buffer) -> string, decode: (string) -> buffer, foreign: string)
	-- A full final quartet uses narrower stores. Padded and unpadded tails let
	-- the preceding block overwrite one byte, even at the first block boundary.
	for _, boundary in { 6, 12, 24, 48 } do
		for length = boundary - 2, boundary + 4 do
			local data = buffer.create(length)
			for i = 0, length - 1 do
				buffer.writeu8(data, i, 255 - i % 5)
			end
			local text = encode(data)
			assert(buffer.tostring(decode(text)) == buffer.tostring(data), `{name} length {length}`)
			local last = string.find(text, "=", 1, true) or #text + 1
			for pos = 1, last - 1 do
				for _, bad in { "\0", "\255", foreign } do
					local mutated = string.sub(text, 1, pos - 1) .. bad .. string.sub(text, pos + 1)
					expectError(name, decode, mutated, `bad character at position {pos}`)
				end
			end
		end
	end

	local block = string.rep("A", 32)
	local suffix = if name == "unbase64" then "AB==" else "AB"
	expectError(name, decode, block .. suffix, "noncanonical trailing bits")
	expectError(name, decode, block .. "AA!A" .. suffix, "bad character at position 35")
	expectError(name, decode, "A=AA" .. block .. "!AAA", "bad character at position 2")
end

check("unbase64", E.base64, E.unbase64, "_")
check("unbase64url", E.base64url, E.unbase64url, "/")
print("Base64 decode boundaries passed")

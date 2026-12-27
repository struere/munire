--!strict

local Munire = require("../../src")

local E = Munire.encoding
local C = Munire.checksum

-- RFC 4648 section 10 test vectors for hex (Base16), Base64, and Base64URL (unpadded).
-- Cross-checked against Python 3.13 base64 module and published RFC 4648 section 10.
local RFC4648: { { raw: string, hex: string, b64: string, b64url: string } } = {
	{ raw = "", hex = "", b64 = "", b64url = "" },
	{ raw = "f", hex = "66", b64 = "Zg==", b64url = "Zg" },
	{ raw = "fo", hex = "666f", b64 = "Zm8=", b64url = "Zm8" },
	{ raw = "foo", hex = "666f6f", b64 = "Zm9v", b64url = "Zm9v" },
	{ raw = "foob", hex = "666f6f62", b64 = "Zm9vYg==", b64url = "Zm9vYg" },
	{ raw = "fooba", hex = "666f6f6261", b64 = "Zm9vYmE=", b64url = "Zm9vYmE" },
	{ raw = "foobar", hex = "666f6f626172", b64 = "Zm9vYmFy", b64url = "Zm9vYmFy" },
}

for _, v in RFC4648 do
	assert(E.hex(v.raw) == v.hex, `RFC 4648 hex("{v.raw}")`)
	assert(buffer.tostring(E.unhex(v.hex)) == v.raw, `RFC 4648 unhex("{v.hex}")`)
	assert(buffer.tostring(E.unhex(string.upper(v.hex))) == v.raw, `RFC 4648 unhex uppercase("{v.hex}")`)
	assert(E.base64(v.raw) == v.b64, `RFC 4648 base64("{v.raw}")`)
	assert(buffer.tostring(E.unbase64(v.b64)) == v.raw, `RFC 4648 unbase64("{v.b64}")`)
	assert(E.base64url(v.raw) == v.b64url, `RFC 4648 base64url("{v.raw}")`)
	assert(buffer.tostring(E.unbase64url(v.b64url)) == v.raw, `RFC 4648 unbase64url("{v.b64url}")`)
end

-- Every byte value 0..255, cross-checked against Python 3.13 base64 and hashlib.sha256.
do
	local allBytes = buffer.create(256)
	for i = 0, 255 do
		buffer.writeu8(allBytes, i, i)
	end
	local allRaw = buffer.tostring(allBytes)
	local h = E.hex(allBytes)
	assert(
		E.hex(Munire.sha256(h)) == "27c42d288cbbe6d00a4271cfd2ffece908818b629437be956bb70e2a20ac20b8",
		"all bytes hex sha256"
	)
	assert(buffer.tostring(E.unhex(h)) == allRaw, "all bytes unhex round trip")

	local expectedB64 =
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w=="
	local expectedB64u =
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w"
	assert(E.base64(allBytes) == expectedB64, "all bytes base64")
	assert(buffer.tostring(E.unbase64(expectedB64)) == allRaw, "all bytes unbase64 round trip")
	assert(E.base64url(allBytes) == expectedB64u, "all bytes base64url")
	assert(buffer.tostring(E.unbase64url(expectedB64u)) == allRaw, "all bytes unbase64url round trip")
end

-- Every single-character change of a valid string is either rejected or decodes to different bytes
do
	local function checkSingleCharMutations(name: string, valid: string, decode: (string) -> buffer)
		local original = buffer.tostring(decode(valid))
		for pos = 1, #valid do
			local origByte = string.byte(valid, pos)
			for byteVal = 0, 255 do
				if byteVal ~= origByte then
					local mutated = string.sub(valid, 1, pos - 1) .. string.char(byteVal) .. string.sub(valid, pos + 1)
					local ok, result = pcall(decode, mutated)
					if ok then
						local decoded = buffer.tostring(result)
						-- unhex intentionally accepts uppercase A-F as aliases for lowercase a-f
						local isHexCaseAlias = name == "unhex"
							and (
								(origByte >= 97 and origByte <= 102 and byteVal == origByte - 32)
								or (origByte >= 65 and origByte <= 70 and byteVal == origByte + 32)
							)
						if not isHexCaseAlias then
							assert(
								decoded ~= original,
								`{name} mutation pos={pos} 0x{string.format("%02x", origByte)}->0x{string.format(
									"%02x",
									byteVal
								)} decoded identically`
							)
						end
					end
				end
			end
		end
	end

	checkSingleCharMutations("unhex", "666f6f626172", E.unhex)
	checkSingleCharMutations("unbase64", "Zm9vYg==", E.unbase64)
	checkSingleCharMutations("unbase64", "Zm9vYmE=", E.unbase64)
	checkSingleCharMutations("unbase64url", "Zm9vYg", E.unbase64url)
	checkSingleCharMutations("unbase64url", "Zm9vYmE", E.unbase64url)
	checkSingleCharMutations("unbase64url", "Zm9vYmFy", E.unbase64url)
end

-- Non-canonical trailing bits
local nonCanonB64 = { "Zh==", "Zi==", "Zz==", "Zm9=", "Zm+=", "Zm/=", "AB==", "ABB=" }
for _, bad in nonCanonB64 do
	assert(not pcall(E.unbase64, bad), `unbase64 rejects non-canonical trailing bits "{bad}"`)
end
local nonCanonB64u = { "Zh", "Zi", "Zz", "Zm9", "Zm-", "Zm_", "AB", "ABB" }
for _, bad in nonCanonB64u do
	assert(not pcall(E.unbase64url, bad), `unbase64url rejects non-canonical trailing bits "{bad}"`)
end

-- Padding errors
local badPadB64 = { "Z", "Zg", "Zg=", "Zm8", "Zm8==", "A===", "====", "AA=A", "AAAA=", "Zg==Zg==" }
for _, bad in badPadB64 do
	assert(not pcall(E.unbase64, bad), `unbase64 rejects bad padding "{bad}"`)
end
local badPadB64u = { "Z", "Zg==", "Zm8=", "A===", "====", "AA=A", "Zm9vYmFy=" }
for _, bad in badPadB64u do
	assert(not pcall(E.unbase64url, bad), `unbase64url rejects padding/bad length "{bad}"`)
end

-- Odd hex length and invalid hex chars
for _, bad in { "0", "abc", "zz", "0g", "g0", "0 ", " 0", "0\n", "0\0", "\x80\xff" } do
	assert(not pcall(E.unhex, bad), `unhex rejects "{E.hex(bad)}"`)
end

-- Whitespace, NUL, and high bytes rejected by base64 and base64url
local badChars = { " ", "\t", "\r", "\n", "\0", "\x80", "\xff" }
for _, ch in badChars do
	assert(not pcall(E.unbase64, "Zm9v" .. ch .. "YmFy"), `unbase64 rejects embedded 0x{E.hex(ch)}`)
	assert(not pcall(E.unbase64, ch .. "Zm9v"), `unbase64 rejects leading 0x{E.hex(ch)}`)
	assert(not pcall(E.unbase64, "Zm9v" .. ch), `unbase64 rejects trailing 0x{E.hex(ch)}`)
	assert(not pcall(E.unbase64url, "Zm9v" .. ch .. "YmFy"), `unbase64url rejects embedded 0x{E.hex(ch)}`)
	assert(not pcall(E.unbase64url, ch .. "Zm9v"), `unbase64url rejects leading 0x{E.hex(ch)}`)
	assert(not pcall(E.unbase64url, "Zm9v" .. ch), `unbase64url rejects trailing 0x{E.hex(ch)}`)
end

-- Cross-alphabet rejection (base64 rejects - _ ; base64url rejects + /)
assert(not pcall(E.unbase64, "AA-A"), "unbase64 rejects URL char '-'")
assert(not pcall(E.unbase64, "AA_A"), "unbase64 rejects URL char '_'")
assert(not pcall(E.unbase64url, "AA+A"), "unbase64url rejects standard char '+'")
assert(not pcall(E.unbase64url, "AA/A"), "unbase64url rejects standard char '/'")

-- CRC-32 and Adler-32 check values, cross-checked against Python 3.13 zlib.crc32 and zlib.adler32.
assert(C.crc32("") == 0x00000000, "CRC-32 empty")
assert(C.crc32("123456789") == 0xcbf43926, "CRC-32 123456789")
assert(C.crc32("abc") == 0x352441c2, "CRC-32 abc")
assert(C.crc32(buffer.fromstring("123456789")) == 0xcbf43926, "CRC-32 buffer 123456789")

assert(C.adler32("") == 0x00000001, "Adler-32 empty")
assert(C.adler32("123456789") == 0x091e01de, "Adler-32 123456789")
assert(C.adler32("Wikipedia") == 0x11e60398, "Adler-32 Wikipedia")
assert(C.adler32(buffer.fromstring("Wikipedia")) == 0x11e60398, "Adler-32 buffer Wikipedia")

print("encoding spec passed")

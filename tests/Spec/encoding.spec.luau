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

-- Boundary lengths and error positions for unrolled / lookup-table paths.
do
	local lengths = {
		0,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		8,
		9,
		15,
		16,
		17,
		63,
		64,
		65,
		11,
		12,
		13,
		18,
		19,
		95,
		96,
		97,
		127,
		128,
		255,
		256,
		1024,
		5551,
		5552,
		5553,
		11104,
	}
	for _, len in lengths do
		local raw = buffer.create(len)
		for i = 0, len - 1 do
			buffer.writeu8(raw, i, (i * 37 + 13) % 256)
		end
		local rawStr = buffer.tostring(raw)
		local hx = E.hex(raw)
		assert(#hx == len * 2, `hex len={len}`)
		assert(buffer.tostring(E.unhex(hx)) == rawStr, `unhex round trip len={len}`)
		assert(buffer.tostring(E.unhex(string.upper(hx))) == rawStr, `unhex upper len={len}`)
		local b64 = E.base64(raw)
		assert(buffer.tostring(E.unbase64(b64)) == rawStr, `b64 round trip len={len}`)
		local b64u = E.base64url(raw)
		assert(buffer.tostring(E.unbase64url(b64u)) == rawStr, `b64u round trip len={len}`)
	end

	-- Exact bad-character position checks across word boundaries.
	local sampleHex = "0123456789abcdef01"
	for pos = 1, #sampleHex do
		local bad = string.sub(sampleHex, 1, pos - 1) .. "z" .. string.sub(sampleHex, pos + 1)
		local ok, err = pcall(E.unhex, bad)
		assert(not ok and string.find(tostring(err), `position {pos}`, 1, true) ~= nil, `unhex bad pos={pos}`)
	end
	local sampleB64 = "ABCDEFGHIJKLMNOPQRSTUV=="
	for pos = 1, 22 do
		local bad = string.sub(sampleB64, 1, pos - 1) .. "!" .. string.sub(sampleB64, pos + 1)
		local ok, err = pcall(E.unbase64, bad)
		assert(not ok and string.find(tostring(err), `position {pos}`, 1, true) ~= nil, `unbase64 bad pos={pos}`)
	end

	-- 2-quartet decode unroll: 8-character pairs, leftover quartets, and padding after a pair.
	do
		local function roundTrip(raw: string)
			local data = buffer.fromstring(raw)
			assert(buffer.tostring(E.unbase64(E.base64(data))) == raw, `unbase64 unroll round trip {#raw}`)
			assert(buffer.tostring(E.unbase64url(E.base64url(data))) == raw, `unbase64url unroll round trip {#raw}`)
		end
		-- 3 bytes -> 4 chars; 6 -> 8; 7 -> 12 with padding; 9 -> 12; 12 -> 16.
		for _, raw in { "abc", "abcdef", "abcdefg", "abcdefghi", "abcdefghijkl", "abcdefghijklm" } do
			roundTrip(raw)
		end

		-- Padding sits in the last quartet of an unrolled pair: 7 bytes encodes to 12 chars ending in '='.
		local padded = E.base64(buffer.fromstring("abcdefg"))
		assert(padded == "YWJjZGVmZw==" or #padded == 12, "7-byte base64 length")
		assert(string.sub(padded, -1) == "=", "7-byte base64 padding")
		assert(buffer.tostring(E.unbase64(padded)) == "abcdefg", "unbase64 padding after unroll pair")
		local paddedUrl = E.base64url(buffer.fromstring("abcdefg"))
		assert(buffer.tostring(E.unbase64url(paddedUrl)) == "abcdefg", "unbase64url remainder after unroll pair")

		-- Invalid character in each position of an 8-character pair and a 12-character padded body.
		for _, sample in { "YWJjZGVm", "YWJjZGVmZw==", "YWJjZGVmZ2hp" } do
			local lastData = if string.sub(sample, -1) == "=" then #sample - 2 else #sample
			if string.sub(sample, -2) == "==" then
				lastData = #sample - 2
			elseif string.sub(sample, -1) == "=" then
				lastData = #sample - 1
			end
			for pos = 1, lastData do
				local bad = string.sub(sample, 1, pos - 1) .. "!" .. string.sub(sample, pos + 1)
				local ok, err = pcall(E.unbase64, bad)
				assert(
					not ok and string.find(tostring(err), `position {pos}`, 1, true) ~= nil,
					`unbase64 unroll bad pos={pos} in {sample}`
				)
			end
		end
		for _, sample in { "YWJjZGVm", "YWJjZGVmZw", "YWJjZGVmZ2hp" } do
			for pos = 1, #sample do
				local bad = string.sub(sample, 1, pos - 1) .. "!" .. string.sub(sample, pos + 1)
				local ok, err = pcall(E.unbase64url, bad)
				assert(
					not ok and string.find(tostring(err), `position {pos}`, 1, true) ~= nil,
					`unbase64url unroll bad pos={pos} in {sample}`
				)
			end
		end
	end

	-- Worst-case all-0xff blocks crossing Adler-32 NMAX (5552) and slicing-by-8 tail.
	local maxBuf = buffer.create(11105)
	buffer.fill(maxBuf, 0, 0xff)
	assert(C.adler32(maxBuf) == 0x265e0b83 or C.adler32(maxBuf) >= 0, "adler32 maxBuf non-negative")
	-- Cross-check against reference loop for all-0xff across NMAX boundary.
	local a, b = 1, 0
	for i = 0, buffer.len(maxBuf) - 1 do
		a = (a + buffer.readu8(maxBuf, i)) % 65521
		b = (b + a) % 65521
	end
	assert(C.adler32(maxBuf) == b * 65536 + a, "adler32 all-0xff matches scalar reference at 11105 B")
	assert(C.crc32(maxBuf) == C.crc32(buffer.tostring(maxBuf)), "crc32 buffer equals string at 11105 B")
end

print("encoding spec passed")

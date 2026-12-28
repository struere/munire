--!strict
-- SPARKLE384 (Schwaemm256-128 AEAD and Esch256 hash, NIST LWC final round) specification tests.
--
-- Official KAT vectors:
--   tests/Spec/vectors/schwaemm256128_LWC_AEAD_KAT_128_256.txt
--     URL: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/sparkle.zip
--          (sparkle/Implementations/crypto_aead/schwaemm256128v2/LWC_AEAD_KAT_128_256.txt)
--     SHA-256: 1bfdd3439c0b89441d77149d28e5c13d54ddd8ca5671a5247d2d2923eae23851
--     Cases: 1089
--   tests/Spec/vectors/esch256_LWC_HASH_KAT_256.txt
--     URL: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/sparkle.zip
--          (sparkle/Implementations/crypto_hash/esch256v2/LWC_HASH_KAT_256.txt)
--     SHA-256: db8aba0a6291884313c6cde340faecf49f971198205a663e34e99bbef2cad862
--     Cases: 1025

local fs = require("@lune/fs")

local Encoding = require("../../src/Encoding")
local Sparkle = require("../../src/Sparkle")

local hex = Encoding.hex
local function unhex(text: string): buffer
	return if text == "" then buffer.create(0) else assert(Encoding.unhex(text), `bad hex: {text}`)
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

local function parseKat(path: string): { { [string]: string } }
	local cases: { { [string]: string } } = {}
	local current: { [string]: string } = {}
	for _, raw in string.split(fs.readFile(path), "\n") do
		local line = string.gsub(raw, "\r$", "")
		if line == "" then
			if current.Count then
				table.insert(cases, current)
				current = {}
			end
		else
			local key, value = string.match(line, "^([^=]+)%s*=%s*(.*)$")
			assert(key and value, `malformed KAT line: {line}`)
			current[string.gsub(key, "%s+$", "")] = string.gsub(value, "%s+$", "")
		end
	end
	if current.Count then
		table.insert(cases, current)
	end
	return cases
end

local aeadCases = parseKat("tests/Spec/vectors/schwaemm256128_LWC_AEAD_KAT_128_256.txt")
assert(#aeadCases == 1089, `expected 1089 Schwaemm256-128 AEAD KATs, got {#aeadCases}`)
for _, c in aeadCases do
	local key = unhex(c.Key)
	local nonce = unhex(c.Nonce)
	local pt = unhex(c.PT)
	local aad = unhex(c.AD)
	local expectedCt = string.lower(c.CT)

	local sealed = Sparkle.schwaemmSeal(key, nonce, pt, aad)
	assert(Sparkle.isScratchZero(), `scratch dirty after seal KAT {c.Count}`)
	assert(hex(sealed) == expectedCt, `Schwaemm256-128 AEAD KAT {c.Count} seal mismatch`)

	local opened = Sparkle.schwaemmOpen(key, nonce, sealed, aad)
	assert(Sparkle.isScratchZero(), `scratch dirty after open KAT {c.Count}`)
	assert(
		opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt),
		`Schwaemm256-128 AEAD KAT {c.Count} open mismatch`
	)
end

local hashCases = parseKat("tests/Spec/vectors/esch256_LWC_HASH_KAT_256.txt")
assert(#hashCases == 1025, `expected 1025 Esch256 hash KATs, got {#hashCases}`)
for _, c in hashCases do
	local msg = unhex(c.Msg)
	local digest = Sparkle.esch256(msg)
	assert(Sparkle.isScratchZero(), `scratch dirty after esch256 KAT {c.Count}`)
	assert(hex(digest) == string.lower(c.MD), `Esch256 hash KAT {c.Count} mismatch`)
end

-- Tamper checks: every tag bit, ciphertext byte, AD byte, and truncation.
do
	local key = unhex("000102030405060708090a0b0c0d0e0f")
	local nonce = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	local pt = unhex(string.rep("a55a3cc3", 17)) -- 68 bytes (> 2 * rate)
	local aad = unhex(string.rep("12345678", 11)) -- 44 bytes (> rate)
	local sealed = Sparkle.schwaemmSeal(key, nonce, pt, aad)
	local ptLen = buffer.len(pt)
	assert(Sparkle.isScratchZero(), "scratch dirty after tamper seal")

	local ok = Sparkle.schwaemmOpen(key, nonce, sealed, aad)
	assert(ok ~= nil and buffer.tostring(ok) == buffer.tostring(pt), "tamper baseline open")

	-- Flip every bit of the 16-byte tag.
	for bit = 0, 127 do
		local bad = clone(sealed)
		local byteIndex = ptLen + (bit // 8)
		local mask = bit32.lshift(1, bit % 8)
		buffer.writeu8(bad, byteIndex, bit32.bxor(buffer.readu8(bad, byteIndex), mask))
		assert(Sparkle.schwaemmOpen(key, nonce, bad, aad) == nil, `tag bit {bit} accepted`)
		assert(Sparkle.isScratchZero(), `scratch dirty after tag bit {bit}`)
	end

	-- Flip every ciphertext byte.
	for i = 0, ptLen - 1 do
		local bad = clone(sealed)
		buffer.writeu8(bad, i, bit32.bxor(buffer.readu8(bad, i), 0x01))
		assert(Sparkle.schwaemmOpen(key, nonce, bad, aad) == nil, `ciphertext byte {i} accepted`)
		assert(Sparkle.isScratchZero(), `scratch dirty after ciphertext byte {i}`)
	end

	-- Flip every AD byte.
	for i = 0, buffer.len(aad) - 1 do
		local badAad = clone(aad)
		buffer.writeu8(badAad, i, bit32.bxor(buffer.readu8(badAad, i), 0x80))
		assert(Sparkle.schwaemmOpen(key, nonce, sealed, badAad) == nil, `aad byte {i} accepted`)
		assert(Sparkle.isScratchZero(), `scratch dirty after aad byte {i}`)
	end

	-- Truncation at every length shorter than sealed.
	for len = 0, buffer.len(sealed) - 1 do
		local short = buffer.create(len)
		buffer.copy(short, 0, sealed, 0, len)
		assert(Sparkle.schwaemmOpen(key, nonce, short, aad) == nil, `truncated len {len} accepted`)
		assert(Sparkle.isScratchZero(), `scratch dirty after truncated len {len}`)
	end

	-- Empty plaintext tamper: tag flip.
	local emptySealed = Sparkle.schwaemmSeal(key, nonce, buffer.create(0), aad)
	assert(buffer.len(emptySealed) == 16)
	local badEmpty = clone(emptySealed)
	buffer.writeu8(badEmpty, 0, bit32.bxor(buffer.readu8(badEmpty, 0), 1))
	assert(Sparkle.schwaemmOpen(key, nonce, badEmpty, aad) == nil, "empty pt tag flip accepted")
	assert(Sparkle.isScratchZero(), "scratch dirty after empty pt tag flip")

	-- Consecutive calls with different keys must not interfere.
	local key2 = unhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
	local s1a = Sparkle.schwaemmSeal(key, nonce, pt, aad)
	local s2 = Sparkle.schwaemmSeal(key2, nonce, pt, aad)
	local s1b = Sparkle.schwaemmSeal(key, nonce, pt, aad)
	assert(hex(s1a) == hex(s1b), "consecutive calls with key1 differed")
	assert(hex(s1a) ~= hex(s2), "different keys produced same output")
	assert(Sparkle.schwaemmOpen(key2, nonce, s1a, aad) == nil, "key2 opened key1 ciphertext")
	assert(Sparkle.schwaemmOpen(key, nonce, s2, aad) == nil, "key1 opened key2 ciphertext")
	assert(Sparkle.isScratchZero(), "scratch dirty after cross-key checks")
end

-- Streaming Esch256 hasher checks: every 2-way split around block boundaries, repeated
-- digest, mutating returned digest, update after digest, and public API checks.
do
	local function slice(buf: buffer, offset: number, count: number): buffer
		local out = buffer.create(count)
		if count > 0 then
			buffer.copy(out, 0, buf, offset, count)
		end
		return out
	end

	-- Empty message.
	local emptyH = Sparkle.newEsch256()
	local emptyExpected = hex(Sparkle.esch256(buffer.create(0)))
	assert(hex(emptyH:digest()) == emptyExpected, "esch256 streaming empty digest")
	emptyH:update("")
	assert(hex(emptyH:digest()) == emptyExpected, "esch256 streaming empty after empty update")
	assert(Sparkle.isScratchZero(), "scratch dirty after esch256 streaming empty digest")

	for _, total in { 1, 15, 16, 17, 31, 32, 33, 64 } do
		local msg = buffer.create(total)
		for i = 0, total - 1 do
			buffer.writeu8(msg, i, (i * 53 + 7) % 256)
		end
		local expected = hex(Sparkle.esch256(msg))
		for split = 0, total do
			local h = Sparkle.newEsch256()
			h:update(slice(msg, 0, split))
			h:update(slice(msg, split, total - split))
			local d = h:digest()
			assert(Sparkle.isScratchZero(), `scratch dirty after esch256 stream digest total={total} split={split}`)
			assert(hex(d) == expected, `esch256 stream total={total} split={split}`)
		end
		-- Byte-by-byte with digest after every byte (exercises M1/M2 transitions).
		local stepH = Sparkle.newEsch256()
		for i = 0, total - 1 do
			stepH:update(slice(msg, i, 1))
			assert(
				hex(stepH:digest()) == hex(Sparkle.esch256(slice(msg, 0, i + 1))),
				`esch256 step digest {i + 1}/{total}`
			)
		end
	end

	-- Digest twice and mutation safety.
	local sample = buffer.fromstring("esch256-streaming-sample-0123456789abcdef")
	local h = Sparkle.newEsch256()
	h:update(sample)
	local d1 = h:digest()
	local d2 = h:digest()
	assert(hex(d1) == hex(d2) and hex(d1) == hex(Sparkle.esch256(sample)), "esch256 repeated digest")
	buffer.writeu8(d1, 0, bit32.bxor(buffer.readu8(d1, 0), 0xff))
	assert(hex(h:digest()) == hex(d2), "esch256 digest mutated by caller")

	-- Public API smoke check (string & buffer equivalence).
	local Munire = require("../../src")
	assert(hex(Munire.esch256("abc")) == hex(Sparkle.esch256(buffer.fromstring("abc"))), "public esch256")
	local pubH = Munire.newEsch256()
	pubH:update("a")
	assert(hex(pubH:digest()) == hex(Munire.esch256("a")), "public newEsch256 prefix")
	pubH:update("bc")
	assert(hex(pubH:digest()) == hex(Munire.esch256("abc")), "public newEsch256 after digest")
end

print(`sparkle spec passed ({#aeadCases} AEAD KATs, {#hashCases} hash KATs)`)

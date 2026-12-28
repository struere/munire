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
	assert(s1a ~= s1b, "consecutive calls returned aliased buffer")
	assert(hex(s1a) == hex(s1b), "consecutive calls with key1 differed")
	assert(hex(s1a) ~= hex(s2), "different keys produced same output")
	assert(Sparkle.schwaemmOpen(key2, nonce, s1a, aad) == nil, "key2 opened key1 ciphertext")
	assert(Sparkle.schwaemmOpen(key, nonce, s2, aad) == nil, "key1 opened key2 ciphertext")
	assert(Sparkle.isScratchZero(), "scratch dirty after cross-key checks")

	-- Nonce byte flips and full-block/partial-block boundary tamper checks (SCHWAEMM_RATE = 32).
	for _, boundaryLen in { 31, 32, 33, 64 } do
		local bPt = buffer.create(boundaryLen)
		for i = 0, boundaryLen - 1 do
			buffer.writeu8(bPt, i, (i * 31 + 13) % 256)
		end
		local bAad = buffer.create(32) -- exactly SCHWAEMM_RATE
		for i = 0, 31 do
			buffer.writeu8(bAad, i, (i * 43 + 7) % 256)
		end
		local bSealed = Sparkle.schwaemmSeal(key, nonce, bPt, bAad)
		assert(Sparkle.isScratchZero(), `scratch dirty after boundary seal len={boundaryLen}`)
		local bOpened = Sparkle.schwaemmOpen(key, nonce, bSealed, bAad)
		assert(
			bOpened ~= nil and buffer.tostring(bOpened) == buffer.tostring(bPt),
			`boundary open mismatch len={boundaryLen}`
		)
		for i = 0, 31 do
			local badNonce = clone(nonce)
			buffer.writeu8(badNonce, i, bit32.bxor(buffer.readu8(badNonce, i), 0x01))
			assert(
				Sparkle.schwaemmOpen(key, badNonce, bSealed, bAad) == nil,
				`nonce byte {i} accepted len={boundaryLen}`
			)
			assert(Sparkle.isScratchZero(), `scratch dirty after nonce byte {i} len={boundaryLen}`)
		end
		for i = 0, 15 do
			local badTag = clone(bSealed)
			buffer.writeu8(badTag, boundaryLen + i, bit32.bxor(buffer.readu8(badTag, boundaryLen + i), 0x80))
			assert(
				Sparkle.schwaemmOpen(key, nonce, badTag, bAad) == nil,
				`boundary tag byte {i} accepted len={boundaryLen}`
			)
			assert(Sparkle.isScratchZero(), `scratch dirty after boundary tag byte {i} len={boundaryLen}`)
		end
		local badCt = clone(bSealed)
		buffer.writeu8(badCt, boundaryLen - 1, bit32.bxor(buffer.readu8(badCt, boundaryLen - 1), 0x01))
		assert(Sparkle.schwaemmOpen(key, nonce, badCt, bAad) == nil, `boundary last ct byte accepted len={boundaryLen}`)
		assert(Sparkle.isScratchZero(), `scratch dirty after boundary ct flip len={boundaryLen}`)
	end
end

-- Large boundary round-trips, immutability, distinct outputs, and streaming boundary splits.
do
	local key = unhex("00112233445566778899aabbccddeeff")
	local nonce = unhex("ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff")
	local aad = unhex(string.rep("a1b2c3d4", 9)) -- 36 bytes (> SCHWAEMM_RATE)
	local keySnap, nonceSnap, aadSnap = clone(key), clone(nonce), clone(aad)

	for _, len in { 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 49, 1023, 1024, 1025, 4095, 4096, 4097, 65535, 65536 } do
		local msg = buffer.create(len)
		for i = 0, len - 1 do
			buffer.writeu8(msg, i, (i * 67 + 23) % 256)
		end
		local msgSnap = clone(msg)
		local h1 = Sparkle.esch256(msg)
		local h2 = Sparkle.esch256(msg)
		assert(h1 ~= h2 and buffer.tostring(h1) == buffer.tostring(h2), `esch256 alias/mismatch len={len}`)
		assert(Sparkle.isScratchZero(), `scratch dirty after esch256 len={len}`)

		local s1 = Sparkle.schwaemmSeal(key, nonce, msg, aad)
		local s2 = Sparkle.schwaemmSeal(key, nonce, msg, aad)
		assert(s1 ~= s2 and buffer.tostring(s1) == buffer.tostring(s2), `schwaemm seal alias/mismatch len={len}`)
		local o = Sparkle.schwaemmOpen(key, nonce, s1, aad)
		assert(o ~= nil and buffer.tostring(o) == buffer.tostring(msg), `schwaemm open mismatch len={len}`)
		assert(Sparkle.isScratchZero(), `scratch dirty after large schwaemm len={len}`)
		assert(buffer.tostring(msg) == buffer.tostring(msgSnap), `msg mutated len={len}`)
	end
	assert(
		buffer.tostring(key) == buffer.tostring(keySnap)
			and buffer.tostring(nonce) == buffer.tostring(nonceSnap)
			and buffer.tostring(aad) == buffer.tostring(aadSnap),
		"key/nonce/aad mutated"
	)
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
	assert(d1 ~= d2, "esch256 repeated digest aliased")
	assert(hex(d1) == hex(d2) and hex(d1) == hex(Sparkle.esch256(sample)), "esch256 repeated digest")
	buffer.writeu8(d1, 0, bit32.bxor(buffer.readu8(d1, 0), 0xff))
	assert(hex(h:digest()) == hex(d2), "esch256 digest mutated by caller")

	-- Mutating caller's input buffer after update must not alter pending bytes.
	local mutChunk = buffer.fromstring("0123456789abcde") -- 15 bytes (< ESCH_RATE)
	local mutExpected = hex(Sparkle.esch256(buffer.fromstring("0123456789abcdef")))
	local mutH = Sparkle.newEsch256()
	mutH:update(mutChunk)
	buffer.writeu8(mutChunk, 0, 0xff)
	mutH:update("f")
	assert(hex(mutH:digest()) == mutExpected, "esch256 update aliased caller buffer")

	-- 3-way and 4-way splits around block boundaries and large chunked streaming.
	local bnd = { 0, 1, 15, 16, 17, 32 }
	for _, total in { 16, 17, 32, 33, 48, 64 } do
		local msg = buffer.create(total)
		for i = 0, total - 1 do
			buffer.writeu8(msg, i, (i * 61 + 17) % 256)
		end
		local expected = hex(Sparkle.esch256(msg))
		for _, a in bnd do
			if a <= total then
				for _, b in bnd do
					if a + b <= total then
						for _, c in bnd do
							if a + b + c <= total then
								local d = total - a - b - c
								local sh = Sparkle.newEsch256()
								sh:update(slice(msg, 0, a))
								sh:update(slice(msg, a, b))
								sh:update(slice(msg, a + b, c))
								sh:update(slice(msg, a + b + c, d))
								assert(hex(sh:digest()) == expected, `esch256 4-way n={total} ({a},{b},{c},{d})`)
							end
						end
					end
				end
			end
		end
	end
	for _, total in { 1025, 4097 } do
		local msg = buffer.create(total)
		for i = 0, total - 1 do
			buffer.writeu8(msg, i, (i * 71 + 11) % 256)
		end
		local expected = hex(Sparkle.esch256(msg))
		for _, cs in { 15, 16, 17, 24, 32 } do
			local sh = Sparkle.newEsch256()
			local off = 0
			while off < total do
				local take = math.min(cs, total - off)
				sh:update(slice(msg, off, take))
				off += take
			end
			assert(hex(sh:digest()) == expected, `esch256 chunked n={total} cs={cs}`)
		end
	end
	assert(Sparkle.isScratchZero(), "scratch dirty after extended esch256 streaming checks")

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

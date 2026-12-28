--!strict
-- Xoodyak (NIST LWC final round / Round 3 submission) specification tests.
--
-- Official KAT vectors:
--   tests/Spec/vectors/xoodyak_LWC_AEAD_KAT_128_128.txt
--     URL: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/xoodyak.zip
--          (xoodyak/Implementations/crypto_aead/xoodyakround3/LWC_AEAD_KAT_128_128.txt)
--     SHA-256: 6064e17e8ecba23bea6419d2e1da5004241c8cf1436be82be6fef4847e838666
--     Cases: 1089
--   tests/Spec/vectors/xoodyak_LWC_HASH_KAT_256.txt
--     URL: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/xoodyak.zip
--          (xoodyak/Implementations/crypto_hash/xoodyakround3/LWC_HASH_KAT_256.txt)
--     SHA-256: dc12875027d8d2145a6b58c2ffe78a9ff395e8953d6259328d6e66da8ccd44fb
--     Cases: 1025

local fs = require("@lune/fs")

local Encoding = require("../../src/Encoding")
local Xoodyak = require("../../src/Xoodyak")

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

local aeadCases = parseKat("tests/Spec/vectors/xoodyak_LWC_AEAD_KAT_128_128.txt")
assert(#aeadCases == 1089, `expected 1089 Xoodyak AEAD KATs, got {#aeadCases}`)
for _, c in aeadCases do
	local key = unhex(c.Key)
	local nonce = unhex(c.Nonce)
	local pt = unhex(c.PT)
	local aad = unhex(c.AD)
	local expectedCt = string.lower(c.CT)

	local sealed = Xoodyak.seal(key, nonce, pt, aad)
	assert(Xoodyak.isScratchZero(), `scratch dirty after seal KAT {c.Count}`)
	assert(hex(sealed) == expectedCt, `Xoodyak AEAD KAT {c.Count} seal mismatch`)

	local opened = Xoodyak.open(key, nonce, sealed, aad)
	assert(Xoodyak.isScratchZero(), `scratch dirty after open KAT {c.Count}`)
	assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt), `Xoodyak AEAD KAT {c.Count} open mismatch`)
end

local hashCases = parseKat("tests/Spec/vectors/xoodyak_LWC_HASH_KAT_256.txt")
assert(#hashCases == 1025, `expected 1025 Xoodyak hash KATs, got {#hashCases}`)
for _, c in hashCases do
	local msg = unhex(c.Msg)
	local digest = Xoodyak.hash(msg)
	assert(Xoodyak.isScratchZero(), `scratch dirty after hash KAT {c.Count}`)
	assert(hex(digest) == string.lower(c.MD), `Xoodyak hash KAT {c.Count} mismatch`)
end

-- Tamper checks: every tag bit, ciphertext byte, AD byte, and truncation.
do
	local key = unhex("000102030405060708090a0b0c0d0e0f")
	local nonce = unhex("101112131415161718191a1b1c1d1e1f")
	local pt = unhex(string.rep("a55a3cc3", 13)) -- 52 bytes (> 2 * Rkout)
	local aad = unhex(string.rep("12345678", 14)) -- 56 bytes (> Rkin)
	local sealed = Xoodyak.seal(key, nonce, pt, aad)
	local ptLen = buffer.len(pt)
	assert(Xoodyak.isScratchZero(), "scratch dirty after tamper seal")

	local ok = Xoodyak.open(key, nonce, sealed, aad)
	assert(ok ~= nil and buffer.tostring(ok) == buffer.tostring(pt), "tamper baseline open")

	-- Flip every bit of the 16-byte tag.
	for bit = 0, 127 do
		local bad = clone(sealed)
		local byteIndex = ptLen + (bit // 8)
		local mask = bit32.lshift(1, bit % 8)
		buffer.writeu8(bad, byteIndex, bit32.bxor(buffer.readu8(bad, byteIndex), mask))
		assert(Xoodyak.open(key, nonce, bad, aad) == nil, `tag bit {bit} accepted`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after tag bit {bit}`)
	end

	-- Flip every ciphertext byte.
	for i = 0, ptLen - 1 do
		local bad = clone(sealed)
		buffer.writeu8(bad, i, bit32.bxor(buffer.readu8(bad, i), 0x01))
		assert(Xoodyak.open(key, nonce, bad, aad) == nil, `ciphertext byte {i} accepted`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after ciphertext byte {i}`)
	end

	-- Flip every AD byte.
	for i = 0, buffer.len(aad) - 1 do
		local badAad = clone(aad)
		buffer.writeu8(badAad, i, bit32.bxor(buffer.readu8(badAad, i), 0x80))
		assert(Xoodyak.open(key, nonce, sealed, badAad) == nil, `aad byte {i} accepted`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after aad byte {i}`)
	end

	-- Truncation at every length shorter than sealed.
	for len = 0, buffer.len(sealed) - 1 do
		local short = buffer.create(len)
		buffer.copy(short, 0, sealed, 0, len)
		assert(Xoodyak.open(key, nonce, short, aad) == nil, `truncated len {len} accepted`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after truncated len {len}`)
	end

	-- Empty plaintext tamper: tag flip and truncation.
	local emptySealed = Xoodyak.seal(key, nonce, buffer.create(0), aad)
	assert(buffer.len(emptySealed) == 16)
	local badEmpty = clone(emptySealed)
	buffer.writeu8(badEmpty, 0, bit32.bxor(buffer.readu8(badEmpty, 0), 1))
	assert(Xoodyak.open(key, nonce, badEmpty, aad) == nil, "empty pt tag flip accepted")
	assert(Xoodyak.isScratchZero(), "scratch dirty after empty pt tag flip")

	-- Consecutive calls with different keys must not interfere.
	local key2 = unhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
	local s1a = Xoodyak.seal(key, nonce, pt, aad)
	local s2 = Xoodyak.seal(key2, nonce, pt, aad)
	local s1b = Xoodyak.seal(key, nonce, pt, aad)
	assert(s1a ~= s1b, "consecutive calls returned aliased buffer")
	assert(hex(s1a) == hex(s1b), "consecutive calls with key1 differed")
	assert(hex(s1a) ~= hex(s2), "different keys produced same output")
	assert(Xoodyak.open(key2, nonce, s1a, aad) == nil, "key2 opened key1 ciphertext")
	assert(Xoodyak.open(key, nonce, s2, aad) == nil, "key1 opened key2 ciphertext")
	assert(Xoodyak.isScratchZero(), "scratch dirty after cross-key checks")

	-- Nonce byte flips and full-block/partial-block boundary tamper checks (R_KOUT = 24).
	for _, boundaryLen in { 23, 24, 25, 48 } do
		local bPt = buffer.create(boundaryLen)
		for i = 0, boundaryLen - 1 do
			buffer.writeu8(bPt, i, (i * 29 + 5) % 256)
		end
		local bAad = buffer.create(44) -- exactly R_KIN
		for i = 0, 43 do
			buffer.writeu8(bAad, i, (i * 41 + 9) % 256)
		end
		local bSealed = Xoodyak.seal(key, nonce, bPt, bAad)
		assert(Xoodyak.isScratchZero(), `scratch dirty after boundary seal len={boundaryLen}`)
		local bOpened = Xoodyak.open(key, nonce, bSealed, bAad)
		assert(
			bOpened ~= nil and buffer.tostring(bOpened) == buffer.tostring(bPt),
			`boundary open mismatch len={boundaryLen}`
		)
		for i = 0, 15 do
			local badNonce = clone(nonce)
			buffer.writeu8(badNonce, i, bit32.bxor(buffer.readu8(badNonce, i), 0x01))
			assert(Xoodyak.open(key, badNonce, bSealed, bAad) == nil, `nonce byte {i} accepted len={boundaryLen}`)
			assert(Xoodyak.isScratchZero(), `scratch dirty after nonce byte {i} len={boundaryLen}`)
		end
		for i = 0, 15 do
			local badTag = clone(bSealed)
			buffer.writeu8(badTag, boundaryLen + i, bit32.bxor(buffer.readu8(badTag, boundaryLen + i), 0x80))
			assert(Xoodyak.open(key, nonce, badTag, bAad) == nil, `boundary tag byte {i} accepted len={boundaryLen}`)
			assert(Xoodyak.isScratchZero(), `scratch dirty after boundary tag byte {i} len={boundaryLen}`)
		end
		local badCt = clone(bSealed)
		buffer.writeu8(badCt, boundaryLen - 1, bit32.bxor(buffer.readu8(badCt, boundaryLen - 1), 0x01))
		assert(Xoodyak.open(key, nonce, badCt, bAad) == nil, `boundary last ct byte accepted len={boundaryLen}`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after boundary ct flip len={boundaryLen}`)
	end
end

-- Large boundary round-trips, immutability, distinct outputs, and cross-primitive interleaving.
do
	local Munire = require("../../src")
	local key = unhex("00112233445566778899aabbccddeeff")
	local nonce = unhex("ffeeddccbbaa99887766554433221100")
	local nonce32 = unhex("ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff")
	local aad = unhex(string.rep("a1b2c3d4", 11)) -- 44 bytes (R_KIN)
	local keySnap, nonceSnap, aadSnap = clone(key), clone(nonce), clone(aad)

	for _, len in { 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 49, 1023, 1024, 1025, 4095, 4096, 4097, 65535, 65536 } do
		local msg = buffer.create(len)
		for i = 0, len - 1 do
			buffer.writeu8(msg, i, (i * 73 + 19) % 256)
		end
		local msgSnap = clone(msg)
		local h1 = Xoodyak.hash(msg)
		local h2 = Xoodyak.hash(msg)
		assert(h1 ~= h2 and buffer.tostring(h1) == buffer.tostring(h2), `hash alias/mismatch len={len}`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after hash len={len}`)

		local s1 = Xoodyak.seal(key, nonce, msg, aad)
		local s2 = Xoodyak.seal(key, nonce, msg, aad)
		assert(s1 ~= s2 and buffer.tostring(s1) == buffer.tostring(s2), `seal alias/mismatch len={len}`)
		local o = Xoodyak.open(key, nonce, s1, aad)
		assert(o ~= nil and buffer.tostring(o) == buffer.tostring(msg), `open mismatch len={len}`)
		assert(Xoodyak.isScratchZero(), `scratch dirty after large aead len={len}`)
		assert(buffer.tostring(msg) == buffer.tostring(msgSnap), `msg mutated len={len}`)
	end
	assert(
		buffer.tostring(key) == buffer.tostring(keySnap)
			and buffer.tostring(nonce) == buffer.tostring(nonceSnap)
			and buffer.tostring(aad) == buffer.tostring(aadSnap),
		"key/nonce/aad mutated"
	)

	-- Interleaved Xoodyak and SPARKLE operations match isolated calls.
	local m = buffer.create(96)
	for i = 0, 95 do
		buffer.writeu8(m, i, (i * 19 + 3) % 256)
	end
	local isoXH = hex(Munire.xoodyakHash(m))
	local isoEH = hex(Munire.esch256(m))
	local isoXS = hex(Munire.xoodyak.seal(key, nonce, m, aad))
	local isoSS = hex(Munire.schwaemm256128.seal(key, nonce32, m, aad))
	local hx = Munire.newXoodyakHash()
	local he = Munire.newEsch256()
	hx:update(m)
	he:update(m)
	assert(hex(Munire.xoodyak.seal(key, nonce, m, aad)) == isoXS, "interleaved xoodyak seal")
	assert(hex(Munire.esch256(m)) == isoEH, "interleaved esch256")
	assert(hex(Munire.schwaemm256128.seal(key, nonce32, m, aad)) == isoSS, "interleaved schwaemm seal")
	assert(hex(Munire.xoodyakHash(m)) == isoXH, "interleaved xoodyak hash")
	assert(hex(hx:digest()) == isoXH, "interleaved xoodyak stream")
	assert(hex(he:digest()) == isoEH, "interleaved esch256 stream")
	assert(Xoodyak.isScratchZero(), "scratch dirty after interleaved checks")
end

-- Streaming hasher checks: every 2-way split around block boundaries, repeated
-- digest, mutating returned digest, update after digest, and interleaved hashers.
do
	local function slice(buf: buffer, offset: number, count: number): buffer
		local out = buffer.create(count)
		if count > 0 then
			buffer.copy(out, 0, buf, offset, count)
		end
		return out
	end

	-- Empty message.
	local emptyH = Xoodyak.newHash()
	local emptyExpected = hex(Xoodyak.hash(buffer.create(0)))
	assert(hex(emptyH:digest()) == emptyExpected, "streaming empty digest")
	emptyH:update("")
	assert(hex(emptyH:digest()) == emptyExpected, "streaming empty after empty update")
	assert(Xoodyak.isScratchZero(), "scratch dirty after streaming empty digest")

	for _, total in { 1, 15, 16, 17, 31, 32, 33, 64 } do
		local msg = buffer.create(total)
		for i = 0, total - 1 do
			buffer.writeu8(msg, i, (i * 37 + 11) % 256)
		end
		local expected = hex(Xoodyak.hash(msg))
		for split = 0, total do
			local h = Xoodyak.newHash()
			h:update(slice(msg, 0, split))
			h:update(slice(msg, split, total - split))
			local d = h:digest()
			assert(Xoodyak.isScratchZero(), `scratch dirty after stream digest total={total} split={split}`)
			assert(hex(d) == expected, `xoodyak stream total={total} split={split}`)
		end
		-- Byte-by-byte with digest after every byte.
		local stepH = Xoodyak.newHash()
		for i = 0, total - 1 do
			stepH:update(slice(msg, i, 1))
			assert(
				hex(stepH:digest()) == hex(Xoodyak.hash(slice(msg, 0, i + 1))),
				`xoodyak step digest {i + 1}/{total}`
			)
		end
	end

	-- Digest twice and mutation safety.
	local sample = buffer.fromstring("xoodyak-streaming-sample-0123456789abcdef")
	local h = Xoodyak.newHash()
	h:update(sample)
	local d1 = h:digest()
	local d2 = h:digest()
	assert(d1 ~= d2, "xoodyak repeated digest aliased")
	assert(hex(d1) == hex(d2) and hex(d1) == hex(Xoodyak.hash(sample)), "xoodyak repeated digest")
	buffer.writeu8(d1, 0, bit32.bxor(buffer.readu8(d1, 0), 0xff))
	assert(hex(h:digest()) == hex(d2), "xoodyak digest mutated by caller")

	-- Mutating caller's input buffer after update must not alter pending bytes.
	local mutChunk = buffer.fromstring("0123456789abcde") -- 15 bytes (< R_HASH)
	local mutExpected = hex(Xoodyak.hash(buffer.fromstring("0123456789abcdef")))
	local mutH = Xoodyak.newHash()
	mutH:update(mutChunk)
	buffer.writeu8(mutChunk, 0, 0xff)
	mutH:update("f")
	assert(hex(mutH:digest()) == mutExpected, "xoodyak update aliased caller buffer")

	-- 3-way and 4-way splits around block boundaries and large chunked streaming.
	local bnd = { 0, 1, 15, 16, 17, 32 }
	for _, total in { 16, 17, 32, 33, 48, 64 } do
		local msg = buffer.create(total)
		for i = 0, total - 1 do
			buffer.writeu8(msg, i, (i * 47 + 29) % 256)
		end
		local expected = hex(Xoodyak.hash(msg))
		for _, a in bnd do
			if a <= total then
				for _, b in bnd do
					if a + b <= total then
						for _, c in bnd do
							if a + b + c <= total then
								local d = total - a - b - c
								local sh = Xoodyak.newHash()
								sh:update(slice(msg, 0, a))
								sh:update(slice(msg, a, b))
								sh:update(slice(msg, a + b, c))
								sh:update(slice(msg, a + b + c, d))
								assert(hex(sh:digest()) == expected, `xoodyak 4-way n={total} ({a},{b},{c},{d})`)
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
			buffer.writeu8(msg, i, (i * 59 + 3) % 256)
		end
		local expected = hex(Xoodyak.hash(msg))
		for _, cs in { 15, 16, 17, 24, 32 } do
			local sh = Xoodyak.newHash()
			local off = 0
			while off < total do
				local take = math.min(cs, total - off)
				sh:update(slice(msg, off, take))
				off += take
			end
			assert(hex(sh:digest()) == expected, `xoodyak chunked n={total} cs={cs}`)
		end
	end
	assert(Xoodyak.isScratchZero(), "scratch dirty after extended streaming checks")

	-- Public API smoke check (string & buffer equivalence).
	local Munire = require("../../src")
	assert(hex(Munire.xoodyakHash("abc")) == hex(Xoodyak.hash(buffer.fromstring("abc"))), "public xoodyakHash")
	local pubH = Munire.newXoodyakHash()
	pubH:update("a")
	assert(hex(pubH:digest()) == hex(Munire.xoodyakHash("a")), "public newXoodyakHash prefix")
	pubH:update("bc")
	assert(hex(pubH:digest()) == hex(Munire.xoodyakHash("abc")), "public newXoodyakHash after digest")
end

print(`xoodyak spec passed ({#aeadCases} AEAD KATs, {#hashCases} hash KATs)`)

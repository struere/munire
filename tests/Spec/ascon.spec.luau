--!strict

local Ascon = require("../../src/Ascon")
local Munire = require("../../src")
local Vectors = require("./vectors/ascon")

local hex = Munire.encoding.hex

local function seq(length: number, start: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (start + i) % 256)
	end
	return buf
end

local function pattern(length: number, seed: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (seed + i * 37) % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

local function slice(buf: buffer, offset: number, count: number): buffer
	local out = buffer.create(count)
	buffer.copy(out, 0, buf, offset, count)
	return out
end

local function flipByte(buf: buffer, index: number): buffer
	local out = clone(buf)
	buffer.writeu8(out, index, bit32.bxor(buffer.readu8(out, index), 1))
	return out
end

local function assertWorkZero(label: string)
	local work = Ascon._work
	for i = 0, buffer.len(work) - 1 do
		assert(buffer.readu8(work, i) == 0, `{label}: WORK byte {i} is not zero`)
	end
end

local function stripLocation(err: unknown): string
	local text = tostring(err)
	local stripped = string.match(text, "^.+:%d+:%s*(.*)$")
	return if stripped then stripped else text
end

local function expectError(label: string, expected: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `{label}: expected error`)
	local body = stripLocation(err)
	assert(string.sub(body, 1, 7) == "Munire.", `{label}: error must start with "Munire.", got "{body}"`)
	assert(string.find(body, expected, 1, true) ~= nil, `{label}: error must mention "{expected}", got "{body}"`)
end

-- 1. Official SP 800-232 KATs (ascon/ascon-c commit 446347f21b209f3921c65ece70027c366cbe1693)
do
	local key = seq(16, 0x00)
	local nonce = seq(16, 0x10)
	for _, v in Vectors.aead128 do
		local pt = seq(v.pt, 0x20)
		local ad = seq(v.ad, 0x30)
		local sealed = Munire.asconAead128.seal(key, nonce, pt, ad)
		assertWorkZero(`KAT aead128 seal ({v.pt},{v.ad})`)
		assert(hex(sealed) == v.ct, `KAT aead128 seal pt={v.pt} ad={v.ad}`)
		local opened = Munire.asconAead128.open(key, nonce, sealed, ad)
		assertWorkZero(`KAT aead128 open ({v.pt},{v.ad})`)
		assert(opened ~= nil and hex(opened) == hex(pt), `KAT aead128 open pt={v.pt} ad={v.ad}`)
	end

	for _, v in Vectors.hash256 do
		local msg = seq(v.len, 0x00)
		local digest = Munire.asconHash256(msg)
		assertWorkZero(`KAT hash256 len={v.len}`)
		assert(hex(digest) == v.md, `KAT hash256 len={v.len}`)
	end

	for _, v in Vectors.xof128 do
		local msg = seq(v.len, 0x00)
		local out = Munire.asconXof128(msg, 64)
		assertWorkZero(`KAT xof128 len={v.len}`)
		assert(hex(out) == v.md, `KAT xof128 len={v.len}`)
	end

	for _, v in Vectors.cxof128 do
		local msg = seq(v.len, 0x00)
		local z = seq(v.z, 0x10)
		local out = Munire.asconCxof128(msg, 64, z)
		assertWorkZero(`KAT cxof128 len={v.len} z={v.z}`)
		assert(hex(out) == v.md, `KAT cxof128 len={v.len} z={v.z}`)
	end
end

-- 2. AEAD128 lengths, tampering, truncation, nil AD, string/buffer parity, and scratch wiping
do
	local key = pattern(16, 11)
	local nonce = pattern(16, 29)
	local ptLengths = { 0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 1024, 1025, 4096 }
	local adLengths = { 0, 1, 15, 16, 17 }

	for _, ptLen in ptLengths do
		local pt = pattern(ptLen, 5)
		for _, adLen in adLengths do
			local ad = pattern(adLen, 9)
			local sealed = Munire.asconAead128.seal(key, nonce, pt, ad)
			assertWorkZero(`seal ({ptLen},{adLen})`)
			assert(buffer.len(sealed) == ptLen + 16, `asconAead128 len=({ptLen},{adLen}) size`)
			local opened = Munire.asconAead128.open(key, nonce, sealed, ad)
			assertWorkZero(`open ({ptLen},{adLen})`)
			assert(opened ~= nil and hex(opened) == hex(pt), `asconAead128 len=({ptLen},{adLen}) round trip`)
		end
		local sealedNil = Munire.asconAead128.seal(key, nonce, pt, nil)
		local sealedEmpty = Munire.asconAead128.seal(key, nonce, pt, "")
		assert(hex(sealedNil) == hex(sealedEmpty), `asconAead128 pt={ptLen} nil aad equals empty`)
		local openedNil = Munire.asconAead128.open(key, nonce, sealedEmpty, nil)
		assert(openedNil ~= nil and hex(openedNil) == hex(pt), `asconAead128 pt={ptLen} nil aad open`)
	end

	-- String and buffer inputs agree
	local ptBuf = pattern(37, 17)
	local adBuf = pattern(19, 23)
	local sealedBuf = Munire.asconAead128.seal(key, nonce, ptBuf, adBuf)
	local sealedStr = Munire.asconAead128.seal(
		buffer.tostring(key),
		buffer.tostring(nonce),
		buffer.tostring(ptBuf),
		buffer.tostring(adBuf)
	)
	assert(hex(sealedBuf) == hex(sealedStr), "asconAead128 string/buffer seal parity")
	local openedStr = Munire.asconAead128.open(
		buffer.tostring(key),
		buffer.tostring(nonce),
		buffer.tostring(sealedBuf),
		buffer.tostring(adBuf)
	)
	assert(openedStr ~= nil and hex(openedStr) == hex(ptBuf), "asconAead128 string/buffer open parity")

	-- Tamper every tag byte, ciphertext byte, AD byte, and nonce byte
	local shortPt = pattern(23, 7)
	local shortAd = pattern(19, 13)
	local keySnap, nonceSnap, ptSnap, adSnap = hex(key), hex(nonce), hex(shortPt), hex(shortAd)
	local sealed = Munire.asconAead128.seal(key, nonce, shortPt, shortAd)
	local sealedSnap = hex(sealed)
	assert(
		hex(key) == keySnap and hex(nonce) == nonceSnap and hex(shortPt) == ptSnap and hex(shortAd) == adSnap,
		"asconAead128 seal preserves inputs"
	)

	for i = 0, buffer.len(sealed) - 1 do
		local label = if i < buffer.len(shortPt) then "ciphertext" else "tag"
		assert(
			Munire.asconAead128.open(key, nonce, flipByte(sealed, i), shortAd) == nil,
			`asconAead128 tamper {label} byte {i}`
		)
		assertWorkZero(`open fail {label} {i}`)
	end
	for i = 0, buffer.len(shortAd) - 1 do
		assert(
			Munire.asconAead128.open(key, nonce, sealed, flipByte(shortAd, i)) == nil,
			`asconAead128 tamper aad byte {i}`
		)
		assertWorkZero(`open fail aad {i}`)
	end
	for i = 0, buffer.len(nonce) - 1 do
		assert(
			Munire.asconAead128.open(key, flipByte(nonce, i), sealed, shortAd) == nil,
			`asconAead128 tamper nonce byte {i}`
		)
		assertWorkZero(`open fail nonce {i}`)
	end
	assert(
		hex(key) == keySnap and hex(nonce) == nonceSnap and hex(sealed) == sealedSnap and hex(shortAd) == adSnap,
		"asconAead128 open preserves inputs"
	)

	-- Truncated and extended sealed inputs
	for len = 0, buffer.len(sealed) - 1 do
		assert(Munire.asconAead128.open(key, nonce, slice(sealed, 0, len), shortAd) == nil, `truncated len={len}`)
		assertWorkZero(`open truncated {len}`)
	end
	local extended = buffer.create(buffer.len(sealed) + 1)
	buffer.copy(extended, 0, sealed)
	assert(Munire.asconAead128.open(key, nonce, extended, shortAd) == nil, "extended sealed")
	assertWorkZero("open extended")

	-- Tag failure on partial-block and block-aligned messages
	for _, ctLen in { 0, 1, 15, 16, 17 } do
		local s = Munire.asconAead128.seal(key, nonce, pattern(ctLen, 3), "ad")
		assert(Munire.asconAead128.open(key, nonce, flipByte(s, ctLen + 15), "ad") == nil, `tag flip ctLen={ctLen}`)
		assertWorkZero(`open tag flip ctLen={ctLen}`)
	end

	-- Wrong key and nonce sizes raise errors
	for _, badSize in { 0, 1, 12, 15, 17, 24, 32 } do
		local bad = buffer.create(badSize)
		expectError(`asconAead128.seal key={badSize}`, "key", Munire.asconAead128.seal, bad, nonce, shortPt)
		expectError(`asconAead128.open key={badSize}`, "key", Munire.asconAead128.open, bad, nonce, sealed)
		expectError(`asconAead128.seal nonce={badSize}`, "nonce", Munire.asconAead128.seal, key, bad, shortPt)
		expectError(`asconAead128.open nonce={badSize}`, "nonce", Munire.asconAead128.open, key, bad, sealed)
	end
end

-- 3. Ascon-XOF128 and Ascon-CXOF128 lengths, prefix consistency, customization limit, and errors
do
	local msg = pattern(53, 41)
	local fullXof = Munire.asconXof128(msg, 1000)
	assertWorkZero("xof128 1000")
	assert(buffer.len(fullXof) == 1000, "xof128 len=1000")
	assert(hex(fullXof) == hex(Munire.asconXof128(buffer.tostring(msg), 1000)), "xof128 string/buffer parity")

	for _, outLen in { 0, 1, 7, 8, 9, 31, 32, 33, 64, 1000 } do
		local shorter = Munire.asconXof128(msg, outLen)
		assertWorkZero(`xof128 len={outLen}`)
		assert(buffer.len(shorter) == outLen, `xof128 size={outLen}`)
		assert(hex(shorter) == hex(slice(fullXof, 0, outLen)), `xof128 prefix consistency len={outLen}`)
	end

	-- CXOF128 with and without customization
	local emptyCustom = Munire.asconCxof128(msg, 1000)
	assertWorkZero("cxof128 nil custom")
	local explicitEmpty = Munire.asconCxof128(msg, 1000, "")
	assertWorkZero("cxof128 empty custom")
	assert(hex(emptyCustom) == hex(explicitEmpty), "cxof128 nil customization equals empty")
	assert(hex(emptyCustom) ~= hex(fullXof), "cxof128 empty custom differs from xof128")

	local custom = pattern(37, 88)
	local fullCxof = Munire.asconCxof128(msg, 1000, custom)
	assert(
		hex(fullCxof) == hex(Munire.asconCxof128(buffer.tostring(msg), 1000, buffer.tostring(custom))),
		"cxof128 string/buffer parity"
	)
	for _, outLen in { 0, 1, 7, 8, 9, 31, 32, 33, 64, 1000 } do
		local shorter = Munire.asconCxof128(msg, outLen, custom)
		assertWorkZero(`cxof128 len={outLen}`)
		assert(hex(shorter) == hex(slice(fullCxof, 0, outLen)), `cxof128 prefix consistency len={outLen}`)
	end

	-- Customization limit: 256 bytes allowed, 257 bytes raises error naming 256
	local atLimit = pattern(256, 99)
	local okOut = Munire.asconCxof128(msg, 64, atLimit)
	assertWorkZero("cxof128 custom=256")
	assert(buffer.len(okOut) == 64, "cxof128 at customization limit")
	expectError("cxof128 custom=257", "256", Munire.asconCxof128, msg, 64, pattern(257, 99))

	-- Length validation (hkdfSha256 style, limit 2^30 = 1073741824)
	for _, badLen in { -1, 1.5, math.huge, 0 / 0, 1073741825, "32" :: any, nil :: any } do
		expectError(`asconXof128 bad length={badLen}`, "1073741824", Munire.asconXof128, msg, badLen)
		expectError(`asconCxof128 bad length={badLen}`, "1073741824", Munire.asconCxof128, msg, badLen)
	end
	expectError("asconXof128 bad message", "message", Munire.asconXof128, 123 :: any, 32)
	expectError("asconCxof128 bad message", "message", Munire.asconCxof128, 123 :: any, 32)
	expectError("asconCxof128 bad customization", "customization", Munire.asconCxof128, msg, 32, 123 :: any)
end

-- 4. Streaming Ascon-Hash256 hasher
do
	local sample = pattern(25, 19)
	local expected = hex(Munire.asconHash256(sample))
	assert(expected == hex(Munire.asconHash256(buffer.tostring(sample))), "asconHash256 string/buffer parity")

	-- Every two-part split across several block boundaries
	for _, total in { 0, 7, 8, 9, 15, 16, 17 } do
		local msg = pattern(total, 5)
		local target = hex(Munire.asconHash256(msg))
		for split = 0, total do
			local h = Munire.newAsconHash256()
			h:update(slice(msg, 0, split))
			h:update(slice(msg, split, total - split))
			assert(hex(h:digest()) == target, `asconHash256 total={total} split={split}`)
			assertWorkZero(`stream digest ({total},{split})`)
		end
	end

	-- Digest does not finalize; repeated digest and update after digest work
	local h = Munire.newAsconHash256()
	h:update(slice(sample, 0, 11))
	local prefixExpected = hex(Munire.asconHash256(slice(sample, 0, 11)))
	local d1 = h:digest()
	local d2 = h:digest()
	assert(hex(d1) == prefixExpected and hex(d2) == prefixExpected, "repeated digest matches")
	buffer.writeu8(d1, 0, bit32.bxor(buffer.readu8(d1, 0), 0xff))
	assert(hex(h:digest()) == prefixExpected, "mutating digest output does not affect hasher")
	h:update(buffer.tostring(slice(sample, 11, 14)))
	assert(hex(h:digest()) == expected, "update after digest continues hashing")

	-- Interleaved hashers and caller buffer mutation
	local ha, hb = Munire.newAsconHash256(), Munire.newAsconHash256()
	local m1, m2 = pattern(5, 1), pattern(13, 2)
	local m1Copy = clone(m1)
	ha:update(m1)
	buffer.writeu8(m1, 0, bit32.bxor(buffer.readu8(m1, 0), 0xff))
	hb:update(m2)
	assert(hex(ha:digest()) == hex(Munire.asconHash256(m1Copy)), "caller mutation ignored")
	assert(hex(hb:digest()) == hex(Munire.asconHash256(m2)), "interleaved hb unaffected")

	-- Confirm empty Hash256 matches SP 800-232 reference vector
	local emptyHash = Munire.asconHash256("")
	assert(
		hex(emptyHash) == "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2",
		"asconHash256 empty vector"
	)
end

print("ascon spec passed")

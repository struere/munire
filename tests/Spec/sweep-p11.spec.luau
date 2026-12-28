--!strict
-- Pass 11 Phase 5 adversarial sweep tests closing coverage gaps found during review.
-- Standalone (no Lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local AesGcm = require("../../src/AesGcm")
local Ascon = require("../../src/Ascon")
local ChaCha = require("../../src/ChaCha20Poly1305")
local Field = require("../../src/Field25519")
local Munire = require("../../src")
local Quartic = require("../../src/Quartic25519")
local Sparkle = require("../../src/Sparkle")
local Xoodyak = require("../../src/Xoodyak")

local hex = Munire.encoding.hex
local unhex = Munire.encoding.unhex
local E = Munire.encoding

local function pattern(length: number, seed: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (seed + i * 73) % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

local function flipBit(buf: buffer, byteIndex: number, bitIndex: number): buffer
	local out = clone(buf)
	buffer.writeu8(out, byteIndex, bit32.bxor(buffer.readu8(out, byteIndex), bit32.lshift(1, bitIndex)))
	return out
end

local function slice(buf: buffer, start: number, length: number): buffer
	local out = buffer.create(length)
	if length > 0 then
		buffer.copy(out, 0, buf, start, length)
	end
	return out
end

local function stripLocation(err: unknown): string
	local text = tostring(err)
	local stripped = string.match(text, "^.+:%d+:%s*(.*)$")
	return if stripped then stripped else text
end

local function expectErrorContains(label: string, needle: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `{label}: expected error`)
	local body = stripLocation(err)
	assert(string.sub(body, 1, 7) == "Munire.", `{label}: error must start with "Munire.", got "{body}"`)
	assert(string.find(body, needle, 1, true) ~= nil, `{label}: expected "{needle}" in "{body}"`)
end

local function expectExactError(label: string, expected: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `{label}: expected error`)
	local body = stripLocation(err)
	assert(body == expected, `{label}: expected "{expected}", got "{body}"`)
end

-- 1. ChaCha8/12/20 and XChaCha20 scratch hygiene across seal, open (ok/fail/short), xor -------
do
	local k32 = pattern(32, 0x11)
	local n12 = pattern(12, 0x22)
	local n24 = pattern(24, 0x33)
	local aad = pattern(19, 0x44)
	local aeads = {
		{ name = "chacha8", seal = ChaCha.seal8, open = ChaCha.open8, nonce = n12 },
		{ name = "chacha12", seal = ChaCha.seal12, open = ChaCha.open12, nonce = n12 },
		{ name = "chacha20", seal = ChaCha.seal, open = ChaCha.open, nonce = n12 },
		{ name = "xchacha20", seal = ChaCha.xseal, open = ChaCha.xopen, nonce = n24 },
	}
	for _, aead in aeads do
		for _, ptLen in { 0, 1, 15, 16, 63, 64, 65, 257, 1024 } do
			local pt = pattern(ptLen, 0x55 + ptLen)
			local sealed = aead.seal(k32, aead.nonce, pt, aad)
			assert(ChaCha.workIsZero(), `{aead.name}.seal len={ptLen} left WORK dirty`)
			local opened = aead.open(k32, aead.nonce, sealed, aad)
			assert(opened ~= nil and hex(opened) == hex(pt), `{aead.name}.open len={ptLen}`)
			assert(ChaCha.workIsZero(), `{aead.name}.open(ok) len={ptLen} left WORK dirty`)
			-- Fail on last bit of tag
			local badTag = flipBit(sealed, ptLen + 15, 7)
			assert(aead.open(k32, aead.nonce, badTag, aad) == nil, `{aead.name}.open(bad tag) len={ptLen}`)
			assert(ChaCha.workIsZero(), `{aead.name}.open(bad tag) len={ptLen} left WORK dirty`)
			-- Fail on first bit of tag
			local badTag0 = flipBit(sealed, ptLen, 0)
			assert(aead.open(k32, aead.nonce, badTag0, aad) == nil, `{aead.name}.open(bad tag0) len={ptLen}`)
			assert(ChaCha.workIsZero(), `{aead.name}.open(bad tag0) len={ptLen} left WORK dirty`)
			-- Fail on truncated input
			if ptLen == 0 then
				for shortLen = 0, 15 do
					assert(aead.open(k32, aead.nonce, slice(sealed, 0, shortLen), aad) == nil)
					assert(ChaCha.workIsZero(), `{aead.name}.open(short={shortLen}) left WORK dirty`)
				end
			end
		end
	end
	for _, entry in
		{
			{ name = "xor8", fn = ChaCha.xor8 },
			{ name = "xor12", fn = ChaCha.xor12 },
			{ name = "xor20", fn = ChaCha.xor20 },
		}
	do
		for _, len in { 0, 1, 63, 64, 65, 129 } do
			local _ = entry.fn(k32, n12, pattern(len, 0x77), 0)
			assert(ChaCha.workIsZero(), `{entry.name} len={len} left WORK dirty`)
		end
		for _, len in { 0, 1, 64 } do
			local _ = entry.fn(k32, n12, pattern(len, 0x88), 0xffffffff)
			assert(ChaCha.workIsZero(), `{entry.name} MAX len={len} left WORK dirty`)
		end
	end
end

-- 2. AES-GCM BYTE_THRESHOLD (4096-byte hybrid GHASH table) boundary & full tag tampering ----
do
	local keys = { pattern(16, 0x10), pattern(24, 0x20), pattern(32, 0x30) }
	local nonce = pattern(12, 0x40)
	local cases = {
		{ aadLen = 0, ptLen = 4095 },
		{ aadLen = 0, ptLen = 4096 },
		{ aadLen = 0, ptLen = 4097 },
		{ aadLen = 4095, ptLen = 0 },
		{ aadLen = 4096, ptLen = 0 },
		{ aadLen = 4097, ptLen = 0 },
		{ aadLen = 2048, ptLen = 2048 },
		{ aadLen = 1, ptLen = 4095 },
		{ aadLen = 15, ptLen = 4081 },
		{ aadLen = 16, ptLen = 4080 },
		{ aadLen = 17, ptLen = 4096 },
		{ aadLen = 4096, ptLen = 17 },
	}
	for _, key in keys do
		for _, c in cases do
			local aad = pattern(c.aadLen, 0x51)
			local pt = pattern(c.ptLen, 0x62)
			local sealed = Munire.aesgcm.seal(key, nonce, pt, aad)
			assert(buffer.len(sealed) == c.ptLen + 16)
			local opened = Munire.aesgcm.open(key, nonce, sealed, aad)
			assert(opened ~= nil and hex(opened) == hex(pt), `aesgcm key={buffer.len(key)} aad={c.aadLen} pt={c.ptLen}`)
			-- Flip first, middle, last ciphertext/AAD bytes if non-empty
			if c.ptLen > 0 then
				assert(Munire.aesgcm.open(key, nonce, flipBit(sealed, 0, 0), aad) == nil)
				assert(Munire.aesgcm.open(key, nonce, flipBit(sealed, c.ptLen // 2, 3), aad) == nil)
				assert(Munire.aesgcm.open(key, nonce, flipBit(sealed, c.ptLen - 1, 7), aad) == nil)
			end
			if c.aadLen > 0 then
				assert(Munire.aesgcm.open(key, nonce, sealed, flipBit(aad, 0, 0)) == nil)
				assert(Munire.aesgcm.open(key, nonce, sealed, flipBit(aad, c.aadLen - 1, 7)) == nil)
			end
		end
	end

	-- Flip every single bit of the 128-bit tag at the 4096-byte BYTE_THRESHOLD boundary.
	local k32 = keys[3]
	local pt4096 = pattern(4096, 0x99)
	local sealed4096 = AesGcm.seal(k32, nonce, pt4096, buffer.create(0))
	for byteIdx = 0, 15 do
		for bitIdx = 0, 7 do
			assert(
				AesGcm.open(k32, nonce, flipBit(sealed4096, 4096 + byteIdx, bitIdx), buffer.create(0)) == nil,
				`aesgcm 4096 tag bit {byteIdx}:{bitIdx}`
			)
		end
	end
	-- Small call immediately after large hybrid call must remain exact.
	local smallPt = pattern(16, 0xab)
	local smallSealed = Munire.aesgcm.seal(k32, nonce, smallPt, "ctx")
	local smallOpened = Munire.aesgcm.open(k32, nonce, smallSealed, "ctx")
	assert(smallOpened ~= nil and hex(smallOpened) == hex(smallPt))
end

-- 3. Base64 encode/decode unrolled loop boundaries (16..20..36..96..193) --------------------
do
	-- Verify every position in 20-char and 36-char strings (inside unrolled 16-byte decode loop).
	local sample20 = "ABCDEFGHIJKLMNOPQRST"
	local sample36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	local badChars = { "!", " ", "\t", "\n", "\0", "\x7f", "\xff", "-", "_", "=" }
	for _, sample in { sample20, sample36 } do
		local decoded = E.unbase64(sample)
		assert(E.base64(decoded) == sample, `b64 roundtrip len={#sample}`)
		for pos = 1, #sample do
			for _, bad in badChars do
				if not (pos == #sample and bad == "=") then
					local mutated = string.sub(sample, 1, pos - 1) .. bad .. string.sub(sample, pos + 1)
					expectExactError(
						"unbase64",
						`Munire.encoding.unbase64: bad character at position {pos}`,
						E.unbase64,
						mutated
					)
				end
			end
		end
	end
	local sampleUrl20 = "ABCDEFGHIJKLMNOPQR-_"
	local decodedUrl = E.unbase64url(sampleUrl20)
	assert(E.base64url(decodedUrl) == sampleUrl20)
	for pos = 1, #sampleUrl20 do
		for _, bad in { "+", "/", "=", " ", "\0", "\xff" } do
			local mutated = string.sub(sampleUrl20, 1, pos - 1) .. bad .. string.sub(sampleUrl20, pos + 1)
			expectExactError(
				"unbase64url",
				`Munire.encoding.unbase64url: bad character at position {pos}`,
				E.unbase64url,
				mutated
			)
		end
	end

	-- Encode/decode round-trip around 16-byte, 96-byte, and 192-byte chunk boundaries.
	for _, len in { 14, 15, 16, 17, 18, 19, 20, 94, 95, 96, 97, 98, 108, 109, 190, 191, 192, 193, 194, 288, 289 } do
		local data = pattern(len, len)
		local b64 = E.base64(data)
		local b64u = E.base64url(data)
		assert(hex(E.unbase64(b64)) == hex(data), `b64 boundary len={len}`)
		assert(hex(E.unbase64url(b64u)) == hex(data), `b64u boundary len={len}`)
	end
end

-- 4. Xoodyak & Schwaemm256-128 full-tag tamper + scratch wipe across multi-block sizes ------
do
	local key16 = pattern(16, 0x31)
	local nonce16 = pattern(16, 0x41)
	local nonce32 = pattern(32, 0x51)
	local aad = pattern(45, 0x61)

	for _, ptLen in { 0, 1, 24, 25, 48, 49 } do
		local pt = pattern(ptLen, 0x71 + ptLen)
		local sealed = Munire.xoodyak.seal(key16, nonce16, pt, aad)
		assert(Xoodyak.isScratchZero(), `xoodyak seal scratch len={ptLen}`)
		local opened = Munire.xoodyak.open(key16, nonce16, sealed, aad)
		assert(opened ~= nil and hex(opened) == hex(pt))
		assert(Xoodyak.isScratchZero(), `xoodyak open scratch len={ptLen}`)
		-- Flip every tag byte (first and last bit)
		for i = 0, 15 do
			assert(Munire.xoodyak.open(key16, nonce16, flipBit(sealed, ptLen + i, 0), aad) == nil)
			assert(Xoodyak.isScratchZero())
			assert(Munire.xoodyak.open(key16, nonce16, flipBit(sealed, ptLen + i, 7), aad) == nil)
			assert(Xoodyak.isScratchZero())
		end
		if ptLen == 0 then
			for shortLen = 0, 15 do
				assert(Munire.xoodyak.open(key16, nonce16, slice(sealed, 0, shortLen), aad) == nil)
				assert(Xoodyak.isScratchZero())
			end
		end
	end

	for _, ptLen in { 0, 1, 32, 33, 64, 65 } do
		local pt = pattern(ptLen, 0x81 + ptLen)
		local sealed = Munire.schwaemm256128.seal(key16, nonce32, pt, aad)
		assert(Sparkle.isScratchZero(), `schwaemm seal scratch len={ptLen}`)
		local opened = Munire.schwaemm256128.open(key16, nonce32, sealed, aad)
		assert(opened ~= nil and hex(opened) == hex(pt))
		assert(Sparkle.isScratchZero(), `schwaemm open scratch len={ptLen}`)
		for i = 0, 15 do
			assert(Munire.schwaemm256128.open(key16, nonce32, flipBit(sealed, ptLen + i, 0), aad) == nil)
			assert(Sparkle.isScratchZero())
			assert(Munire.schwaemm256128.open(key16, nonce32, flipBit(sealed, ptLen + i, 7), aad) == nil)
			assert(Sparkle.isScratchZero())
		end
		if ptLen == 0 then
			for shortLen = 0, 15 do
				assert(Munire.schwaemm256128.open(key16, nonce32, slice(sealed, 0, shortLen), aad) == nil)
				assert(Sparkle.isScratchZero())
			end
		end
	end

	-- Streaming Xoodyak and Esch256 exact block-boundary splits with scratch wipe checks.
	local sample = pattern(65, 0x91)
	local refXoo = hex(Munire.xoodyakHash(sample))
	local refEsch = hex(Munire.esch256(sample))
	for _, split in { 0, 1, 15, 16, 17, 31, 32, 33, 48, 64, 65 } do
		local p1, p2 = slice(sample, 0, split), slice(sample, split, 65 - split)
		local hx = Munire.newXoodyakHash()
		hx:update(p1)
		local _ = hx:digest()
		assert(Xoodyak.isScratchZero())
		hx:update(p2)
		assert(hex(hx:digest()) == refXoo, `xoodyakHash split={split}`)
		assert(Xoodyak.isScratchZero())

		local he = Munire.newEsch256()
		he:update(p1)
		local _2 = he:digest()
		assert(Sparkle.isScratchZero())
		he:update(p2)
		assert(hex(he:digest()) == refEsch, `esch256 split={split}`)
		assert(Sparkle.isScratchZero())
	end
end

-- 5. Chaskey-12 colon misuse, caller-line attribution, and HKDF long-salt/max-length --------
do
	local key16 = pattern(16, 0xaa)
	local mac = Munire.chaskey12.prepare(key16)
	local tag = mac.mac("hello")
	-- Calling prepared Mac methods with a colon passes the table as `message`, which must error.
	expectErrorContains("chaskey prepared :mac misuse", "message", (mac :: any).mac, mac, "hello")
	expectErrorContains("chaskey prepared :verify misuse", "message", (mac :: any).verify, mac, "hello", tag)

	-- Caller-line attribution on chaskey12 prepared methods.
	local function expectHere(name: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		local here = `sweep%-p11%.spec[%w%.]*:{line + 1}: Munire%.`
		assert(not ok and string.find(tostring(err), here) ~= nil, `{name}: got {err}`)
	end
	expectHere("prepared.mac", debug.info(1, "l"), function()
		(mac.mac :: any)(123)
	end)
	expectHere("prepared.verify", debug.info(1, "l"), function()
		(mac.verify :: any)("hello", 123)
	end)

	-- HKDF with salt > 64 bytes (exercises Sha256.hash inside start before expand scratch)
	-- and length = 0, 1, 32, 33, 8160 (RFC 5869 max).
	local longSalt = pattern(100, 0xbc)
	local ikm = pattern(40, 0xcd)
	local info = pattern(25, 0xde)
	local full = Munire.hkdfSha256(ikm, longSalt, info, 8160)
	assert(buffer.len(full) == 8160)
	for _, len in { 0, 1, 32, 33, 64, 128 } do
		local prefix = Munire.hkdfSha256(ikm, longSalt, info, len)
		assert(buffer.len(prefix) == len)
		assert(hex(prefix) == hex(slice(full, 0, len)), `hkdf long-salt prefix len={len}`)
	end
	-- Follow with HMAC to confirm PAD/scratch are clean.
	assert(Munire.verifyHmacSha256(longSalt, ikm, Munire.hmacSha256(longSalt, ikm)))
	assert(Munire.verifyHmacSha512(pattern(150, 0xef), ikm, Munire.hmacSha512(pattern(150, 0xef), ikm)))
end

-- 6. Cross-hasher misuse & negative-zero / -math.huge input validation ----------------------
do
	local ha = Munire.newAsconHash256()
	local hx = Munire.newXoodyakHash()
	local he = Munire.newEsch256()
	local hs = Munire.newSha256()

	expectErrorContains("ascon.update(xoodyak)", "colon", ha.update :: any, hx, "abc")
	expectErrorContains("xoodyak.update(esch)", "colon", hx.update :: any, he, "abc")
	expectErrorContains("esch.update(ascon)", "colon", he.update :: any, ha, "abc")
	expectErrorContains("ascon.digest(sha256)", "colon", ha.digest :: any, hs)
	expectErrorContains("xoodyak.digest(sha256)", "colon", hx.digest :: any, hs)
	expectErrorContains("esch.digest(sha256)", "colon", he.digest :: any, hs)

	-- Ascon XOF/CXOF -0 normalized and -math.huge rejected; check Ascon scratch wipe.
	local negZero = -0
	local out0 = Munire.asconXof128("abc", negZero)
	assert(buffer.len(out0) == 0)
	local out0c = Munire.asconCxof128("abc", negZero, "ctx")
	assert(buffer.len(out0c) == 0)
	expectErrorContains("asconXof128 -huge", "length", Munire.asconXof128, "abc", -math.huge)
	expectErrorContains("asconCxof128 -huge", "length", Munire.asconCxof128, "abc", -math.huge, "ctx")

	-- ChaCha stream -0 matches 0 and -math.huge rejected.
	local k32, n12 = pattern(32, 1), pattern(12, 2)
	for _, name in { "chacha8", "chacha12", "chacha20" } do
		local sc: Munire.StreamCipher = (Munire :: any)[name]
		assert(hex(sc.xor(k32, n12, "payload", negZero)) == hex(sc.xor(k32, n12, "payload", 0)))
		expectErrorContains(`{name}.xor -huge`, "counter", sc.xor, k32, n12, "payload", -math.huge)
	end

	-- Verify Ascon WORK is wiped after all operations including -0.
	for i = 0, buffer.len(Ascon._work) - 1 do
		assert(buffer.readu8(Ascon._work, i) == 0, `Ascon._work byte {i} dirty`)
	end

	-- Verify Chaskey-12 prepared Mac rejects non-bytes and handles self-aliasing cleanly.
	local k16 = pattern(16, 0x55)
	local pMac = Munire.chaskey12.prepare(k16)
	local ref16 = Munire.chaskey12.mac(k16, k16)
	assert(hex(pMac.mac(k16)) == hex(ref16))
	assert(pMac.verify(k16, ref16))
	expectErrorContains("chaskey12.mac self-alias wrong type", "key", Munire.chaskey12.mac, 123 :: any, "")
	for _, badTagLen in { 0, 1, 15, 17, 32 } do
		assert(not pMac.verify(k16, buffer.create(badTagLen)))
		assert(not Munire.chaskey12.verify(k16, k16, buffer.create(badTagLen)))
	end
end

-- 7. Field25519 paired encode and Quartic25519 envelope boundaries --------------------------
do
	local WEIGHT = { 0, 22, 43, 64, 85, 107, 128, 149, 170, 192, 213, 234, 255 }
	local ONE = Field.one()
	local refPow = Field.element()
	local refVal = Field.element()
	local ROOTS = {
		Field.encode(ONE),
		unhex("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"),
		unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		unhex("3d5ff1b5d8e4113b871bd052f9e7bcd0582804c266ffb2d4f4203eb07fdb7c54"),
	}
	local function eq32(a: buffer, b: buffer): boolean
		for i = 0, 28, 4 do
			if buffer.readu32(a, i) ~= buffer.readu32(b, i) then
				return false
			end
		end
		return true
	end
	local function expectedK(bytes: buffer): number
		local e = Field.decode(bytes)
		if Field.isZero(e) then
			return -1
		end
		Field.powRoot(refPow, e)
		Field.square(refVal, refPow)
		Field.mul(refVal, refVal, e)
		local enc = Field.encode(refVal)
		for k = 0, 3 do
			if eq32(enc, ROOTS[k + 1]) then
				return k
			end
		end
		error("not a fourth root of unity")
	end

	-- Test signed envelope corners for Field.encode and Quartic.symbolField (including exact 8 << w).
	for _, sAll in { 1, -1 } do
		for _, alt in { false, true } do
			local elem = Field.element()
			for i = 0, 11 do
				local s = if alt and i % 2 == 1 then -sAll else sAll
				local mag = 8 * 2 ^ WEIGHT[i + 2]
				buffer.writef64(elem, 8 * i, s * mag)
			end
			-- Ensure Field.encode stays canonical (< p = 2^255 - 19).
			local enc = Field.encode(elem)
			local top = bit32.band(buffer.readu32(enc, 28), 0x7fffffff)
			assert(buffer.readbits(enc, 255, 1) == 0, "Field.encode high bit must be 0")
			if top == 0x7fffffff then
				local allF = true
				for off = 24, 4, -4 do
					if buffer.readu32(enc, off) ~= 0xffffffff then
						allF = false
						break
					end
				end
				if allF then
					assert(buffer.readu32(enc, 0) < 0xffffffed, "Field.encode must be < p")
				end
			end
			local exp = expectedK(enc)
			local gotF = Quartic.symbolField(elem)
			assert(gotF == -2 or gotF == exp, `quartic envelope s={sAll} alt={alt}: got={gotF} exp={exp}`)
		end
	end
end

-- 8. X25519 low-order points (all-zero secret rejection with and without high bit) ----------
do
	local priv = pattern(32, 0xc3)
	local lowOrder = {
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for _, h in lowOrder do
		local p = unhex(h)
		assert(Munire.x25519.sharedSecret(priv, p) == nil, `x25519 must reject low-order {h}`)
		buffer.writeu8(p, 31, bit32.bxor(buffer.readu8(p, 31), 0x80))
		assert(Munire.x25519.sharedSecret(priv, p) == nil, `x25519 must reject low-order high-bit {h}`)
	end
end

print("sweep-p11 spec passed")

--!strict
-- SHA-224, SHA-384 (one-shot and streaming), HMAC-SHA384, HKDF-SHA512, KMAC128/KMAC256 and the
-- public BLAKE2b functions: FIPS 180-4 examples, RFC 4231, NIST SP 800-185 samples, 200 cases
-- from an independent Python KMAC (tests/Interop/kmac.py), and the API's argument checks and
-- guarantees. Wycheproof suites for HMAC-SHA384, HKDF-SHA512 and KMAC are in
-- wycheproof.spec.luau, and BLAKE2b's official vectors in blake2b.spec.luau.
local M = require("../../src")
local Sha2 = require("./vectors/sha2_extra")
local KmacSamples = require("./vectors/kmac_samples")
local KmacCases = require("../Interop/kmac_vectors")

local hex, unhex = M.encoding.hex, M.encoding.unhex

local function expectError(pattern: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `expected an error matching {pattern}`)
	assert(string.find(tostring(err), pattern, 1, true), tostring(err))
end

local count = 0

-- FIPS 180-4 examples ------------------------------------------------------------------------

for _, v in Sha2.sha224 do
	local message = string.rep(v.message, v["repeat"] or 1)
	assert(hex(M.sha224(message)) == v.digest, v.label)
	assert(hex(M.sha224(buffer.fromstring(message))) == v.digest, v.label)
	count += 1
end
for _, v in Sha2.sha384 do
	local message = string.rep(v.message, v["repeat"] or 1)
	assert(hex(M.sha384(message)) == v.digest, v.label)
	local hasher = M.newSha384()
	-- Uneven pieces, so that updates straddle the 128-byte block.
	local at, step = 1, 1
	while at <= #message do
		hasher:update(string.sub(message, at, at + step - 1))
		at += step
		step = step % 300 + 37
	end
	assert(hex(hasher:digest()) == v.digest, v.label)
	assert(hex(hasher:digest()) == v.digest, `{v.label}: digest must not finalize`)
	count += 1
end

-- SHA-384 streaming at every split of a 300-byte message, and updates after a digest.
do
	local message = buffer.create(300)
	for i = 0, 299 do
		buffer.writeu8(message, i, (i * 31 + 7) % 256)
	end
	local text = buffer.tostring(message)
	local whole = hex(M.sha384(message))
	for split = 0, 300 do
		local hasher = M.newSha384()
		hasher:update(string.sub(text, 1, split))
		local early = hex(hasher:digest())
		assert(early == hex(M.sha384(string.sub(text, 1, split))))
		hasher:update(string.sub(text, split + 1))
		assert(hex(hasher:digest()) == whole, `split {split}`)
	end
	assert(buffer.tostring(message) == text)
	-- SHA-224 and SHA-384 are not truncations of SHA-256 and SHA-512.
	assert(string.sub(hex(M.sha256(message)), 1, 56) ~= hex(M.sha224(message)))
	assert(string.sub(hex(M.sha512(message)), 1, 96) ~= whole)
	assert(buffer.len(M.sha224(message)) == 28 and buffer.len(M.sha384(message)) == 48)
	count += 1
end

-- RFC 4231 HMAC-SHA-384 ----------------------------------------------------------------------

for _, v in Sha2.hmacSha384 do
	local key, data = unhex(v.key), unhex(v.data)
	local tag = M.hmacSha384(key, data)
	assert(buffer.len(tag) == 48)
	if v.truncated then
		-- Case 5 publishes only the first 16 bytes. Munire's verifier takes full tags only.
		assert(string.sub(hex(tag), 1, 32) == assert(v.truncatedTag), v.label)
		assert(not M.verifyHmacSha384(key, data, unhex(assert(v.truncatedTag))), v.label)
	end
	assert(hex(tag) == v.tag, v.label)
	assert(M.verifyHmacSha384(key, data, tag) and M.verifyHmacSha384(buffer.tostring(key), data, buffer.tostring(tag)))
	local wrong = buffer.create(48)
	buffer.copy(wrong, 0, tag)
	buffer.writeu8(wrong, 47, bit32.bxor(buffer.readu8(wrong, 47), 1))
	assert(not M.verifyHmacSha384(key, data, wrong), v.label)
	count += 1
end

-- HKDF-SHA512 ----------------------------------------------------------------------------------

do
	-- Length limit 255 * 64, with the same output as HMAC-SHA512 built by hand.
	local okm = M.hkdfSha512("input key", "salt", "info", 16320)
	assert(buffer.len(okm) == 16320)
	local prk = M.hmacSha512("salt", "input key")
	local previous = ""
	for block = 1, 3 do
		local t = M.hmacSha512(prk, previous .. "info" .. string.char(block))
		assert(buffer.tostring(t) == string.sub(buffer.tostring(okm), 64 * block - 63, 64 * block), `block {block}`)
		previous = buffer.tostring(t)
	end
	-- A missing salt is 64 zero bytes; a missing info is empty.
	assert(M.equal(M.hkdfSha512("k", nil, nil, 64), M.hkdfSha512("k", string.rep("\0", 64), "", 64)))
	assert(buffer.len(M.hkdfSha512("k", nil, nil, 0)) == 0)
	-- Shorter outputs are prefixes.
	for _, length in { 1, 63, 64, 65, 127, 128, 129, 1000 } do
		assert(
			buffer.tostring(M.hkdfSha512("input key", "salt", "info", length))
				== string.sub(buffer.tostring(okm), 1, length)
		)
	end
	for _, bad in { -1, 1.5, 16321, 0 / 0, math.huge, "32" } :: { any } do
		expectError("Munire.hkdfSha512: length must be an integer from 0 to 16320", M.hkdfSha512, "k", nil, nil, bad)
	end
	expectError("Munire.hkdfSha512: ikm must be a string or buffer, got nil", M.hkdfSha512, nil, nil, nil, 32)
	expectError("Munire.hkdfSha512: salt must be a string or buffer, got number", M.hkdfSha512, "k", 5, nil, 32)
	expectError("Munire.hkdfSha512: info must be a string or buffer, got boolean", M.hkdfSha512, "k", nil, false, 32)
	count += 1
end

-- KMAC -------------------------------------------------------------------------------------------

local function kmac(variant: number): (M.Bytes, M.Bytes, number, M.Bytes?) -> buffer
	return if variant == 128 then M.kmac128 else M.kmac256
end
local function verifyKmac(variant: number): (M.Bytes, M.Bytes, M.Bytes, M.Bytes?) -> boolean
	return if variant == 128 then M.verifyKmac128 else M.verifyKmac256
end

for _, v in KmacSamples do
	local custom = if v.customization == "" then nil else v.customization
	local tag = kmac(v.variant)(unhex(v.key), unhex(v.data), v.length, custom)
	assert(hex(tag) == v.tag, v.source)
	assert(verifyKmac(v.variant)(unhex(v.key), unhex(v.data), tag, custom) == (v.length <= 64), v.source)
	count += 1
end
for _, v in KmacCases do
	local key, message, custom = unhex(v.key), unhex(v.msg), unhex(v.customization)
	assert(hex(kmac(v.variant)(key, message, v.length, custom)) == v.tag, `KMAC case {v.id}`)
	count += 1
end

for _, variant in { 128, 256 } do
	local name = `kmac{variant}`
	local verifyName = `verifyKmac{variant}`
	local mac, verify = kmac(variant), verifyKmac(variant)
	local key, message = buffer.fromstring("a key of 32 bytes for this test!"), buffer.fromstring("message")
	local keyCopy, messageCopy = buffer.tostring(key), buffer.tostring(message)
	-- Other lengths give unrelated tags, not truncations or extensions.
	local long = buffer.tostring(mac(key, message, 64))
	for _, length in { 16, 32, 48, 63 } do
		local short = buffer.tostring(mac(key, message, length))
		assert(#short == length and short ~= string.sub(long, 1, length), `{name} length {length}`)
	end
	assert(buffer.len(mac(key, message, 0)) == 0)
	-- No customization equals an empty one, and a customization changes the tag.
	assert(M.equal(mac(key, message, 32), mac(key, message, 32, "")))
	assert(not M.equal(mac(key, message, 32), mac(key, message, 32, "app")))
	-- Strings and buffers agree, results are fresh, and inputs are unchanged.
	local first, second = mac(key, message, 32, "app"), mac(keyCopy, messageCopy, 32, buffer.fromstring("app"))
	assert(M.equal(first, second) and first ~= second)
	buffer.fill(first, 0, 0)
	assert(not M.equal(first, second))
	assert(buffer.tostring(key) == keyCopy and buffer.tostring(message) == messageCopy)
	-- verify takes tags of 16 to 64 bytes, checked as KMAC of that length.
	for _, length in { 16, 17, 32, 63, 64 } do
		local tag = mac(key, message, length, "app")
		assert(verify(key, message, tag, "app"), `{verifyName} length {length}`)
		assert(not verify(key, message, tag), `{verifyName} without the customization`)
		assert(not verify(key, "other", tag, "app"))
		for _, at in { 0, length - 1 } do
			local wrong = buffer.create(length)
			buffer.copy(wrong, 0, tag)
			buffer.writeu8(wrong, at, bit32.bxor(buffer.readu8(wrong, at), 0x80))
			assert(not verify(key, message, wrong, "app"))
		end
	end
	for _, length in { 0, 1, 8, 15, 65, 128 } do
		assert(not verify(key, message, mac(key, message, length), nil), `{verifyName} accepted {length} bytes`)
	end
	-- Argument errors.
	for _, bad in { -1, 1.5, 2 ^ 30 + 1, 0 / 0, math.huge, "32" } :: { any } do
		expectError(`Munire.{name}: length must be an integer from 0 to 1073741824`, mac, key, message, bad :: any)
	end
	expectError(`Munire.{name}: key must be a string or buffer, got nil`, mac, nil :: any, message, 32)
	expectError(`Munire.{name}: message must be a string or buffer, got number`, mac, key, 5 :: any, 32)
	expectError(
		`Munire.{name}: customization must be a string or buffer, got boolean`,
		mac,
		key,
		message,
		32,
		false :: any
	)
	expectError(`Munire.{verifyName}: tag must be a string or buffer, got nil`, verify, key, message, nil :: any)
	expectError(
		`Munire.{verifyName}: customization must be a string or buffer, got table`,
		verify,
		key,
		message,
		"x",
		{} :: any
	)
	count += 1
end

-- BLAKE2b through the public API --------------------------------------------------------------

do
	-- RFC 7693, Appendix A.
	local abc =
		"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
	assert(hex(M.blake2b("abc")) == abc and hex(M.blake2b("abc", 64)) == abc)
	-- Each length is its own function, not a truncation.
	for _, length in { 1, 16, 32, 48, 63 } do
		local digest = M.blake2b("abc", length)
		assert(buffer.len(digest) == length and hex(digest) ~= string.sub(abc, 1, 2 * length))
		local hasher = M.newBlake2b(length)
		hasher:update("a")
		hasher:update(buffer.fromstring("bc"))
		assert(hex(hasher:digest()) == hex(digest))
	end
	local key = string.rep("k", 32)
	for _, length in { 16, 17, 32, 64 } do
		local tag = M.blake2bKeyed(key, "message", length)
		assert(
			M.verifyBlake2bKeyed(key, "message", tag)
				and M.verifyBlake2bKeyed(buffer.fromstring(key), "message", buffer.tostring(tag))
		)
		assert(not M.verifyBlake2bKeyed(key, "messagE", tag))
		assert(not M.equal(tag, M.blake2b("message", length)))
	end
	for _, length in { 1, 8, 15 } do
		assert(not M.verifyBlake2bKeyed(key, "message", M.blake2bKeyed(key, "message", length)))
	end
	assert(not M.verifyBlake2bKeyed(key, "message", ""))
	assert(not M.verifyBlake2bKeyed(key, "message", string.rep("x", 65)))
	assert(M.equal(M.blake2bKeyed(key, "m"), M.blake2bKeyed(key, "m", 64)))
	for _, bad in { 0, 65, -1, 1.5, 0 / 0, "32" } :: { any } do
		expectError("Munire.blake2b: length must be an integer from 1 to 64", M.blake2b, "m", bad :: any)
		expectError("Munire.newBlake2b: length must be an integer from 1 to 64", M.newBlake2b, bad :: any)
		expectError("Munire.blake2bKeyed: length must be an integer from 1 to 64", M.blake2bKeyed, key, "m", bad :: any)
	end
	for _, bad in { "", string.rep("k", 65) } do
		expectError(`Munire.blake2bKeyed: key must be from 1 to 64 bytes, got {#bad}`, M.blake2bKeyed, bad, "m")
		expectError(
			`Munire.verifyBlake2bKeyed: key must be from 1 to 64 bytes, got {#bad}`,
			M.verifyBlake2bKeyed,
			bad,
			"m",
			string.rep("t", 32)
		)
	end
	expectError("Munire.blake2b: message must be a string or buffer, got nil", M.blake2b, nil :: any)
	expectError(
		"Munire.verifyBlake2bKeyed: tag must be a string or buffer, got nil",
		M.verifyBlake2bKeyed,
		key,
		"m",
		nil :: any
	)
	count += 1
end

-- Argument checks for the hashes and HMAC.
for _, name in { "sha224", "sha384" } do
	expectError(`Munire.{name}: message must be a string or buffer, got nil`, (M :: any)[name], nil)
end
expectError("Munire.hmacSha384: key must be a string or buffer, got number", M.hmacSha384, 1, "m")
expectError("Munire.verifyHmacSha384: tag must be a string or buffer, got nil", M.verifyHmacSha384, "k", "m", nil)
assert(not M.verifyHmacSha384("k", "m", M.hmacSha512("k", "m")))
assert(not M.verifyHmacSha384("k", "m", ""))
do
	local hasher = M.newSha384()
	expectError("Munire.Hasher:update: must be called on a hasher with a colon", hasher.update, nil, "x")
	expectError("Munire.Hasher:digest: must be called on a hasher with a colon", hasher.digest, M.newSha512())
	expectError("Munire.Hasher:update: data must be a string or buffer, got number", hasher.update, hasher, 5)
	-- A SHA-512 hasher's methods refuse a SHA-384 hasher, and the other way round.
	expectError("Munire.Hasher:update: must be called on a hasher with a colon", M.newSha512().update, hasher, "x")
end

-- Errors point at the line that made the call.
do
	local function expectHere(name: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		local here = `hashes2.spec[%w%.]*:{line + 1}: Munire%.`
		assert(not ok and string.find(tostring(err), here), `{name}: {err}`)
	end
	expectHere("sha224", debug.info(1, "l"), function()
		M.sha224(nil :: any)
	end)
	expectHere("hkdfSha512", debug.info(1, "l"), function()
		M.hkdfSha512("k", nil, nil, -1)
	end)
	expectHere("kmac256", debug.info(1, "l"), function()
		M.kmac256("k", "m", 1.5)
	end)
	expectHere("verifyKmac128", debug.info(1, "l"), function()
		M.verifyKmac128("k", "m", 5 :: any)
	end)
end

print(`hashes2 spec passed ({count} groups)`)

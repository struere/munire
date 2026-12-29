--!strict
local Lite = require("../../src/Lite")
local Full: typeof(Lite) = require("../../src")

local function checkExports(lite: any, full: any, exports: { string })
	assert(table.isfrozen(lite), "Lite table must be frozen")
	local remaining = {}
	for _, name in exports do
		remaining[name] = true
	end
	for name, value in lite do
		assert(remaining[name], `unexpected Lite export: {name}`)
		assert(value == full[name], `{name} must be the same export in both entries`)
		remaining[name] = nil
	end
	for name in remaining do
		error(`missing Lite export: {name}`)
	end
end

checkExports(Lite, Full, {
	"VERSION",
	"encrypt",
	"decrypt",
	"equal",
	"sha256",
	"sha512",
	"newSha256",
	"newSha512",
	"hmacSha256",
	"hmacSha512",
	"verifyHmacSha256",
	"verifyHmacSha512",
	"hkdfSha256",
	"encoding",
	"checksum",
})
checkExports(Lite.encoding, Full.encoding, { "hex", "unhex", "base64", "unbase64", "base64url", "unbase64url" })
checkExports(Lite.checksum, Full.checksum, { "crc32", "adler32" })
assert((Full :: any).Lite == nil, "Lite is a module path")

local key = string.rep("k", 32)
local keyBuffer = buffer.fromstring(key)
local message = "\0\255\128hello\0"
local data = buffer.fromstring(message)
local function same(lite: buffer, full: buffer)
	assert(buffer.tostring(lite) == buffer.tostring(full), "different bytes")
end

local function checkCodec(
	input: string,
	bytes: buffer,
	liteEncode: (Lite.Bytes) -> string,
	fullEncode: (Full.Bytes) -> string,
	liteDecode: (string) -> buffer,
	fullDecode: (string) -> buffer
)
	local encoded = liteEncode(bytes)
	assert(encoded == fullEncode(input))
	local decoded = liteDecode(encoded)
	same(decoded, fullDecode(encoded))
	assert(buffer.tostring(decoded) == input)
end

for _, input in { "", message } do
	local bytes = buffer.fromstring(input)
	assert(Lite.equal(input, bytes) and Full.equal(bytes, input))
	assert(not Lite.equal(bytes, input .. "!") and not Full.equal(input .. "!", bytes))
	same(Lite.sha256(bytes), Full.sha256(input))
	same(Lite.sha512(bytes), Full.sha512(input))
	same(Lite.hmacSha256(keyBuffer, input), Full.hmacSha256(key, bytes))
	same(Lite.hmacSha512(key, bytes), Full.hmacSha512(keyBuffer, input))
	same(Lite.hkdfSha256(bytes, nil, nil, 0), Full.hkdfSha256(input, "", "", 0))
	same(Lite.hkdfSha256(input, nil, nil, 32), Full.hkdfSha256(bytes, nil, nil, 32))
	same(
		Lite.hkdfSha256(input, keyBuffer, "context", 65),
		Full.hkdfSha256(bytes, key, buffer.fromstring("context"), 65)
	)

	local a, b = Lite.encoding, Full.encoding
	checkCodec(input, bytes, a.hex, b.hex, a.unhex, b.unhex)
	checkCodec(input, bytes, a.base64, b.base64, a.unbase64, b.unbase64)
	checkCodec(input, bytes, a.base64url, b.base64url, a.unbase64url, b.unbase64url)
	assert(Lite.checksum.crc32(bytes) == Full.checksum.crc32(input))
	assert(Lite.checksum.adler32(input) == Full.checksum.adler32(bytes))
end

local tag256 = Full.hmacSha256(key, message)
local tag512 = Lite.hmacSha512(keyBuffer, data)
for _, api in { Lite, Full } do
	assert(api.verifyHmacSha256(key, data, tag256))
	assert(api.verifyHmacSha512(keyBuffer, message, buffer.tostring(tag512)))
	assert(not api.verifyHmacSha256(key, message, "") and not api.verifyHmacSha512(keyBuffer, data, tag256))
	assert(not api.verifyHmacSha256(key, "other", tag256) and not api.verifyHmacSha512(key, "other", tag512))
	assert(api.decrypt(key, "") == nil)
end

local headers: { Lite.Bytes } = { "header", buffer.fromstring("header"), "" }
for _, aad in headers do
	local liteSealed = Lite.encrypt(key, data, aad)
	local fullSealed = Full.encrypt(keyBuffer, message, aad)
	same(assert(Full.decrypt(keyBuffer, buffer.tostring(liteSealed), aad)), data)
	same(assert(Lite.decrypt(key, fullSealed, aad)), data)
	assert(Full.decrypt(key, liteSealed, "wrong") == nil and Lite.decrypt(keyBuffer, fullSealed, "wrong") == nil)
end
same(assert(Full.decrypt(key, Lite.encrypt(keyBuffer, data, nil))), data)
same(assert(Lite.decrypt(keyBuffer, Full.encrypt(key, message), nil)), data)

local errors = 0
local function expectError(message: string, fn: any, ...: any)
	local args = table.pack(...)
	local line = 0
	local ok, problem = pcall(function()
		line = debug.info(1, "l") + 1
		return fn(table.unpack(args, 1, args.n))
	end)
	local actualLine, detail = string.match(tostring(problem), "lite%.spec[%w.]*:(%d+): (.*)$")
	assert(
		not ok and tonumber(actualLine) == line and detail == `Munire.{message}`,
		`expected {message} at line {line}, got {problem}`
	)
	errors += 1
end

local function checkHashers(lite: Lite.Hasher, full: Full.Hasher, hash: (Full.Bytes) -> buffer)
	same(lite:digest(), full:digest())
	lite:update(message)
	full:update(data)
	same(lite:digest(), full:digest())
	same(lite:digest(), hash(message))
	lite:update(data)
	full:update(message)
	same(lite:digest(), full:digest())
	same(lite:digest(), hash(message .. message))
	for _, hasher in { lite, full } do
		expectError("Hasher:update: data must be a string or buffer, got number", hasher.update, hasher, 1)
		expectError("Hasher:digest: must be called on a hasher with a colon, as in hasher:digest()", hasher.digest)
	end
end
checkHashers(Lite.newSha256(), Full.newSha256(), Full.sha256)
checkHashers(Lite.newSha512(), Full.newSha512(), Full.sha512)

for _, api in { Lite, Full } do
	local byteError = " must be a string or buffer, got "
	expectError("encrypt: key must be 32 bytes, got 31", api.encrypt, string.rep("k", 31), message)
	expectError("encrypt: plaintext" .. byteError .. "number", api.encrypt, keyBuffer, 1)
	expectError("encrypt: aad" .. byteError .. "boolean", api.encrypt, key, data, false)
	expectError("decrypt: key must be 32 bytes, got 33", api.decrypt, buffer.create(33), message)
	expectError("decrypt: sealed" .. byteError .. "nil", api.decrypt, key, nil)
	expectError("decrypt: aad" .. byteError .. "table", api.decrypt, key, data, {})
	expectError("equal: a" .. byteError .. "boolean", api.equal, false, message)
	expectError("equal: b" .. byteError .. "nil", api.equal, data)
	expectError("sha256: message" .. byteError .. "nil", api.sha256, nil)
	expectError("sha512: message" .. byteError .. "table", api.sha512, {})
	expectError("hmacSha256: key" .. byteError .. "boolean", api.hmacSha256, false, data)
	expectError("hmacSha512: message" .. byteError .. "number", api.hmacSha512, key, 1)
	expectError("verifyHmacSha256: tag" .. byteError .. "nil", api.verifyHmacSha256, key, data)
	expectError("verifyHmacSha512: tag" .. byteError .. "table", api.verifyHmacSha512, key, message, {})
	expectError("hkdfSha256: ikm" .. byteError .. "number", api.hkdfSha256, 1, nil, nil, 32)
	expectError("hkdfSha256: salt" .. byteError .. "boolean", api.hkdfSha256, data, false, nil, 32)
	expectError("hkdfSha256: info" .. byteError .. "table", api.hkdfSha256, message, nil, {}, 32)
	local invalidLengths: { number | string } = { -1, 8161, 1.5, "32" }
	for _, invalid in invalidLengths do
		expectError(
			`hkdfSha256: length must be an integer from 0 to 8160, got {invalid}`,
			api.hkdfSha256,
			key,
			nil,
			nil,
			invalid
		)
	end
	expectError("hkdfSha256: length must be an integer from 0 to 8160, got nil", api.hkdfSha256, key, nil, nil)
	expectError("encoding.hex: data" .. byteError .. "number", api.encoding.hex, 1)
	expectError("encoding.base64: data" .. byteError .. "table", api.encoding.base64, {})
	expectError("encoding.base64url: data" .. byteError .. "boolean", api.encoding.base64url, false)
	expectError("encoding.unhex: text must be a string, got buffer", api.encoding.unhex, data)
	expectError("encoding.unbase64: text must be a string, got buffer", api.encoding.unbase64, data)
	expectError("encoding.unbase64url: text must be a string, got buffer", api.encoding.unbase64url, data)
	expectError("encoding.unhex: odd length", api.encoding.unhex, "0")
	expectError("encoding.unbase64: noncanonical trailing bits", api.encoding.unbase64, "AB==")
	expectError("encoding.unbase64url: bad length", api.encoding.unbase64url, "Z")
	expectError("checksum.crc32: data" .. byteError .. "nil", api.checksum.crc32)
	expectError("checksum.adler32: data" .. byteError .. "number", api.checksum.adler32, 1)
end

print(`lite parity spec passed ({errors} exact errors checked)`)

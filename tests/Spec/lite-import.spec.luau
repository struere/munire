--!strict
-- Record every transitive module evaluation in a fresh VM module cache.
local Loader = require("../Harness/Loader")

local expected: { [string]: boolean } = {
	ChaCha20Poly1305 = true,
	Checksum = true,
	Encoding = true,
	EncodingInterpreted = true,
	Envelope = true,
	Hmac = true,
	Input = true,
	Lite = true,
	Native = true,
	NativeSha256 = true,
	Sha256 = true,
	Sha512 = true,
}

local count = 0
local import = Loader.new({}, function(name)
	assert(expected[name], `Lite loaded an unexpected module: {name}`)
	expected[name] = nil
	count += 1
end)
local Lite = import("Lite")
for name in expected do
	error(`Lite did not load expected module {name}`)
end

-- Every export runs once, so a require made lazily inside a call is caught too.
local key, data = string.rep("k", 32), "message"
local hasher = Lite.newSha256()
hasher:update(data)
hasher:digest()
local wide = Lite.newSha512()
wide:update(data)
wide:digest()
assert(Lite.decrypt(key, Lite.encrypt(key, data, "aad"), "aad"))
Lite.equal(data, data)
Lite.sha256(data)
Lite.sha512(data)
Lite.verifyHmacSha256(key, data, Lite.hmacSha256(key, data))
Lite.verifyHmacSha512(key, data, Lite.hmacSha512(key, data))
Lite.hkdfSha256(key, nil, "info", 32)
for _, pair in { { "hex", "unhex" }, { "base64", "unbase64" }, { "base64url", "unbase64url" } } do
	Lite.encoding[pair[2]](Lite.encoding[pair[1]](data))
end
Lite.checksum.crc32(data)
Lite.checksum.adler32(data)
print(`lite import spec passed ({count} modules including Lite)`)

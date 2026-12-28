--!strict

local Munire = require("../../src")

local function stripLocation(err: unknown): string
	local text = tostring(err)
	local stripped = string.match(text, "^.+:%d+:%s*(.*)$")
	return if stripped then stripped else text
end

local function expectError(label: string, expectedArg: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `{label}: expected error`)
	local body = stripLocation(err)
	assert(string.sub(body, 1, 7) == "Munire.", `{label}: error must start with "Munire.", got "{body}"`)
	assert(
		string.find(body, expectedArg, 1, true) ~= nil,
		`{label}: error must name argument "{expectedArg}", got "{body}"`
	)
end

local BAD_REQUIRED: { { label: string, value: any } } = {
	{ label = "nil", value = nil },
	{ label = "number", value = 42 },
	{ label = "table", value = {} },
	{ label = "boolean", value = true },
}

local BAD_OPTIONAL: { { label: string, value: any } } = {
	{ label = "number", value = 42 },
	{ label = "table", value = {} },
	{ label = "boolean", value = true },
}

local function checkArgs(
	apiName: string,
	fn: (...any) -> ...any,
	validArgs: { any },
	argSpecs: { { name: string, optional: boolean? } }
)
	for index, spec in argSpecs do
		local badList: { { label: string, value: any } } = if spec.optional then BAD_OPTIONAL else BAD_REQUIRED
		for _, bad in badList do
			local args = table.clone(validArgs)
			args[index] = bad.value
			expectError(`{apiName} arg {spec.name}={bad.label}`, spec.name, fn, table.unpack(args, 1, #argSpecs))
		end
	end
end

local k16 = buffer.create(16)
local k32 = buffer.create(32)
local n12 = buffer.create(12)
local n24 = buffer.create(24)
local empty = buffer.create(0)

-- Root table and every nested table must be frozen
assert(table.isfrozen(Munire), "Munire root table is frozen")
for key, value in Munire :: any do
	if type(value) == "table" then
		assert(table.isfrozen(value), `Munire.{key} table is frozen`)
	end
end

-- Check every public function that takes arguments
checkArgs("equal", Munire.equal, { empty, empty }, { { name = "a" }, { name = "b" } })
checkArgs(
	"encrypt",
	Munire.encrypt,
	{ k32, empty, empty },
	{ { name = "key" }, { name = "plaintext" }, { name = "aad", optional = true } }
)
checkArgs(
	"decrypt",
	Munire.decrypt,
	{ k32, empty, empty },
	{ { name = "key" }, { name = "sealed" }, { name = "aad", optional = true } }
)

checkArgs("chacha8poly1305.seal", Munire.chacha8poly1305.seal, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("chacha8poly1305.open", Munire.chacha8poly1305.open, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})
checkArgs("chacha12poly1305.seal", Munire.chacha12poly1305.seal, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("chacha12poly1305.open", Munire.chacha12poly1305.open, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})
checkArgs("chacha20poly1305.seal", Munire.chacha20poly1305.seal, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("chacha20poly1305.open", Munire.chacha20poly1305.open, { k32, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})
for _, name in { "chacha8", "chacha12", "chacha20" } do
	local stream = (Munire :: any)[name]
	checkArgs(`{name}.xor`, stream.xor, { k32, n12, empty, 0 }, {
		{ name = "key" },
		{ name = "nonce" },
		{ name = "data" },
	})
	for _, badCounter in
		{
			{ label = "string", value = "0" :: any },
			{ label = "table", value = {} :: any },
			{ label = "boolean", value = true :: any },
			{ label = "negative", value = -1 :: any },
			{ label = "fraction", value = 1.5 :: any },
			{ label = "overflow", value = 0x100000000 :: any },
			{ label = "nan", value = 0 / 0 :: any },
			{ label = "huge", value = math.huge :: any },
		}
	do
		expectError(
			`{name}.xor arg counter={badCounter.label}`,
			"counter",
			stream.xor,
			k32,
			n12,
			empty,
			badCounter.value
		)
	end
end
checkArgs("xchacha20poly1305.seal", Munire.xchacha20poly1305.seal, { k32, n24, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("xchacha20poly1305.open", Munire.xchacha20poly1305.open, { k32, n24, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})
checkArgs("aesgcm.seal", Munire.aesgcm.seal, { k16, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("aesgcm.open", Munire.aesgcm.open, { k16, n12, empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})
checkArgs("asconAead128.seal", Munire.asconAead128.seal, { k16, buffer.create(16), empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "plaintext" },
	{ name = "aad", optional = true },
})
checkArgs("asconAead128.open", Munire.asconAead128.open, { k16, buffer.create(16), empty, empty }, {
	{ name = "key" },
	{ name = "nonce" },
	{ name = "sealed" },
	{ name = "aad", optional = true },
})

checkArgs("sha256", Munire.sha256, { empty }, { { name = "message" } })
checkArgs("sha512", Munire.sha512, { empty }, { { name = "message" } })
checkArgs("blake2s", Munire.blake2s, { empty }, { { name = "message" } })
checkArgs("blake3", Munire.blake3, { empty }, { { name = "message" } })
checkArgs("asconHash256", Munire.asconHash256, { empty }, { { name = "message" } })
checkArgs("asconXof128", Munire.asconXof128, { empty, 32 }, { { name = "message" } })
checkArgs("asconCxof128", Munire.asconCxof128, { empty, 32, empty }, { { name = "message" } })
for _, bad in BAD_OPTIONAL do
	expectError(
		`asconCxof128 arg customization={bad.label}`,
		"customization",
		Munire.asconCxof128,
		empty,
		32,
		bad.value
	)
end
for _, badLen in
	{
		{ label = "nil", value = nil :: any },
		{ label = "table", value = {} :: any },
		{ label = "boolean", value = true :: any },
		{ label = "string", value = "32" :: any },
	}
do
	expectError(`asconXof128 arg length={badLen.label}`, "length", Munire.asconXof128, empty, badLen.value)
	expectError(`asconCxof128 arg length={badLen.label}`, "length", Munire.asconCxof128, empty, badLen.value, empty)
end

checkArgs("hmacSha256", Munire.hmacSha256, { empty, empty }, { { name = "key" }, { name = "message" } })
checkArgs("hmacSha512", Munire.hmacSha512, { empty, empty }, { { name = "key" }, { name = "message" } })
checkArgs("verifyHmacSha256", Munire.verifyHmacSha256, { empty, empty, empty }, {
	{ name = "key" },
	{ name = "message" },
	{ name = "tag" },
})
checkArgs("verifyHmacSha512", Munire.verifyHmacSha512, { empty, empty, empty }, {
	{ name = "key" },
	{ name = "message" },
	{ name = "tag" },
})
checkArgs("chaskey12.prepare", Munire.chaskey12.prepare, { k16 }, { { name = "key" } })
checkArgs("chaskey12.mac", Munire.chaskey12.mac, { k16, empty }, { { name = "key" }, { name = "message" } })
checkArgs("chaskey12.verify", Munire.chaskey12.verify, { k16, empty, k16 }, {
	{ name = "key" },
	{ name = "message" },
	{ name = "tag" },
})
local preparedMac = Munire.chaskey12.prepare(k16)
assert(table.isfrozen(preparedMac), "prepared Mac table is frozen")
checkArgs("chaskey12 prepared mac", preparedMac.mac, { empty }, { { name = "message" } })
checkArgs("chaskey12 prepared verify", preparedMac.verify, { empty, k16 }, { { name = "message" }, { name = "tag" } })

-- hkdfSha256: length argument is a number, so test nil, table, boolean, and string separately
checkArgs("hkdfSha256", Munire.hkdfSha256, { empty, empty, empty, 32 }, {
	{ name = "ikm" },
	{ name = "salt", optional = true },
	{ name = "info", optional = true },
})
for _, badLen in
	{
		{ label = "nil", value = nil :: any },
		{ label = "table", value = {} :: any },
		{ label = "boolean", value = true :: any },
		{ label = "string", value = "32" :: any },
	}
do
	expectError(`hkdfSha256 arg length={badLen.label}`, "length", Munire.hkdfSha256, empty, empty, empty, badLen.value)
end

checkArgs("ed25519.prepare", Munire.ed25519.prepare, { k32 }, { { name = "publicKey" } })
local verify = assert(Munire.ed25519.prepare(Munire.ed25519.publicKey(k32)))
checkArgs("prepared verifier", verify, { empty, buffer.create(64) }, { { name = "message" }, { name = "signature" } })
checkArgs("ed25519.publicKey", Munire.ed25519.publicKey, { k32 }, { { name = "seed" } })
checkArgs("ed25519.sign", Munire.ed25519.sign, { k32, empty }, { { name = "seed" }, { name = "message" } })
checkArgs("ed25519.verify", Munire.ed25519.verify, { k32, empty, buffer.create(64) }, {
	{ name = "publicKey" },
	{ name = "message" },
	{ name = "signature" },
})

checkArgs("x25519.publicKey", Munire.x25519.publicKey, { k32 }, { { name = "privateKey" } })
checkArgs("x25519.sharedSecret", Munire.x25519.sharedSecret, { k32, k32 }, {
	{ name = "privateKey" },
	{ name = "peerPublicKey" },
})

checkArgs("encoding.hex", Munire.encoding.hex, { empty }, { { name = "data" } })
checkArgs("encoding.unhex", Munire.encoding.unhex, { "" }, { { name = "text" } })
checkArgs("encoding.base64", Munire.encoding.base64, { empty }, { { name = "data" } })
checkArgs("encoding.unbase64", Munire.encoding.unbase64, { "" }, { { name = "text" } })
checkArgs("encoding.base64url", Munire.encoding.base64url, { empty }, { { name = "data" } })
checkArgs("encoding.unbase64url", Munire.encoding.unbase64url, { "" }, { { name = "text" } })

checkArgs("checksum.crc32", Munire.checksum.crc32, { empty }, { { name = "data" } })
checkArgs("checksum.adler32", Munire.checksum.adler32, { empty }, { { name = "data" } })

-- Also check non-string buffer passed to text decoders raises Munire.* naming text
expectError("encoding.unhex buffer", "text", Munire.encoding.unhex, empty)
expectError("encoding.unbase64 buffer", "text", Munire.encoding.unbase64, empty)
expectError("encoding.unbase64url buffer", "text", Munire.encoding.unbase64url, empty)

-- Wrong key and nonce sizes raise errors starting with Munire. and naming the argument
for _, badSize in { 0, 1, 15, 16, 31, 33, 64 } do
	local badKey = buffer.create(badSize)
	expectError(`encrypt key size={badSize}`, "key", Munire.encrypt, badKey, empty)
	expectError(`decrypt key size={badSize}`, "key", Munire.decrypt, badKey, empty)
	expectError(`chacha8poly1305.seal key size={badSize}`, "key", Munire.chacha8poly1305.seal, badKey, n12, empty)
	expectError(`chacha8poly1305.open key size={badSize}`, "key", Munire.chacha8poly1305.open, badKey, n12, empty)
	expectError(`chacha12poly1305.seal key size={badSize}`, "key", Munire.chacha12poly1305.seal, badKey, n12, empty)
	expectError(`chacha12poly1305.open key size={badSize}`, "key", Munire.chacha12poly1305.open, badKey, n12, empty)
	expectError(`chacha20poly1305.seal key size={badSize}`, "key", Munire.chacha20poly1305.seal, badKey, n12, empty)
	expectError(`chacha20poly1305.open key size={badSize}`, "key", Munire.chacha20poly1305.open, badKey, n12, empty)
	expectError(`chacha8.xor key size={badSize}`, "key", Munire.chacha8.xor, badKey, n12, empty)
	expectError(`chacha12.xor key size={badSize}`, "key", Munire.chacha12.xor, badKey, n12, empty)
	expectError(`chacha20.xor key size={badSize}`, "key", Munire.chacha20.xor, badKey, n12, empty)
	expectError(`xchacha20poly1305.seal key size={badSize}`, "key", Munire.xchacha20poly1305.seal, badKey, n24, empty)
	expectError(`xchacha20poly1305.open key size={badSize}`, "key", Munire.xchacha20poly1305.open, badKey, n24, empty)
	expectError(`ed25519.publicKey seed size={badSize}`, "seed", Munire.ed25519.publicKey, badKey)
	expectError(`ed25519.sign seed size={badSize}`, "seed", Munire.ed25519.sign, badKey, empty)
	expectError(`x25519.publicKey privateKey size={badSize}`, "privateKey", Munire.x25519.publicKey, badKey)
	expectError(`x25519.sharedSecret privateKey size={badSize}`, "privateKey", Munire.x25519.sharedSecret, badKey, k32)
	expectError(
		`x25519.sharedSecret peerPublicKey size={badSize}`,
		"peerPublicKey",
		Munire.x25519.sharedSecret,
		k32,
		badKey
	)
end

for _, badSize in { 0, 1, 15, 17, 23, 25, 31, 33, 64 } do
	local badKey = buffer.create(badSize)
	expectError(`aesgcm.seal key size={badSize}`, "key", Munire.aesgcm.seal, badKey, n12, empty)
	expectError(`aesgcm.open key size={badSize}`, "key", Munire.aesgcm.open, badKey, n12, empty)
	expectError(`chaskey12.prepare key size={badSize}`, "key", Munire.chaskey12.prepare, badKey)
	expectError(`chaskey12.mac key size={badSize}`, "key", Munire.chaskey12.mac, badKey, empty)
	expectError(`chaskey12.verify key size={badSize}`, "key", Munire.chaskey12.verify, badKey, empty, k16)
end

for _, badSize in { 0, 1, 11, 13, 24, 32 } do
	local badNonce = buffer.create(badSize)
	expectError(`chacha8poly1305.seal nonce size={badSize}`, "nonce", Munire.chacha8poly1305.seal, k32, badNonce, empty)
	expectError(`chacha8poly1305.open nonce size={badSize}`, "nonce", Munire.chacha8poly1305.open, k32, badNonce, empty)
	expectError(
		`chacha12poly1305.seal nonce size={badSize}`,
		"nonce",
		Munire.chacha12poly1305.seal,
		k32,
		badNonce,
		empty
	)
	expectError(
		`chacha12poly1305.open nonce size={badSize}`,
		"nonce",
		Munire.chacha12poly1305.open,
		k32,
		badNonce,
		empty
	)
	expectError(
		`chacha20poly1305.seal nonce size={badSize}`,
		"nonce",
		Munire.chacha20poly1305.seal,
		k32,
		badNonce,
		empty
	)
	expectError(
		`chacha20poly1305.open nonce size={badSize}`,
		"nonce",
		Munire.chacha20poly1305.open,
		k32,
		badNonce,
		empty
	)
	expectError(`chacha8.xor nonce size={badSize}`, "nonce", Munire.chacha8.xor, k32, badNonce, empty)
	expectError(`chacha12.xor nonce size={badSize}`, "nonce", Munire.chacha12.xor, k32, badNonce, empty)
	expectError(`chacha20.xor nonce size={badSize}`, "nonce", Munire.chacha20.xor, k32, badNonce, empty)
	expectError(`aesgcm.seal nonce size={badSize}`, "nonce", Munire.aesgcm.seal, k16, badNonce, empty)
	expectError(`aesgcm.open nonce size={badSize}`, "nonce", Munire.aesgcm.open, k16, badNonce, empty)
end

for _, badSize in { 0, 1, 12, 23, 25, 32 } do
	local badNonce = buffer.create(badSize)
	expectError(
		`xchacha20poly1305.seal nonce size={badSize}`,
		"nonce",
		Munire.xchacha20poly1305.seal,
		k32,
		badNonce,
		empty
	)
	expectError(
		`xchacha20poly1305.open nonce size={badSize}`,
		"nonce",
		Munire.xchacha20poly1305.open,
		k32,
		badNonce,
		empty
	)
end

-- Hashers check their argument, and that they were called with a colon
for _, name in { "newSha256", "newSha512", "newBlake2s", "newBlake3", "newAsconHash256" } do
	local hasher = (Munire :: any)[name]()
	checkArgs(`{name}:update`, hasher.update, { hasher, empty }, { { name = "hasher" }, { name = "data" } })
	expectError(`{name}.digest()`, "colon", hasher.digest)
	expectError(`{name}.update(data)`, "colon", hasher.update, "data")
end

-- Errors point at the line that made the call, not at the library
do
	local function expectHere(name: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		local here = `validation.spec[%w%.]*:{line + 1}: Munire%.`
		assert(not ok and string.find(tostring(err), here) ~= nil, `{name}: error must point at the caller, got {err}`)
	end
	local M: any = Munire
	expectHere("sha256", debug.info(1, "l"), function()
		M.sha256(nil)
	end)
	expectHere("encrypt", debug.info(1, "l"), function()
		M.encrypt("short", "")
	end)
	expectHere("chacha8poly1305.seal", debug.info(1, "l"), function()
		M.chacha8poly1305.seal("short", n12, "")
	end)
	expectHere("chacha12.xor", debug.info(1, "l"), function()
		M.chacha12.xor("short", n12, "")
	end)
	expectHere("chacha12.xor counter", debug.info(1, "l"), function()
		M.chacha12.xor(k32, n12, "", -1)
	end)
	expectHere("aesgcm.seal", debug.info(1, "l"), function()
		M.aesgcm.seal("short", n12, "")
	end)
	expectHere("hkdfSha256", debug.info(1, "l"), function()
		M.hkdfSha256("", "", "", -1)
	end)
	expectHere("asconXof128", debug.info(1, "l"), function()
		M.asconXof128("", -1)
	end)
	expectHere("asconCxof128", debug.info(1, "l"), function()
		M.asconCxof128("", 32, string.rep("z", 257))
	end)
	expectHere("asconAead128.seal", debug.info(1, "l"), function()
		M.asconAead128.seal("short", buffer.create(16), "")
	end)
	expectHere("unhex", debug.info(1, "l"), function()
		M.encoding.unhex("0")
	end)
	expectHere("Hasher:update", debug.info(1, "l"), function()
		M.newSha256():update(1)
	end)
	expectHere("Hasher:digest", debug.info(1, "l"), function()
		M.newBlake3().digest()
	end)
end

-- Xoodyak and SPARKLE (NIST LWC finalists)
do
	local n16 = buffer.create(16)
	local n32 = buffer.create(32)
	checkArgs("xoodyak.seal", Munire.xoodyak.seal, { k16, n16, empty, empty }, {
		{ name = "key" },
		{ name = "nonce" },
		{ name = "plaintext" },
		{ name = "aad", optional = true },
	})
	checkArgs("xoodyak.open", Munire.xoodyak.open, { k16, n16, empty, empty }, {
		{ name = "key" },
		{ name = "nonce" },
		{ name = "sealed" },
		{ name = "aad", optional = true },
	})
	checkArgs("schwaemm256128.seal", Munire.schwaemm256128.seal, { k16, n32, empty, empty }, {
		{ name = "key" },
		{ name = "nonce" },
		{ name = "plaintext" },
		{ name = "aad", optional = true },
	})
	checkArgs("schwaemm256128.open", Munire.schwaemm256128.open, { k16, n32, empty, empty }, {
		{ name = "key" },
		{ name = "nonce" },
		{ name = "sealed" },
		{ name = "aad", optional = true },
	})
	checkArgs("xoodyakHash", Munire.xoodyakHash, { empty }, { { name = "message" } })
	checkArgs("esch256", Munire.esch256, { empty }, { { name = "message" } })

	for _, badSize in { 0, 1, 15, 17, 24, 32 } do
		local badBuf = buffer.create(badSize)
		expectError(`xoodyak.seal key size={badSize}`, "key", Munire.xoodyak.seal, badBuf, n16, empty)
		expectError(`xoodyak.open key size={badSize}`, "key", Munire.xoodyak.open, badBuf, n16, empty)
		expectError(`xoodyak.seal nonce size={badSize}`, "nonce", Munire.xoodyak.seal, k16, badBuf, empty)
		expectError(`xoodyak.open nonce size={badSize}`, "nonce", Munire.xoodyak.open, k16, badBuf, empty)
		expectError(`schwaemm256128.seal key size={badSize}`, "key", Munire.schwaemm256128.seal, badBuf, n32, empty)
		expectError(`schwaemm256128.open key size={badSize}`, "key", Munire.schwaemm256128.open, badBuf, n32, empty)
	end
	for _, badSize in { 0, 1, 12, 16, 24, 31, 33 } do
		local badNonce = buffer.create(badSize)
		expectError(
			`schwaemm256128.seal nonce size={badSize}`,
			"nonce",
			Munire.schwaemm256128.seal,
			k16,
			badNonce,
			empty
		)
		expectError(
			`schwaemm256128.open nonce size={badSize}`,
			"nonce",
			Munire.schwaemm256128.open,
			k16,
			badNonce,
			empty
		)
	end
	for _, name in { "newXoodyakHash", "newEsch256" } do
		local hasher = (Munire :: any)[name]()
		checkArgs(`{name}:update`, hasher.update, { hasher, empty }, { { name = "hasher" }, { name = "data" } })
		expectError(`{name}.digest()`, "colon", hasher.digest)
		expectError(`{name}.update(data)`, "colon", hasher.update, "data")
	end

	-- Exact error formatting and caller-line attribution.
	local ok, err = pcall(function()
		return Munire.schwaemm256128.seal(k16, n12, empty)
	end)
	assert(not ok and string.find(tostring(err), "Munire%.schwaemm256128%.seal: nonce must be 32 bytes, got 12"))

	local function expectHere(name: string, line: number, fn: () -> ())
		local ran, problem = pcall(fn :: () -> any)
		local here = `validation.spec[%w%.]*:{line + 1}: Munire%.`
		assert(
			not ran and string.find(tostring(problem), here) ~= nil,
			`{name}: error must point at the caller, got {problem}`
		)
	end
	local M: any = Munire
	expectHere("xoodyak.seal", debug.info(1, "l"), function()
		M.xoodyak.seal("short", n16, "")
	end)
	expectHere("schwaemm256128.seal", debug.info(1, "l"), function()
		M.schwaemm256128.seal(k16, n12, "")
	end)
	expectHere("xoodyakHash", debug.info(1, "l"), function()
		M.xoodyakHash(1)
	end)
	expectHere("esch256", debug.info(1, "l"), function()
		M.esch256(1)
	end)
	expectHere("newXoodyakHash:update", debug.info(1, "l"), function()
		M.newXoodyakHash():update(1)
	end)
	expectHere("newEsch256:digest", debug.info(1, "l"), function()
		M.newEsch256().digest()
	end)
end

print("validation spec passed")

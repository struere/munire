--!strict
-- The Roblox engine paths, against fake services. Real engine behavior is checked by
-- tools/studio/verify_studio.luau.

local Loader = require("../Harness/Loader")
local Munire = require("../../src")

local hex = Munire.encoding.hex
local SHA256, BLAKE3 = { name = "Sha256" }, { name = "Blake3" }

type Options = {
	hash: ((data: buffer, algorithm: any) -> any)?,
	base64: ((data: buffer) -> any)?,
	algorithms: { [string]: any }?,
	services: { [string]: boolean }?,
	guid: (() -> any)?,
}

local function correctHash(data: buffer, algorithm: any): buffer
	return if algorithm == SHA256 then Munire.sha256(data) else Munire.blake3(data)
end
local function correctBase64(data: buffer): buffer
	return buffer.fromstring(Munire.encoding.base64(data))
end

-- Creates an isolated fake Roblox, with a log of engine calls.
local function fakeRoblox(options: Options)
	local calls = { hash = 0, base64 = 0, guid = 0, encoding = {} :: { string } }
	local services: { [string]: any } = {
		EncodingService = {
			ComputeBufferHash = function(_, data: buffer, algorithm: any): any
				calls.hash += 1
				table.insert(calls.encoding, algorithm.name)
				local hash: (data: buffer, algorithm: any) -> any = options.hash or correctHash
				return hash(data, algorithm)
			end,
			Base64Encode = if options.base64
				then function(_, data: buffer): any
					calls.base64 += 1
					table.insert(calls.encoding, "Base64")
					return (options.base64 :: any)(data)
				end
				else nil,
		},
		HttpService = {
			GenerateGUID = function(): any
				calls.guid += 1
				return if options.guid then options.guid() else "00000000-0000-4000-8000-000000000000"
			end,
		},
	}
	local game = {
		GetService = function(_, name: string): any
			if options.services and options.services[name] == false then
				error(`{name} is not available`)
			end
			return services[name]
		end,
	}
	-- Like a real Enum, unknown items raise an error.
	local algorithms = setmetatable(table.clone(options.algorithms or { Sha256 = SHA256, Blake3 = BLAKE3 }), {
		__index = function(_, key): any
			error(`{key} is not a valid member of "Enum.HashAlgorithm"`)
		end,
	})
	return Loader.new({ game = game, Enum = { HashAlgorithm = algorithms } }), calls
end

local function load(options: Options)
	local import, calls = fakeRoblox(options)
	return import("init"), calls
end

-- Whatever the engine does, results must equal the portable ones.
local function expectCorrect(library: any, label: string)
	for _, input in { "", "abc", string.rep("\0\255", 700) } do
		assert(hex(library.sha256(input)) == hex(Munire.sha256(input)), `{label}: sha256`)
		assert(hex(library.blake3(input)) == hex(Munire.blake3(input)), `{label}: blake3`)
		assert(library.encoding.base64(input) == Munire.encoding.base64(input), `{label}: base64`)
		assert(
			library.encoding.base64(buffer.fromstring(input)) == Munire.encoding.base64(input),
			`{label}: base64 buffer`
		)
	end
end

do
	local library, calls = load({ base64 = correctBase64 })
	local before = calls.hash
	local beforeBase64 = calls.base64
	expectCorrect(library, "working engine")
	assert(calls.hash == before + 6 and calls.base64 == beforeBase64 + 6, "the engine is used when it works")

	-- HMAC and streaming stay portable.
	before = calls.hash
	library.hmacSha256("key", "message")
	library.newSha256():digest()
	assert(calls.hash == before, "only one-shot hashes use the engine")
end

for _, entry in { "Lite", "init" } do
	local import, calls = fakeRoblox({ base64 = correctBase64 })
	import(entry)
	local first = if entry == "Lite" then "Sha256,Base64" else "Sha256,Blake3,Base64"
	assert(table.concat(calls.encoding, ",") == first, `{entry} first: engine probes at load`)
	local lite, full = import("Lite"), import("init")
	local both = if entry == "Lite" then first .. ",Blake3" else first
	assert(table.concat(calls.encoding, ",") == both, `{entry} first: engine probes run once`)
	assert(lite.sha256 == full.sha256 and lite.encoding.base64 == full.encoding.base64)
	assert(hex(lite.sha256("abc")) == hex(Munire.sha256("abc")))
	assert(lite.encoding.base64("abc") == Munire.encoding.base64("abc"))
	assert(table.concat(calls.encoding, ",") == both .. ",Sha256,Base64", "Lite uses the engine")
end

local faults: { [string]: Options } = {
	["Base64Encode missing"] = {},
	["wrong digest"] = {
		hash = function()
			return buffer.create(32)
		end,
		base64 = correctBase64,
	},
	["digest as a string"] = {
		hash = function(data, algorithm)
			return buffer.tostring(correctHash(data, algorithm))
		end,
		base64 = correctBase64,
	},
	["nil results"] = {
		hash = function()
			return nil
		end,
		base64 = function()
			return nil
		end,
	},
	["every call fails"] = {
		hash = function()
			error("engine error")
		end,
		base64 = function()
			error("engine error")
		end,
	},
	["only some inputs fail"] = {
		hash = function(data, algorithm)
			assert(buffer.len(data) < 100, "input too large")
			return correctHash(data, algorithm)
		end,
		base64 = function(data)
			assert(buffer.len(data) > 0, "input is empty")
			return correctBase64(data)
		end,
	},
	["bad results after the check at load"] = {
		hash = function(data, algorithm)
			local length = buffer.len(data)
			return if length == 0
				then nil
				elseif length == 3 then 12345
				elseif length > 100 then buffer.create(20)
				else correctHash(data, algorithm)
		end,
		base64 = function(data)
			local length = buffer.len(data)
			return if length == 3 then nil elseif length > 100 then buffer.fromstring("short") else correctBase64(data)
		end,
	},
	["no BLAKE3"] = { algorithms = { Sha256 = SHA256 }, base64 = correctBase64 },
	["no algorithms"] = { algorithms = {}, base64 = correctBase64 },
	["no services"] = { services = { EncodingService = false, HttpService = false } },
}
for label, options in faults do
	expectCorrect((load(options)), label)
	local import = fakeRoblox(options)
	local lite = import("Lite")
	for _, input in { "", "abc", string.rep("\0\255", 700) } do
		assert(hex(lite.sha256(input)) == hex(Munire.sha256(input)), `{label}: Lite sha256`)
		assert(lite.encoding.base64(input) == Munire.encoding.base64(input), `{label}: Lite base64`)
	end
end

do
	local library, calls = load({ base64 = correctBase64 })
	local key = string.rep("k", 32)
	local first, second = library.encrypt(key, "message"), library.encrypt(key, "message")
	assert(calls.guid == 2, "each message is salted with a new GUID")
	assert(hex(first) ~= hex(second), "a repeated GUID still leaves the salt unique")
	assert(buffer.tostring(assert(Munire.decrypt(key, first))) == "message", "decrypts elsewhere")
end
local guids: { [string]: () -> any } = {
	["GUID fails"] = function()
		error("engine error")
	end,
	["GUID is nil"] = function()
		return nil
	end,
}
for label, guid in guids do
	local library = load({ guid = guid })
	local key = string.rep("k", 32)
	assert(buffer.tostring(assert(library.decrypt(key, library.encrypt(key, "message")))) == "message", label)
end

print("native spec passed")

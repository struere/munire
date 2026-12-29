--!strict
-- One fresh Luau process per import. Run through startup.py.
type Api = typeof(require("../src/Lite"))
type Call = { name: string, run: (Api) -> buffer | string }

local configuration, action, original = ...
assert(action == "check" or action == "time", "expected check or time")
assert(configuration == "original" or configuration == "full" or configuration == "lite", "unknown configuration")
local path = if configuration == "original" then original elseif configuration == "full" then "../src" else "../src/Lite"
local load = require

local key = buffer.fromstring(string.rep("k", 32))
local data = buffer.fromstring(string.rep("\0\255abcdef", 8))
local large = buffer.fromstring(string.rep("\0\255abcdef", 128))
local aad = "header"

local calls: { Call } = {
	{
		name = "encrypt_decrypt_64b",
		run = function(api)
			return assert(api.decrypt(key, api.encrypt(key, data, aad), aad))
		end,
	},
	{
		name = "sha256_64b",
		run = function(api)
			return api.sha256(data)
		end,
	},
	{
		name = "hmac_sha256_64b",
		run = function(api)
			return api.hmacSha256(key, data)
		end,
	},
	{
		name = "hkdf_sha256_32b",
		run = function(api)
			return api.hkdfSha256(key, nil, "munire startup benchmark", 32)
		end,
	},
	{
		name = "base64_1kib",
		run = function(api)
			return api.encoding.base64(large)
		end,
	},
}

local timed = action == "time"
if timed then
	collectgarbage("collect")
end
local start = if timed then os.clock() else 0
local api: Api = load(path)
local loaded = if timed then os.clock() - start else 0

if not timed then
	for _, call in calls do
		local output = call.run(api)
		print(call.name .. "=" .. api.encoding.hex(output))
	end
	-- Envelope ciphertext is salted. Compare plaintext byte for byte and cross-open
	-- ciphertexts between the original and every current configuration.
	local input = buffer.tostring(data)
	local args = table.pack(...)
	for i = 4, args.n do
		local other = api.encoding.unhex(args[i])
		assert(buffer.tostring(assert(api.decrypt(key, other, aad))) == input, "cross-open differs")
	end
	print("sealed=" .. api.encoding.hex(api.encrypt(key, data, aad)))
	return
end

local function retained(): number
	collectgarbage("collect")
	return gcinfo()
end

local heapLoaded = retained()
start = os.clock()
for _, call in calls do
	call.run(api)
end
local first = os.clock() - start
local heapFirst = retained()

local function emit(metric: string, value: number, unit: string)
	print(string.format("%s,%.9f,%s", metric, value, unit))
end

emit("load", loaded * 1e3, "ms")
emit("heap_loaded", heapLoaded, "KiB")
emit("first_workload", first * 1e6, "us")
emit("heap_first", heapFirst, "KiB")

local WARMUP, SAMPLES, CALLS = 100, 9, 200
for _, call in calls do
	local run = call.run
	for _ = 1, WARMUP do
		run(api)
	end
	local samples: { number } = table.create(SAMPLES)
	for sample = 1, SAMPLES do
		start = os.clock()
		for _ = 1, CALLS do
			run(api)
		end
		samples[sample] = (os.clock() - start) * 1e6 / CALLS
	end
	table.sort(samples)
	emit("warm_" .. call.name, samples[math.ceil(SAMPLES / 2)], "us/call")
end

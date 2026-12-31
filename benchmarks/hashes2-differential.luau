--!strict
-- Phase 2 algorithms (SHA-224, SHA-384, BLAKE2b, HMAC-SHA384, HKDF-SHA512, KMAC128, KMAC256)
-- against rbx-cryptography 6.1.0, checking output equality first and writing compare.luau CSV
-- so benchmarks/report.py summarizes it directly. Run after benchmarks/prepare.py, pinned:
--   luau [--codegen] -O2 benchmarks/hashes2-differential.luau -a [rounds] [ms]
local Munire = require("../src")

local arguments: { string? } = { ... }
local ROUNDS = tonumber(arguments[1] or "15") :: number
local SAMPLE_SECONDS = tonumber(arguments[2] or "60") :: number / 1000
local SIZES = { 64, 1024, 65536 }

local function prepared(path: string): any
	local load = require
	return load("../build/" .. path)
end

local RefSha224 = prepared("compat/Hashing/SHA2/SHA224")
local RefSha384 = prepared("compat/Hashing/SHA2/SHA384")
local RefSha512 = prepared("compat/Hashing/SHA2/SHA512")
local RefKmac = prepared("compat/Hashing/KMAC")

local key = buffer.create(32)
buffer.fill(key, 0, 7)
local salt = buffer.fromstring("salt")
local info = buffer.fromstring("info")
local custom = buffer.fromstring("munire/v1")

type Run = () -> buffer
type Runs = { [string]: Run }

local function quantile(sorted: { number }, fraction: number): number
	local position = 1 + (#sorted - 1) * fraction
	local below = position // 1
	local above = math.min(below + 1, #sorted)
	return sorted[below] + (sorted[above] - sorted[below]) * (position - below)
end

local ORDER = { "munire", "rbx-cryptography" }

local function compare(name: string, size: number?, runs: Runs)
	local expected = buffer.tostring(runs.munire())
	local present: { string } = {}
	local samples: { [string]: { number } } = {}
	for _, library in ORDER do
		local run = runs[library]
		if run then
			assert(buffer.tostring(run()) == expected, `{name}: {library} gives a different result`)
			local start = os.clock()
			repeat
				run()
			until os.clock() - start >= SAMPLE_SECONDS / 2
			table.insert(present, library)
			samples[library] = {}
		end
	end
	for round = 1, ROUNDS do
		for step = 1, #present do
			local library = present[(step + round) % #present + 1]
			local run = runs[library]
			local start = os.clock()
			local count = 0
			repeat
				run()
				count += 1
			until os.clock() - start >= SAMPLE_SECONDS
			table.insert(samples[library], (os.clock() - start) / count * 1e9)
		end
	end
	for _, library in present do
		local values = samples[library]
		table.sort(values)
		print(
			string.format(
				"%s,%s,%s,%d,%.1f,%.1f,%.1f,%.1f,%.1f",
				name,
				if size then tostring(size) else "",
				library,
				ROUNDS,
				values[1],
				quantile(values, 0.25),
				quantile(values, 0.5),
				quantile(values, 0.75),
				values[ROUNDS]
			)
		)
	end
end

print("operation,bytes,library,rounds,min_ns,q1_ns,median_ns,q3_ns,max_ns")
for _, size in SIZES do
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, i % 251)
	end
	compare("SHA-224", size, {
		munire = function()
			return Munire.sha224(data)
		end,
		["rbx-cryptography"] = function()
			return RefSha224.Digest(data)
		end,
	})
	compare("SHA-384", size, {
		munire = function()
			return Munire.sha384(data)
		end,
		["rbx-cryptography"] = function()
			return RefSha384.Digest(data)
		end,
	})
	compare("BLAKE2b", size, {
		munire = function()
			return Munire.blake2b(data)
		end,
	})
	compare("BLAKE2b keyed", size, {
		munire = function()
			return Munire.blake2bKeyed(key, data)
		end,
	})
	compare("HMAC-SHA384", size, {
		munire = function()
			return Munire.hmacSha384(key, data)
		end,
		["rbx-cryptography"] = function()
			return RefSha384.NewHMAC(key).Compute(data)
		end,
	})
	compare("KMAC128", size, {
		munire = function()
			return Munire.kmac128(key, data, 32, custom)
		end,
		["rbx-cryptography"] = function()
			local handle = RefKmac.NewKMAC128(key, custom)
			local tag = handle.Compute(data, 32)
			handle.Clear()
			return tag
		end,
	})
	compare("KMAC256", size, {
		munire = function()
			return Munire.kmac256(key, data, 64, custom)
		end,
		["rbx-cryptography"] = function()
			local handle = RefKmac.NewKMAC256(key, custom)
			local tag = handle.Compute(data, 64)
			handle.Clear()
			return tag
		end,
	})
end

compare("HKDF-SHA512 to 64 bytes", nil, {
	munire = function()
		return Munire.hkdfSha512(key, salt, info, 64)
	end,
	["rbx-cryptography"] = function()
		return RefSha512.HKDF(key, 64, info, salt)
	end,
})
compare("HKDF-SHA512 to 256 bytes", nil, {
	munire = function()
		return Munire.hkdfSha512(key, salt, info, 256)
	end,
	["rbx-cryptography"] = function()
		return RefSha512.HKDF(key, 256, info, salt)
	end,
})

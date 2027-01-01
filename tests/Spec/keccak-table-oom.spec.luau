--!strict
-- The first public matrix squeeze can allocate an interpreter lookup table.
-- Fail that allocation separately from buffer.create, even with a warm Keccak pick.
local Loader = require("../Harness/Loader")
local Kem = require("../../src/MlKem")
local Dsa = require("../../src/MlDsa")

local seed = buffer.fromstring(string.rep("s", 64))
local short = buffer.fromstring(string.rep("r", 32))
local ek, dk = Kem.keyPair(Kem.ML_KEM_768, seed)
local ciphertext = Kem.encapsulate(Kem.ML_KEM_768, ek, short)
local _, sk = Dsa.keyPair(Dsa.ML_DSA_44, short)
local failures = {}

local function check(name: string, operation: string, ...: buffer)
	local made: { buffer } = {}
	local buffers = table.clone(buffer)
	buffers.create = function(n: number): buffer
		local b = buffer.create(n)
		table.insert(made, b)
		return b
	end
	local attempts = 0
	local tables = table.clone(table)
	tables.create = function(n: number, value: any)
		if n == 512 then
			attempts += 1
			if attempts == 1 then
				error("matrix table allocation failed", 0)
			end
		end
		return table.create(n, value)
	end
	local import = Loader.new({ buffer = buffers, table = tables })
	local module = import(name)
	local set = module[if name == "MlKem" then "ML_KEM_768" else "ML_DSA_44"]
	local sha3 = import("Sha3")
	sha3.useKernel("locals")
	sha3.sponge(short, 136, 6, 32)
	assert(attempts == 0, "ordinary hashing built the matrix table")
	local before = {}
	for i, b in made do
		before[i] = buffer.tostring(b)
	end
	local label = name .. "." .. operation
	local ok, err = pcall(module[operation], set, ...)
	assert(not ok and err == "matrix table allocation failed", label)
	for i, b in made do
		if buffer.tostring(b) ~= (before[i] or string.rep("\0", buffer.len(b))) then
			table.insert(failures, `{label} left buffer {i} ({buffer.len(b)} bytes) dirty`)
		end
	end
	local actual = table.pack(module[operation](set, ...))
	sha3.useKernel("buffer")
	local expected = table.pack(module[operation](set, ...))
	assert(attempts == 2 and actual.n == expected.n, label)
	for i = 1, expected.n do
		assert(buffer.tostring(actual[i]) == buffer.tostring(expected[i]), label)
	end
end

check("MlKem", "keyPair", seed)
check("MlKem", "encapsulate", ek, short)
check("MlKem", "decapsulate", dk, ciphertext)
check("MlDsa", "keyPair", short)
check("MlDsa", "sign", sk, seed, buffer.create(0), short)
assert(#failures == 0, table.concat(failures, "\n"))
print("Keccak matrix table allocation failures and retries passed (5 operations)")

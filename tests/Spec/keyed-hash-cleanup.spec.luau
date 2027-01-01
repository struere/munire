--!strict
-- Recording the private buffers also catches a late allocation that strands a key copy
-- or chaining value until collection. Run on source and minified modules under Lune.
local Loader = require("../Harness/Loader")

local made: { buffer } = {}
local failAt = 0
local buffers = table.clone(buffer)
buffers.create = function(size: number): buffer
	if #made + 1 == failAt then
		error("injected allocation failure", 0)
	end
	local b = buffer.create(size)
	table.insert(made, b)
	return b
end
local load = Loader.new({ buffer = buffers })
local blake, sha3 = load("Blake3"), load("Sha3")
local loaded = table.clone(made)
local original = {}
for i, b in loaded do
	original[i] = buffer.tostring(b)
end

local failures = {}
local attempts = 0
local function check(label: string, run: () -> buffer)
	table.clear(made)
	failAt = 0
	local result = run()
	local count = #made
	assert(table.find(made, result), label)
	local function clean(keep: buffer?)
		for i, b in loaded do
			assert(buffer.tostring(b) == original[i], `{label}: module buffer {i} changed`)
		end
		for i, b in made do
			if b ~= keep and buffer.tostring(b) ~= string.rep("\0", buffer.len(b)) then
				table.insert(failures, `{label}: buffer {i} still populated (failure at {failAt})`)
			end
		end
	end
	clean(result)
	for i = 1, count do
		table.clear(made)
		failAt = i
		local ok, err = pcall(run)
		assert(not ok and err == "injected allocation failure", label)
		clean(nil)
		attempts += 1
	end
end

local key = buffer.fromstring(string.rep("k", 32))
local message = buffer.fromstring(string.rep("m", 4 * 1024 + 65))
for _, kernel in { "buffer", "locals" } do
	sha3.useKernel(kernel)
	for _, rate in { 136, 168 } do
		check(`KMAC {kernel} {rate}`, function()
			return sha3.kmac(rate, key, message, 32, key)
		end)
	end
end
for _, size in { 0, 31, 32, 33, 129 } do
	check(`keyed BLAKE3 {size}`, function()
		return blake.keyed(key, message, size)
	end)
end

-- A streaming hasher retains the key on success. Failed construction must leave
-- no key copy, though some of the public IV may already have been written.
failAt = 0
table.clear(made)
blake.newKeyed(key)
for i = 1, #made do
	table.clear(made)
	failAt = i
	local ok, err = pcall(blake.newKeyed, key)
	assert(not ok and err == "injected allocation failure")
	for _, b in made do
		assert(not string.find(buffer.tostring(b), buffer.tostring(key), 1, true), `newKeyed: key left at failure {i}`)
	end
	attempts += 1
end
assert(#failures == 0, table.concat(failures, "\n"))
print(`Keyed hash cleanup passed ({attempts} allocation failures)`)

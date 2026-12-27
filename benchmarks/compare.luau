--!strict
-- Prepare the reference inputs before running. See benchmarks/README.md.
local M = require("../src")
local function dependency(path: string): any
	local loadModule = require
	return loadModule("../build/" .. path)
end
local previous = dependency("OldAesGcm")
local old256 = dependency("OldSha256")
local old512 = dependency("OldSha512")
local oldBlake = dependency("OldBlake3")
local function reference(path: string): any
	return dependency("compat/" .. path)
end
local aes = reference("Encryption/AES")
local sha256 = reference("Hashing/SHA2/SHA256").Digest
local sha512 = reference("Hashing/SHA2/SHA512").Digest
local blake3 = reference("Hashing/Blake3").Digest
local key, nonce, aad = buffer.create(32), buffer.create(12), buffer.create(0)
local counter = 0
local function advance()
	counter += 1
	buffer.writeu32(nonce, 0, counter)
end
type Run = () -> buffer
local function sample(run: Run, size: number): number
	local start = os.clock()
	local count = 0
	repeat
		run()
		count += 1
	until os.clock() - start >= 0.08
	return count * size / 1048576 / (os.clock() - start)
end
local function compare(name: string, size: number, runs: { Run })
	local results: { { number } } = {}
	local initial = counter
	local expected = buffer.tostring(runs[1]())
	for i, run in runs do
		counter = initial
		assert(buffer.tostring(run()) == expected, name .. " output mismatch")
		results[i] = {}
	end
	for _, run in runs do
		for _ = 1, 5 do
			run()
		end
	end
	for round = 1, 6 do
		for j = 1, #runs do
			local i = (j + round - 2) % #runs + 1
			results[i][round] = sample(runs[i], size)
		end
	end
	for i, times in results do
		table.sort(times)
		print(
			string.format(
				"%s,%d,%s,%.3f,%.3f,%.3f",
				name,
				size,
				({ "Munire", "rbx-cryptography", "f8c8a88" })[i],
				times[1],
				(times[3] + times[4]) / 2,
				times[6]
			)
		)
	end
end
print("operation,bytes,library,min_MiB_s,median_MiB_s,max_MiB_s")
for _, size in { 64, 1024, 65536 } do
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, i % 251)
	end
	compare("SHA-256", size, {
		function()
			return M.sha256(data)
		end,
		function()
			return sha256(data)
		end,
		function()
			return old256.hash(data)
		end,
	})
	compare("SHA-512", size, {
		function()
			return M.sha512(data)
		end,
		function()
			return sha512(data)
		end,
		function()
			return old512.hash(data)
		end,
	})
	compare("BLAKE3", size, {
		function()
			return M.blake3(data)
		end,
		function()
			return blake3(data)
		end,
		function()
			return oldBlake.hash(data)
		end,
	})
	local function seal(api: typeof(M.aesgcm)): buffer
		advance()
		return api.seal(key, nonce, data, aad)
	end
	-- Check the same nonce before timing. Timed operations advance it independently.
	local function other(): buffer
		advance()
		local cipher = aes.New(key)
		local ciphertext, tag = cipher.Encrypt(data, nonce, aad)
		local out = buffer.create(size + 16)
		buffer.copy(out, 0, ciphertext)
		buffer.copy(out, size, tag)
		return out
	end
	compare("AES-256-GCM seal", size, {
		function()
			return seal(M.aesgcm)
		end,
		other,
		function()
			return seal(previous)
		end,
	})
end

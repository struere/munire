--!strict
local M = require("../src")
local data = buffer.create(65536)
for i = 0, buffer.len(data) - 1 do
	buffer.writeu8(data, i, i % 251)
end
local key, nonce, aad = buffer.create(32), buffer.create(12), buffer.create(0)
local counter = 0
local function seal(): buffer
	counter += 1
	buffer.writeu32(nonce, 0, counter)
	return M.chacha20poly1305.seal(key, nonce, data, aad)
end
local sealed = seal()
local savedNonce = buffer.fromstring(buffer.tostring(nonce))
local function measure(name: string, operation: () -> buffer)
	for _ = 1, 5 do
		operation()
	end
	local samples = {}
	for i = 1, 7 do
		local begin = os.clock()
		local total = 0
		repeat
			operation()
			total += 1
		until os.clock() - begin >= 0.1
		samples[i] = total / 16 / (os.clock() - begin)
	end
	table.sort(samples)
	print(string.format("%s,%.2f,%.2f,%.2f", name, samples[1], samples[4], samples[7]))
end
print("operation,min_MiB_s,median_MiB_s,max_MiB_s")
measure("SHA-256", function()
	return M.sha256(data)
end)
measure("SHA-512", function()
	return M.sha512(data)
end)
measure("BLAKE2s", function()
	return M.blake2s(data)
end)
measure("BLAKE3", function()
	return M.blake3(data)
end)
measure("HMAC-SHA256", function()
	return M.hmacSha256(key, data)
end)
measure("HMAC-SHA512", function()
	return M.hmacSha512(key, data)
end)
measure("ChaCha20-Poly1305 seal", seal)
measure("ChaCha20-Poly1305 open", function()
	return assert(M.chacha20poly1305.open(key, savedNonce, sealed, aad))
end)

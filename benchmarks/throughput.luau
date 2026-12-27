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
local function measure(name: string, operation: () -> unknown, latency: boolean?)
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
		local elapsed = os.clock() - begin
		samples[i] = if latency then 1000 * elapsed / total else total / 16 / elapsed
	end
	table.sort(samples)
	print(
		string.format(
			"%s,%s,%.3f,%.3f,%.3f",
			name,
			if latency then "ms/op" else "MiB/s",
			samples[1],
			samples[4],
			samples[7]
		)
	)
end
print("operation,unit,min,median,max")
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

local function aesSeal(): buffer
	counter += 1
	buffer.writeu32(nonce, 0, counter)
	return M.aesgcm.seal(key, nonce, data, aad)
end
local aesSealed = aesSeal()
local aesNonce = buffer.fromstring(buffer.tostring(nonce))
measure("AES-256-GCM seal", aesSeal)
measure("AES-256-GCM open", function()
	return assert(M.aesgcm.open(key, aesNonce, aesSealed, aad))
end)

local message = buffer.create(64)
local public = M.ed25519.publicKey(key)
local signature = M.ed25519.sign(key, message)
local peer = M.x25519.publicKey(buffer.fromstring(string.rep("x", 32)))
measure("Ed25519 public key", function()
	return M.ed25519.publicKey(key)
end, true)
measure("Ed25519 sign", function()
	return M.ed25519.sign(key, message)
end, true)
measure("Ed25519 verify", function()
	return assert(M.ed25519.verify(public, message, signature))
end, true)
measure("X25519 public key", function()
	return M.x25519.publicKey(key)
end, true)
measure("X25519 agreement", function()
	return assert(M.x25519.sharedSecret(key, peer))
end, true)

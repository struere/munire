--!strict
-- Prints the best time of each hot operation, for tools/lib/native.luau.
local Munire = require("../../src")

local data, key, nonce = buffer.create(4096), buffer.create(32), buffer.create(12)
local peer = Munire.x25519.publicKey(string.rep("p", 32))
local signature = Munire.ed25519.sign(key, "message")
local publicKey = Munire.ed25519.publicKey(key)

local operations: { { name: string, run: () -> () } } = {}
local function add(name: string, run: () -> ())
	table.insert(operations, { name = name, run = run })
end
for _, name in { "sha256", "sha512", "blake2s", "blake3" } do
	local hash = (Munire :: any)[name]
	add(name, function()
		hash(data)
	end)
end
add("chacha20poly1305", function()
	Munire.chacha20poly1305.seal(key, nonce, data)
end)
add("aesgcm", function()
	Munire.aesgcm.seal(key, nonce, data)
end)
add("base64", function()
	Munire.encoding.base64(data)
end)
add("x25519", function()
	Munire.x25519.sharedSecret(key, peer)
end)
add("ed25519-sign", function()
	Munire.ed25519.sign(key, "message")
end)
add("ed25519-verify", function()
	Munire.ed25519.verify(publicKey, "message", signature)
end)

for _, operation in operations do
	operation.run()
	local best = math.huge
	for _ = 1, 8 do
		local start = os.clock()
		operation.run()
		best = math.min(best, os.clock() - start)
	end
	print(string.format("%s=%.9f", operation.name, best))
end

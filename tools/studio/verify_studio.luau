--!strict
-- Roblox Studio check for Munire. Nothing outside Roblox can run the engine calls behind
-- sha256, blake3 and encoding.base64, so this compares them with the portable code.
-- Insert Munire.rbxm or Munire-source.rbxm into ReplicatedStorage, then paste this
-- into a Script or the Studio Command Bar. Repeat in a fresh session for the other model.

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local model = ReplicatedStorage:WaitForChild("Munire") :: ModuleScript
local Lite = require(model:WaitForChild("Lite") :: ModuleScript)
local Munire = require(model)

local hex = Lite.encoding.hex
assert(Lite.VERSION == Munire.VERSION and Lite.sha256 == Munire.sha256)
assert(Lite.encoding == Munire.encoding and Lite.checksum == Munire.checksum)
assert(table.isfrozen(Lite))

local function pattern(length: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, (i * 173 + length) % 256)
	end
	return data
end

-- Streaming hashes and Base64URL never use the engine.
local lengths = { 1023, 1024, 1025, 65537, 1048576 }
for length = 0, 256 do
	table.insert(lengths, length)
end
for _, length in lengths do
	local data = pattern(length)
	local sha256, blake3 = Lite.newSha256(), Munire.newBlake3()
	sha256:update(data)
	blake3:update(data)
	assert(hex(Lite.sha256(data)) == hex(sha256:digest()), `sha256 differs at {length} bytes`)
	assert(hex(Munire.blake3(data)) == hex(blake3:digest()), `blake3 differs at {length} bytes`)
	local unpadded = string.gsub(Lite.encoding.base64(data), "=", "")
	local url = string.gsub(string.gsub(unpadded, "%+", "-"), "/", "_")
	assert(url == Lite.encoding.base64url(data), `base64 differs at {length} bytes`)
end
assert(hex(Munire.sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

local key = pattern(32)
local sealed = Munire.encrypt(key, "message", "header")
assert(buffer.tostring(assert(Lite.decrypt(key, sealed, "header"))) == "message")
assert(Lite.decrypt(key, sealed, "other") == nil)
local liteSealed = Lite.encrypt(key, "message")
assert(buffer.tostring(assert(Munire.decrypt(key, liteSealed))) == "message")
assert(hex(liteSealed) ~= hex(Munire.encrypt(key, "message")))

local publicKey = Munire.ed25519.publicKey(key)
assert(Munire.ed25519.verify(publicKey, "message", Munire.ed25519.sign(key, "message")))
assert(not Munire.ed25519.verify(publicKey, "other", Munire.ed25519.sign(key, "message")))

print(`Munire {Munire.VERSION} and Lite Studio check passed over {#lengths} lengths`)

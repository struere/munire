--!strict
-- Roblox Studio check for Munire. Nothing outside Roblox can run the engine calls behind
-- sha256, blake3 and encoding.base64, so this compares them with the portable code.
-- Paste into a Script or the Studio Command Bar with Munire in ReplicatedStorage.

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Munire = require(ReplicatedStorage:WaitForChild("Munire"))

local hex = Munire.encoding.hex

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
	local sha256, blake3 = Munire.newSha256(), Munire.newBlake3()
	sha256:update(data)
	blake3:update(data)
	assert(hex(Munire.sha256(data)) == hex(sha256:digest()), `sha256 differs at {length} bytes`)
	assert(hex(Munire.blake3(data)) == hex(blake3:digest()), `blake3 differs at {length} bytes`)
	local unpadded = string.gsub(Munire.encoding.base64(data), "=", "")
	local url = string.gsub(string.gsub(unpadded, "%+", "-"), "/", "_")
	assert(url == Munire.encoding.base64url(data), `base64 differs at {length} bytes`)
end
assert(hex(Munire.sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

local key = pattern(32)
local sealed = Munire.encrypt(key, "message", "header")
assert(buffer.tostring(assert(Munire.decrypt(key, sealed, "header"))) == "message")
assert(Munire.decrypt(key, sealed, "other") == nil)
assert(hex(Munire.encrypt(key, "message")) ~= hex(Munire.encrypt(key, "message")))

local publicKey = Munire.ed25519.publicKey(key)
assert(Munire.ed25519.verify(publicKey, "message", Munire.ed25519.sign(key, "message")))
assert(not Munire.ed25519.verify(publicKey, "other", Munire.ed25519.sign(key, "message")))

print(`Munire {Munire.VERSION} Studio check passed over {#lengths} lengths`)

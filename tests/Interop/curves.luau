--!strict
-- Prints deterministic Ed25519 and X25519 results for tests/Interop/curves.mjs to check.
local Munire = require("../../src")

local E, X, hex = Munire.ed25519, Munire.x25519, Munire.encoding.hex

local function pattern(length: number, seed: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, (seed + 173 * i) % 256)
	end
	return data
end

local function filled(value: number): buffer
	local data = buffer.create(32)
	buffer.fill(data, 0, value)
	return data
end

local function check(length: number, seed: buffer, a: buffer, b: buffer)
	local message = pattern(length, 45)
	local publicKey = E.publicKey(seed)
	local signature = E.sign(seed, message)
	assert(E.verify(publicKey, message, signature))
	local verifier = assert(E.prepare(publicKey))
	-- The first call checks as verify does, and the second uses the comb it then builds.
	assert(verifier(message, signature) and verifier(message, signature))
	local aPublic, bPublic = X.publicKey(a), X.publicKey(b)
	local secret = assert(X.sharedSecret(a, bPublic))
	assert(hex(secret) == hex(assert(X.sharedSecret(b, aPublic))))
	print(table.concat({
		tostring(length),
		hex(seed),
		hex(a),
		hex(b),
		hex(publicKey),
		hex(signature),
		hex(aPublic),
		hex(bPublic),
		hex(secret),
	}, "|"))
end

for i, length in { 0, 1, 31, 32, 63, 64, 111, 112, 127, 128, 129, 255, 1024, 4097 } do
	check(length, pattern(32, i), pattern(32, i + 40), pattern(32, i + 80))
end
-- Keys at the extremes, and with a single set bit anywhere.
for _, value in { 0, 1, 127, 128, 254, 255 } do
	check(value, filled(value), filled(value), filled(255 - value))
end
for bit = 0, 255, 5 do
	local key = buffer.create(32)
	buffer.writebits(key, bit, 1, 1)
	check(bit, key, key, pattern(32, bit))
end

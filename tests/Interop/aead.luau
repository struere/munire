--!strict
-- Prints deterministic ciphertexts for tests/Interop/aead.mjs to check, and round-trips them.
local Munire = require("../../src")
local Envelope = require("../../src/Envelope")

local hex = Munire.encoding.hex

local function pattern(length: number, seed: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, (seed + 173 * i) % 256)
	end
	return data
end

local ciphers: { { cipher: Munire.Aead, key: number, nonce: number } } = {
	{ cipher = Munire.chacha20poly1305, key = 32, nonce = 12 },
	{ cipher = Munire.aesgcm, key = 16, nonce = 12 },
	{ cipher = Munire.aesgcm, key = 24, nonce = 12 },
	{ cipher = Munire.aesgcm, key = 32, nonce = 12 },
	{ cipher = Munire.xchacha20poly1305, key = 32, nonce = 24 },
}

local function check(length: number, extra: number)
	local data, aad = pattern(length, 13), pattern(extra, 45)
	for _, entry in ciphers do
		local key, nonce = pattern(entry.key, 27), pattern(entry.nonce, 2)
		buffer.writeu32(nonce, 0, length)
		buffer.writeu32(nonce, 4, extra)
		local sealed = entry.cipher.seal(key, nonce, data, aad)
		assert(buffer.tostring(assert(entry.cipher.open(key, nonce, sealed, aad))) == buffer.tostring(data))
		print(hex(sealed))
	end
	-- The public function salts the nonce, so reach behind it for a fixed result.
	local key = pattern(32, 27)
	local sealed = Envelope.seal(key, data, aad, pattern(9, 200))
	assert(buffer.tostring(assert(Munire.decrypt(key, sealed, aad))) == buffer.tostring(data))
	print(hex(sealed))
end

for length = 0, 256 do
	check(length, length % 67)
end
for _, length in { 1023, 1024, 1025, 65537 } do
	check(length, length % 67)
end
-- Splits around the size where AES-GCM switches tables.
for _, total in { 1023, 1024, 1025 } do
	for _, length in { 0, 1, 511, 1008, 1023 } do
		check(length, total - length)
	end
end

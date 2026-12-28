--!strict
-- Prints deterministic AEAD ciphertexts at edge plaintext and AAD lengths for
-- tests/Interop/edge_aead.mjs to check against Node's OpenSSL and round-trips open().
local Munire = require("../../src")

local hex = Munire.encoding.hex

local SIZES = {
	0,
	1,
	2,
	3,
	15,
	16,
	31,
	32,
	33,
	55,
	56,
	63,
	64,
	65,
	111,
	112,
	127,
	128,
	255,
	1000,
	1024,
	1025,
	2048,
	4097,
	65535,
	65536,
}

local AAD_SIZES = { 0, 1, 16, 17 }

local function pattern(length: number, seed: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, (seed + 173 * i) % 256)
	end
	return data
end

local ciphers: { { cipher: Munire.Aead, key: number, nonce: number } } = {
	{ cipher = Munire.chacha20poly1305, key = 32, nonce = 12 },
	{ cipher = Munire.xchacha20poly1305, key = 32, nonce = 24 },
	{ cipher = Munire.aesgcm, key = 16, nonce = 12 },
	{ cipher = Munire.aesgcm, key = 24, nonce = 12 },
	{ cipher = Munire.aesgcm, key = 32, nonce = 12 },
}

for _, length in SIZES do
	local data = pattern(length, 13)
	for _, aadLen in AAD_SIZES do
		local aad = pattern(aadLen, 45)
		for _, entry in ciphers do
			local key, nonce = pattern(entry.key, 27), pattern(entry.nonce, 2)
			buffer.writeu32(nonce, 0, length)
			buffer.writeu32(nonce, 4, aadLen)
			local sealed = entry.cipher.seal(key, nonce, data, aad)
			local opened = entry.cipher.open(key, nonce, sealed, aad)
			assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(data))
			print(hex(sealed))
		end
	end
end

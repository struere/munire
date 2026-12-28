--!strict
-- Prints deterministic ChaCha8/12/20 AEAD and stream outputs for tests/Interop/chacha.py to
-- check against an independent RFC 8439 reference and committed RustCrypto vectors.
local Munire = require("../../src")

local hex = Munire.encoding.hex

local function pattern(length: number, seed: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, (seed + 173 * i) % 256)
	end
	return data
end

local aeads: { Munire.Aead } = {
	Munire.chacha8poly1305,
	Munire.chacha12poly1305,
	Munire.chacha20poly1305,
}
local streams: { Munire.StreamCipher } = {
	Munire.chacha8,
	Munire.chacha12,
	Munire.chacha20,
}

-- AEAD sweep across Poly1305 and ChaCha block boundaries
for _, length in { 0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025, 4096 } do
	for _, extra in { 0, 1, 15, 16, 17, 64 } do
		local key, nonce = pattern(32, 27), pattern(12, 2)
		buffer.writeu32(nonce, 0, length)
		buffer.writeu32(nonce, 4, extra)
		local data, aad = pattern(length, 13), pattern(extra, 45)
		for _, aead in aeads do
			local sealed = aead.seal(key, nonce, data, aad)
			assert(buffer.tostring(assert(aead.open(key, nonce, sealed, aad))) == buffer.tostring(data))
			print(hex(sealed))
		end
	end
end

-- Stream sweep including high counters around 2^32 - 1
for _, case in
	{
		{ len = 0, counter = 0 },
		{ len = 1, counter = 0 },
		{ len = 63, counter = 0 },
		{ len = 64, counter = 0 },
		{ len = 65, counter = 0 },
		{ len = 127, counter = 1 },
		{ len = 128, counter = 42 },
		{ len = 129, counter = 42 },
		{ len = 255, counter = 7 },
		{ len = 256, counter = 7 },
		{ len = 257, counter = 7 },
		{ len = 1024, counter = 100 },
		{ len = 128, counter = 0xfffffffe },
		{ len = 64, counter = 0xffffffff },
		{ len = 1, counter = 0xffffffff },
	}
do
	local key, nonce = pattern(32, 91), pattern(12, 19)
	buffer.writeu32(nonce, 0, case.len)
	buffer.writeu32(nonce, 4, case.counter)
	local data = pattern(case.len, 77)
	for _, stream in streams do
		local out = stream.xor(key, nonce, data, case.counter)
		assert(buffer.tostring(stream.xor(key, nonce, out, case.counter)) == buffer.tostring(data))
		print(hex(out))
	end
end

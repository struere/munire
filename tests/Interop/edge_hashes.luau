--!strict
-- Prints deterministic digests, MACs, HKDF outputs, and Base64/Base64url encodings at edge
-- lengths for tests/Interop/edge_hashes.py to check against independent Python references.
local M = require("../../src")
local E = M.encoding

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
	2049,
	3072,
	4097,
	65535,
	65536,
}

local HKDF_LENGTHS = { 0, 1, 32, 33, 64, 255 * 32 }

local function pattern(size: number, seed: number): buffer
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, (i * 173 + seed) % 256)
	end
	return data
end

for _, size in SIZES do
	local data = pattern(size, 19)
	local key = pattern(if size % 133 == 0 then 32 else size % 133, 243)
	local salt = pattern(size % 71, 97)
	local b64 = E.base64(data)
	local b64u = E.base64url(data)
	assert(buffer.tostring(E.unbase64(b64)) == buffer.tostring(data), `unbase64 round-trip size={size}`)
	assert(buffer.tostring(E.unbase64url(b64u)) == buffer.tostring(data), `unbase64url round-trip size={size}`)

	local fields = {
		tostring(size),
		E.hex(M.sha256(data)),
		E.hex(M.sha512(data)),
		E.hex(M.blake2s(data)),
		E.hex(M.blake3(data)),
		E.hex(M.hmacSha256(key, data)),
		E.hex(M.hmacSha512(key, data)),
	}
	for _, outLen in HKDF_LENGTHS do
		table.insert(fields, E.hex(M.hkdfSha256(data, salt, "edge-context", outLen)))
	end
	table.insert(fields, b64)
	table.insert(fields, b64u)
	print(table.concat(fields, "|"))
end

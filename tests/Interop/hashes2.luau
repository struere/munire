--!strict
-- The phase 2 hashes and MACs through the public API, for tests/Interop/hashes2.py.
local M = require("../../src")
local E = M.encoding
local function pattern(size: number, seed: number): buffer
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, (i * 173 + seed) % 256)
	end
	return data
end

local function check(size: number)
	local data = pattern(size, 19)
	local key = pattern(size % 133, 243)
	local blakeKey = pattern(size % 64 + 1, 7)
	local blakeLength = size % 64 + 1
	local wide = M.newSha384()
	local blake = M.newBlake2b(blakeLength)
	local offset = 0
	for _, length in { 0, 1, 54, 8, 1, 65, 128, 127, size } do
		local count = math.min(size - offset, length)
		local chunk = buffer.create(count)
		buffer.copy(chunk, 0, data, offset, count)
		wide:update(chunk)
		blake:update(chunk)
		offset += count
		local prefix = buffer.create(offset)
		buffer.copy(prefix, 0, data, 0, offset)
		assert(E.hex(wide:digest()) == E.hex(M.sha384(prefix)))
		assert(E.hex(blake:digest()) == E.hex(M.blake2b(prefix, blakeLength)))
	end
	print(table.concat({
		tostring(size),
		E.hex(M.sha224(data)),
		E.hex(M.sha384(data)),
		E.hex(M.hmacSha384(key, data)),
		E.hex(M.hkdfSha512(data, key, "context", size % 200)),
		E.hex(M.blake2b(data)),
		E.hex(M.blake2b(data, blakeLength)),
		E.hex(M.blake2bKeyed(blakeKey, data, blakeLength)),
	}, "|"))
end
for size = 0, 300 do
	check(size)
end
for _, size in { 1000, 1024, 1025, 2048, 4095, 4096, 4097, 65535, 65536, 65537 } do
	check(size)
end

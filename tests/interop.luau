--!strict
local M = require("../src")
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
	local digest = E.hex(M.sha256(data))
	local stream = M.newSha256()
	local offset = 0
	for _, length in { 0, 1, 54, 8, 1, 65, 128, size } do
		local count = math.min(size - offset, length)
		local chunk = buffer.create(count)
		buffer.copy(chunk, 0, data, offset, count)
		stream:update(chunk)
		offset += count
		local prefix = buffer.create(offset)
		buffer.copy(prefix, 0, data, 0, offset)
		assert(E.hex(stream:digest()) == E.hex(M.sha256(prefix)))
	end
	assert(E.hex(stream:digest()) == digest)
	assert(buffer.tostring(E.unhex(E.hex(data))) == buffer.tostring(data))
	local encoded, url = E.base64(data), E.base64url(data)
	assert(buffer.tostring(E.unbase64(encoded)) == buffer.tostring(data))
	assert(buffer.tostring(E.unbase64url(url)) == buffer.tostring(data))
	print(table.concat({
		tostring(size),
		digest,
		E.hex(M.hmacSha256(key, data)),
		tostring(M.checksum.crc32(data)),
		tostring(M.checksum.adler32(data)),
		encoded,
		url,
	}, "|"))
end
for size = 0, 300 do
	check(size)
end
for _, size in { 4095, 4096, 4097, 65537 } do
	check(size)
end

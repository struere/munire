--!strict
local M = require("../../src")
local hex = M.encoding.hex

local function stream(hasher: M.Hasher, data: buffer, rate: number): string
	local offset = 0
	local size = buffer.len(data)
	for _, length in { 0, 1, rate - 2, 1, rate, rate + 1, 0, size } do
		local count = math.min(length, size - offset)
		local chunk = buffer.create(count)
		buffer.copy(chunk, 0, data, offset, count)
		hasher:update(chunk)
		offset += count
		if offset == rate - 1 then
			local prefix = buffer.readstring(data, 0, offset)
			assert(M.equal(hasher:digest(), if rate == 136 then M.sha3_256(prefix) else M.sha3_512(prefix)))
		end
	end
	return hex(hasher:digest())
end

local function check(size: number)
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, (i * 173 + 19) % 256)
	end
	local results = {
		tostring(size),
		hex(M.sha3_224(data)),
		hex(M.sha3_256(data)),
		hex(M.sha3_384(data)),
		hex(M.sha3_512(data)),
		stream(M.newSha3_256(), data, 136),
		stream(M.newSha3_512(), data, 72),
	}
	for _, rate in { 168, 136 } do
		local shake: (M.Bytes, number) -> buffer = if rate == 168 then M.shake128 else M.shake256
		for _, length in { 0, 1, 31, 32, rate - 1, rate, rate + 1, 2 * rate + 5, 1000 } do
			table.insert(results, hex(shake(data, length)))
		end
	end
	print(table.concat(results, "|"))
end

local sizes: { [number]: boolean } = { [1000] = true, [4096] = true, [65536] = true }
for size = 0, 300 do
	sizes[size] = true
end
for _, rate in { 72, 104, 136, 144, 168 } do
	for blocks = 1, 4 do
		for delta = -1, 1 do
			sizes[rate * blocks + delta] = true
		end
	end
end
local ordered: { number } = {}
for size in sizes do
	table.insert(ordered, size)
end
table.sort(ordered)
for _, size in ordered do
	check(size)
end

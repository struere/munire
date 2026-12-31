--!strict

local Blake2b = require("../../src/Blake2b")

local function bytes(size: number, step: number, start: number): buffer
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, (i * step + start) % 256)
	end
	return data
end

local function hex(data: buffer): string
	local pieces = table.create(buffer.len(data))
	for i = 0, buffer.len(data) - 1 do
		pieces[i + 1] = string.format("%02x", buffer.readu8(data, i))
	end
	return table.concat(pieces)
end

local function run(size: number, keyLength: number, digestLength: number)
	local data, key = bytes(size, 173, 19), bytes(keyLength, 79, 231)
	local oneShot = Blake2b.hash(data, digestLength, key)
	local stream = Blake2b.new(digestLength, key)
	local offset = 0
	for _, length in { 0, 1, 126, 1, 128, 129, 0, size } do
		local count = math.min(length, size - offset)
		stream:update(buffer.readstring(data, offset, count))
		offset += count
	end
	print(string.format("%d|%d|%d|%s|%s", size, keyLength, digestLength, hex(oneShot), hex(stream:digest())))
end

for size = 0, 300 do
	run(size, (size * 17) % 65, 1 + (size * 29) % 64)
end
for _, size in { 0, 127, 128, 129, 255, 256, 257, 383, 384, 385, 511, 512, 513, 1000, 4096, 65536 } do
	for _, keyLength in { 0, 1, 32, 63, 64 } do
		for _, digestLength in { 1, 16, 32, 63, 64 } do
			run(size, keyLength, digestLength)
		end
	end
end

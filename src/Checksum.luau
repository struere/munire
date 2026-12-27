--!strict
--!native
--!optimize 2
-- Non-cryptographic checksums, compatible with zlib.
local lookup: { number } = table.create(256, 0)
for byte = 0, 255 do
	local crc = byte
	for _ = 1, 8 do
		local mask = if bit32.band(crc, 1) == 1 then 0xedb88320 else 0
		crc = bit32.bxor(bit32.rshift(crc, 1), mask)
	end
	lookup[byte + 1] = crc
end

local function crc32(data: buffer): number
	local crc = 0xffffffff
	for i = 0, buffer.len(data) - 1 do
		local index = bit32.band(bit32.bxor(crc, buffer.readu8(data, i)), 255)
		crc = bit32.bxor(bit32.rshift(crc, 8), lookup[index + 1])
	end
	return bit32.bnot(crc)
end

local function adler32(data: buffer): number
	local a, b = 1, 0
	local size = buffer.len(data)
	for start = 0, size - 1, 4096 do
		for i = start, math.min(start + 4096, size) - 1 do
			a += buffer.readu8(data, i)
			b += a
		end
		a, b = a % 65521, b % 65521
	end
	return b * 65536 + a
end

return table.freeze({ crc32 = crc32, adler32 = adler32 })

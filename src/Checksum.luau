--!strict
--!native
--!optimize 2
-- Non-cryptographic checksums, compatible with zlib.

local band, bxor, bnot, lshift, rshift = bit32.band, bit32.bxor, bit32.bnot, bit32.lshift, bit32.rshift
local extract = bit32.extract
local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32

-- Largest block that keeps Adler-32 accumulators inside 32 bits before modulo.
local ADLER_NMAX = 5552

-- Slicing-by-8 CRC-32 tables (8 KiB) are built on first use to keep module load cheap.
local crcTables: buffer? = nil

local function getCrcTables(): buffer
	local cached = crcTables
	if cached then
		return cached
	end
	local tableBuf = buffer.create(8 * 1024)
	for byte = 0, 255 do
		local crc = byte
		for _ = 1, 8 do
			local mask = if band(crc, 1) == 1 then 0xedb88320 else 0
			crc = bxor(rshift(crc, 1), mask)
		end
		writeu32(tableBuf, byte * 4, crc)
	end
	for slice = 1, 7 do
		local prev = (slice - 1) * 1024
		local cur = slice * 1024
		for byte = 0, 255 do
			local crc = readu32(tableBuf, prev + byte * 4)
			writeu32(tableBuf, cur + byte * 4, bxor(rshift(crc, 8), readu32(tableBuf, band(crc, 0xff) * 4)))
		end
	end
	crcTables = tableBuf
	return tableBuf
end

local function crc32(data: buffer): number
	local size = buffer.len(data)
	if size == 0 then
		return 0
	end
	local tableBuf = getCrcTables()
	local crc = 0xffffffff
	local i = 0
	while i <= size - 8 do
		local lo = bxor(crc, readu32(data, i))
		local hi = readu32(data, i + 4)
		-- Native Luau inlines bit32.bxor with up to five arguments.
		local low = bxor(
			readu32(tableBuf, extract(lo, 0, 8) * 4 + 7168),
			readu32(tableBuf, extract(lo, 8, 8) * 4 + 6144),
			readu32(tableBuf, extract(lo, 16, 8) * 4 + 5120),
			readu32(tableBuf, extract(lo, 24, 8) * 4 + 4096)
		)
		crc = bxor(
			low,
			readu32(tableBuf, extract(hi, 0, 8) * 4 + 3072),
			readu32(tableBuf, extract(hi, 8, 8) * 4 + 2048),
			readu32(tableBuf, extract(hi, 16, 8) * 4 + 1024),
			readu32(tableBuf, extract(hi, 24, 8) * 4)
		)
		i += 8
	end
	while i < size do
		crc = bxor(rshift(crc, 8), readu32(tableBuf, lshift(band(bxor(crc, readu8(data, i)), 0xff), 2)))
		i += 1
	end
	return bnot(crc)
end

local function adler32(data: buffer): number
	local a, b = 1, 0
	local size = buffer.len(data)
	local i = 0
	while i < size do
		local chunkEnd = if i + ADLER_NMAX < size then i + ADLER_NMAX else size
		local unrollEnd = chunkEnd - 8
		-- Running sums avoid extra multiplications that hurt the interpreter.
		while i <= unrollEnd do
			a += readu8(data, i)
			b += a
			a += readu8(data, i + 1)
			b += a
			a += readu8(data, i + 2)
			b += a
			a += readu8(data, i + 3)
			b += a
			a += readu8(data, i + 4)
			b += a
			a += readu8(data, i + 5)
			b += a
			a += readu8(data, i + 6)
			b += a
			a += readu8(data, i + 7)
			b += a
			i += 8
		end
		while i < chunkEnd do
			a += readu8(data, i)
			b += a
			i += 1
		end
		a %= 65521
		b %= 65521
	end
	return b * 65536 + a
end

return table.freeze({ crc32 = crc32, adler32 = adler32 })

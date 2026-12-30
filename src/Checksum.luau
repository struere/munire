--!strict
--!native
--!optimize 2
-- Non-cryptographic checksums, compatible with zlib.

local band, bxor, bnot, lshift, rshift = bit32.band, bit32.bxor, bit32.bnot, bit32.lshift, bit32.rshift
local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32

-- Largest block that keeps Adler-32 accumulators inside 32 bits before modulo.
local ADLER_NMAX = 5552

-- Slicing-by-8 CRC-32 tables (8 KiB) are built on first use to keep module load cheap.
-- Table k advances a byte past k more bytes. Each has its own buffer, so that a lookup
-- needs no base offset.
local crcTables: { buffer }? = nil

local function getCrcTables(): { buffer }
	local cached = crcTables
	if cached then
		return cached
	end
	local first = buffer.create(1024)
	for byte = 0, 255 do
		local crc = byte
		for _ = 1, 8 do
			local mask = if band(crc, 1) == 1 then 0xedb88320 else 0
			crc = bxor(rshift(crc, 1), mask)
		end
		writeu32(first, byte * 4, crc)
	end
	local tables = { first }
	for slice = 2, 8 do
		local previous, current = tables[slice - 1], buffer.create(1024)
		for at = 0, 1020, 4 do
			local crc = readu32(previous, at)
			writeu32(current, at, bxor(rshift(crc, 8), readu32(first, band(crc, 0xff) * 4)))
		end
		tables[slice] = current
	end
	crcTables = tables
	return tables
end

local function crc32(data: buffer): number
	local size = buffer.len(data)
	if size == 0 then
		return 0
	end
	local tables = getCrcTables()
	local t0, t1, t2, t3 = tables[1], tables[2], tables[3], tables[4]
	local t4, t5, t6, t7 = tables[5], tables[6], tables[7], tables[8]
	local crc = 0xffffffff
	local i = 0
	while i <= size - 8 do
		local lo = bxor(crc, readu32(data, i))
		local hi = readu32(data, i + 4)
		-- Native Luau inlines bit32.bxor with up to five arguments. Offsets come straight from
		-- bit32: arithmetic on them goes through floats, which halves native speed on x64.
		local low = bxor(
			readu32(t7, lshift(band(lo, 0xff), 2)),
			readu32(t6, band(rshift(lo, 6), 0x3fc)),
			readu32(t5, band(rshift(lo, 14), 0x3fc)),
			readu32(t4, band(rshift(lo, 22), 0x3fc))
		)
		crc = bxor(
			low,
			readu32(t3, lshift(band(hi, 0xff), 2)),
			readu32(t2, band(rshift(hi, 6), 0x3fc)),
			readu32(t1, band(rshift(hi, 14), 0x3fc)),
			readu32(t0, band(rshift(hi, 22), 0x3fc))
		)
		i += 8
	end
	while i < size do
		crc = bxor(rshift(crc, 8), readu32(t0, lshift(band(bxor(crc, readu8(data, i)), 0xff), 2)))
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

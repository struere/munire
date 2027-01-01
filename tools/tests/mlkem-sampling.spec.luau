--!strict
-- Isolate the real sampler with controlled public SHAKE blocks. No production hooks.
local fs = require("@lune/fs")
local luau = require("@lune/luau")
local src, changed = string.gsub(
	fs.readFile("src/MlKem.luau"),
	"keyPair = keyPair,",
	"sampleNtt = sampleNtt, decode12 = decode12, noise2 = noise2, addNoise2 = addNoise2, noise3 = noise3, "
		.. "preparedMatrix2 = preparedMatrix2, preparedMatrix3 = preparedMatrix3, preparedMatrix4 = preparedMatrix4, "
		.. "multiplyAdd = multiplyAdd, "
		.. "compressNoise4 = compressNoise4, compressNoise5 = compressNoise5, "
		.. "compressNoise10 = compressNoise10, compressNoise11 = compressNoise11, "
		.. "keyPair = keyPair,"
)
assert(changed == 1)
local stream = buffer.create(168 * 5)
local consumed = 0
-- Only the squeeze for public output is offered, so the sampler must use it.
local fake = {
	xofFork = function(_: buffer, _: buffer, at: number, tail: number)
		-- The entry's indices, j = 0 then i = 1, then the SHAKE suffix, all after rho.
		assert(at == 32 and tail == 0x1f0100)
		consumed = 0
	end,
	xofSqueezePublic = function(_: buffer, block: buffer, first: boolean)
		assert(first == (consumed == 0))
		buffer.copy(block, 0, stream, consumed, 168)
		consumed += 168
	end,
	xofWipe = function() end,
}
local kernel = luau.load(src, {
	environment = {
		require = function(name: string)
			assert(name == "./Sha3" or name == "./Input")
			return if name == "./Sha3" then fake else {}
		end,
	},
})()
local out = buffer.create(8 + 526 + 8)
-- Force every possible stopping position in a group, including all seven
-- spill slots, with and without entire rejected blocks.
for _, rejected in { 0, 112, 224 } do
	for offset = 0, 7 do
		local skip = rejected + offset
		for i = 0, 559 do
			local value = if i < skip then 3329 + i % 767 else (i - skip + 3328) % 3329
			buffer.writebits(stream, i * 12, 12, value)
		end
		buffer.fill(out, 0, 0xaa)
		kernel.sampleNtt(out, 8, 1, 0)
		assert(consumed == 168 * math.ceil((skip + 256) / 112))
		for i = 0, 255 do
			assert(buffer.readu16(out, 8 + i * 2) == (i + 3328) % 3329)
		end
		for i = 0, 7 do
			assert(buffer.readu8(out, i) == 0xaa and buffer.readu8(out, 534 + i) == 0xaa)
		end
		if offset == 1 then
			assert(buffer.readu16(out, 532) == 261)
		end
		for k = 2, 4 do
			local stride = 2 * k * k
			local matrix = buffer.create(8 + 263 * stride + 8)
			buffer.fill(matrix, 0, 0xaa)
			kernel.sampleNtt(matrix, 8, 1, 0, stride)
			assert(consumed == 168 * math.ceil((skip + 256) / 112))
			for i = 0, 255 do
				assert(buffer.readu16(matrix, 8 + i * stride) == (i + 3328) % 3329)
			end
			for at = 0, buffer.len(matrix) - 2, 2 do
				if at < 8 or at >= 8 + 263 * stride or (at - 8) % stride ~= 0 then
					assert(buffer.readu16(matrix, at) == 0xaaaa)
				end
			end
		end
	end
end
-- Check every 12-bit value in both positions, including noncanonical values
-- that may occur in an expanded secret key.
local packed = buffer.create(384)
for base = 0, 4095, 128 do
	for i = 0, 127 do
		buffer.writebits(packed, i * 24, 12, base + i)
		buffer.writebits(packed, i * 24 + 12, 12, 4095 - base - i)
	end
	kernel.decode12(out, 8, packed, 0)
	for i = 0, 127 do
		assert(buffer.readu16(out, 8 + 4 * i) == base + i)
		assert(buffer.readu16(out, 10 + 4 * i) == 4095 - base - i)
	end
end

-- The noise kernels read SHAKE256 output straight from Sha3's state. Check them against
-- Algorithm 8 on the bytes that `sponge` gives for the same seed and nonce, for each Keccak
-- kernel, with guards on both sides. The adding form must add to whatever f holds.
local Sha3 = require("../../src/Sha3")
local seen: { [number]: boolean } = {}
local function definition(bytes: buffer, eta: number, i: number): number
	local x, y = 0, 0
	for bit = 0, eta - 1 do
		x += buffer.readbits(bytes, 2 * i * eta + bit, 1)
		y += buffer.readbits(bytes, 2 * i * eta + eta + bit, 1)
	end
	seen[eta * 100 + x - y] = true
	return x - y
end
for _, name in { "buffer", "locals" } do
	Sha3.useKernel(name)
	for nonce = 0, 63 do
		local input = buffer.create(40)
		for i = 0, 39 do
			buffer.writeu8(input, i, (i * 31 + nonce * 17) % 256)
		end
		local bytes = buffer.create(33)
		buffer.copy(bytes, 0, input, 5, 32)
		buffer.writeu8(bytes, 32, nonce)
		local two, three = Sha3.sponge(bytes, 136, 0x1f, 128), Sha3.sponge(bytes, 136, 0x1f, 192)
		local seeded, state = buffer.create(200), buffer.create(200)
		-- Neither state has to be clear beforehand.
		buffer.fill(seeded, 0, 0xa5)
		buffer.fill(state, 0, 0x5a)
		Sha3.xofSeed(seeded, input, 5, 32, 136)
		Sha3.xofFork(state, seeded, 32, 0x1f00 + nonce)
		local set, added = buffer.create(2064), buffer.create(2064)
		for i = 0, 257 do
			buffer.writef64(set, i * 8, 1 / 3)
			buffer.writef64(added, i * 8, i * 11 - 1400)
		end
		kernel.noise2(set, 8, state)
		kernel.addNoise2(added, 8, state)
		for _, width in { 4, 5, 10, 11 } do
			local f, encoded = buffer.create(2064), buffer.create(32 * width + 2)
			buffer.fill(encoded, 0, 0xa5)
			for i = 0, 255 do
				buffer.writef64(f, 8 + i * 8, ((i * 127 + nonce * 59) % 3329) - 1664)
			end
			local before = buffer.tostring(f)
			kernel[`compressNoise{width}`](encoded, 1, f, 8, state, bytes)
			for i = 0, 255 do
				local x = buffer.readf64(f, 8 + i * 8) + definition(two, 2, i)
				if width < 10 then
					x += buffer.readbits(bytes, i, 1) * 1665
				end
				local want = math.floor((x * 2 ^ width + 1664) / 3329) % 2 ^ width
				assert(buffer.readbits(encoded, 8 + i * width, width) == want, `CBD and Compress_{width}, {i}`)
			end
			assert(buffer.tostring(f) == before)
			assert(buffer.readu8(encoded, 0) == 0xa5 and buffer.readu8(encoded, buffer.len(encoded) - 1) == 0xa5)
		end
		local triple, words = buffer.create(2064), buffer.create(8 + 200)
		buffer.writef64(triple, 0, 1 / 3)
		buffer.writef64(triple, 2056, 1 / 3)
		buffer.copy(words, 8, state, 0, 168)
		Sha3.permute(state)
		buffer.copy(words, 8 + 68, state, 0, 28)
		buffer.copy(words, 8 + 168, state, 100, 28)
		kernel.noise3(triple, 8, words, 8)
		for i = 0, 255 do
			local expected = definition(two, 2, i)
			assert(buffer.readf64(set, 8 + i * 8) == expected, `{name} eta 2, nonce {nonce}, coefficient {i}`)
			assert(buffer.readf64(added, 8 + i * 8) == (i + 1) * 11 - 1400 + expected, `{name} added, nonce {nonce}`)
			assert(buffer.readf64(triple, 8 + i * 8) == definition(three, 3, i), `{name} eta 3, nonce {nonce}, {i}`)
		end
		for _, guarded in { set, triple } do
			assert(buffer.readf64(guarded, 0) == 1 / 3 and buffer.readf64(guarded, 2056) == 1 / 3)
		end
		assert(buffer.readf64(added, 0) == -1400 and buffer.readf64(added, 2056) == 257 * 11 - 1400)
	end
end
-- Prepared matrix products include the public vector's dot product. Every output
-- must replace junk left by a stopped call.
for k = 2, 4 do
	local acc = k * 2048
	local endAt = acc + (k + 1) * 2048
	local work, key, want = buffer.create(endAt + 8), buffer.create((k * k + k) * 512), buffer.create(2048)
	local entry = buffer.create(512)
	local product = kernel[`preparedMatrix{k}`]
	for trial = 0, 7 do
		for i = 0, k * 256 - 1 do
			buffer.writef64(work, i * 8, if trial == 0 then (-1) ^ i * 1664 else (i * 655 + trial * 59) % 3329 - 1664)
		end
		for i = 0, buffer.len(key) // 2 - 1 do
			buffer.writeu16(key, i * 2, if trial == 0 then 4095 else (i * 127 + trial * 83) % 4096)
		end
		buffer.fill(work, acc, 0xff)
		local vector, prepared = buffer.readstring(work, 0, acc), buffer.tostring(key)
		product(work, acc, key)
		for row = 0, k do
			buffer.fill(want, 0, 0)
			for col = 0, k - 1 do
				for i = 0, 255 do
					local at = if row == k then (k * k + col) * 512 + i * 2 else 2 * (i * k * k + row * k + col)
					buffer.writeu16(entry, i * 2, buffer.readu16(key, at))
				end
				kernel.multiplyAdd(want, 0, entry, 0, work, col * 2048)
			end
			assert(
				buffer.readstring(work, acc + row * 2048, 2048) == buffer.tostring(want),
				`prepared product {k}, {row}`
			)
		end
		assert(buffer.readstring(work, 0, acc) == vector and buffer.tostring(key) == prepared)
		assert(buffer.readu32(work, endAt) == 0xffffffff and buffer.readu32(work, endAt + 4) == 0xffffffff)
	end
end
Sha3.useKernel(nil)
for eta = 2, 3 do
	for value = -eta, eta do
		assert(seen[eta * 100 + value], `the noise never held {value} for eta = {eta}`)
	end
end
print("mlkem sampling passed (96 contiguous and strided boundaries, 8192 decoded coefficients, 128 noise seeds)")

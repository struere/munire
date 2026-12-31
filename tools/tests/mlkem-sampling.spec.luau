--!strict
-- Isolate the real sampler with controlled public SHAKE blocks. No production hooks.
local fs = require("@lune/fs")
local luau = require("@lune/luau")
local src, changed = string.gsub(
	fs.readFile("src/MlKem.luau"),
	"keyPair = keyPair,",
	"sampleNtt = sampleNtt, decode12 = decode12, noise2 = noise2, addNoise2 = addNoise2, noise3 = noise3, "
		.. "keyPair = keyPair,"
)
assert(changed == 1)
local stream = buffer.create(168 * 5)
local consumed = 0
local activeKernel = "buffer"
-- Only the squeeze for public output is offered, so the sampler must use it.
local fake = {
	kernel = function()
		return activeKernel
	end,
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
-- spill slots, with and without entire rejected blocks, under both sampleNtt paths.
for _, kname in { "buffer", "locals" } do
	activeKernel = kname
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
		local triple, words = buffer.create(2064), buffer.create(8 + 192)
		buffer.writef64(triple, 0, 1 / 3)
		buffer.writef64(triple, 2056, 1 / 3)
		buffer.copy(words, 8, state, 0, 136)
		Sha3.permute(state)
		buffer.copy(words, 8 + 136, state, 0, 56)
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
Sha3.useKernel(nil)
for eta = 2, 3 do
	for value = -eta, eta do
		assert(seen[eta * 100 + value], `the noise never held {value} for eta = {eta}`)
	end
end
print("mlkem sampling passed (24 group boundaries, 8192 decoded coefficients, 128 noise seeds)")

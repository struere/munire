--!strict
-- Isolate the real sampler with controlled public SHAKE blocks. No production hooks.
local fs = require("@lune/fs")
local luau = require("@lune/luau")
local src, changed = string.gsub(
	fs.readFile("src/MlKem.luau"),
	"keyPair = keyPair,",
	"sampleNtt = sampleNtt, decode12 = decode12, keyPair = keyPair,"
)
assert(changed == 1)
local stream = buffer.create(168 * 5)
local consumed = 0
-- Only the squeeze for public output is offered, so the sampler must use it.
local fake = {
	xofStart = function()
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
local rho = buffer.create(32)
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
		kernel.sampleNtt(out, 8, rho, 0, 1, 0)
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
print("mlkem sampling passed (24 group boundaries, 8192 decoded coefficients)")

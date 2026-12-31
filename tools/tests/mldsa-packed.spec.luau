--!strict
-- Exercise the actual packed kernels without exposing test hooks in either public API.
local fs = require("@lune/fs")
local scratch = require("../../tests/Harness/MlDsaScratch")
local src, changes = string.gsub(
	fs.readFile("src/MlDsa.luau"),
	"%-%- Only for the specs%.\n",
	"settle = settle, gatherEta2 = gatherEta2, gatherEta4 = gatherEta4, spreadEta2 = spreadEta2, "
		.. "spreadEta4 = spreadEta4, sampleInBall = sampleInBall,\n"
)
assert(changes == 1)
local dsa = scratch.load("src", { MlDsa = src }).module
local cases = 0

-- `settle` on every possible leading gap, then mixed gaps, for the sizes its callers use. The
-- flagged words must come first, in order, with nothing written outside the words and flags.
for _, config in { { 128, 32 }, { 64, 10 }, { 64, 13 }, { 64, 15 } } do
	local n, needed = config[1], config[2]
	for trial = 0, n + 255 do
		local data = buffer.create(8 + 4 * n + 16 + 8)
		buffer.writef64(data, 0, 1 / 3)
		buffer.writef64(data, 8 + 4 * n + 16, 1 / 3)
		local expected = {}
		for i = 0, n - 1 do
			local value = bit32.bxor((i + 1) * 0x01000193, trial * 7919)
			buffer.writeu32(data, 8 + 4 * i, value)
			if if trial < n then i >= trial else (i * 73 + trial * 137 + i * i) % 257 < trial - n + 1 then
				table.insert(expected, value)
				buffer.writebits(data, (8 + 4 * n) * 8 + i, 1, 1)
			end
		end
		local first = dsa.settle(data, 8, n, needed)
		for i = 0, 31 do
			assert(bit32.extract(first, i) == (if i < #expected then 1 else 0), `settle {n} trial {trial} flag {i}`)
		end
		for i = 0, math.min(needed, #expected) - 1 do
			assert(buffer.readu32(data, 8 + 4 * i) == expected[i + 1], `settle {n} trial {trial} word {i}`)
		end
		assert(buffer.readf64(data, 0) == 1 / 3 and buffer.readf64(data, 8 + 4 * n + 16) == 1 / 3)
		cases += 1
	end
end

-- The whole of RejBoundedPoly's private scan against the definition, for both values of eta:
-- every possible leading gap, then mixed gaps spanning both halves of each byte, including
-- inputs with fewer than 256 accepted nibbles. Checks the coefficients and their BitPack.
for _, eta in { 2, 4 } do
	local bound, bits = if eta == 2 then 15 else 9, if eta == 2 then 3 else 4
	for trial = 0, 1024 + 63 do
		local bytes, expected = buffer.create(512), {}
		for i = 0, 1023 do
			local live = if trial < 1024 then i >= trial else (i * 73 + trial * 137 + i * i) % 127 < 2 * (trial - 1023)
			local z = if live then (i * 17 + trial) % bound else bound + (i * 5 + trial) % (16 - bound)
			buffer.writebits(bytes, 4 * i, 4, z)
			if live then
				table.insert(expected, if eta == 2 then 2 - z % 5 else 4 - z)
			end
		end
		local f, packed = buffer.create(8 + 2048 + 8), buffer.create(1 + 32 * bits + 1)
		buffer.writef64(f, 0, 1 / 3)
		buffer.writef64(f, 2056, 1 / 3)
		dsa[`gatherEta{eta}`](f, 8, bytes)
		local first = dsa.settle(f, 8, 128, 32)
		dsa[`spreadEta{eta}`](f, 8, packed, 1)
		assert((first == 0xffffffff) == (#expected >= 256), `eta {eta} trial {trial} count`)
		if #expected >= 256 then
			for i = 0, 255 do
				assert(buffer.readf64(f, 8 + 8 * i) == expected[i + 1], `eta {eta} trial {trial} at {i}`)
				assert(buffer.readbits(packed, 8 + bits * i, bits) == eta - expected[i + 1])
			end
		end
		assert(buffer.readf64(f, 0) == 1 / 3 and buffer.readf64(f, 2056) == 1 / 3)
		assert(buffer.readu8(packed, 0) == 0 and buffer.readu8(packed, 1 + 32 * bits) == 0)
		cases += 1
	end
end

-- Compare both challenge samplers to independent byte-by-byte SHAKE sampling.
local sha3 = require("../../src/Sha3")
for _, set in { dsa.ML_DSA_44, dsa.ML_DSA_65, dsa.ML_DSA_87 } do
	for trial = 0, 127 do
		local challenge = buffer.create(set.challengeSize)
		buffer.writeu32(challenge, 0, trial)
		local bytes = sha3.sponge(challenge, 136, 0x1f, 264)
		local direct, actual = buffer.create(2048), buffer.create(2048)
		local pos = 8
		for i = 256 - set.tau, 255 do
			local j
			repeat
				j = buffer.readu8(bytes, pos)
				pos += 1
			until j <= i
			buffer.writef64(direct, i * 8, buffer.readf64(direct, j * 8))
			buffer.writef64(direct, j * 8, 1 - 2 * buffer.readbits(bytes, i + set.tau - 256, 1))
		end
		assert(dsa.sampleInBall(actual, 0, challenge, set.tau, true))
		assert(buffer.tostring(actual) == buffer.tostring(direct))
		buffer.fill(actual, 0, 0)
		assert(dsa.sampleInBall(actual, 0, challenge, set.tau, false))
		assert(buffer.tostring(actual) == buffer.tostring(direct))
		cases += 1
	end
end
print(`mldsa packed sampling passed ({cases} cases)`)

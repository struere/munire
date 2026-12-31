--!strict
-- Exercise the actual packed kernels without exposing test hooks in either public API.
local fs = require("@lune/fs")
local scratch = require("../../tests/Harness/MlDsaScratch")
local src, changes = string.gsub(
	fs.readFile("src/MlDsa.luau"),
	"highBits = highBits,",
	"compact = compact, sampleInBall = sampleInBall, highBits = highBits,"
)
assert(changes == 1)
local dsa = scratch.load("src", { MlDsa = src }).module
local cases = 0
for _, config in { { 1024, 6, 256 }, { 256, 8, 60 } } do
	local n, bits, needed = config[1], config[2], config[3]
	local scale = 2 ^ bits
	-- Every possible leading gap, then mixed gaps spanning both halves of each word.
	for trial = 0, n + 63 do
		local words = buffer.create(3 * n)
		local expected = buffer.create(needed)
		local kept = 0
		for i = 0, n - 1 do
			local live = if trial < n then i >= trial else (i * 73 + trial * 137 + i * i) % 127 < trial - n + 1
			if live then
				local v = (i * 17 + trial) % scale
				buffer.writeu16(words, 2 * i, (i - kept) * scale + v)
				if kept < needed then
					buffer.writeu8(expected, kept, v)
				end
				kept += 1
			end
		end
		dsa.compact(words, n, bits, needed)
		for i = 0, needed - 1 do
			assert(buffer.readu16(words, 2 * i) % scale == buffer.readu8(expected, i))
		end
		cases += 1
	end
end

-- Compare the private fixed scan to independent byte-by-byte SHAKE sampling.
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
		cases += 1
	end
end
print(`mldsa packed sampling passed ({cases} cases)`)

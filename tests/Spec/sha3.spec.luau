--!strict
local M = require("../../src")
local hex = M.encoding.hex

-- NIST FIPS 202 examples for 0 and 1600 bits, checked with hashlib.
-- https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
-- SHAKE examples use the first 64 bytes of each output.
local function examples(message: string, expected: { string })
	local input = buffer.fromstring(message)
	for i, hash in { M.sha3_224, M.sha3_256, M.sha3_384, M.sha3_512 } do
		local first, second = hash(input), hash(message)
		assert(first ~= second and hex(first) == expected[i])
		buffer.fill(first, 0, 0)
		assert(hex(second) == expected[i] and hex(hash(input)) == expected[i])
	end
	for i, shake in { M.shake128, M.shake256 } do
		local first, second = shake(input, 64), shake(message, 64)
		assert(first ~= second and hex(first) == expected[4 + i])
		buffer.fill(first, 0, 0)
		assert(hex(second) == expected[4 + i] and hex(shake(input, 64)) == expected[4 + i])
		local empty = shake(input, 0)
		assert(empty ~= shake(input, 0) and buffer.len(empty) == 0)
		local long = buffer.tostring(shake(input, 1000))
		for _, n in { 1, 31, 32, 135, 136, 137, 167, 168, 169, 999 } do
			assert(buffer.tostring(shake(input, n)) == string.sub(long, 1, n))
		end
	end
	assert(buffer.tostring(input) == message)
end

examples("", {
	"6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
	"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
	"0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
	"a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
	"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
	"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
})
examples(string.rep("\xa3", 200), {
	"9376816aba503f72f96ce7eb65ac095deee3be4bf9bbc2a1cb7e11e0",
	"79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787",
	"1881de2ca7e41ef95dc4732b8f5f002b189cc1e42b74168ed1732649ce1dbcdd76197a31fd55ee989f2d7050dd473e8f",
	"e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
	"131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037cf232ef7164a6d1eb448c8908186ad852d3f85a5cf28da1ab6fe343817197846",
	"cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b",
})

local function expectError(prefix: string, fn: any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok and string.find(tostring(err), "Munire." .. prefix, 1, true), tostring(err))
end

for _, name in { "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake128", "shake256" } do
	local fn = (M :: any)[name]
	expectError(name .. ": message must be a string or buffer", fn, false, 32)
	expectError(name .. ": message must be a string or buffer", fn, nil, 32)
end
for _, name in { "shake128", "shake256" } do
	local fn = (M :: any)[name]
	local prefix = name .. ": length must be an integer from 0 to 1073741824"
	expectError(prefix, fn, "")
	local invalid: { any } = { -1, 1.5, math.huge, -math.huge, 0 / 0, 2 ^ 30 + 1, "32", false }
	for _, bad in invalid do
		expectError(prefix, fn, "", bad)
	end
end

for _, bits in { 256, 512 } do
	local new: () -> M.Hasher = if bits == 256 then M.newSha3_256 else M.newSha3_512
	local hash: (M.Bytes) -> buffer = if bits == 256 then M.sha3_256 else M.sha3_512
	local a, b = new(), new()
	assert(M.equal(a:digest(), hash("")))
	local prefix = string.rep("\x00\xff", 150) .. "a"
	local input = buffer.fromstring(prefix)
	a:update(input)
	assert(buffer.tostring(input) == prefix)
	buffer.fill(input, 0, 0)
	b:update("other")
	local first, second = a:digest(), a:digest()
	assert(first ~= second and M.equal(first, hash(prefix)))
	buffer.fill(first, 0, 0)
	assert(M.equal(second, hash(prefix)) and M.equal(a:digest(), second))
	a:update("")
	a:update("bc")
	assert(M.equal(a:digest(), hash(prefix .. "bc")))
	assert(M.equal(b:digest(), hash("other")))
	expectError("Hasher:update: data must be a string or buffer", a.update, a, 1)
	expectError("Hasher:update: must be called on a hasher", a.update, "missing self")
	expectError("Hasher:digest: must be called on a hasher", a.digest)
	assert(M.equal(a:digest(), hash(prefix .. "bc")))
end
print("SHA-3 and SHAKE examples, validation, streaming and aliasing passed")

--!strict

-- The prime-order check in Ed25519 verification against its definition, L A = O.

local Ed25519 = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local Encoding = require("../../src/Encoding")

local function check(bytes: buffer, expected: boolean?): boolean?
	local point = Edwards.decode(bytes)
	if not point then
		return nil
	end
	local fast = Edwards.inPrimeOrderSubgroup(point)
	local slow = Edwards.hasPrimeOrderByMultiplying(point)
	local label = Encoding.hex(bytes)
	assert(fast == slow, `{label}: fast check {fast}, L A = O is {slow}`)
	if expected ~= nil then
		assert(fast == expected, `{label}: expected {expected}`)
	end
	return fast
end

-- Two points in each coset of the subgroup, built in Python as [r] B plus j times a point of
-- order 8. Only j = 0 has prime order.
local COSETS: { { any } } = {
	{ "81fa9c4c1d135f859e10cde8409434970d3e00376c9c14883007b503b5650efd", 0 },
	{ "aa9854afbe448cb4db6e8630881f3b7139fabff253d00a6c3ed21e985ebc4490", 0 },
	{ "ddde8b7a477ebef6c5be99f4e551e3100baf69022b8ebc25d87d4c71e4339403", 1 },
	{ "205d86a2b37eb243824685bd1245a3b8be882970802f9b18bccbe789c689d7f5", 1 },
	{ "679fb56a0af86c1cb908cdeda9b083e300a9c7c03d07c9b8ea114d06965f4a68", 2 },
	{ "d6d831aab4af9314cbbea0fd6320212fe5a587257d61fb30ab6234d88e70cf78", 2 },
	{ "dec5cf2ae3daccd709d18c84207bf6f2b947e449ea9a13ce9a242bf02e026585", 3 },
	{ "0b2e7b3d892167719cef62e5e36c4adaaf3c3deb68bdcc58ddbdc4af32b4604e", 3 },
	{ "5603300af9a1a2eefb4523b8f64a77da493675afa338340ca21efa65f3e0f660", 4 },
	{ "1988196fa39d4995ff48fe3992b44881176b6b1e0acb48ed19964b044febe13c", 4 },
	{ "4c307d9db6a3ef8381fbba395c7bf47588ae41ec2841bcce63a7a76bfae89da4", 5 },
	{ "d4b9b8b8b21a202994a12c4281b189e743ac5b2a47f320fdc25962055c88cb2a", 5 },
	{ "5ca3d48e482bde2e8c616f5d7d8f9821345cf0bcf5375e22df32c81633694db7", 6 },
	{ "e91e40c01d36dcc00da8e72aba436994151b436cf449219f65e5bf9f7a1bfbfc", 6 },
	{ "1785e21aba8412fe826a2273c99df6679880b3733ee3587353a7a9fd70071462", 7 },
	{ "c74ad2168a4a22b19bec984be2c248d651b1a6b4e3006d088f2ff65423a15c90", 7 },
}
for _, case in COSETS do
	local public = assert(Encoding.unhex(case[1]))
	local result = check(public, case[2] == 0)
	assert((Ed25519.prepare(public) ~= nil) == (case[2] == 0))
	assert(result ~= nil, `coset {case[2]} point must decode`)

	-- The opposite x sign gives the inverse point, in coset -j modulo 8.
	-- Check both the selected root and the order on all eight cosets.
	buffer.writeu8(public, 31, bit32.bxor(buffer.readu8(public, 31), 0x80))
	local inverse = assert(Edwards.decode(public))
	assert(Encoding.hex(Edwards.encode(inverse)) == Encoding.hex(public))
	assert(check(public, case[2] == 0) ~= nil)
	assert((Ed25519.prepare(public) ~= nil) == (case[2] == 0))
end

-- The eight points of small order.
for _, hex in
	{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	}
do
	assert(check(assert(Encoding.unhex(hex)), false) == false, `{hex} must decode`)
end

-- Public keys have prime order.
for i = 1, 64 do
	local seed = buffer.create(32)
	buffer.writeu32(seed, 0, i)
	check(Ed25519.publicKey(seed), true)
end

-- Deterministic random encodings: about half decode, an eighth of those have prime order.
local state = 0x2545F491
local decoded, prime = 0, 0
for _ = 1, 600 do
	local bytes = buffer.create(32)
	for i = 0, 31 do
		state = bit32.bxor(state, bit32.lshift(state, 13))
		state = bit32.bxor(state, bit32.rshift(state, 17))
		state = bit32.bxor(state, bit32.lshift(state, 5))
		buffer.writeu8(bytes, i, bit32.band(state, 255))
	end
	local result = check(bytes)
	if result ~= nil then
		decoded += 1
		if result then
			prime += 1
		end
	end
end
assert(decoded > 200 and prime > 10, `too few random points: {decoded} decoded, {prime} of prime order`)

print("subgroup spec passed")

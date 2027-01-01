--!strict

local Ed = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local Field = require("../../src/Field25519")
local Invert = require("../../src/Invert25519")
local X = require("../../src/X25519")
local Encoding = require("../../src/Encoding")

local zero = buffer.create(32)
local seed = assert(Encoding.unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
local public = assert(Encoding.unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
local point = assert(Edwards.decode(public))
local message = buffer.create(0)
local signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
	.. "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
local nine = buffer.create(32)
buffer.writeu8(nine, 0, 9)

-- The public signed-digit multiplication is independent of both full scans.
local function check(scalar: buffer)
	local before = buffer.tostring(scalar)
	local wide = buffer.create(64)
	buffer.copy(wide, 0, scalar)
	local expected = assert(Edwards.subtractMultiple(Ed.reduce(wide), zero, point))
	local actual = Edwards.multiplyBase(scalar)
	assert(buffer.tostring(Edwards.encode(actual)) == buffer.tostring(Edwards.encode(expected)), Encoding.hex(scalar))
	assert(buffer.tostring(scalar) == before)
	Edwards.wipePoint(actual)
	Edwards.wipePoint(expected)
	Edwards.wipe()
end

for _, name in { "native", "interpreted" } do
	Invert.forceKernel(name)
	assert(Invert.useInterpreted() == (name == "interpreted"))
	assert(Encoding.hex(Ed.sign(seed, message)) == signature)
	assert(buffer.tostring(Ed.publicKey(seed)) == buffer.tostring(public))
	assert(buffer.tostring(X.publicKey(seed)) == buffer.tostring(assert(X.sharedSecret(seed, nine))))
	-- With h = r = 0 the scalar goes straight into bits 2..253. Exercise
	-- all four initial points and both signs, and every regular table entry
	-- in each round. Set the fourth tooth separately from the starting bits.
	for digit = 0, 15 do
		local scalar = buffer.create(32)
		buffer.writeu8(scalar, 0, 2 + 4 * (digit % 8))
		for tooth = 0, 3 do
			for bit = 5, 54 do
				buffer.writebits(scalar, bit + 50 * tooth, 1, bit32.extract(digit, tooth, 1))
			end
		end
		check(scalar)
	end
	-- Both ends of every interval for the signed recoder, including
	-- negative representatives and carries through seven whole words.
	for high = 0, 3 do
		for low = 0, 3 do
			for _, fill in { 0, 255 } do
				local scalar = buffer.create(32)
				buffer.fill(scalar, 0, fill)
				buffer.writebits(scalar, 254, 2, high)
				buffer.writebits(scalar, 0, 2, low)
				check(scalar)
			end
		end
	end
	-- Exercise both inversion schedules with uncarried values and aliases.
	local a = Field.element()
	Field.invert(a, a)
	assert(Field.isZero(a))
	for i = 1, 32 do
		local b = Field.decode(buffer.fromstring(string.rep(string.char(i * 7), 32)))
		Field.sub(b, Field.one(), b)
		local original = buffer.fromstring(buffer.tostring(b))
		Field.invert(b, b)
		Field.mul(a, b, original)
		assert(buffer.tostring(Field.encode(a)) == buffer.tostring(Field.encode(Field.one())))
	end
end

-- Rebuild if the automatic choice differs from the forced table layout.
Invert.forceKernel(nil)
assert(Encoding.hex(Ed.sign(seed, message)) == signature)
print("curve kernels spec passed")

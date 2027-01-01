--!strict
-- The two Keccak-f[1600] kernels of src/Sha3.luau: the buffer kernel, for native code, and
-- the locals kernel in src/KeccakInterpreted.luau, for the interpreter. Each must match
-- FIPS 202 and the other, through every SHA-3 entry point. With no kernel forced, the first
-- permutation must pick one. The gate runs this under Lune and standalone, interpreted and as
-- native code, so each kernel runs both ways.

local Munire = require("../../src")
local Sha3 = require("../../src/Sha3")

local KERNELS = { "buffer", "locals" }

-- The zero state after one permutation, in Sha3's layout: the even bits of lane (x, y) at
-- 4(5y + x), its odd bits 100 bytes on, lanes 1, 2, 8, 12, 17 and 20 complemented. From a Python model of
-- FIPS 202 whose lane (0, 0) is F1258F7940E1DDE7, as published by the Keccak team.
-- stylua: ignore
local ZERO_PERMUTED = {
	0xd33d89fb, 0xd052a74f, 0x0bd9d3e5, 0x77b4b09b, 0x10a38dcf, 0xf723f2be, 0x4eb02aba, 0x2dc2e52e,
	0xcbd0aac9, 0x45c7c3ea, 0x9c1717e7, 0x12a23d11, 0xec192400, 0x945b1b82, 0x1c3453e7, 0x3b9c1d29,
	0xa6ec29cc, 0x6938255a, 0x4ecfbc29, 0x26806b48, 0x9d2fdbd9, 0x49d20b1a, 0x6f72b2b8, 0xfea9f415,
	0x8dfdea09, 0xc4b60cad, 0x7751a7e4, 0x75ac2c10, 0xe0147822, 0xb6305181, 0xf9c67b78, 0x8fccc118,
	0xa3b29275, 0x1b22cdf5, 0x493d8be4, 0xf3e75194, 0xedd52441, 0x739e44fc, 0x1e4a11a5, 0x0d730c1b,
	0x0c534af4, 0x4ffdaa4d, 0xbab787af, 0xe630383b, 0xa7eb2b5a, 0x7d9a08af, 0x20e4d82c, 0x1c45d049,
	0x4d0e74c7, 0xfcf72ed2,
}
local COMPLEMENTED = { 1, 2, 8, 12, 17, 20 }

for _, name in KERNELS do
	Sha3.useKernel(name)
	assert(Sha3.kernel() == name, `useKernel did not select {name}`)
	local state = buffer.create(200)
	for _, lane in COMPLEMENTED do
		buffer.writeu32(state, 4 * lane, 0xffffffff)
		buffer.writeu32(state, 4 * lane + 100, 0xffffffff)
	end
	Sha3.permute(state)
	for i, word in ZERO_PERMUTED do
		assert(buffer.readu32(state, (i - 1) * 4) == word, `{name} kernel: word {i - 1} of the zero state is wrong`)
	end
end

-- The kernels agree on edge states, on 300 states from xorshift32 and along a chain of 100
-- permutations that feeds each output back in.
local seed = 0x2545f491
local function word(): number
	seed = bit32.bxor(seed, bit32.lshift(seed, 13))
	seed = bit32.bxor(seed, bit32.rshift(seed, 17))
	seed = bit32.bxor(seed, bit32.lshift(seed, 5))
	return seed
end

local function permuteWith(name: string, state: buffer): string
	Sha3.useKernel(name)
	Sha3.permute(state)
	return buffer.tostring(state)
end

local function agree(make: (buffer) -> (), label: string)
	local a, b = buffer.create(200), buffer.create(200)
	make(a)
	buffer.copy(b, 0, a)
	assert(permuteWith("buffer", a) == permuteWith("locals", b), `kernels differ on {label}`)
end

agree(function() end, "the all-zero buffer")
agree(function(state)
	buffer.fill(state, 0, 0xff)
end, "the all-one buffer")
for bit = 0, 1599, 37 do
	agree(function(state)
		buffer.writeu8(state, bit // 8, bit32.lshift(1, bit % 8))
	end, `the state with only bit {bit} set`)
end
for trial = 1, 300 do
	agree(function(state)
		for offset = 0, 196, 4 do
			buffer.writeu32(state, offset, word())
		end
	end, `random state {trial}`)
end
local chainA, chainB = buffer.create(200), buffer.create(200)
for i = 1, 100 do
	assert(permuteWith("buffer", chainA) == permuteWith("locals", chainB), `kernels differ at chain step {i}`)
end

-- Every entry point gives the same bytes under both kernels: fixed-length hashes, both
-- SHAKEs across several rate blocks, KMAC, the streaming hasher and incremental squeezing.
local function pattern(length: number, start: number): buffer
	local data = buffer.create(length)
	for offset = 0, length - 1 do
		buffer.writeu8(data, offset, (start + offset * 29) % 256)
	end
	return data
end

local function outputs(name: string): { string }
	Sha3.useKernel(name)
	local out: { string } = {}
	local key, custom = pattern(32, 5), pattern(11, 77)
	for length = 0, 420, 17 do
		local data = pattern(length, length)
		for _, rate in { 144, 136, 104, 72 } do
			table.insert(out, buffer.tostring(Sha3.sponge(data, rate, 0x06, (200 - rate) // 2)))
		end
		table.insert(out, buffer.tostring(Sha3.sponge(data, 168, 0x1f, 400)))
		table.insert(out, buffer.tostring(Sha3.sponge(data, 136, 0x1f, 400)))
		table.insert(out, buffer.tostring(Sha3.kmac(168, key, data, 32, custom)))
		table.insert(out, buffer.tostring(Sha3.kmac(136, key, data, 64, custom)))
		local hasher = Sha3.new256()
		hasher:update(buffer.readstring(data, 0, length // 3))
		hasher:update(string.sub(buffer.tostring(data), length // 3 + 1))
		table.insert(out, buffer.tostring(hasher:digest()))
		local state, block = buffer.create(200), buffer.create(168)
		Sha3.xofStart(state, data, 168, 0x1f)
		for first = 1, 3 do
			Sha3.xofSqueeze(state, block, first == 1)
			table.insert(out, buffer.tostring(block))
		end
		Sha3.xofWipe(state)
		-- The squeeze for public output gives the same blocks, at both rates matrix sampling
		-- could use.
		for _, rate in { 168, 136 } do
			local plain, public = buffer.create(200), buffer.create(200)
			local a, b = buffer.create(rate), buffer.create(rate)
			Sha3.xofStart(plain, data, rate, 0x1f)
			Sha3.xofStart(public, data, rate, 0x1f)
			for first = 1, 3 do
				Sha3.xofSqueeze(plain, a, first == 1)
				Sha3.xofSqueezePublic(public, b, first == 1)
				assert(buffer.tostring(a) == buffer.tostring(b), `{name} kernel: public squeeze differs`)
				assert(buffer.tostring(plain) == buffer.tostring(public), `{name} kernel: public squeeze state`)
				table.insert(out, buffer.tostring(b))
			end
			Sha3.xofWipe(plain)
			Sha3.xofWipe(public)
		end
	end
	-- A seeded state forked for each tail hashes seed || tail, for both seed sizes and rates,
	-- whatever the buffers held, and forking leaves the seeded state as it was.
	local source = pattern(80, 201)
	for _, size in { 32, 64 } do
		for _, rate in { 168, 136 } do
			local seeded, state = pattern(200, 1), pattern(200, 2)
			Sha3.xofSeed(seeded, source, 9, size, rate)
			local before = buffer.tostring(seeded)
			for _, index in { 0, 1, 255, 256, 0x1234, 0xffff } do
				for bytes = 1, 2 do
					local message = buffer.create(size + bytes)
					buffer.copy(message, 0, source, 9, size)
					buffer.writebits(message, size * 8, bytes * 8, index % 256 ^ bytes)
					local expected = buffer.tostring(Sha3.sponge(message, rate, 0x1f, 3 * rate))
					Sha3.xofFork(state, seeded, size, index % 256 ^ bytes + 0x1f * 256 ^ bytes)
					local parts = {}
					for first = 1, 3 do
						local block = buffer.create(rate)
						if first % 2 == 1 then
							Sha3.xofSqueeze(state, block, first == 1)
						else
							Sha3.xofSqueezePublic(state, block, first == 1)
						end
						table.insert(parts, buffer.tostring(block))
					end
					assert(table.concat(parts) == expected, `{name} kernel: fork of {size} bytes at rate {rate}`)
					assert(buffer.tostring(seeded) == before, `{name} kernel: a fork changed its seed`)
					table.insert(out, expected)
				end
			end
			Sha3.xofWipe(state)
		end
	end
	return out
end

-- Both squeezes read every byte value at every position of a lane the same way.
for _, name in KERNELS do
	Sha3.useKernel(name)
	for start = 0, 255 do
		local plain, public = buffer.create(200), buffer.create(200)
		for offset = 0, 199 do
			buffer.writeu8(plain, offset, (start + offset * 9) % 256)
		end
		buffer.copy(public, 0, plain)
		local a, b = buffer.create(168), buffer.create(168)
		Sha3.xofSqueeze(plain, a, true)
		Sha3.xofSqueezePublic(public, b, true)
		assert(buffer.tostring(a) == buffer.tostring(b), `{name} kernel: public squeeze of state {start}`)
	end
end

local fromBuffer, fromLocals = outputs("buffer"), outputs("locals")
assert(#fromBuffer == #fromLocals and #fromBuffer > 200)
for i, value in fromBuffer do
	assert(value == fromLocals[i], `kernels give different output {i}`)
end

-- FIPS 202 examples through the public entry, under each kernel.
local EMPTY_SHA3_256 = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
local EMPTY_SHAKE128 = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
for _, name in KERNELS do
	Sha3.useKernel(name)
	assert(Munire.encoding.hex(Munire.sha3_256("")) == EMPTY_SHA3_256, `{name} kernel: SHA3-256("")`)
	assert(Munire.encoding.hex(Munire.shake128("", 32)) == EMPTY_SHAKE128, `{name} kernel: SHAKE128("")`)
end

-- With nothing forced, the first permutation picks a kernel, and the public entry shares this
-- module: hashing through it is what makes the pick.
Sha3.useKernel(nil)
assert(Sha3.kernel() == nil, "useKernel(nil) did not reset the pick")
assert(Munire.encoding.hex(Munire.sha3_256("")) == EMPTY_SHA3_256, "SHA3-256 through the pick")
local picked = Sha3.kernel()
assert(picked == "buffer" or picked == "locals", "the first permutation did not pick a kernel")
assert(not pcall(Sha3.useKernel, "other"), "an unknown kernel is refused")

print(`keccak spec passed (both kernels agree; this run picked {picked})`)

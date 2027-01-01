--!strict
-- The high bits that ML-DSA verification hashes, after its hints, against the integer definitions
-- of Decompose and UseHint (Algorithms 36 and 40). Almost every wrong high part still ends in
-- `false`, so the verdict alone would not show one. This puts chosen polynomials in place of the
-- inverse transform's output and reads the hash input, with a hint at every rounding boundary,
-- with and without a prepared key.

local fs = require("@lune/fs")
local luau = require("@lune/luau")
local Sha3 = require("../../src/Sha3")

local Q = 8380417
local HALF = (Q - 1) // 2

local source, changed = string.gsub(
	fs.readFile("src/MlDsa.luau"),
	"\n(%s*)highBits%(work, row, challengeInput, packed%)",
	"\n%1require('hook')(work, row, i)%0"
)
assert(changed == 1, "verification no longer packs the high bits this way")

local rows: { { number } } = {}
local function hook(work: buffer, row: number, i: number)
	for j, x in rows[i + 1] do
		buffer.writef64(work, row + (j - 1) * 8, x)
	end
end

local wanted, captured = 0, nil :: string?
local sha3 = table.clone(Sha3) :: any
sha3.spongeInto = function(out, at, length, data, from, size, rate, suffix)
	if size == wanted then
		captured = buffer.readstring(data, from + 64, size - 64)
	end
	Sha3.spongeInto(out, at, length, data, from, size, rate, suffix)
end

local MlDsa = luau.load(source, {
	environment = {
		require = function(name: string): any
			return if name == "hook" then hook else sha3
		end,
	},
})() :: any

local seed = 20270101
local function random(n: number): number
	seed = (1664525 * seed + 1013904223) % 4294967296
	return seed // 65536 * n // 65536
end

-- Algorithm 40 by the book, for a centered representative.
local function useHint(hinted: boolean, x: number, gamma2: number): number
	local r = x % Q
	local r0 = r % (2 * gamma2)
	if r0 > gamma2 then
		r0 -= 2 * gamma2
	end
	local r1 = if r - r0 == Q - 1 then 0 else (r - r0) // (2 * gamma2)
	if r - r0 == Q - 1 then
		r0 -= 1
	end
	if not hinted then
		return r1
	end
	return (if r0 > 0 then r1 + 1 else r1 - 1) % ((Q - 1) // (2 * gamma2))
end

local checked = 0
for _, set in { MlDsa.ML_DSA_44, MlDsa.ML_DSA_65, MlDsa.ML_DSA_87 } do
	local gamma2, omega, k, w1Bits = set.gamma2, set.omega, set.k, set.w1Bits
	wanted = 64 + k * 32 * w1Bits

	-- Both sides of every point where the high part or the sign of the low part changes.
	local values: { number } = {}
	for step = -(HALF // gamma2), HALF // gamma2 do
		for near = -2, 2 do
			local x = step * gamma2 + near
			if math.abs(x) <= HALF then
				table.insert(values, x)
			end
		end
	end

	local public = MlDsa.keyPair(set, buffer.create(32))
	local prepared = MlDsa.prepare(set, public)
	local message, context = buffer.create(3), buffer.create(0)
	local hintAt = set.signatureSize - omega - k
	local next = 0
	while next < #values do
		-- z = 0 passes its bound. Hints fill up to omega, over the first and last positions too.
		local signature = buffer.create(set.signatureSize)
		for i = 0, 256 * set.l - 1 do
			buffer.writebits(signature, set.challengeSize * 8 + i * set.zBits, set.zBits, set.gamma1)
		end
		local hints: { { [number]: boolean } } = {}
		local index = 0
		for i = 0, k - 1 do
			local row, hinted = table.create(256, 0), {}
			for j = 1, 256 do
				row[j] = random(Q) - HALF
			end
			local count = (omega * (i + 1)) // k - index
			for n = 0, count - 1 do
				local position = if n == count - 1 then 255 else n * (255 // count)
				hinted[position] = true
				row[position + 1] = values[next % #values + 1]
				-- An unhinted neighbour with the same value.
				row[position + (if position == 255 then 0 else 2)] = values[next % #values + 1]
				next += 1
				buffer.writeu8(signature, hintAt + index, position)
				index += 1
			end
			buffer.writeu8(signature, hintAt + omega + i, index)
			rows[i + 1], hints[i + 1] = row, hinted
		end
		assert(index == omega)
		for _, key in { false, prepared } do
			captured = nil
			local first = if key then key else public
			assert(not MlDsa.verify(set, first, message, context, signature, if key then key else nil))
			local packed = buffer.fromstring(assert(captured, "verification hashed no high bits"))
			for i = 0, k - 1 do
				for j = 0, 255 do
					local x, hinted = rows[i + 1][j + 1], hints[i + 1][j] == true
					local got = buffer.readbits(packed, (i * 256 + j) * w1Bits, w1Bits)
					assert(
						got == useHint(hinted, x, gamma2),
						`{set.name}, prepared {key ~= false}: UseHint({hinted}, {x}) gave {got}`
					)
					checked += 1
				end
			end
		end
	end
end
print(`mldsa hints passed ({checked} high parts)`)

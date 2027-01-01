--!strict
-- Exercise the actual packed kernels without exposing test hooks in either public API.
local fs = require("@lune/fs")
local luau = require("@lune/luau")
local scratch = require("../../tests/Harness/MlDsaScratch")
local src, changes = string.gsub(
	fs.readFile("src/MlDsa.luau"),
	"%-%- Only for the specs%.\n",
	"settle = settle, gatherEta2 = gatherEta2, gatherEta4 = gatherEta4, spreadEta2 = spreadEta2, "
		.. "spreadEta4 = spreadEta4, gatherPositions = gatherPositions, place = place, sampleInBall = sampleInBall,\n"
)
assert(changes == 1)
local dsa = scratch.load("src", { MlDsa = src }).module
local cases = 0

-- A final group can write seven extra values, one stride apart. Force all
-- eight stopping positions and make room for exactly that many extra planes.
do
	local consumed, skip = 0, 0
	local fake = {
		xofFork = function(_: buffer, _: buffer, at: number, tail: number)
			assert(at == 32 and tail == 0x1f0201)
			consumed = 0
		end,
		xofSqueezePublic = function(_: buffer, block: buffer, first: boolean)
			assert(first == (consumed == 0))
			for i = 0, 55 do
				local value = if consumed < skip then 8380417 else consumed - skip
				buffer.writebits(block, 24 * i, 24, value)
				consumed += 1
			end
		end,
	}
	local exposed = string.gsub(src, "settle = settle,", "rejNttPoly = rejNttPoly, rejNttPoly32 = rejNttPoly32,")
	local kernel = luau.load(exposed, {
		environment = {
			require = function(name: string): any
				return if name == "./Input" then require("../../src/Input") else fake
			end,
		},
	})()
	for _, config in { { 8, 8 }, { 8, 128 }, { 8, 240 }, { 8, 448 }, { 4, 4 }, { 4, 64 }, { 4, 120 }, { 4, 224 } } do
		local width, stride = config[1], config[2]
		local sample = if width == 8 then kernel.rejNttPoly else kernel.rejNttPoly32
		local read = if width == 8 then buffer.readf64 else buffer.readf32
		for tail = 0, 7 do
			skip = 56 + tail
			local f = buffer.create(8 + 263 * stride + 8)
			buffer.fill(f, 0, 0xa5)
			sample(f, stride, 1, 2, stride)
			assert(consumed == 336)
			for i = 0, 255 do
				assert(read(f, stride * (1 + i)) == i)
			end
			for at = 0, buffer.len(f) - 4, 4 do
				if at < stride or at % stride >= width or at >= 263 * stride + width then
					assert(buffer.readu32(f, at) == 0xa5a5a5a5)
				end
			end
			cases += 1
		end
	end
end

-- `settle` on every possible leading gap, then mixed gaps, for the sizes its callers use. The
-- flagged words must come first, in order, with nothing written outside the words and flags.
-- Trailing words between `n` and `cap` hold garbage and stay unflagged.
for _, config in
	{
		{ 128, 32, 512, 128 },
		{ 102, 32, 512, 128 },
		{ 68, 32, 512, 128 },
		{ 64, 10, 256, 64 },
		{ 64, 13, 256, 64 },
		{ 64, 15, 256, 64 },
	}
do
	local n, needed, flagsOff, cap = config[1], config[2], config[3], config[4]
	for trial = 0, n + 255 do
		local data = buffer.create(8 + flagsOff + 16 + 8)
		buffer.fill(data, 8 + 4 * n, 0xdd, 4 * (cap - n))
		buffer.writef64(data, 0, 1 / 3)
		buffer.writef64(data, 8 + flagsOff + 16, 1 / 3)
		local expected = {}
		for i = 0, n - 1 do
			local value = bit32.bxor((i + 1) * 0x01000193, trial * 7919)
			buffer.writeu32(data, 8 + 4 * i, value)
			if if trial < n then i >= trial else (i * 73 + trial * 137 + i * i) % 257 < trial - n + 1 then
				table.insert(expected, value)
				buffer.writebits(data, (8 + flagsOff) * 8 + i, 1, 1)
			end
		end
		local first = dsa.settle(data, 8, n, needed, flagsOff, cap)
		for i = 0, 31 do
			assert(bit32.extract(first, i) == (if i < #expected then 1 else 0), `settle {n} trial {trial} flag {i}`)
		end
		for i = 0, math.min(needed, #expected) - 1 do
			assert(buffer.readu32(data, 8 + 4 * i) == expected[i + 1], `settle {n} trial {trial} word {i}`)
		end
		assert(buffer.readf64(data, 0) == 1 / 3 and buffer.readf64(data, 8 + flagsOff + 16) == 1 / 3)
		cases += 1
	end
end

-- The whole of RejBoundedPoly's private scan against the definition, for both values of eta and
-- both the short squeeze length and the 512-byte fallback: every possible leading gap, then mixed
-- gaps spanning both halves of each byte, including inputs with fewer than 256 accepted nibbles.
-- The input ends at `length`. Poison the workspace, including unused flag bits, before each call.
for _, config in { { 2, 272 }, { 2, 512 }, { 4, 408 }, { 4, 512 } } do
	local eta, length = config[1], config[2]
	local bound, bits, nibbles = if eta == 2 then 15 else 9, if eta == 2 then 3 else 4, length * 2
	local words = length // 4
	for trial = 0, nibbles + 63 do
		local bytes, expected = buffer.create(length), {}
		local flags = buffer.create(16)
		for i = 0, nibbles - 1 do
			local live = if trial < nibbles
				then i >= trial
				else (i * 73 + trial * 137 + i * i) % 127 < 2 * (trial - nibbles)
			local z = if live then (i * 17 + trial) % bound else bound + (i * 5 + trial) % (16 - bound)
			buffer.writebits(bytes, 4 * i, 4, z)
			if live then
				table.insert(expected, if eta == 2 then 2 - z % 5 else 4 - z)
				if #expected % 8 == 0 then
					buffer.writebits(flags, i // 8, 1, 1)
				end
			end
		end
		local f, packed = buffer.create(8 + 2048 + 8), buffer.create(1 + 32 * bits + 1)
		buffer.writef64(f, 0, 1 / 3)
		buffer.writef64(f, 2056, 1 / 3)
		buffer.fill(f, 8, 0xff, 2048)
		dsa[`gatherEta{eta}`](f, 8, bytes, length)
		for slot = 0, 12, 4 do
			assert(buffer.readu32(f, 8 + 512 + slot) == buffer.readu32(flags, slot), `eta {eta} flag {slot}`)
		end
		local first = dsa.settle(f, 8, words, 32, 512, 128)
		dsa[`spreadEta{eta}`](f, 8, packed, 1)
		assert((first == 0xffffffff) == (#expected >= 256), `eta {eta} len {length} trial {trial} count`)
		if #expected >= 256 then
			for i = 0, 255 do
				assert(buffer.readf64(f, 8 + 8 * i) == expected[i + 1], `eta {eta} len {length} trial {trial} at {i}`)
				assert(buffer.readbits(packed, 8 + bits * i, bits) == eta - expected[i + 1])
			end
		end
		assert(buffer.readf64(f, 0) == 1 / 3 and buffer.readf64(f, 2056) == 1 / 3)
		assert(buffer.readu8(packed, 0) == 0 and buffer.readu8(packed, 1 + 32 * bits) == 0)
		cases += 1
	end
end

-- Force the 512-byte fallback for every polynomial via a test-only source rewrite, and verify
-- byte-identical keys for all three parameter sets across multiple seeds, plus fallback counts.
do
	local fallbacks = 0
	local raw = fs.readFile("src/MlDsa.luau")
	local patched, n = string.gsub(raw, "if first ~= 0xffffffff then", function()
		return "if true then _fallback()"
	end)
	assert(n == 2, `expected 2 fallback guards, found {n}`)
	patched = string.gsub(patched, "%-%- Only for the specs%.\n", "")
	local fallbackDsa = luau.load(patched, {
		environment = {
			require = function(name: string)
				return if name == "./Input" then require("../../src/Input") else require("../../src/Sha3")
			end,
			_fallback = function()
				fallbacks += 1
			end,
		},
	})()
	for _, setName in { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" } do
		local fastSet, slowSet = dsa[setName], fallbackDsa[setName]
		local expectedPolys = fastSet.l + fastSet.k
		for s = 0, 7 do
			local seed = buffer.create(32)
			for i = 0, 31 do
				buffer.writeu8(seed, i, (i * 29 + s * 17 + expectedPolys * 7) % 256)
			end
			fallbacks = 0
			local pk1, sk1 = dsa.keyPair(fastSet, seed)
			local pk2, sk2 = fallbackDsa.keyPair(slowSet, seed)
			assert(
				fallbacks == expectedPolys,
				`{setName} seed {s}: hit fallback {fallbacks} times, not {expectedPolys}`
			)
			assert(buffer.tostring(pk1) == buffer.tostring(pk2), `{setName} seed {s}: pk mismatch`)
			assert(buffer.tostring(sk1) == buffer.tostring(sk2), `{setName} seed {s}: sk mismatch`)
			cases += 1
		end
	end
end

-- Keep the real fork and squeeze. Check the retry's prefix, then substitute
-- the same crafted stream on both reads. Use the actual branch in keyPair.
do
	local sha3 = require("../../src/Sha3")
	local proxy = table.clone(sha3)
	local stream, prefix = buffer.create(512), ""
	local short, reads, retries = 0, 0, 0
	proxy.xofInto = function(state: buffer, out: buffer, at: number, length: number, rate: number)
		sha3.xofInto(state, out, at, length, rate)
		assert(at == 0 and rate == 136)
		local actual = buffer.readstring(out, 0, short)
		if length == short then
			reads += 1
			prefix = actual
		else
			assert(length == 512 and actual == prefix, "retry changed the stream prefix")
			retries += 1
		end
		buffer.copy(out, 0, stream, 0, length)
	end
	local sampler = luau.load(fs.readFile("src/MlDsa.luau"), {
		environment = {
			require = function(name: string): any
				return if name == "./Input" then require("../../src/Input") else proxy
			end,
		},
	})()
	for _, set in { sampler.ML_DSA_44, sampler.ML_DSA_65, sampler.ML_DSA_87 } do
		short = if set.eta == 2 then 272 else 408
		local bits, polys = set.etaBits, set.l + set.k
		local bound = if set.eta == 2 then 15 else 9
		for _, accepted in { 255, 256, 257, 254 } do
			buffer.fill(stream, 0, 0xff)
			-- The last accepted nibble is in the partial flag word. With 255,
			-- the last nibble of the retry completes the polynomial. With 254,
			-- even the full budget falls short.
			for i = 0, accepted - 1 do
				local pos = short * 2 - 1 - 2 * (accepted - 1 - i)
				buffer.writebits(stream, pos * 4, 4, i % bound)
			end
			buffer.writebits(stream, 4092, 4, 8)
			reads, retries = 0, 0
			local pk, sk = sampler.keyPair(set, buffer.create(32))
			assert(reads == polys and retries == (if accepted < 256 then polys else 0), `{set.name} {accepted} reads`)
			if accepted == 254 then
				assert(buffer.len(pk) == 0 and buffer.len(sk) == 0)
			else
				assert(buffer.len(pk) == set.publicKeySize and buffer.len(sk) == set.secretKeySize)
				for poly = 0, polys - 1 do
					for i = 0, 255 do
						local nibble = if i == accepted then 8 else i % bound
						local want = if set.eta == 2 then nibble % 5 else nibble
						assert(buffer.readbits(sk, 1024 + (poly * 256 + i) * bits, bits) == want)
					end
				end
			end
			cases += 1
		end
	end
end

-- `gatherPositions` on chosen candidates, against Algorithm 29's own selection: for i from
-- 256 - tau to 255, take the next byte until one is at most i. Checks the flagged words straight
-- from the kernel, then what `settle` and `place` make of them. The result region starts out full
-- of ones, which must not matter, and so do the sign bytes, which are not candidates.
local function takePositions(candidates: { number }, tau: number): ({ number }, boolean)
	local positions, at = {}, 0
	for i = 256 - tau, 255 do
		repeat
			at += 1
			if at > 256 then
				return positions, false
			end
		until candidates[at] <= i
		table.insert(positions, candidates[at])
	end
	return positions, true
end

-- Returns how many positions Algorithm 29 takes, and the number of candidates it reads if it ends.
local function checkPositions(candidates: { number }, tau: number, label: string): (number, boolean)
	assert(#candidates == 256, label)
	local bytes = buffer.create(264)
	local signs = { bit32.bxor(cases * 0x9e3779b1 % 2 ^ 32, 0x5bd1e995), bit32.bnot(cases * 0x01000193 % 2 ^ 32) }
	buffer.writeu32(bytes, 0, signs[1])
	buffer.writeu32(bytes, 4, signs[2])
	for i, j in candidates do
		buffer.writeu8(bytes, 7 + i, j)
	end
	local expected, found = takePositions(candidates, tau)

	local f = buffer.create(8 + 2048 + 8)
	buffer.fill(f, 0, 0xff)
	local limit = dsa.gatherPositions(f, 8, bytes, tau)
	-- What signing asks of the limit.
	assert((limit > 256) == found, `{label}: reports {limit > 256}`)
	if not found then
		assert(limit == 257 - tau + #expected, `{label}: limit {limit}`)
	end
	for o = 0, 2056, 4 do
		if o < 8 or o >= 8 + 272 then
			assert(buffer.readu32(f, o) == 0xffffffff, `{label}: wrote outside its words and flags`)
		end
	end
	assert(buffer.readu32(f, 8 + 264) == 0 and buffer.readu32(f, 8 + 268) == 0, `{label}: high flags`)
	-- The flagged words in order hold the padding, then the positions.
	local pad, at = -tau % 4, 0
	for w = 0, 63 do
		if buffer.readbits(f, (8 + 256) * 8 + w, 1) == 1 then
			for b = 0, 3 do
				local want = if at < pad then 0 else expected[at - pad + 1]
				if want then
					assert(buffer.readu8(f, 8 + w * 4 + b) == want, `{label}: position {at - pad}`)
				end
				at += 1
			end
		end
	end
	assert(if found then at >= pad + tau else at == (pad + #expected) // 4 * 4, `{label}: {at} bytes flagged`)

	if found then
		dsa.settle(f, 8, 64, bit32.rshift(tau + 3, 2), 256, 64)
		for k = 1, tau do
			assert(buffer.readu8(f, 8 + pad + k - 1) == expected[k], `{label}: settled position {k}`)
		end
		dsa.place(f, 8, 8 + pad, tau, signs[1], signs[2])
		local direct = table.create(256, 0)
		for k, j in expected do
			direct[256 - tau + k] = direct[j + 1]
			direct[j + 1] = 1 - 2 * buffer.readbits(bytes, k - 1, 1)
		end
		for i = 0, 255 do
			assert(buffer.readf64(f, 8 + i * 8) == direct[i + 1], `{label}: coefficient {i}`)
		end
		for _, o in { 0, 4, 2056, 2060 } do
			assert(buffer.readu32(f, o) == 0xffffffff, `{label}: wrote outside the polynomial`)
		end
	end
	cases += 1
	return #expected, found
end

for _, tau in { 39, 49, 60 } do
	local first = 256 - tau -- the largest position the first step accepts
	-- 256 candidates. `accept` gives the value of one to accept, no more than the limit after `taken`
	-- accepted ones, or nil for one to reject, which gets the least value above the limit or 255.
	-- With tau - 1 or more taken every byte is acceptable, so none can be rejected.
	local function build(accept: (at: number, taken: number) -> number?, largest: boolean?): { number }
		local out, taken = {}, 0
		for at = 0, 255 do
			local i = math.min(first + taken, 255)
			local j = accept(at, taken) or (if largest then 255 else math.min(i + 1, 255))
			table.insert(out, j)
			if j <= i then
				taken += 1
			end
		end
		return out
	end
	local function expectFound(candidates: { number }, label: string)
		local count, found = checkPositions(candidates, tau, `tau {tau}, {label}`)
		assert(found and count == tau, `tau {tau}, {label}: not enough`)
	end

	expectFound(table.create(256, 0), "all 0")
	local none, enough = checkPositions(table.create(256, 255), tau, `tau {tau}, all 255`)
	assert(none == 0 and not enough)

	-- All positions in the leading bytes, at the least, the largest and mixed accepted values.
	for name, value in
		{
			least = function(_: number): number
				return 0
			end,
			largest = function(taken: number): number
				return math.min(first + taken, 255)
			end,
			mixed = function(taken: number): number
				return (taken * 151 + 7) % (first + 1)
			end,
		}
	do
		for _, largest in { false, true } do
			expectFound(
				build(function(_, taken): number?
					return if taken < tau then value(taken) else nil
				end, largest),
				`leading, {name}`
			)
		end
		-- After every possible gap, up to the one that leaves exactly tau bytes: the last position
		-- is then the last byte of the budget.
		for gap = 1, 256 - tau do
			expectFound(
				build(function(at, taken): number?
					return if at >= gap then value(taken) else nil
				end, gap % 2 == 0),
				`{name} after {gap}`
			)
		end
	end
	-- The last two positions in the last two bytes, with the others anywhere before them.
	for start = 0, 254 - (tau - 2) do
		expectFound(
			build(function(at, taken): number?
				return if (taken < tau - 2 and at >= start) or at >= 254 then (at * 89) % (first + 1) else nil
			end),
			`split end from {start}`
		)
	end
	-- One rejected byte at every offset, just above the limit there, among accepted ones.
	for reject = 0, tau - 2 do
		expectFound(
			build(function(at, taken): number?
				return if at ~= reject then math.min(first + taken, 255) else nil
			end),
			`one reject at {reject}`
		)
	end
	-- Every count that is not enough, at the start, at the end and spread. With 255 rejected until
	-- the end, tau - 1 is reached by the last byte.
	for count = 0, tau - 1 do
		for name, accept in
			{
				start = function(_: number, taken: number): boolean
					return taken < count
				end,
				["end"] = function(at: number): boolean
					return at >= 256 - count
				end,
				spread = function(at: number, taken: number): boolean
					return taken < count and at % 4 == (taken * 3) % 4
				end,
			} :: { [string]: (number, number) -> boolean }
		do
			-- With tau - 1 taken any byte is accepted, so only the last byte can bring it to that.
			if count < tau - 1 or name == "end" then
				local taken, found = checkPositions(
					build(function(at, already): number?
						return if accept(at, already) then (at * 37 + already) % (first + 1) else nil
					end, count % 2 == 0),
					tau,
					`tau {tau}, {count} at {name}`
				)
				assert(taken == count and not found, `tau {tau}, {count} at {name}: took {taken}`)
			end
		end
	end
	-- Accepted and rejected values mixed at every density, including too few.
	local seed, short = tau * 7919, 0
	for trial = 0, 511 do
		local candidates = {}
		for _ = 1, 256 do
			seed = (seed * 1103515245 + 12345) % 2147483648
			local value = bit32.rshift(seed, 16) % 256
			table.insert(candidates, if bit32.rshift(seed, 8) % 512 < trial then value else 255 - value % 4)
		end
		local _, found = checkPositions(candidates, tau, `tau {tau}, density {trial}`)
		short += if found then 0 else 1
	end
	assert(short > 0 and short < 512, `tau {tau}: {short} of 512 densities fall short`)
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

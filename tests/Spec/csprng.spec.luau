--!strict
-- Comprehensive tests for Munire.csprng (Pass 13, munire csprng v1).
-- Standalone (no @lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")
local CsprngInternal = require("../../src/Csprng")

local csprng = Munire.csprng
local hex = Munire.encoding.hex

local POOL = 992
local MAX_SAFE = 9007199254740992 -- 2^53
local MAX_BYTES = 1073741824 -- 2^30
local ERR_PREFIX = "Munire.csprng."

local function clone(b: buffer): buffer
	local out = buffer.create(buffer.len(b))
	buffer.copy(out, 0, b, 0, buffer.len(b))
	return out
end

local function isAllZero(b: buffer, startOff: number?, endOff: number?): boolean
	local s = startOff or 0
	local e = endOff or buffer.len(b)
	for i = s, e - 1 do
		if buffer.readu8(b, i) ~= 0 then
			return false
		end
	end
	return true
end

local function bufContains(haystack: buffer, needle: buffer): boolean
	local hLen = buffer.len(haystack)
	local nLen = buffer.len(needle)
	if nLen == 0 or nLen > hLen then
		return false
	end
	return string.find(buffer.tostring(haystack), buffer.tostring(needle), 1, true) ~= nil
end

local function assertErrPrefix(label: string, fn: () -> ())
	local ok, err = pcall(fn :: () -> any)
	assert(not ok, `{label}: expected error, but call succeeded`)
	local msg = tostring(err)
	-- Luau prepends file:line: before the error message.
	local pos = string.find(msg, ERR_PREFIX, 1, true)
	assert(pos ~= nil, `{label}: error message missing prefix "{ERR_PREFIX}", got: {msg}`)
	assert(string.find(msg, "csprng%.spec[^:]*:%d+: Munire"), `{label}: not raised at the caller's line: {msg}`)
end

local function assertBufEq(a: buffer, b: buffer, label: string)
	assert(buffer.len(a) == buffer.len(b), `{label}: length {buffer.len(a)} ~= {buffer.len(b)}`)
	assert(buffer.tostring(a) == buffer.tostring(b), `{label}: bytes differ`)
end

local function chiSquare(counts: { number }, expected: number): number
	local sum = 0
	for _, c in counts do
		local d = c - expected
		sum += (d * d) / expected
	end
	return sum
end

local function assertPoolPrefixZero(g: any, label: string)
	local _, pool, pos = CsprngInternal.inspect(g)
	assert(buffer.len(pool) == POOL, `{label}: pool len {buffer.len(pool)} ~= {POOL}`)
	assert(pos >= 0 and pos <= POOL, `{label}: position {pos} out of [0, {POOL}]`)
	assert(isAllZero(pool, 0, pos), `{label}: non-zero byte found before position {pos}`)
end

-- Both refill kernels run in every runtime, including interpreted and native Luau.
do
	-- RFC 8439 Appendix A.1, test vectors 1 to 4: zero nonce, so each is one block of a refill.
	local function keyWith(at: number, value: number): buffer
		local key = buffer.create(32)
		buffer.writeu8(key, at, value)
		return key
	end
	local rfcVectors: { { any } } = {
		{
			buffer.create(32),
			0,
			"76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
				.. "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
		},
		{
			buffer.create(32),
			1,
			"9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
				.. "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f",
		},
		{
			keyWith(31, 1),
			1,
			"3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a"
				.. "8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0",
		},
		{
			keyWith(1, 0xff),
			2,
			"72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca"
				.. "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096",
		},
	}
	local zeroStream, zeroNonce = buffer.create(1024), buffer.create(12)
	local ones = buffer.create(32)
	buffer.fill(ones, 0, 0xff)
	local keys = { buffer.create(32), ones }
	local state = 0x7e34da1c
	for _ = 1, 32 do
		local key = buffer.create(32)
		for offset = 0, 28, 4 do
			state = (state * 1664525 + 1013904223) % 2 ^ 32
			buffer.writeu32(key, offset, state)
		end
		table.insert(keys, key)
	end

	local function stream(key: buffer): string
		local g = csprng.fromSeed(key)
		local pieces = {}
		for _, size in { 1, 991, 993, 32, 1984 } do
			table.insert(pieces, buffer.tostring(g.nextBytes(size)))
		end
		g.wipe()
		return table.concat(pieces)
	end

	local nativeStreams = {}
	for _, name in { "native", "interpreted" } do
		CsprngInternal.useKernel(name)
		assert(CsprngInternal.kernel() == name, `useKernel did not select {name}`)
		for i, vector in rfcVectors do
			local block = buffer.create(64)
			buffer.copy(block, 0, CsprngInternal.testStream(vector[1]), vector[2] * 64, 64)
			assert(hex(block) == vector[3], `{name}: RFC 8439 A.1 test vector {i}`)
		end
		for i, key in keys do
			-- The AEAD module's ChaCha20 is checked against RFC 8439 on its own.
			assertBufEq(
				CsprngInternal.testStream(key),
				Munire.chacha20.xor(key, zeroNonce, zeroStream, 0),
				`{name}, key {i}`
			)
			local actual = stream(key)
			if name == "native" then
				nativeStreams[i] = actual
			else
				assert(actual == nativeStreams[i], `kernels differ on fromSeed stream {i}`)
			end
		end
	end
	assert(not pcall(CsprngInternal.useKernel, "other"), "an unknown kernel is refused")
	CsprngInternal.useKernel(nil)
	assert(CsprngInternal.kernel() == nil, "useKernel(nil) did not reset the pick")
	assert(stream(keys[1]) == nativeStreams[1], "fromSeed through the pick")
	local picked = CsprngInternal.kernel()
	assert(picked == "native" or picked == "interpreted", "the first refill did not pick a kernel")
end

-- 1. API surface and freezing ---------------------------------------------------------------

do
	assert(table.isfrozen(csprng), "Munire.csprng must be frozen")
	local api = csprng :: any
	assert(api.useKernel == nil and api.kernel == nil and api.testStream == nil, "kernel controls are internal")
	local g = csprng.fromSeed("freeze-check")
	assert(table.isfrozen(g), "fromSeed generator must be frozen")
end

-- 2. Determinism, seed types, reseed, and stream splitting ----------------------------------

do
	local seedStr = "determinism-seed-0123456789"
	local seedBuf = buffer.fromstring(seedStr)

	local g1 = csprng.fromSeed(seedStr)
	local g2 = csprng.fromSeed(seedBuf)
	local g3 = csprng.fromSeed("determinism-seed-DIFFERENT")

	local b1 = g1.nextBytes(128)
	local b2 = g2.nextBytes(128)
	local b3 = g3.nextBytes(128)
	assertBufEq(b1, b2, "string vs buffer seed")
	assert(buffer.tostring(b1) ~= buffer.tostring(b3), "different seeds must diverge")

	assert(g1.nextNumber() == g2.nextNumber(), "nextNumber determinism")
	assert(g1.nextInteger(-1000, 1000) == g2.nextInteger(-1000, 1000), "nextInteger determinism")

	local a1 = { 1, 2, 3, 4, 5, 6, 7, 8 }
	local a2 = { 1, 2, 3, 4, 5, 6, 7, 8 }
	g1.shuffle(a1)
	g2.shuffle(a2)
	assert(table.concat(a1, ",") == table.concat(a2, ","), "shuffle determinism")

	-- Reseed mid-stream diverges and accepts string or buffer equivalently.
	local gBefore = csprng.fromSeed(seedStr)
	gBefore.nextBytes(50)
	local withoutReseed = gBefore.nextBytes(64)

	g1.reseed("extra-entropy")
	g2.reseed(buffer.fromstring("extra-entropy"))
	local afterReseed1 = g1.nextBytes(64)
	local afterReseed2 = g2.nextBytes(64)
	assertBufEq(afterReseed1, afterReseed2, "reseed string vs buffer")
	assert(buffer.tostring(afterReseed1) ~= buffer.tostring(withoutReseed), "reseed must diverge stream")

	-- Empty entropy reseed still changes the stream and discards unread pool.
	local gEmpty1 = csprng.fromSeed("empty-reseed")
	gEmpty1.nextBytes(10)
	local gEmpty2 = csprng.fromSeed("empty-reseed")
	gEmpty2.nextBytes(10)
	local expectedNoReseed = gEmpty1.nextBytes(32)
	gEmpty2.reseed("")
	local afterEmptyReseed = gEmpty2.nextBytes(32)
	assert(buffer.tostring(afterEmptyReseed) ~= buffer.tostring(expectedNoReseed), "empty reseed must change stream")

	-- Splitting nextBytes gives the exact same stream.
	local gWhole = csprng.fromSeed("split-stream")
	local gSplit = csprng.fromSeed("split-stream")
	local sizes = { 0, 1, 31, 32, 0, 927, 1, 0, 1, 500, 1500, 3 }
	local total = 0
	for _, sz in sizes do
		total += sz
	end
	local whole = gWhole.nextBytes(total)
	local offset = 0
	for _, sz in sizes do
		local piece = gSplit.nextBytes(sz)
		assert(buffer.len(piece) == sz, `split piece length {sz}`)
		if sz > 0 then
			local slice = buffer.create(sz)
			buffer.copy(slice, 0, whole, offset, sz)
			assertBufEq(piece, slice, `split piece at offset {offset} len {sz}`)
		end
		offset += sz
	end

	-- Exact pool boundary splitting.
	local gP1 = csprng.fromSeed("pool-split")
	local gP2 = csprng.fromSeed("pool-split")
	local pAll = gP1.nextBytes(1984)
	local pFirst = gP2.nextBytes(992)
	local pSecond = gP2.nextBytes(992)
	local pJoined = buffer.create(1984)
	buffer.copy(pJoined, 0, pFirst, 0, 992)
	buffer.copy(pJoined, 992, pSecond, 0, 992)
	assertBufEq(pAll, pJoined, "992+992 vs 1984")
end

-- 3. Zero-length requests and non-aliasing --------------------------------------------------

do
	local g = csprng.fromSeed("zero-and-alias")
	local k0, p0, pos0 = CsprngInternal.inspect(g)
	local k0Snap = clone(k0)
	local p0Snap = clone(p0)

	local z1 = g.nextBytes(0)
	local z2 = g.nextBytes(0)
	assert(buffer.len(z1) == 0 and buffer.len(z2) == 0, "nextBytes(0) must return empty buffer")
	assert(z1 ~= z2, "consecutive nextBytes(0) must return distinct buffers")
	local kAfter, pAfter, posAfter = CsprngInternal.inspect(g)
	assert(posAfter == pos0 and pos0 == POOL, "nextBytes(0) at start must not refill")
	assertBufEq(kAfter, k0Snap, "nextBytes(0) must not change key")
	assertBufEq(pAfter, p0Snap, "nextBytes(0) must not change pool")

	-- Also check nextBytes(0) mid-pool and at exact pool exhaustion.
	g.nextBytes(10)
	local _, _, posMid = CsprngInternal.inspect(g)
	assert(posMid == 10, `expected pos 10, got {posMid}`)
	assert(buffer.len(g.nextBytes(0)) == 0, "mid-pool nextBytes(0)")
	local _, _, posMid2 = CsprngInternal.inspect(g)
	assert(posMid2 == 10, "mid-pool nextBytes(0) must not move position")

	g.nextBytes(POOL - 10)
	local _, _, posEnd = CsprngInternal.inspect(g)
	assert(posEnd == POOL, `expected pos {POOL}, got {posEnd}`)
	local kEnd = clone((CsprngInternal.inspect(g)))
	assert(buffer.len(g.nextBytes(0)) == 0, "end-of-pool nextBytes(0)")
	local kEnd2, _, posEnd2 = CsprngInternal.inspect(g)
	assert(posEnd2 == POOL, "end-of-pool nextBytes(0) must not refill")
	assertBufEq(kEnd2, kEnd, "end-of-pool nextBytes(0) must not change key")

	-- Non-aliasing: distinct buffers and overwriting never affects later outputs or state.
	for _, n in { 1, 16, 32, 992, 1500 } do
		local gA = csprng.fromSeed(`alias-{n}`)
		local gRef = csprng.fromSeed(`alias-{n}`)
		local r1 = gA.nextBytes(n)
		local r2 = gA.nextBytes(n)
		assert(r1 ~= r2, `nextBytes({n}) returned aliased buffer`)
		local r2Snap = clone(r2)
		buffer.fill(r1, 0, 0xFF)
		assertBufEq(r2, r2Snap, `overwriting r1 affected r2 (n={n})`)
		local e1 = gRef.nextBytes(n)
		local e2 = gRef.nextBytes(n)
		assertBufEq(r2, e2, `r2 mismatch (n={n})`)
		local r3 = gA.nextBytes(n)
		local e3 = gRef.nextBytes(n)
		assert(r3 ~= r1 and r3 ~= r2, `r3 aliased earlier buffer (n={n})`)
		assertBufEq(r3, e3, `overwriting r1 affected r3 (n={n})`)
		-- Keep compiler quiet about unused e1.
		assert(buffer.len(e1) == n, "ref len")
	end
end

-- 4. Integer distribution, modulo-bias boundaries, and nextNumber -------------------------

do
	-- Small ranges: deterministic chi-square checks (critical values at p < ~1e-6).
	local smallCases = {
		{ range = 2, draws = 6000, maxChi = 28.0 }, -- df=1
		{ range = 3, draws = 6000, maxChi = 32.0 }, -- df=2
		{ range = 6, draws = 6000, maxChi = 38.0 }, -- df=5
		{ range = 7, draws = 7000, maxChi = 42.0 }, -- df=6
		{ range = 100, draws = 10000, maxChi = 175.0 }, -- df=99
	}
	for _, tc in smallCases do
		local g = csprng.fromSeed(`chi-{tc.range}`)
		local counts = table.create(tc.range, 0)
		for _ = 1, tc.draws do
			local v = g.nextInteger(0, tc.range - 1)
			assert(v >= 0 and v < tc.range and v % 1 == 0, `integer out of range for {tc.range}: {v}`)
			counts[v + 1] += 1
		end
		local chi = chiSquare(counts, tc.draws / tc.range)
		assert(chi < tc.maxChi, `chi-square too high for range {tc.range}: {chi} >= {tc.maxChi}`)
	end

	-- High-bias detector for 2^31+1 and 2^32+1 (mod without rejection gives ~2:1 lower-half skew).
	local function checkHalfBalance(label: string, lo: number, hi: number, mid: number, draws: number)
		local g = csprng.fromSeed(label)
		local lowCount = 0
		for _ = 1, draws do
			local v = g.nextInteger(lo, hi)
			assert(v >= lo and v <= hi and v % 1 == 0, `{label}: value out of bounds: {v}`)
			if v < mid then
				lowCount += 1
			end
		end
		-- Expect draws/2 ± ~4.5*sqrt(draws/4) (for 2000 draws: 1000 ± 100; 2:1 skew gives ~1333).
		local tol = math.floor(draws * 0.08)
		assert(
			math.abs(lowCount - draws / 2) < tol,
			`{label}: half skew suggests modulo bias (low={lowCount} of {draws})`
		)
	end

	checkHalfBalance("bias-2p21", 0, 2097151, 1048576, 2000)
	checkHalfBalance("bias-2p21p1", 0, 2097152, 1048576, 2000)
	checkHalfBalance("bias-2p31p1", 0, 2147483648, 1073741824, 2000)
	checkHalfBalance("bias-2p32", 0, 4294967295, 2147483648, 2000)
	checkHalfBalance("bias-2p32p1", 0, 4294967296, 2147483648, 2000)
	checkHalfBalance("bias-2p53", -4503599627370496, 4503599627370495, 0, 2000)

	-- Full signed boundary checks.
	local gS = csprng.fromSeed("signed-bounds")
	for _, b in
		{
			{ min = -100, max = -1 },
			{ min = -50, max = 49 },
			{ min = -2147483648, max = 2147483647 },
			{ min = -MAX_SAFE, max = -1 },
			{ min = 0, max = MAX_SAFE - 1 },
			{ min = -4503599627370496, max = 4503599627370495 },
		}
	do
		for _ = 1, 50 do
			local v = gS.nextInteger(b.min, b.max)
			assert(v >= b.min and v <= b.max and v % 1 == 0, `signed bound [{b.min}, {b.max}] got {v}`)
		end
	end

	-- min == max must return min without drawing anything.
	local gEq = csprng.fromSeed("min-eq-max")
	local gEqRef = csprng.fromSeed("min-eq-max")
	local kBefore, _, posBefore = CsprngInternal.inspect(gEq)
	local kBeforeSnap = clone(kBefore)
	for _, v in { 0, 7, -7, MAX_SAFE, -MAX_SAFE } do
		assert(gEq.nextInteger(v, v) == v, `nextInteger({v}, {v}) must return {v}`)
	end
	local kAfter, _, posAfter = CsprngInternal.inspect(gEq)
	assert(posAfter == posBefore, "min==max must not move pool position")
	assertBufEq(kAfter, kBeforeSnap, "min==max must not change key")
	assertBufEq(gEq.nextBytes(32), gEqRef.nextBytes(32), "min==max must not advance stream")

	-- nextNumber: always in [0, 1) and an exact multiple of 2^-53.
	local gNum = csprng.fromSeed("next-number-check")
	local sum = 0
	local nDraws = 5000
	local seenZeroTop = false
	local seenLowOdd = false
	for _ = 1, nDraws do
		local x = gNum.nextNumber()
		assert(x >= 0 and x < 1, `nextNumber out of [0, 1): {x}`)
		local scaled = x * MAX_SAFE
		assert(scaled % 1 == 0 and scaled >= 0 and scaled < MAX_SAFE, `nextNumber not multiple of 2^-53: {x}`)
		if x < 0.01 then
			seenZeroTop = true
		end
		if scaled % 2 == 1 then
			seenLowOdd = true
		end
		sum += x
	end
	local mean = sum / nDraws
	assert(math.abs(mean - 0.5) < 0.03, `nextNumber mean looks skewed: {mean}`)
	assert(seenZeroTop, "nextNumber never produced value < 0.01")
	assert(seenLowOdd, "nextNumber LSB never odd")
end

-- 5. Fisher-Yates shuffle -------------------------------------------------------------------

do
	-- Every permutation of 3 elements (6 permutations) with uniform frequency.
	local g3 = csprng.fromSeed("shuffle-3")
	local counts3: { [string]: number } = {}
	local n3 = 6000
	for _ = 1, n3 do
		local a = { 1, 2, 3 }
		g3.shuffle(a)
		local key = table.concat(a, "")
		counts3[key] = (counts3[key] or 0) + 1
	end
	local list3 = {}
	local unique3 = 0
	for _, c in counts3 do
		unique3 += 1
		table.insert(list3, c)
	end
	assert(unique3 == 6, `expected 6 permutations of 3 elements, got {unique3}`)
	local chi3 = chiSquare(list3, n3 / 6)
	assert(chi3 < 38.0, `shuffle(3) chi-square too high: {chi3}`)

	-- Every permutation of 4 elements (24 permutations) with uniform frequency.
	local g4 = csprng.fromSeed("shuffle-4")
	local counts4: { [string]: number } = {}
	local n4 = 12000
	for _ = 1, n4 do
		local a = { 1, 2, 3, 4 }
		g4.shuffle(a)
		local key = table.concat(a, "")
		counts4[key] = (counts4[key] or 0) + 1
	end
	local list4 = {}
	local unique4 = 0
	for _, c in counts4 do
		unique4 += 1
		table.insert(list4, c)
	end
	assert(unique4 == 24, `expected 24 permutations of 4 elements, got {unique4}`)
	local chi4 = chiSquare(list4, n4 / 24)
	assert(chi4 < 70.0, `shuffle(4) chi-square too high: {chi4}`)

	-- Shuffle of non-numeric values preserves exact multiset.
	local words = { "alpha", "beta", "gamma", "delta", "epsilon" }
	g3.shuffle(words)
	local sorted = table.clone(words)
	table.sort(sorted)
	assert(table.concat(sorted, ",") == "alpha,beta,delta,epsilon,gamma", "shuffle must preserve elements")

	-- Shuffle of 0 and 1 elements draws nothing.
	local gS = csprng.fromSeed("shuffle-empty")
	local gSRef = csprng.fromSeed("shuffle-empty")
	gS.shuffle({})
	local one = { "only" }
	gS.shuffle(one)
	assert(one[1] == "only", "shuffle(1) must keep single element")
	assertBufEq(gS.nextBytes(32), gSRef.nextBytes(32), "shuffle(0/1) must not advance stream")

	-- Shuffle refuses frozen tables.
	local frozen3 = table.freeze({ 1, 2, 3 })
	assertErrPrefix("shuffle frozen 3", function()
		gS.shuffle(frozen3)
	end)
	local frozen1 = table.freeze({ 1 })
	assertErrPrefix("shuffle frozen 1", function()
		gS.shuffle(frozen1)
	end)
	local frozen0 = table.freeze({})
	assertErrPrefix("shuffle frozen 0", function()
		gS.shuffle(frozen0)
	end)
	for _, length in { 2.5, math.huge, 0 / 0 } do
		local odd = setmetatable({ 1, 2 }, {
			__len = function()
				return length
			end,
		})
		local ok, err = pcall(gS.shuffle :: any, odd)
		assert(
			not ok and string.find(tostring(err), "csprng.shuffle: array must have a whole number", 1, true),
			tostring(err)
		)
	end
end

-- 6. Key erasure, state separation, and wipe via inspect ------------------------------------

do
	local g1 = csprng.fromSeed("state-sep")
	local g2 = csprng.fromSeed("state-sep")

	local k1, p1, pos1 = CsprngInternal.inspect(g1)
	local k2, p2, pos2 = CsprngInternal.inspect(g2)
	assert(k1 ~= k2, "separate generators must not share key buffer")
	assert(p1 ~= p2, "separate generators must not share pool buffer")
	assert(pos1 == POOL and pos2 == POOL, "fresh generator must start with pos == POOL")
	assert(isAllZero(p1), "fresh generator pool must be all zero")

	local prevKey = clone(k1)
	local firstOut = g1.nextBytes(1)
	local kAfterRefill, pAfterRefill, posAfterRefill = CsprngInternal.inspect(g1)
	assert(buffer.tostring(kAfterRefill) ~= buffer.tostring(prevKey), "refill must overwrite key")
	assert(posAfterRefill == 1, `expected pos 1 after nextBytes(1), got {posAfterRefill}`)
	assert(isAllZero(pAfterRefill, 0, 1), "returned byte must be zeroed in pool")
	assert(not bufContains(firstOut, kAfterRefill), "new key must not leak in output")

	-- Across multiple refills, key changes every time and never appears in output windows.
	prevKey = clone(kAfterRefill)
	for round = 1, 5 do
		local out = g1.nextBytes(POOL)
		assertPoolPrefixZero(g1, `after refill round {round}`)
		local curKey = CsprngInternal.inspect(g1)
		assert(buffer.tostring(curKey) ~= buffer.tostring(prevKey), `key did not change on round {round}`)
		assert(not bufContains(out, curKey), `current key appeared in output on round {round}`)
		assert(not bufContains(out, prevKey), `previous key appeared in output on round {round}`)
		prevKey = clone(curKey)
	end

	-- Returned bytes never remain in the pool, and unaligned word discard zeroes unread tail.
	local gD = csprng.fromSeed("erasure-check")
	for _, n in { 1, 31, 32, 33 } do
		local out = gD.nextBytes(n)
		assertPoolPrefixZero(gD, `after nextBytes({n})`)
		local _, pool, pos = CsprngInternal.inspect(gD)
		if n >= 16 and pos >= n then
			local consumed = buffer.create(pos)
			buffer.copy(consumed, 0, pool, 0, pos)
			assert(not bufContains(consumed, out), "returned bytes must not remain before position")
		end
	end

	-- Force unaligned discard before word(4) and word(8).
	gD.reseed("discard-test")
	gD.nextBytes(POOL - 3)
	assertPoolPrefixZero(gD, "before word4 discard")
	local _ = gD.nextInteger(0, 100)
	assertPoolPrefixZero(gD, "after word4 discard")
	local _, _, posAfterW4 = CsprngInternal.inspect(gD)
	assert(posAfterW4 == 4, `expected pos 4 after word4 discard+refill, got {posAfterW4}`)

	gD.reseed("discard-test-8")
	gD.nextBytes(POOL - 5)
	local _x = gD.nextNumber()
	assertPoolPrefixZero(gD, "after word8 discard")
	local _, _, posAfterW8 = CsprngInternal.inspect(gD)
	assert(posAfterW8 == 8, `expected pos 8 after word8 discard+refill, got {posAfterW8}`)

	-- Reseed zeroes pool and resets position to POOL.
	local kPreReseed = clone((CsprngInternal.inspect(gD)))
	gD.reseed("fresh-key")
	local kPostReseed, pPostReseed, posPostReseed = CsprngInternal.inspect(gD)
	assert(posPostReseed == POOL, "reseed must reset position to POOL")
	assert(isAllZero(pPostReseed), "reseed must zero pool")
	assert(buffer.tostring(kPostReseed) ~= buffer.tostring(kPreReseed), "reseed must change key")

	-- Overwriting g2's returned buffer does not affect g1's state.
	local g1Before = hex(g1.nextBytes(16))
	local g2Out = g2.nextBytes(32)
	buffer.fill(g2Out, 0, 0xAA)
	g2.wipe()

	-- Wiping g2 zeroes key and pool, and does not affect g1.
	local k2Wiped, p2Wiped = CsprngInternal.inspect(g2)
	assert(isAllZero(k2Wiped), "wipe must zero key")
	assert(isAllZero(p2Wiped), "wipe must zero pool")
	assert(#g1Before == 32, "g1 hex length")
	local g1Still = g1.nextBytes(16)
	assert(buffer.len(g1Still) == 16, "g1 must keep working after g2 wiped")

	-- Every later call on a wiped seeded generator raises with Munire.csprng. prefix.
	assertErrPrefix("wiped nextBytes(0)", function()
		g2.nextBytes(0)
	end)
	assertErrPrefix("wiped nextBytes(16)", function()
		g2.nextBytes(16)
	end)
	assertErrPrefix("wiped nextNumber", function()
		g2.nextNumber()
	end)
	assertErrPrefix("wiped nextInteger", function()
		g2.nextInteger(0, 10)
	end)
	assertErrPrefix("wiped nextInteger min==max", function()
		g2.nextInteger(5, 5)
	end)
	assertErrPrefix("wiped nextInteger bad args", function()
		g2.nextInteger("bad" :: any, 1)
	end)
	assertErrPrefix("wiped nextBytes bad args", function()
		g2.nextBytes(-1)
	end)
	do
		local ok, err = pcall(g2.nextBytes, -1)
		assert(
			not ok and string.find(tostring(err), "generator has been wiped", 1, true),
			`wiped error must take priority over bad n, got: {err}`
		)
		local ok2, err2 = pcall(g2.nextInteger :: any, "bad", 1)
		assert(
			not ok2 and string.find(tostring(err2), "generator has been wiped", 1, true),
			`wiped error must take priority over bad int args, got: {err2}`
		)
	end
	assertErrPrefix("wiped shuffle", function()
		g2.shuffle({ 1, 2, 3 })
	end)
	assertErrPrefix("wiped reseed", function()
		g2.reseed("try-again")
	end)

	-- Sweep small/medium nextBytes sizes across the native word-copy/wipe range (1..200)
	-- under both kernels, confirming identical bytes and complete pool-prefix erasure.
	for _, kName in { "native", "interpreted" } do
		CsprngInternal.useKernel(kName)
		local gSweep = csprng.fromSeed("copy-wipe-sweep")
		local gWhole = csprng.fromSeed("copy-wipe-sweep")
		local chunks = {}
		local total = 0
		for n = 1, 200 do
			local piece = gSweep.nextBytes(n)
			assertPoolPrefixZero(gSweep, `{kName} sweep n={n}`)
			table.insert(chunks, buffer.tostring(piece))
			total += n
		end
		assert(
			table.concat(chunks) == buffer.tostring(gWhole.nextBytes(total)),
			`{kName}: copy-wipe sweep stream mismatch`
		)
		gSweep.wipe()
		gWhole.wipe()
	end
	CsprngInternal.useKernel(nil)
end

-- 7. Argument validation --------------------------------------------------------------------

do
	local badBytes: { any } = { nil, 123, true, {}, function() end }
	for _, v in badBytes do
		assertErrPrefix(`fromSeed({typeof(v)})`, function()
			csprng.fromSeed(v)
		end)
	end

	local g = csprng.fromSeed("validation")

	local badByteLens: { any } =
		{ -1, -100, 0.5, 1.1, 0 / 0, math.huge, -math.huge, MAX_BYTES + 1, "10", {}, true, nil }
	for _, v in badByteLens do
		assertErrPrefix(`nextBytes({tostring(v)})`, function()
			g.nextBytes(v)
		end)
	end

	local badIntPairs: { { any } } = {
		{ 0.5, 2 },
		{ 0, 2.5 },
		{ 0 / 0, 5 },
		{ 0, 0 / 0 },
		{ -math.huge, 0 },
		{ 0, math.huge },
		{ 10, 9 },
		{ -MAX_SAFE - 2, -MAX_SAFE },
		{ MAX_SAFE, MAX_SAFE + 2 },
		{ 0, MAX_SAFE }, -- range = 2^53 + 1
		{ -MAX_SAFE, 0 }, -- range = 2^53 + 1
		{ -MAX_SAFE, MAX_SAFE }, -- range = 2^54 + 1
		{ -4503599627370496, 4503599627370496 }, -- range = 2^53 + 1
		{ "0", 1 },
		{ 0, "1" },
		{ nil, 1 },
		{ 0, nil },
		{ {}, 1 },
		{ true, false },
	}
	for _, pair in badIntPairs do
		assertErrPrefix(`nextInteger({tostring(pair[1])}, {tostring(pair[2])})`, function()
			g.nextInteger(pair[1], pair[2])
		end)
	end

	local badTables: { any } = { nil, "abc", 123, true, buffer.create(0), function() end }
	for _, v in badTables do
		assertErrPrefix(`shuffle({typeof(v)})`, function()
			g.shuffle(v)
		end)
	end

	for _, v in badBytes do
		assertErrPrefix(`seeded reseed({typeof(v)})`, function()
			g.reseed(v)
		end)
	end

	for _, v in { 123, true, {}, function() end } :: { any } do
		assertErrPrefix(`system reseed({typeof(v)})`, function()
			csprng.reseed(v)
		end)
	end

	local badProviders: { any } = { nil, "fn", 123, true, {}, buffer.create(0) }
	for _, v in badProviders do
		assertErrPrefix(`addEntropyProvider({typeof(v)})`, function()
			csprng.addEntropyProvider(v)
		end)
	end
end

-- 8. System generator -----------------------------------------------------------------------

do
	local s1 = csprng.nextBytes(32)
	local s2 = csprng.nextBytes(32)
	assert(buffer.len(s1) == 32 and buffer.len(s2) == 32, "system nextBytes length")
	assert(not isAllZero(s1), "system bytes must not be all zero")
	assert(buffer.tostring(s1) ~= buffer.tostring(s2), "system consecutive draws must differ")

	local ri = csprng.nextInteger(1, 1000000)
	assert(ri >= 1 and ri <= 1000000 and ri % 1 == 0, "system nextInteger bounds")

	local rn = csprng.nextNumber()
	assert(rn >= 0 and rn < 1 and (rn * MAX_SAFE) % 1 == 0, "system nextNumber range/precision")

	local deck = { 1, 2, 3, 4, 5 }
	csprng.shuffle(deck)
	table.sort(deck)
	assert(table.concat(deck, ",") == "1,2,3,4,5", "system shuffle preserves elements")

	-- Entropy providers: bad providers (erroring / non-bytes) must not break the generator.
	local calls = 0
	csprng.addEntropyProvider(function()
		calls += 1
		error("simulated provider failure")
	end)
	assert(calls >= 1, "addEntropyProvider should reseed immediately once already seeded")
	csprng.addEntropyProvider(function(): any
		return 12345
	end)
	local goodCalls = 0
	csprng.addEntropyProvider(function()
		goodCalls += 1
		return `provider-bytes-{goodCalls}`
	end)
	assert(goodCalls >= 1, "good provider should run on immediate reseed")

	local beforeReseed = csprng.nextBytes(32)
	local prevGood = goodCalls
	csprng.reseed()
	assert(goodCalls > prevGood, "reseed should invoke registered provider")
	local afterReseed = csprng.nextBytes(32)
	assert(buffer.tostring(afterReseed) ~= buffer.tostring(beforeReseed), "system reseed changes stream")

	csprng.reseed("extra-system-entropy")
	local afterExtra = csprng.nextBytes(32)
	assert(buffer.tostring(afterExtra) ~= buffer.tostring(afterReseed), "system reseed(extra) changes stream")

	csprng.reseed(buffer.fromstring("extra-buf"))
	assert(buffer.len(csprng.nextBytes(16)) == 16, "system reseed(buffer) works")

	-- A provider cannot draw from or reseed the system generator it feeds.
	local inner: { string } = {}
	csprng.addEntropyProvider(function()
		for _, draw in
			{
				function()
					csprng.nextBytes(0)
				end,
				function()
					csprng.nextBytes(-1)
				end,
				function()
					csprng.nextBytes(1)
				end,
				function()
					csprng.nextBytes(32)
				end,
				function()
					csprng.nextNumber()
				end,
				function()
					csprng.nextInteger(1, 6)
				end,
				function()
					csprng.nextInteger(1, 1)
				end,
				function()
					csprng.nextInteger(2, 1)
				end,
				function()
					csprng.nextInteger(0, 2 ^ 32)
				end,
				function()
					csprng.nextInteger(0, 2 ^ 21)
				end,
				function()
					csprng.reseed()
				end,
			}
		do
			local ok, err = pcall(draw :: () -> any)
			table.insert(inner, if ok then "returned" else tostring(err))
		end
		return "recursive-provider"
	end)
	assert(#inner == 11, "recursive provider runs on immediate reseed")
	for i, message in inner do
		assert(
			string.find(message, "cannot call the system generator", 1, true),
			`provider draw {i} must be refused, got: {message}`
		)
		assert(
			string.find(message, "csprng%.spec[^:]*:%d+: Munire"),
			`provider draw {i} not refused at its line: {message}`
		)
	end
	assert(buffer.len(csprng.nextBytes(16)) == 16, "system generator works after a recursive provider")

	-- A provider that yields is never resumed, and the generator keeps working.
	local yielded, resumedAfterYield = 0, false
	csprng.addEntropyProvider(function()
		yielded += 1
		coroutine.yield()
		resumedAfterYield = true
		return "never-used"
	end)
	assert(yielded == 1, "yielding provider runs on immediate reseed")
	csprng.reseed()
	assert(yielded == 2 and not resumedAfterYield, "yielding provider is never resumed")
	assert(buffer.len(csprng.nextBytes(16)) == 16, "system generator works after a yielding provider")

	-- Wipe on system generator reseeds automatically on next use.
	csprng.wipe()
	local afterWipe = csprng.nextBytes(32)
	assert(buffer.len(afterWipe) == 32 and not isAllZero(afterWipe), "system generator works after wipe")
	assert(csprng.nextInteger(0, 10) >= 0, "system nextInteger works after wipe")
	local xAfterWipe = csprng.nextNumber()
	assert(xAfterWipe >= 0 and xAfterWipe < 1, "system nextNumber works after wipe")
	local arrAfterWipe = { 1, 2, 3 }
	csprng.shuffle(arrAfterWipe)
	csprng.wipe()
	csprng.reseed()
	assert(buffer.len(csprng.nextBytes(16)) == 16, "system reseed works after wipe")
end

print("csprng spec passed")

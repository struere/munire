--!strict
-- Adversarial tests for Pass 14 SHA-3 / SHAKE (FIPS 202):
-- sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256,
-- newSha3_256, newSha3_512.
-- Standalone (no @lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")
local M: any = Munire

local hex = Munire.encoding.hex
local MAX_LEN = 1073741824 -- 2^30
local empty = buffer.create(0)

local function stripLocation(err: unknown): string
	local text = tostring(err)
	local stripped = string.match(text, "^.+:%d+:%s*(.*)$")
	return if stripped then stripped else text
end

local function expectError(label: string, fnName: string, expectedArg: string?, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `{label}: expected error`)
	local body = stripLocation(err)
	local prefix = `Munire.{fnName}:`
	assert(string.find(body, prefix, 1, true) ~= nil, `{label}: error must contain "{prefix}", got "{body}"`)
	if expectedArg then
		assert(string.find(body, expectedArg, 1, true) ~= nil, `{label}: error must name "{expectedArg}", got "{body}"`)
	end
end

local function expectHere(label: string, fnName: string, line: number, fn: () -> ())
	local ok, err = pcall(fn :: () -> any)
	local here = `sha3%-adv%.spec[%w%.]*:{line + 1}: Munire%.{fnName}:`
	assert(not ok and string.find(tostring(err), here) ~= nil, `{label}: error must point at caller, got {err}`)
end

local function clone(b: buffer): buffer
	local copy = buffer.create(buffer.len(b))
	buffer.copy(copy, 0, b, 0, buffer.len(b))
	return copy
end

local function pattern(len: number, seed: number): buffer
	local b = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(b, i, (i * 173 + seed) % 256)
	end
	return b
end

local function sliceBuf(src: buffer, startOff: number, len: number): buffer
	local out = buffer.create(len)
	if len > 0 then
		buffer.copy(out, 0, src, startOff, len)
	end
	return out
end

local function assertBufEq(a: buffer, b: buffer, label: string)
	assert(buffer.len(a) == buffer.len(b), `{label}: len {buffer.len(a)} ~= {buffer.len(b)}`)
	assert(buffer.tostring(a) == buffer.tostring(b), `{label}: bytes differ`)
end

local function checkBufferOp(label: string, inputs: { { buf: buffer, name: string } }, call: () -> buffer)
	local snaps: { { buf: buffer, snap: buffer, name: string } } = {}
	for _, inp in inputs do
		table.insert(snaps, { buf = inp.buf, snap = clone(inp.buf), name = inp.name })
	end
	local r1 = call()
	local exp = buffer.tostring(r1)
	for _, entry in snaps do
		assertBufEq(entry.buf, entry.snap, `{label} (after 1): input "{entry.name}" mutated`)
	end
	local r2 = call()
	assert(r1 ~= r2, `{label}: consecutive calls returned same buffer`)
	assert(buffer.tostring(r2) == exp, `{label}: call 2 differed from call 1`)
	if buffer.len(r1) > 0 then
		buffer.fill(r1, 0, 0xA5)
		assert(buffer.tostring(r2) == exp, `{label}: overwriting r1 altered r2`)
	end
	local r3 = call()
	assert(r3 ~= r1 and r3 ~= r2, `{label}: call 3 aliased earlier buffer`)
	assert(buffer.tostring(r3) == exp, `{label}: call 3 differed from call 1`)
	for _, entry in snaps do
		assertBufEq(entry.buf, entry.snap, `{label} (after 3): input "{entry.name}" mutated`)
	end
end

-- 1. FIPS 202 official empty-message and "abc" vectors (verified with Python 3.12 hashlib) -

do
	local fixed = {
		{
			name = "sha3_224",
			size = 28,
			empty = "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
			abc = "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
		},
		{
			name = "sha3_256",
			size = 32,
			empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
			abc = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
		},
		{
			name = "sha3_384",
			size = 48,
			empty = "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
			abc = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
		},
		{
			name = "sha3_512",
			size = 64,
			empty = "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
				.. "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
			abc = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
				.. "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
		},
	}

	for _, tc in fixed do
		local fn = M[tc.name]
		local dEmptyStr = fn("")
		local dEmptyBuf = fn(empty)
		assert(buffer.len(dEmptyStr) == tc.size, `{tc.name}("") len`)
		assert(hex(dEmptyStr) == tc.empty, `{tc.name}("") string`)
		assert(hex(dEmptyBuf) == tc.empty, `{tc.name}("") buffer`)

		local dAbcStr = fn("abc")
		local dAbcBuf = fn(buffer.fromstring("abc"))
		assert(buffer.len(dAbcStr) == tc.size, `{tc.name}("abc") len`)
		assert(hex(dAbcStr) == tc.abc, `{tc.name}("abc") string`)
		assert(hex(dAbcBuf) == tc.abc, `{tc.name}("abc") buffer`)
	end

	local xofs = {
		{
			name = "shake128",
			empty = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
				.. "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
			abc = "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
				.. "44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378",
		},
		{
			name = "shake256",
			empty = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
				.. "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
			abc = "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
				.. "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
		},
	}

	for _, tc in xofs do
		local fn = M[tc.name]
		assert(buffer.len(fn("", 0)) == 0, `{tc.name}("", 0) len`)
		assert(hex(fn("", 64)) == tc.empty, `{tc.name}("", 64) string`)
		assert(hex(fn(empty, 64)) == tc.empty, `{tc.name}("", 64) buffer`)
		assert(hex(fn("abc", 64)) == tc.abc, `{tc.name}("abc", 64) string`)
		assert(hex(fn(buffer.fromstring("abc"), 64)) == tc.abc, `{tc.name}("abc", 64) buffer`)
	end

	-- Domain separation between SHA-3 (0x06) and SHAKE (0x1F).
	assert(
		hex(M.sha3_256("abc")) ~= hex(M.shake256("abc", 32)),
		"sha3_256 and shake256 must differ (domain byte 0x06 vs 0x1F)"
	)
	assert(hex(M.shake128("abc", 32)) ~= hex(M.shake256("abc", 32)), "shake128 and shake256 must differ")
end

-- 2. Argument validation --------------------------------------------------------------------

do
	local badBytes: { any } = { nil, 123, true, {}, function() end }
	for _, name in { "sha3_224", "sha3_256", "sha3_384", "sha3_512" } do
		for _, bad in badBytes do
			expectError(`{name}({typeof(bad)})`, name, "message", M[name], bad)
		end
	end

	local badLens: { any } = { nil, 0 / 0, -1, -100, 0.5, 1.5, MAX_LEN + 1, math.huge, -math.huge, "32", {}, true }
	for _, name in { "shake128", "shake256" } do
		for _, bad in badBytes do
			expectError(`{name} message={typeof(bad)}`, name, "message", M[name], bad, 32)
		end
		for _, badLen in badLens do
			expectError(`{name} len={tostring(badLen)}`, name, "length", M[name], empty, badLen)
		end
	end

	for _, name in { "newSha3_256", "newSha3_512" } do
		local h = M[name]()
		-- Every hasher reports method misuse under the shared Hasher name.
		expectError(`{name}.digest()`, "Hasher:digest", "colon", h.digest)
		expectError(`{name}.update(data)`, "Hasher:update", "colon", h.update, "data")
		for _, bad in badBytes do
			expectError(`{name}:update({typeof(bad)})`, "Hasher:update", "data", h.update, h, bad)
		end
	end

	-- Caller-line attribution.
	expectHere("sha3_224", "sha3_224", debug.info(1, "l"), function()
		M.sha3_224(123)
	end)
	expectHere("sha3_256", "sha3_256", debug.info(1, "l"), function()
		M.sha3_256(123)
	end)
	expectHere("sha3_384", "sha3_384", debug.info(1, "l"), function()
		M.sha3_384(123)
	end)
	expectHere("sha3_512", "sha3_512", debug.info(1, "l"), function()
		M.sha3_512(123)
	end)
	expectHere("shake128", "shake128", debug.info(1, "l"), function()
		M.shake128("", -1)
	end)
	expectHere("shake256", "shake256", debug.info(1, "l"), function()
		M.shake256("", 1.5)
	end)
end

-- 3. Aliasing and input immutability --------------------------------------------------------

do
	local msg180 = pattern(180, 29)
	for _, name in { "sha3_224", "sha3_256", "sha3_384", "sha3_512" } do
		checkBufferOp(`{name}(180)`, { { buf = msg180, name = "message" } }, function()
			return M[name](msg180)
		end)
	end
	for _, name in { "shake128", "shake256" } do
		for _, len in { 0, 1, 136, 168, 200 } do
			checkBufferOp(`{name}(180, {len})`, { { buf = msg180, name = "message" } }, function()
				return M[name](msg180, len)
			end)
		end
	end
	for _, entry in
		{
			{ name = "newSha3_256", ctor = M.newSha3_256, ref = M.sha3_256 },
			{ name = "newSha3_512", ctor = M.newSha3_512, ref = M.sha3_512 },
		}
	do
		local h = entry.ctor()
		h:update(msg180)
		checkBufferOp(`{entry.name}:digest`, { { buf = msg180, name = "message" } }, function()
			return h:digest()
		end)
		assertBufEq(h:digest(), entry.ref(msg180), `{entry.name}:digest matches one-shot`)
	end
end

-- 4. SHAKE prefix property across squeeze rate boundaries -----------------------------------

do
	local outLens = { 0, 1, 31, 32, 64, 135, 136, 137, 167, 168, 169, 272, 336 }
	local inputs = { empty, buffer.fromstring("abc"), pattern(136, 3), pattern(168, 5), pattern(400, 9) }
	for _, name in { "shake128", "shake256" } do
		local fn = M[name]
		for ii, inp in inputs do
			local full = fn(inp, 512)
			for _, len in outLens do
				local short = fn(inp, len)
				assert(buffer.len(short) == len, `{name} len={len}`)
				if len > 0 then
					assertBufEq(short, sliceBuf(full, 0, len), `{name} input#{ii} prefix len={len}`)
				end
			end
		end
	end
end

-- 5. Streaming over every split around rate boundaries + repeatable digest ------------------

do
	local streamCases = {
		{
			name = "newSha3_256",
			ctor = M.newSha3_256,
			ref = M.sha3_256,
			-- Rate is 136 bytes.
			lengths = { 135, 136, 137, 272 },
		},
		{
			name = "newSha3_512",
			ctor = M.newSha3_512,
			ref = M.sha3_512,
			-- Rate is 72 bytes.
			lengths = { 71, 72, 73, 144 },
		},
	}

	for _, sc in streamCases do
		for _, total in sc.lengths do
			local msg = pattern(total, total % 251)
			local expected = sc.ref(msg)
			-- Every single two-way split k in 0..total.
			for k = 0, total do
				local h = sc.ctor()
				h:update(sliceBuf(msg, 0, k))
				-- Call digest() mid-stream to verify it does not finalize.
				local mid = h:digest()
				assertBufEq(mid, sc.ref(sliceBuf(msg, 0, k)), `{sc.name} len={total} mid-digest k={k}`)
				buffer.fill(mid, 0, 0xFF) -- mutating mid-stream digest must not affect state
				h:update(sliceBuf(msg, k, total - k))
				assertBufEq(h:digest(), expected, `{sc.name} len={total} split k={k}`)
			end
		end

		-- Byte-by-byte streaming across two full rate blocks, with empty updates mixed in.
		local longLen = sc.lengths[#sc.lengths] + 1
		local longMsg = pattern(longLen, 77)
		local h = sc.ctor()
		assertBufEq(h:digest(), sc.ref(empty), `{sc.name} empty initial digest`)
		assertBufEq(h:digest(), sc.ref(empty), `{sc.name} empty repeated digest`)
		for i = 0, longLen - 1 do
			if i % 17 == 0 then
				h:update(empty)
			end
			h:update(sliceBuf(longMsg, i, 1))
			if i == 0 or i == 71 or i == 72 or i == 135 or i == 136 or i == longLen - 1 then
				local d1 = h:digest()
				local d2 = h:digest()
				assert(d1 ~= d2, `{sc.name} repeat digest must return fresh buffer`)
				assertBufEq(d1, sc.ref(sliceBuf(longMsg, 0, i + 1)), `{sc.name} byte-by-byte at {i + 1}`)
				assertBufEq(d2, d1, `{sc.name} byte-by-byte repeat at {i + 1}`)
			end
		end
	end
end

print("sha3-adv spec passed")

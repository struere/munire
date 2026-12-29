--!strict
-- Adversarial tests for Pass 14 PBKDF2 (RFC 8018 section 5.2):
-- pbkdf2Sha256 and pbkdf2Sha512.
-- Standalone (no @lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")
local M: any = Munire

local hex = Munire.encoding.hex
local MAX_ITER = 2147483647 -- 2^31 - 1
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
	local here = `pbkdf2%-adv%.spec[%w%.]*:{line + 1}: Munire%.{fnName}:`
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

-- 1. RFC 7914 section 11 PBKDF2-HMAC-SHA256 vectors (verified with hashlib & Node crypto) -

do
	local vectors = {
		{
			password = "",
			salt = "",
			iterations = 1,
			length = 64,
			expected = "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad"
				.. "89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7",
		},
		{
			password = "passwd",
			salt = "salt",
			iterations = 1,
			length = 64,
			expected = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
				.. "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
		},
		{
			password = "pleaseletmein",
			salt = "SodiumChloride",
			iterations = 1,
			length = 64,
			expected = "2a22de4dc563aeeb718b421a2642a0b15f4182563f1cf76e2cf41adcc62583de"
				.. "d31a7f0d588c0943efbe1a3a83e91ec3e52253312f6c3e567b8404d04aa7112d",
		},
		{
			password = "Password",
			salt = "NaCl",
			iterations = 80000,
			length = 64,
			expected = "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
				.. "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
		},
	}

	for i, tc in vectors do
		local gotStr = M.pbkdf2Sha256(tc.password, tc.salt, tc.iterations, tc.length)
		local gotBuf =
			M.pbkdf2Sha256(buffer.fromstring(tc.password), buffer.fromstring(tc.salt), tc.iterations, tc.length)
		assert(buffer.len(gotStr) == tc.length, `RFC7914#{i} len`)
		assert(hex(gotStr) == tc.expected, `RFC7914#{i} string mismatch`)
		assert(hex(gotBuf) == tc.expected, `RFC7914#{i} buffer mismatch`)
	end
end

-- 2. Argument validation --------------------------------------------------------------------

do
	local badBytes: { any } = { nil, 123, true, {}, function() end }
	local badIters: { any } = { nil, 0, -1, -100, 0.5, 1.5, MAX_ITER + 1, 0 / 0, math.huge, -math.huge, "1", {}, true }
	local badLens: { any } = { nil, 0, -1, -100, 0.5, 1.5, MAX_LEN + 1, 0 / 0, math.huge, -math.huge, "32", {}, true }

	for _, name in { "pbkdf2Sha256", "pbkdf2Sha512" } do
		local fn = M[name]
		for _, bad in badBytes do
			expectError(`{name} password={typeof(bad)}`, name, "password", fn, bad, empty, 1, 32)
			expectError(`{name} salt={typeof(bad)}`, name, "salt", fn, empty, bad, 1, 32)
		end
		for _, badIter in badIters do
			expectError(`{name} iterations={tostring(badIter)}`, name, "iterations", fn, empty, empty, badIter, 32)
		end
		for _, badLen in badLens do
			expectError(`{name} length={tostring(badLen)}`, name, "length", fn, empty, empty, 1, badLen)
		end
	end

	expectHere("pbkdf2Sha256 iterations", "pbkdf2Sha256", debug.info(1, "l"), function()
		M.pbkdf2Sha256("", "", 0, 32)
	end)
	expectHere("pbkdf2Sha256 length", "pbkdf2Sha256", debug.info(1, "l"), function()
		M.pbkdf2Sha256("", "", 1, 0)
	end)
	expectHere("pbkdf2Sha512 iterations", "pbkdf2Sha512", debug.info(1, "l"), function()
		M.pbkdf2Sha512("", "", 1.5, 32)
	end)
	expectHere("pbkdf2Sha512 length", "pbkdf2Sha512", debug.info(1, "l"), function()
		M.pbkdf2Sha512("", "", 1, MAX_LEN + 1)
	end)
end

-- 3. Aliasing and input immutability --------------------------------------------------------

do
	local pw = pattern(140, 13) -- exceeds both 64B and 128B HMAC block sizes
	local salt = pattern(70, 37)
	for _, name in { "pbkdf2Sha256", "pbkdf2Sha512" } do
		local fn = M[name]
		for _, len in { 1, 32, 65 } do
			checkBufferOp(
				`{name}(len={len})`,
				{ { buf = pw, name = "password" }, { buf = salt, name = "salt" } },
				function()
					return fn(pw, salt, 2, len)
				end
			)
		end
		-- Self-aliasing: same buffer passed for password and salt.
		checkBufferOp(`{name} self-alias`, { { buf = pw, name = "shared" } }, function()
			return fn(pw, pw, 2, 65)
		end)
	end
end

-- 4. Prefix property and basic domain sanity ------------------------------------------------

do
	local pw = pattern(80, 5)
	local salt = pattern(32, 11)
	local lens = { 1, 31, 32, 33, 63, 64, 65, 100 }
	for _, name in { "pbkdf2Sha256", "pbkdf2Sha512" } do
		local fn = M[name]
		for _, iterations in { 1, 2, 5 } do
			local full = fn(pw, salt, iterations, 129)
			assert(buffer.len(full) == 129, `{name} full len`)
			for _, len in lens do
				local short = fn(pw, salt, iterations, len)
				assert(buffer.len(short) == len, `{name} short len {len}`)
				assertBufEq(short, sliceBuf(full, 0, len), `{name} iter={iterations} prefix len={len}`)
			end
		end
		-- Different iteration counts must diverge.
		assert(hex(fn(pw, salt, 1, 32)) ~= hex(fn(pw, salt, 2, 32)), `{name} iter=1 and iter=2 must differ`)
	end

	-- SHA-256 and SHA-512 outputs must differ.
	assert(
		hex(M.pbkdf2Sha256(pw, salt, 2, 32)) ~= hex(M.pbkdf2Sha512(pw, salt, 2, 32)),
		"pbkdf2Sha256 and pbkdf2Sha512 must differ"
	)

	-- Raw non-UTF-8 bytes produce identical results as string or buffer.
	local rawPw = buffer.create(135)
	local rawSalt = buffer.create(35)
	for i = 0, 134 do
		buffer.writeu8(rawPw, i, (0x80 + i * 13) % 256)
	end
	for i = 0, 34 do
		buffer.writeu8(rawSalt, i, (0x90 + i * 19) % 256)
	end
	assertBufEq(
		M.pbkdf2Sha256(rawPw, rawSalt, 3, 48),
		M.pbkdf2Sha256(buffer.tostring(rawPw), buffer.tostring(rawSalt), 3, 48),
		"pbkdf2Sha256 raw non-UTF-8 buffer vs string"
	)
	assertBufEq(
		M.pbkdf2Sha512(rawPw, rawSalt, 3, 48),
		M.pbkdf2Sha512(buffer.tostring(rawPw), buffer.tostring(rawSalt), 3, 48),
		"pbkdf2Sha512 raw non-UTF-8 buffer vs string"
	)
end

print("pbkdf2-adv spec passed")

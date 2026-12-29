--!strict
-- Adversarial tests for Pass 14 BLAKE3 modes:
-- blake3Xof, blake3Keyed, verifyBlake3Keyed, blake3DeriveKey,
-- newBlake3Keyed, newBlake3DeriveKey.
-- Standalone (no @lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")
local M: any = Munire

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
	local here = `blake3%-modes%-adv%.spec[%w%.]*:{line + 1}: Munire%.{fnName}:`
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

local function assertBufEq(a: buffer, b: buffer, label: string)
	assert(buffer.len(a) == buffer.len(b), `{label}: len {buffer.len(a)} ~= {buffer.len(b)}`)
	assert(buffer.tostring(a) == buffer.tostring(b), `{label}: bytes differ`)
end

local function assertPrefix(shortBuf: buffer, longBuf: buffer, label: string)
	local n = buffer.len(shortBuf)
	assert(n <= buffer.len(longBuf), `{label}: short len {n} > long len {buffer.len(longBuf)}`)
	if n > 0 then
		local slice = buffer.create(n)
		buffer.copy(slice, 0, longBuf, 0, n)
		assertBufEq(shortBuf, slice, label)
	end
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

local key32 = pattern(32, 7)
local ctx = buffer.fromstring("munire blake3-modes-adv context v1")
local msg = pattern(130, 19)
local msgLong = pattern(2100, 41)
local tag32 = M.blake3Keyed(key32, msg, 32) :: buffer

-- 1. Argument validation --------------------------------------------------------------------

do
	local badBytes: { any } = { nil, 123, true, {}, function() end }
	for _, bad in badBytes do
		expectError(`blake3Xof message={typeof(bad)}`, "blake3Xof", "message", M.blake3Xof, bad, 32)
		expectError(`blake3Keyed key={typeof(bad)}`, "blake3Keyed", "key", M.blake3Keyed, bad, empty, 32)
		expectError(`blake3Keyed message={typeof(bad)}`, "blake3Keyed", "message", M.blake3Keyed, key32, bad, 32)
		expectError(
			`verifyBlake3Keyed key={typeof(bad)}`,
			"verifyBlake3Keyed",
			"key",
			M.verifyBlake3Keyed,
			bad,
			msg,
			tag32
		)
		expectError(
			`verifyBlake3Keyed message={typeof(bad)}`,
			"verifyBlake3Keyed",
			"message",
			M.verifyBlake3Keyed,
			key32,
			bad,
			tag32
		)
		expectError(
			`verifyBlake3Keyed tag={typeof(bad)}`,
			"verifyBlake3Keyed",
			"tag",
			M.verifyBlake3Keyed,
			key32,
			msg,
			bad
		)
		expectError(
			`blake3DeriveKey context={typeof(bad)}`,
			"blake3DeriveKey",
			"context",
			M.blake3DeriveKey,
			bad,
			empty,
			32
		)
		expectError(
			`blake3DeriveKey material={typeof(bad)}`,
			"blake3DeriveKey",
			"material",
			M.blake3DeriveKey,
			ctx,
			bad,
			32
		)
		expectError(`newBlake3Keyed key={typeof(bad)}`, "newBlake3Keyed", "key", M.newBlake3Keyed, bad)
		expectError(
			`newBlake3DeriveKey context={typeof(bad)}`,
			"newBlake3DeriveKey",
			"context",
			M.newBlake3DeriveKey,
			bad
		)
	end

	-- Wrong key sizes: 0, 1, 16, 31, 33, 64.
	for _, badSize in { 0, 1, 16, 31, 33, 64 } do
		local badKey = buffer.create(badSize)
		expectError(`blake3Keyed key size={badSize}`, "blake3Keyed", "key", M.blake3Keyed, badKey, msg)
		expectError(
			`verifyBlake3Keyed key size={badSize}`,
			"verifyBlake3Keyed",
			"key",
			M.verifyBlake3Keyed,
			badKey,
			msg,
			tag32
		)
		expectError(`newBlake3Keyed key size={badSize}`, "newBlake3Keyed", "key", M.newBlake3Keyed, badKey)
	end

	-- Invalid length values.
	local badLens: { any } = { 0 / 0, -1, -100, 0.5, 1.5, MAX_LEN + 1, math.huge, -math.huge, "32", {}, true }
	for _, bad in badLens do
		expectError(`blake3Xof len={tostring(bad)}`, "blake3Xof", "length", M.blake3Xof, msg, bad)
		expectError(`blake3Keyed len={tostring(bad)}`, "blake3Keyed", "length", M.blake3Keyed, key32, msg, bad)
		expectError(
			`blake3DeriveKey len={tostring(bad)}`,
			"blake3DeriveKey",
			"length",
			M.blake3DeriveKey,
			ctx,
			msg,
			bad
		)
	end
	-- Required length on blake3Xof rejects nil.
	expectError("blake3Xof len=nil", "blake3Xof", "length", M.blake3Xof, msg, nil)

	-- Optional length defaults to 32 when omitted or nil.
	assertBufEq(M.blake3Keyed(key32, msg), M.blake3Keyed(key32, msg, 32), "blake3Keyed default len")
	assertBufEq(M.blake3Keyed(key32, msg, nil), M.blake3Keyed(key32, msg, 32), "blake3Keyed nil len")
	assertBufEq(M.blake3DeriveKey(ctx, msg), M.blake3DeriveKey(ctx, msg, 32), "blake3DeriveKey default len")
	assertBufEq(M.blake3DeriveKey(ctx, msg, nil), M.blake3DeriveKey(ctx, msg, 32), "blake3DeriveKey nil len")

	-- Hasher argument and colon-call checks.
	for _, entry in
		{
			{ name = "newBlake3Keyed", ctor = M.newBlake3Keyed, arg = key32 },
			{ name = "newBlake3DeriveKey", ctor = M.newBlake3DeriveKey, arg = ctx },
		}
	do
		local h = entry.ctor(entry.arg)
		-- Every hasher reports method misuse under the shared Hasher name.
		expectError(`{entry.name}.digest()`, "Hasher:digest", "colon", h.digest)
		expectError(`{entry.name}.update(data)`, "Hasher:update", "colon", h.update, "data")
		for _, bad in badBytes do
			expectError(`{entry.name}:update({typeof(bad)})`, "Hasher:update", "data", h.update, h, bad)
		end
	end

	-- Error points at the caller line.
	expectHere("blake3Xof", "blake3Xof", debug.info(1, "l"), function()
		M.blake3Xof(empty, -1)
	end)
	expectHere("blake3Keyed", "blake3Keyed", debug.info(1, "l"), function()
		M.blake3Keyed("short", empty)
	end)
	expectHere("verifyBlake3Keyed", "verifyBlake3Keyed", debug.info(1, "l"), function()
		M.verifyBlake3Keyed("short", empty, tag32)
	end)
	expectHere("blake3DeriveKey", "blake3DeriveKey", debug.info(1, "l"), function()
		M.blake3DeriveKey(ctx, empty, 1.5)
	end)
	expectHere("newBlake3Keyed", "newBlake3Keyed", debug.info(1, "l"), function()
		M.newBlake3Keyed("short")
	end)
end

-- 2. verifyBlake3Keyed behavior -------------------------------------------------------------

do
	-- Out-of-range tag lengths return false without raising.
	for _, badTagLen in { 0, 1, 15, 65, 128 } do
		local full = M.blake3Keyed(key32, msg, math.max(badTagLen, 65))
		local t = buffer.create(badTagLen)
		if badTagLen > 0 then
			buffer.copy(t, 0, full, 0, badTagLen)
		end
		assert(M.verifyBlake3Keyed(key32, msg, t) == false, `verifyBlake3Keyed must reject tag len {badTagLen}`)
	end

	-- Every valid tag length 16..64 is accepted when exact and rejected when any byte flips.
	local full64 = M.blake3Keyed(key32, msg, 64)
	for tagLen = 16, 64 do
		local validTag = buffer.create(tagLen)
		buffer.copy(validTag, 0, full64, 0, tagLen)
		assert(M.verifyBlake3Keyed(key32, msg, validTag) == true, `verifyBlake3Keyed valid len {tagLen}`)
		assert(
			M.verifyBlake3Keyed(buffer.tostring(key32), buffer.tostring(msg), buffer.tostring(validTag)) == true,
			`verifyBlake3Keyed valid string len {tagLen}`
		)
		-- Flip first, middle, and last byte.
		for _, pos in { 0, tagLen // 2, tagLen - 1 } do
			local tampered = clone(validTag)
			buffer.writeu8(tampered, pos, bit32.bxor(buffer.readu8(tampered, pos), 1))
			assert(
				M.verifyBlake3Keyed(key32, msg, tampered) == false,
				`verifyBlake3Keyed must reject len {tagLen} flip at {pos}`
			)
		end
	end

	-- Flip every single byte position of a 32-byte tag.
	for pos = 0, 31 do
		local tampered = clone(tag32)
		buffer.writeu8(tampered, pos, bit32.bxor(buffer.readu8(tampered, pos), 0x80))
		assert(M.verifyBlake3Keyed(key32, msg, tampered) == false, `verifyBlake3Keyed flip at byte {pos}`)
	end

	-- Wrong key or wrong message fails.
	local otherKey = clone(key32)
	buffer.writeu8(otherKey, 0, bit32.bxor(buffer.readu8(otherKey, 0), 1))
	assert(M.verifyBlake3Keyed(otherKey, msg, tag32) == false, "verifyBlake3Keyed wrong key")
	local otherMsg = clone(msg)
	buffer.writeu8(otherMsg, buffer.len(otherMsg) - 1, bit32.bxor(buffer.readu8(otherMsg, buffer.len(otherMsg) - 1), 1))
	assert(M.verifyBlake3Keyed(key32, otherMsg, tag32) == false, "verifyBlake3Keyed wrong message")
end

-- 3. Hasher key/context isolation and repeatable digest -------------------------------------

do
	local keyCopy = clone(key32)
	local kh = M.newBlake3Keyed(keyCopy)
	buffer.fill(keyCopy, 0, 0xFF) -- mutating caller's key buffer must have no effect

	local ctxCopy = clone(ctx)
	local dh = M.newBlake3DeriveKey(ctxCopy)
	buffer.fill(ctxCopy, 0, 0xEE) -- mutating caller's context buffer must have no effect

	-- Repeatable digest on empty input.
	assertBufEq(kh:digest(), M.blake3Keyed(key32, empty, 32), "keyed empty after key mutation")
	assertBufEq(kh:digest(), M.blake3Keyed(key32, empty, 32), "keyed empty repeat")
	assertBufEq(dh:digest(), M.blake3DeriveKey(ctx, empty, 32), "derive empty after ctx mutation")
	assertBufEq(dh:digest(), M.blake3DeriveKey(ctx, empty, 32), "derive empty repeat")

	-- Interleave update() and digest() across block and chunk boundaries.
	local offsets = { 0, 1, 64, 129, 1024, 1025, 2100 }
	for i = 1, #offsets - 1 do
		local s = offsets[i]
		local e = offsets[i + 1]
		local piece = buffer.create(e - s)
		buffer.copy(piece, 0, msgLong, s, e - s)
		local prefix = buffer.create(e)
		buffer.copy(prefix, 0, msgLong, 0, e)

		kh:update(piece)
		dh:update(piece)

		local kd1 = kh:digest()
		local kd2 = kh:digest()
		assert(kd1 ~= kd2, "newBlake3Keyed:digest must return distinct buffers")
		assertBufEq(kd1, M.blake3Keyed(key32, prefix, 32), `newBlake3Keyed prefix len {e}`)
		assertBufEq(kd2, kd1, `newBlake3Keyed repeat len {e}`)
		buffer.fill(kd1, 0, 0xAA) -- overwriting digest must not corrupt hasher state

		local dd1 = dh:digest()
		local dd2 = dh:digest()
		assert(dd1 ~= dd2, "newBlake3DeriveKey:digest must return distinct buffers")
		assertBufEq(dd1, M.blake3DeriveKey(ctx, prefix, 32), `newBlake3DeriveKey prefix len {e}`)
		assertBufEq(dd2, dd1, `newBlake3DeriveKey repeat len {e}`)
		buffer.fill(dd1, 0, 0x55)
	end
end

-- 4. Aliasing and input immutability --------------------------------------------------------

do
	for _, len in { 0, 1, 32, 65 } do
		checkBufferOp(`blake3Xof(len={len})`, { { buf = msg, name = "message" } }, function()
			return M.blake3Xof(msg, len)
		end)
		checkBufferOp(
			`blake3Keyed(len={len})`,
			{ { buf = key32, name = "key" }, { buf = msg, name = "message" } },
			function()
				return M.blake3Keyed(key32, msg, len)
			end
		)
		checkBufferOp(
			`blake3DeriveKey(len={len})`,
			{ { buf = ctx, name = "context" }, { buf = msg, name = "material" } },
			function()
				return M.blake3DeriveKey(ctx, msg, len)
			end
		)
	end
	-- Self-aliasing: same buffer passed for key/message and context/material.
	checkBufferOp("blake3Keyed self-alias", { { buf = key32, name = "shared" } }, function()
		return M.blake3Keyed(key32, key32, 64)
	end)
	checkBufferOp("blake3DeriveKey self-alias", { { buf = key32, name = "shared" } }, function()
		return M.blake3DeriveKey(key32, key32, 64)
	end)
	checkBufferOp("newBlake3Keyed self-update", { { buf = key32, name = "shared" } }, function()
		local h = M.newBlake3Keyed(key32)
		h:update(key32)
		return h:digest()
	end)
	checkBufferOp("newBlake3DeriveKey self-update", { { buf = key32, name = "shared" } }, function()
		local h = M.newBlake3DeriveKey(key32)
		h:update(key32)
		return h:digest()
	end)
end

-- 5. Prefix property and equivalence with blake3() ------------------------------------------

do
	local lengths = { 0, 1, 31, 32, 33, 63, 64, 65, 127, 128, 129 }
	for _, inp in { empty, msg, msgLong } do
		assertBufEq(M.blake3Xof(inp, 32), Munire.blake3(inp), "blake3Xof(m, 32) == blake3(m)")
		local xofFull = M.blake3Xof(inp, 1000)
		local keyedFull = M.blake3Keyed(key32, inp, 1000)
		local deriveFull = M.blake3DeriveKey(ctx, inp, 1000)
		for _, len in lengths do
			assertPrefix(M.blake3Xof(inp, len), xofFull, `blake3Xof prefix len={len}`)
			assertPrefix(M.blake3Keyed(key32, inp, len), keyedFull, `blake3Keyed prefix len={len}`)
			assertPrefix(M.blake3DeriveKey(ctx, inp, len), deriveFull, `blake3DeriveKey prefix len={len}`)
		end
	end
end

-- 6. Domain separation ----------------------------------------------------------------------

do
	-- Same 32-byte value used as key vs derive context must produce distinct outputs.
	local hDefault = buffer.tostring(Munire.blake3(msg))
	local hKeyed = buffer.tostring(M.blake3Keyed(key32, msg, 32))
	local hDerive = buffer.tostring(M.blake3DeriveKey(key32, msg, 32))
	assert(hDefault ~= hKeyed, "default and keyed modes must differ")
	assert(hDefault ~= hDerive, "default and derive modes must differ")
	assert(hKeyed ~= hDerive, "keyed and derive modes must differ")

	-- Even if key == BLAKE3 IV (little-endian), keyed mode must differ from default mode.
	local ivWords = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 }
	local ivBuf = buffer.create(32)
	for i, w in ivWords do
		buffer.writeu32(ivBuf, (i - 1) * 4, w)
	end
	assert(
		buffer.tostring(M.blake3Keyed(ivBuf, msg, 32)) ~= hDefault,
		"keyed mode with IV as key must differ from default mode"
	)

	-- derive_key(ctx, m) must differ from keyed(blake3(ctx), m).
	local hashedCtx = Munire.blake3(ctx)
	assert(
		buffer.tostring(M.blake3DeriveKey(ctx, msg, 32)) ~= buffer.tostring(M.blake3Keyed(hashedCtx, msg, 32)),
		"derive_key must differ from keyed_hash with plain hash of context"
	)

	-- Non-UTF-8 raw bytes in context and key are accepted identically as string or buffer.
	local rawCtx = buffer.create(40)
	for i = 0, 39 do
		buffer.writeu8(rawCtx, i, (0x80 + i * 7) % 256)
	end
	local rawMat = pattern(80, 0xF0)
	assertBufEq(
		M.blake3DeriveKey(rawCtx, rawMat, 64),
		M.blake3DeriveKey(buffer.tostring(rawCtx), buffer.tostring(rawMat), 64),
		"raw non-UTF-8 context buffer vs string"
	)
end

print("blake3-modes-adv spec passed")

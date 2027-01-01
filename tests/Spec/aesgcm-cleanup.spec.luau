--!strict
-- AES-GCM leaves nothing behind. After every seal, successful open and rejected open, for
-- AES-128, AES-192 and AES-256 and combined AAD and payload lengths on both sides of the GHASH
-- kernel thresholds, under both the native and interpreted kernels, every module buffer is back
-- to its state after load. The key schedule, round state, page context, block, tag and GHASH
-- state scratch and all GHASH tables are zero again. Calls of different key sizes and kernels
-- are interleaved. Also verifies that junk left in scratch (as after an interrupted call) does
-- not corrupt subsequent seals or opens. The release gate runs this on the source and again on
-- the minified source. tools/tests/aesgcm-cleanup.spec.luau shows that it catches each omitted
-- wipe.

local AesScratch = require("../Harness/AesScratch")
local Munire = require("../../src")

local instrumented = AesScratch.loadFile("src/AesGcm.luau")
for _, kernelName in { "native", "interpreted" } do
	local failures = AesScratch.run(instrumented, Munire.aesgcm, false, kernelName)
	if #failures > 0 then
		error(
			`{#failures} cleanup failure(s) ({kernelName}):\n  {table.concat(
				failures,
				"\n  ",
				1,
				math.min(#failures, 20)
			)}`
		)
	end
end

-- Junk-in-scratch check (indices 6..15 in AesScratch.LAYOUT are scratch buffers).
local junkKey = buffer.create(32)
local junkNonce = buffer.create(12)
for i = 0, 31 do
	buffer.writeu8(junkKey, i, (i * 19 + 5) % 256)
end
for i = 0, 11 do
	buffer.writeu8(junkNonce, i, (i * 31 + 7) % 256)
end
for _, kernelName in { "native", "interpreted" } do
	instrumented.useKernel(kernelName)
	for _, length in { 0, 15, 64, 128, 1024, 4096 } do
		local pt = buffer.create(length)
		for i = 0, length - 1 do
			buffer.writeu8(pt, i, (i * 29 + length) % 256)
		end
		local aad = buffer.fromstring("timeout-aad")
		local expected = Munire.aesgcm.seal(junkKey, junkNonce, pt, aad)
		for idx = 6, 15 do
			buffer.fill(instrumented.buffers[idx], 0, 0xa5)
		end
		local sealed = instrumented.seal(junkKey, junkNonce, pt, aad)
		assert(
			buffer.tostring(sealed) == buffer.tostring(expected),
			`junk-in-scratch seal mismatch ({kernelName}, len={length})`
		)
		for idx = 6, 15 do
			buffer.fill(instrumented.buffers[idx], 0, 0xa5)
		end
		local opened = instrumented.open(junkKey, junkNonce, expected, aad)
		assert(
			opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt),
			`junk-in-scratch open mismatch ({kernelName}, len={length})`
		)
	end
end
for idx = 6, 15 do
	buffer.fill(instrumented.buffers[idx], 0, 0)
end

-- A retry of the load probe must not time old scratch after an interruption.
for _, idx in { 9, 15 } do
	buffer.fill(instrumented.buffers[idx], 0, 0xa5)
end
instrumented.useKernel(nil)
for _, idx in { 9, 15 } do
	assert(buffer.tostring(instrumented.buffers[idx]) == instrumented.snapshot[idx], "dirty kernel probe input")
end

-- Allocation-failure (out-of-memory) check: fail each allocation of seal and open (valid and
-- rejected) in turn across key sizes, GHASH tiers, both kernels and cold kernel pick. Every
-- module buffer must remain wiped and any unreturned buffer must stay all zero.
for _, kernelName in { "pick", "native", "interpreted" } do
	for _, keySize in { 16, 24, 32 } do
		local key = buffer.create(keySize)
		for i = 0, keySize - 1 do
			buffer.writeu8(key, i, (i * 23 + keySize) % 256)
		end
		for _, length in { 0, 64, 128, 4096 } do
			local pt = buffer.create(length)
			for i = 0, length - 1 do
				buffer.writeu8(pt, i, (i * 41 + length) % 256)
			end
			local aad = buffer.fromstring("oom-aad")
			local valid = Munire.aesgcm.seal(key, junkNonce, pt, aad)
			local tampered = buffer.create(buffer.len(valid))
			buffer.copy(tampered, 0, valid)
			buffer.writeu8(
				tampered,
				buffer.len(tampered) - 1,
				bit32.bxor(buffer.readu8(tampered, buffer.len(tampered) - 1), 1)
			)
			local ops: { { name: string, run: () -> buffer? } } = {
				{
					name = "seal",
					run = function()
						return instrumented.seal(key, junkNonce, pt, aad)
					end,
				},
				{
					name = "open",
					run = function()
						return instrumented.open(key, junkNonce, valid, aad)
					end,
				},
				{
					name = "rejected open",
					run = function()
						return instrumented.open(key, junkNonce, tampered, aad)
					end,
				},
			}
			for _, op in ops do
				instrumented.useKernel(if kernelName == "pick" then nil else kernelName)
				local oomFailures =
					instrumented.starved(`OOM AES-{keySize * 8} {op.name} ({kernelName}, len={length})`, op.run)
				if #oomFailures > 0 then
					error(
						`{#oomFailures} OOM cleanup failure(s):\n  {table.concat(
							oomFailures,
							"\n  ",
							1,
							math.min(#oomFailures, 20)
						)}`
					)
				end
			end
		end
	end
end

print(
	`aesgcm cleanup spec passed ({#AesScratch.cases()} cases, {AesScratch.count() * 2} calls across 2 kernels, OOM and junk checks, {#AesScratch.LAYOUT} module buffers)`
)

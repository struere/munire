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

print(
	`aesgcm cleanup spec passed ({#AesScratch.cases()} cases, {AesScratch.count() * 2} calls across 2 kernels, {#AesScratch.LAYOUT} module buffers)`
)

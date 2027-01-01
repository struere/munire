--!strict
-- AES-GCM leaves nothing behind. After every seal, successful open and rejected open, for
-- AES-128, AES-192 and AES-256 and combined AAD and payload lengths on both sides of the GHASH
-- kernel thresholds, under both the native and interpreted kernels, every module buffer is back
-- to its state after load. The key schedule, round state, page context, block, tag and GHASH
-- state scratch and all GHASH tables are zero again. Calls of different key sizes and kernels
-- are interleaved. The release gate runs this on the source and again on the minified source.
-- tools/tests/aesgcm-cleanup.spec.luau shows that it catches each omitted wipe.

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
print(
	`aesgcm cleanup spec passed ({#AesScratch.cases()} cases, {AesScratch.count() * 2} calls across 2 kernels, {#AesScratch.LAYOUT} module buffers)`
)

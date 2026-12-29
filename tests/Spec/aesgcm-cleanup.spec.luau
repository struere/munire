--!strict
-- AES-GCM leaves nothing behind. After every seal, successful open and rejected open, for
-- AES-128, AES-192 and AES-256 and combined AAD and payload lengths on both sides of the GHASH
-- kernel thresholds, every module buffer is back to its state after load. The key schedule,
-- round state, block and tag scratch and all GHASH tables are zero again. Calls of different
-- key sizes and kernels are interleaved. The release gate runs this on the source and again on
-- the minified source. tools/tests/aesgcm-cleanup.spec.luau shows that it catches each
-- omitted wipe.

local AesScratch = require("../Harness/AesScratch")
local Munire = require("../../src")

local instrumented = AesScratch.loadFile("src/AesGcm.luau")
local failures = AesScratch.run(instrumented, Munire.aesgcm)
if #failures > 0 then
	error(`{#failures} cleanup failure(s):\n  {table.concat(failures, "\n  ", 1, math.min(#failures, 20))}`)
end
print(
	`aesgcm cleanup spec passed ({#AesScratch.cases()} cases, {AesScratch.count()} calls, {#AesScratch.LAYOUT} module buffers)`
)

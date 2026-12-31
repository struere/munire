--!strict
-- ML-KEM leaves nothing behind. After every key generation, encapsulation, decapsulation,
-- implicit rejection and failed hash check, for every parameter set and interleaved, the
-- module scratch of ML-KEM and SHA-3 is back to its state after load, every buffer made
-- during the call is either returned or zero, and every random draw is zero. The release
-- gate runs this on the source and again on the minified source.
-- tools/tests/mlkem-cleanup.spec.luau shows that it catches each omitted wipe.

local MlKem = require("../../src/MlKem")
local MlKemScratch = require("../Harness/MlKemScratch")

-- Once with SHA-3's first use picking its Keccak kernel, and once with each kernel forced.
for _, kernel in { "pick", "buffer", "locals" } do
	local instrumented = MlKemScratch.load("src", nil, if kernel == "pick" then nil else kernel)
	local failures = MlKemScratch.run(instrumented, MlKem)
	if #failures > 0 then
		local shown = table.concat(failures, "\n  ", 1, math.min(#failures, 20))
		error(`{#failures} cleanup failure(s) with Keccak kernel {kernel}:\n  {shown}`)
	end
end
print(`mlkem cleanup spec passed ({#MlKemScratch.LAYOUT} module buffers, each Keccak kernel)`)

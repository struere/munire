--!strict
-- ML-DSA leaves nothing behind. After every key generation, signing, verification,
-- rejected signature and damaged-key or argument error, for every parameter set and
-- interleaved, the module scratch of ML-DSA and SHA-3 is back to its state after load,
-- every buffer made during the call is either returned or zero, and every random draw is
-- zero. The release gate runs this on the source and again on the minified source.
-- tools/tests/mldsa-cleanup.spec.luau shows that it catches each omitted wipe.

local MlDsa = require("../../src/MlDsa")
local MlDsaScratch = require("../Harness/MlDsaScratch")

-- Once with SHA-3's first use picking its Keccak kernel, and once with each kernel forced.
for _, kernel in { "pick", "buffer", "locals" } do
	local instrumented = MlDsaScratch.load("src", nil, if kernel == "pick" then nil else kernel)
	local failures = MlDsaScratch.run(instrumented, MlDsa)
	if #failures > 0 then
		local shown = table.concat(failures, "\n  ", 1, math.min(#failures, 20))
		error(`{#failures} cleanup failure(s) with Keccak kernel {kernel}:\n  {shown}`)
	end
end
-- Cold start: SHA-3 has not picked its kernel, so the pick's own allocation comes first. Every
-- operation must make that choice before it stages a secret, so failing any allocation, the
-- pick's included, still leaves nothing behind.
do
	local seed, rnd, message = buffer.create(32), buffer.create(32), buffer.create(40)
	for i = 0, 31 do
		buffer.writeu8(seed, i, i * 5 + 1)
		buffer.writeu8(rnd, i, i * 3 + 2)
	end
	local _, sk = MlDsa.keyPair(MlDsa.ML_DSA_44, seed)
	local calls: { [string]: (any) -> ...any } = {
		keyPair = function(module)
			return module.keyPair(module.ML_DSA_44, seed)
		end,
		sign = function(module)
			return module.sign(module.ML_DSA_44, sk, message, nil, rnd)
		end,
	}
	for label, call in calls do
		local instrumented = MlDsaScratch.load("src", nil, nil)
		local failures = instrumented.starved(`cold ML-DSA-44 {label}`, function()
			return call(instrumented.module)
		end)
		if #failures > 0 then
			error(`cold-start cleanup failure(s):\n  {table.concat(failures, "\n  ", 1, math.min(#failures, 20))}`)
		end
	end
end

print(`mldsa cleanup spec passed ({#MlDsaScratch.LAYOUT} module buffers, each Keccak kernel)`)

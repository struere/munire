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
-- Cold start: SHA-3 has not picked its kernel, so the pick's own allocation comes first. Every
-- operation must make that choice before it stages a secret, so failing any allocation, the
-- pick's included, still leaves nothing behind.
do
	local seed, m = buffer.create(64), buffer.create(32)
	for i = 0, 63 do
		buffer.writeu8(seed, i, i * 7 + 3)
	end
	buffer.writeu8(m, 0, 9)
	local ek, dk = MlKem.keyPair(MlKem.ML_KEM_768, seed)
	local c = MlKem.encapsulate(MlKem.ML_KEM_768, ek, m)
	local calls: { [string]: (any) -> ...any } = {
		keyPair = function(module)
			return module.keyPair(module.ML_KEM_768, seed)
		end,
		encapsulate = function(module)
			return module.encapsulate(module.ML_KEM_768, ek, m)
		end,
		decapsulate = function(module)
			return module.decapsulate(module.ML_KEM_768, dk, c)
		end,
	}
	for label, call in calls do
		local instrumented = MlKemScratch.load("src", nil, nil)
		local failures = instrumented.starved(`cold ML-KEM-768 {label}`, function()
			return call(instrumented.module)
		end)
		if #failures > 0 then
			error(`cold-start cleanup failure(s):\n  {table.concat(failures, "\n  ", 1, math.min(#failures, 20))}`)
		end
	end
end

print(`mlkem cleanup spec passed ({#MlKemScratch.LAYOUT} module buffers, each Keccak kernel)`)

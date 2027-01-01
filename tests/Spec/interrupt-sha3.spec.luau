--!strict
-- Stopped calls and junk in the scratch of SHA-3, under both kernels.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run({ "Sha3" }, process.args)

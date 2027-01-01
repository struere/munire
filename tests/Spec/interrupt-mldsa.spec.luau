--!strict
-- Stopped calls and junk in the scratch of ML-DSA, under both SHA-3 kernels.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run({ "MlDsa" }, process.args)

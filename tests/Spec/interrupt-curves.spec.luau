--!strict
-- Stopped calls and junk in the scratch of Ed25519 and X25519, under both kernels.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run({ "Ed25519", "X25519" }, process.args)

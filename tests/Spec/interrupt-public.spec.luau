--!strict
-- Stopped calls and junk in the scratch of every function of the public entry but AES-GCM's.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run({ "init" }, process.args)

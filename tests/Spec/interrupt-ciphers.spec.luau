--!strict
-- Stopped calls and junk in the scratch of the ciphers and the generator.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run({ "Ascon", "ChaCha20Poly1305", "Csprng", "Envelope", "Sparkle", "Xoodyak" }, process.args)

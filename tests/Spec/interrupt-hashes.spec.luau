--!strict
-- Stopped calls and junk in the scratch of the hashes, MACs and checksums.
-- See tests/Harness/InterruptSweep.luau.
local process = require("@lune/process")
local Sweep = require("../Harness/InterruptSweep")

Sweep.run(
	{ "Blake2b", "Blake2s", "Blake3", "Checksum", "Chaskey", "Encoding", "Hmac", "Sha256", "Sha512" },
	process.args
)

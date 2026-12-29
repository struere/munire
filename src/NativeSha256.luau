--!strict

-- Share the engine probe between entry points. The full entry loads this before its
-- BLAKE3 probe, then loads Lite for the Base64 probe.
local Native = require("./Native")
local Sha256 = require("./Sha256")

return Native.sha256(Sha256.hash)

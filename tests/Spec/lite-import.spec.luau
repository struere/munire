--!strict
-- Record every transitive module evaluation in a fresh VM module cache.
local Loader = require("../Harness/Loader")

local expected: { [string]: boolean } = {
	ChaCha20Poly1305 = true,
	Checksum = true,
	Encoding = true,
	Envelope = true,
	Hmac = true,
	Input = true,
	Lite = true,
	Native = true,
	NativeSha256 = true,
	Sha256 = true,
	Sha512 = true,
}

local count = 0
local import = Loader.new({}, function(name)
	assert(expected[name], `Lite loaded an unexpected module: {name}`)
	expected[name] = nil
	count += 1
end)
import("Lite")
for name in expected do
	error(`Lite did not load expected module {name}`)
end
print(`lite import spec passed ({count} modules including Lite)`)

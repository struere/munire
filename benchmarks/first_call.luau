--!strict
-- Run one operation per process via first_call.py. Module load is excluded.
-- Inputs and expected outputs come from the RFC cases in tests/Spec/curves.spec.luau.
local args: { string } = { ... }
local library, operation = args[1], args[2]
local load = require
local unhex = require("../src/Encoding").unhex
local seed = assert(unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
local public = assert(unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
local signature = assert(
	unhex(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	)
)
local private = assert(unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
local alice = assert(unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
local message = buffer.create(0)
local reference = library == "rbx-cryptography"
local m: any = if reference then nil else load(if library == "munire" then "../src" else "../build/" .. library)
local ref: any = if reference
	then load("../build/compat/Verification/" .. (if operation == "xkey" then "X25519" else "Ed25519"))
	else nil
local run: () -> any
local expected: any
if operation == "xkey" then
	expected = alice
	run = function()
		return if reference then ref.PublicKey(private) else m.x25519.publicKey(private)
	end
elseif operation == "edkey" then
	expected = public
	run = function()
		return if reference then ref.PublicKey(seed) else m.ed25519.publicKey(seed)
	end
elseif operation == "sign" then
	expected = signature
	run = function()
		return if reference then ref.NewSigner(seed).Sign(message) else m.ed25519.sign(seed, message)
	end
else
	assert(operation == "verify")
	expected = true
	run = function()
		return if reference
			then ref.NewVerifier(public).Verify(message, signature)
			else m.ed25519.verify(public, message, signature)
	end
end

collectgarbage("collect")
local start = os.clock()
local result = run()
local elapsed = os.clock() - start
if type(expected) == "buffer" then
	assert(buffer.tostring(result) == buffer.tostring(expected))
else
	assert(result == expected)
end
print(string.format("%.1f", elapsed * 1e6))

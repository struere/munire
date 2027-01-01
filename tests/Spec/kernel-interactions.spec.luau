--!strict
-- Exercise all five picks together, including the Base64 engine check and
-- first uses inside a system RNG provider. No real clock readings are needed.
local Loader = require("../Harness/Loader")
local Munire = require("../../src")

local key, nonce = string.rep("k", 32), string.rep("n", 12)
local message = string.rep("data", 1025) .. "!"
local encoded = Munire.encoding.base64(message)
local signature = Munire.ed25519.sign(key, message)
local sealed = Munire.aesgcm.seal(key, nonce, message)
local digest = Munire.sha3_256(message)
local stream = Munire.csprng.fromSeed(key).nextBytes(993)
local pk = Munire.mlkem512.keyPairFromSeed(key .. key)

for _, mode in { "frozen", "backwards", "jitter" } do
	local reads = 0
	local fake = table.clone(os)
	fake.clock = function()
		reads += 1
		if mode == "backwards" then
			return -reads
		elseif mode == "jitter" and reads % 4 == 2 then
			return 2 ^ 50
		end
		return 0
	end
	-- An unavailable engine method still triggers comparison with portable Base64.
	local game = {
		GetService = function()
			return {}
		end,
	}
	local modules = 0
	local import = Loader.new({ os = fake, game = game }, function()
		modules += 1
	end)
	local m = import("init")
	assert(modules == 35, `full import loaded {modules} modules`)
	local aes, encoding = import("AesGcm"), import("Encoding")
	local localsWin = mode == "jitter"
	local choice = if localsWin then "interpreted" else "native"
	assert(aes.kernel() == choice and encoding.kernel() == choice, mode)
	aes.useKernel(nil)
	encoding.useKernel(nil)
	local sha3, rng, invert = import("Sha3"), import("Csprng"), import("Invert25519")
	assert(sha3.kernel() == nil and rng.kernel() == nil)
	local function exercise()
		local h = m.newSha3_256()
		h:update(message)
		assert(m.equal(h:digest(), digest))
		assert(m.equal(m.mlkem512.keyPairFromSeed(key .. key), pk))
		assert(m.equal(m.csprng.fromSeed(key).nextBytes(993), stream))
		assert(m.equal(m.ed25519.sign(key, message), signature))
		assert(m.equal(m.aesgcm.seal(key, nonce, message), sealed))
		assert(m.encoding.base64(message) == encoded)
	end
	local completed, problem = false, nil
	m.csprng.addEntropyProvider(function()
		reads = 0
		completed, problem = pcall(function()
			local ok, err = pcall(m.mlkem512.generateKeyPair)
			assert(not ok and string.find(tostring(err), "cannot call the system generator", 1, true))
			exercise()
			assert(aes.kernel() == choice and encoding.kernel() == choice and rng.kernel() == choice)
			assert(sha3.kernel() == (if localsWin then "locals" else "buffer"))
			assert(invert.useInterpreted() == localsWin)
		end)
		return m.hmacSha512(key, message)
	end)
	local public, secret = m.mlkem512.generateKeyPair()
	assert(completed, `{mode} provider: {problem}`)
	local before = reads
	exercise()
	local ciphertext, shared = m.mlkem512.encapsulate(public)
	assert(m.equal(shared, m.mlkem512.decapsulate(secret, ciphertext)))
	assert(reads == before, "a completed pick ran again")
end
print("kernel interactions passed (frozen clock, backwards clock and jitter)")

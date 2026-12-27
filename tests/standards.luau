--!strict
local M = require("../src")
local raw, hex = M.encoding.unhex, M.encoding.hex
local E, X, A = M.ed25519, M.x25519, M.aesgcm
local empty = buffer.create(0)
local function flip(data: buffer, index: number): buffer
	local result = buffer.fromstring(buffer.tostring(data))
	buffer.writeu8(result, index, bit32.bxor(buffer.readu8(data, index), 1))
	return result
end

return function()
	-- NIST GCM, all-zero keys, 96-bit IV and one block of plaintext.
	for size, expected in
		{
			[16] = "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
			[24] = "98e7247c07f0fe411c267e4384b0f6002ff58d80033927ab8ef4d4587514f0fb",
			[32] = "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
		}
	do
		local key, nonce, plain = buffer.create(size), buffer.create(12), buffer.create(16)
		local sealed = A.seal(key, nonce, plain, empty)
		assert(hex(sealed) == expected, tostring(size))
		assert(hex(assert(A.open(key, nonce, sealed, empty))) == hex(plain))
		for i = 0, 31 do
			assert(A.open(key, nonce, flip(sealed, i), empty) == nil)
		end
		assert(A.open(key, nonce, sealed, plain) == nil)
		assert(A.open(key, flip(nonce, 0), sealed, empty) == nil)
		assert(A.open(flip(key, 0), nonce, sealed, empty) == nil)
		assert(A.open(key, nonce, buffer.create(15), empty) == nil)
		assert(not pcall(A.seal, key, empty, plain, empty))
		assert(not pcall(A.open, empty, nonce, sealed, empty))
	end

	-- RFC 8032 section 7.1, test 1.
	local seed = raw("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	local pk = E.publicKey(seed)
	assert(hex(pk) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	local sig = E.sign(seed, empty)
	assert(
		hex(sig)
			== "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	)
	assert(E.verify(pk, empty, sig))
	assert(not E.verify(pk, seed, sig))
	assert(not E.verify(pk, empty, flip(sig, 0)))
	assert(not E.verify(pk, empty, flip(sig, 63)))
	assert(not E.verify(pk, empty, empty))
	assert(not E.verify(pk, empty, buffer.create(65)))
	assert(not E.verify(buffer.create(32), empty, sig))
	assert(not E.verify(E.publicKey(buffer.create(32)), empty, sig))
	assert(not E.verify(empty, empty, sig))
	assert(not pcall(E.sign, empty, empty))
	assert(not pcall(E.publicKey, empty))

	-- RFC 7748 section 6.1.
	local alice = raw("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	local bob = raw("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	local ap, bp = X.publicKey(alice), X.publicKey(bob)
	assert(hex(ap) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	assert(hex(bp) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	local secret = assert(X.sharedSecret(alice, bp))
	assert(hex(secret) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
	assert(hex(assert(X.sharedSecret(bob, ap))) == hex(secret))
	assert(X.sharedSecret(alice, buffer.create(32)) == nil)
	assert(not pcall(X.publicKey, empty))
	assert(not pcall(X.sharedSecret, alice, empty))
	assert(not pcall(X.sharedSecret, empty, bp))
end

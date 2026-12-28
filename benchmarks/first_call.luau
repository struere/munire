--!strict
-- Run one operation per process via first_call.py. Module load is excluded.
-- Curve inputs and expected outputs come from the RFC cases in tests/Spec/curves.spec.luau.
-- Symmetric operations use a 64-byte message.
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
local data = buffer.create(64)
for i = 0, 63 do
	buffer.writeu8(data, i, i % 251)
end
local key, nonce = buffer.create(32), buffer.create(12)
local chaskeyKey = buffer.create(16)
local lwcKey, asconNonce, xoodyakNonce, schwaemmNonce =
	buffer.create(16), buffer.create(16), buffer.create(16), buffer.create(32)
buffer.fill(key, 0, 7)
buffer.fill(chaskeyKey, 0, 7)
buffer.fill(lwcKey, 0, 7)
local empty = buffer.create(0)
local reference = library == "rbx-cryptography"
local m: any = if reference then nil else load(if library == "munire" then "../src" else "../build/" .. library)

local function printable(value: any): string
	return if type(value) == "buffer" then buffer.tostring(value) else tostring(value)
end

local function join(cipher: any, iv: buffer): buffer
	local ciphertext, tag = cipher.Encrypt(data, iv, empty)
	local out = buffer.create(80)
	buffer.copy(out, 0, ciphertext)
	buffer.copy(out, 64, tag)
	return out
end

local run: () -> any
local expected: any
local check: ((result: any) -> ())?

if operation == "xkey" then
	expected = alice
	local ref: any = if reference then load("../build/compat/Verification/X25519") else nil
	run = function()
		return if reference then ref.PublicKey(private) else m.x25519.publicKey(private)
	end
elseif operation == "edkey" then
	expected = public
	local ref: any = if reference then load("../build/compat/Verification/Ed25519") else nil
	run = function()
		return if reference then ref.PublicKey(seed) else m.ed25519.publicKey(seed)
	end
elseif operation == "sign" then
	expected = signature
	local ref: any = if reference then load("../build/compat/Verification/Ed25519") else nil
	run = function()
		return if reference then ref.NewSigner(seed).Sign(message) else m.ed25519.sign(seed, message)
	end
elseif operation == "verify" then
	expected = true
	local ref: any = if reference then load("../build/compat/Verification/Ed25519") else nil
	run = function()
		return if reference
			then ref.NewVerifier(public).Verify(message, signature)
			else m.ed25519.verify(public, message, signature)
	end
elseif operation == "sha256" then
	local ref: any = if reference then load("../build/compat/Hashing/SHA2/SHA256") else nil
	run = function()
		return if reference then ref.Digest(data) else m.sha256(data)
	end
elseif operation == "sha512" then
	local ref: any = if reference then load("../build/compat/Hashing/SHA2/SHA512") else nil
	run = function()
		return if reference then ref.Digest(data) else m.sha512(data)
	end
elseif operation == "blake2s" then
	assert(not reference, "rbx-cryptography has no BLAKE2s")
	run = function()
		return m.blake2s(data)
	end
elseif operation == "blake3" then
	local ref: any = if reference then load("../build/compat/Hashing/Blake3") else nil
	run = function()
		return if reference then ref.Digest(data) else m.blake3(data)
	end
elseif operation == "hmacSha256" then
	local ref: any = if reference then load("../build/compat/Hashing/SHA2/SHA256") else nil
	if reference then
		-- Resolve the lazy HMAC module before the timer, matching other module loads.
		local _ = ref.NewHMAC
	end
	run = function()
		return if reference then ref.NewHMAC(key).Compute(data) else m.hmacSha256(key, data)
	end
elseif operation == "chacha20poly1305.seal" then
	local ref: any = if reference then load("../build/compat/Encryption/AEAD").ChaCha20Poly1305 else nil
	run = function()
		return if reference then join(ref.New(key), nonce) else m.chacha20poly1305.seal(key, nonce, data)
	end
elseif operation == "chacha12poly1305.seal" then
	assert(not reference, "rbx-cryptography has no ChaCha12-Poly1305")
	run = function()
		return m.chacha12poly1305.seal(key, nonce, data)
	end
elseif operation == "chacha8poly1305.seal" then
	assert(not reference, "rbx-cryptography has no ChaCha8-Poly1305")
	run = function()
		return m.chacha8poly1305.seal(key, nonce, data)
	end
elseif operation == "chaskey12.mac" then
	assert(not reference, "rbx-cryptography has no Chaskey-12")
	run = function()
		return m.chaskey12.mac(chaskeyKey, data)
	end
elseif operation == "asconAead128.seal" then
	assert(not reference, "rbx-cryptography has no Ascon-AEAD128")
	run = function()
		return m.asconAead128.seal(lwcKey, asconNonce, data)
	end
elseif operation == "xoodyak.seal" then
	assert(not reference, "rbx-cryptography has no Xoodyak")
	run = function()
		return m.xoodyak.seal(lwcKey, xoodyakNonce, data)
	end
elseif operation == "schwaemm256128.seal" then
	assert(not reference, "rbx-cryptography has no Schwaemm256-128")
	run = function()
		return m.schwaemm256128.seal(lwcKey, schwaemmNonce, data)
	end
elseif operation == "asconHash256" then
	assert(not reference, "rbx-cryptography has no Ascon-Hash256")
	run = function()
		return m.asconHash256(data)
	end
elseif operation == "asconXof128" then
	assert(not reference, "rbx-cryptography has no Ascon-XOF128")
	run = function()
		return m.asconXof128(data, 32)
	end
elseif operation == "xoodyakHash" then
	assert(not reference, "rbx-cryptography has no Xoodyak hash")
	run = function()
		return m.xoodyakHash(data)
	end
elseif operation == "esch256" then
	assert(not reference, "rbx-cryptography has no Esch256")
	run = function()
		return m.esch256(data)
	end
elseif operation == "aesgcm.seal" then
	local ref: any = if reference then load("../build/compat/Encryption/AES") else nil
	run = function()
		return if reference then join(ref.New(key), nonce) else m.aesgcm.seal(key, nonce, data)
	end
elseif operation == "encrypt" then
	assert(not reference, "rbx-cryptography has no encrypt")
	run = function()
		return m.encrypt(key, data)
	end
	check = function(result)
		assert(printable(m.decrypt(key, result)) == printable(data))
	end
elseif operation == "base64" then
	local ref: any = if reference then load("../build/compat/Utilities/Base64") else nil
	run = function()
		return if reference then ref.Encode(data) else m.encoding.base64(data)
	end
else
	error(`unknown operation {operation}`)
end

collectgarbage("collect")
local start = os.clock()
local result = run()
local elapsed = os.clock() - start
if check then
	check(result)
elseif expected ~= nil then
	if type(expected) == "buffer" then
		assert(buffer.tostring(result) == buffer.tostring(expected))
	else
		assert(result == expected)
	end
else
	-- Load the oracle after the timed call so it cannot warm the measured library.
	local Munire = require("../src")
	local oracle: any
	if operation == "sha256" then
		oracle = Munire.sha256(data)
	elseif operation == "sha512" then
		oracle = Munire.sha512(data)
	elseif operation == "blake2s" then
		oracle = Munire.blake2s(data)
	elseif operation == "blake3" then
		oracle = Munire.blake3(data)
	elseif operation == "hmacSha256" then
		oracle = Munire.hmacSha256(key, data)
	elseif operation == "chacha20poly1305.seal" then
		oracle = Munire.chacha20poly1305.seal(key, nonce, data)
	elseif operation == "chacha12poly1305.seal" then
		oracle = Munire.chacha12poly1305.seal(key, nonce, data)
	elseif operation == "chacha8poly1305.seal" then
		oracle = Munire.chacha8poly1305.seal(key, nonce, data)
	elseif operation == "chaskey12.mac" then
		oracle = Munire.chaskey12.mac(chaskeyKey, data)
	elseif operation == "asconAead128.seal" then
		oracle = Munire.asconAead128.seal(lwcKey, asconNonce, data)
	elseif operation == "xoodyak.seal" then
		oracle = Munire.xoodyak.seal(lwcKey, xoodyakNonce, data)
	elseif operation == "schwaemm256128.seal" then
		oracle = Munire.schwaemm256128.seal(lwcKey, schwaemmNonce, data)
	elseif operation == "asconHash256" then
		oracle = Munire.asconHash256(data)
	elseif operation == "asconXof128" then
		oracle = Munire.asconXof128(data, 32)
	elseif operation == "xoodyakHash" then
		oracle = Munire.xoodyakHash(data)
	elseif operation == "esch256" then
		oracle = Munire.esch256(data)
	elseif operation == "aesgcm.seal" then
		oracle = Munire.aesgcm.seal(key, nonce, data)
	else
		assert(operation == "base64")
		oracle = Munire.encoding.base64(data)
	end
	assert(printable(result) == printable(oracle))
end
print(string.format("%.1f", elapsed * 1e6))

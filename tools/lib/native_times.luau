--!strict
-- Prints the best time of each hot operation, for tools/lib/native.luau.
local Munire = require("../../src")
local MlDsa = require("../../src/MlDsa")
local MlKem = require("../../src/MlKem")
local Sparkle = require("../../src/Sparkle")
local Xoodyak = require("../../src/Xoodyak")

local data, key, nonce = buffer.create(4096), buffer.create(32), buffer.create(12)
local chaskeyKey = buffer.create(16)
local chaskeyMac = Munire.chaskey12.prepare(chaskeyKey)
local key16, nonce16, nonce32, empty = buffer.create(16), buffer.create(16), buffer.create(32), buffer.create(0)
local asconKey, asconNonce = buffer.create(16), buffer.create(16)
local peer = Munire.x25519.publicKey(string.rep("p", 32))
local signature = Munire.ed25519.sign(key, "message")
local publicKey = Munire.ed25519.publicKey(key)

local operations: { { name: string, run: () -> () } } = {}
local function add(name: string, run: () -> ())
	table.insert(operations, { name = name, run = run })
end
for _, name in { "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s", "blake3" } do
	local hash = (Munire :: any)[name]
	add(name, function()
		hash(data)
	end)
end
add("sha3-256", function()
	Munire.sha3_256(data)
end)
add("sha3-512", function()
	Munire.sha3_512(data)
end)
add("kmac128", function()
	Munire.kmac128(key, data, 32)
end)
add("hmacSha384", function()
	Munire.hmacSha384(key, data)
end)
add("shake128", function()
	Munire.shake128(empty, 4096)
end)
add("shake256", function()
	Munire.shake256(empty, 4096)
end)
add("csprng", function()
	Munire.csprng.nextBytes(4096)
end)
add("chaskey12", function()
	chaskeyMac.mac(data)
end)
add("chacha8poly1305", function()
	Munire.chacha8poly1305.seal(key, nonce, data)
end)
add("chacha12poly1305", function()
	Munire.chacha12poly1305.seal(key, nonce, data)
end)
add("chacha20poly1305", function()
	Munire.chacha20poly1305.seal(key, nonce, data)
end)
add("chacha12", function()
	Munire.chacha12.xor(key, nonce, data)
end)
add("aesgcm", function()
	Munire.aesgcm.seal(key, nonce, data)
end)
add("asconAead128", function()
	Munire.asconAead128.seal(asconKey, asconNonce, data)
end)
add("asconHash256", function()
	Munire.asconHash256(data)
end)
add("asconXof128", function()
	Munire.asconXof128(data, 4096)
end)
add("base64", function()
	Munire.encoding.base64(data)
end)
add("x25519", function()
	Munire.x25519.sharedSecret(key, peer)
end)
add("ed25519-sign", function()
	Munire.ed25519.sign(key, "message")
end)
add("ed25519-verify", function()
	Munire.ed25519.verify(publicKey, "message", signature)
end)
-- ML-KEM-768 whole operations, and the transforms on their own: Keccak dominates the whole
-- operations, so they alone would hide one transform left interpreted.
local mlkemSeed, mlkemMessage = buffer.create(64), buffer.create(32)
local mlkemPublic, mlkemSecret = MlKem.keyPair(MlKem.ML_KEM_768, mlkemSeed)
local mlkemCiphertext = MlKem.encapsulate(MlKem.ML_KEM_768, mlkemPublic, mlkemMessage)
local polynomial = buffer.create(2048)
add("mlkem768-keygen", function()
	MlKem.keyPair(MlKem.ML_KEM_768, mlkemSeed)
end)
add("mlkem768-encaps", function()
	MlKem.encapsulate(MlKem.ML_KEM_768, mlkemPublic, mlkemMessage)
end)
-- Prepared keys have a matrix kernel of their own for each set.
local kemSets: { [string]: MlKem.Set } =
	{ ["512"] = MlKem.ML_KEM_512, ["768"] = MlKem.ML_KEM_768, ["1024"] = MlKem.ML_KEM_1024 }
for name, set in kemSets do
	local prepared = MlKem.prepare(set, (MlKem.keyPair(set, mlkemSeed)))
	add(`mlkem{name}-encaps-prepared`, function()
		MlKem.encapsulatePrepared(set, prepared, mlkemMessage)
	end)
end
add("mlkem768-decaps", function()
	MlKem.decapsulate(MlKem.ML_KEM_768, mlkemSecret, mlkemCiphertext)
end)
add("mlkem-ntt", function()
	for _ = 1, 16 do
		MlKem.ntt(polynomial, 0)
	end
end)
add("mlkem-intt", function()
	for _ = 1, 16 do
		MlKem.intt(polynomial, 0)
	end
end)
local mldsaSeed, mldsaRandom = buffer.create(32), buffer.create(32)
local mldsaPublic, mldsaSecret = MlDsa.keyPair(MlDsa.ML_DSA_65, mldsaSeed)
local mldsaSignature = MlDsa.sign(MlDsa.ML_DSA_65, mldsaSecret, empty, empty, mldsaRandom)
add("mldsa65-keygen", function()
	MlDsa.keyPair(MlDsa.ML_DSA_65, mldsaSeed)
end)
add("mldsa65-sign", function()
	MlDsa.sign(MlDsa.ML_DSA_65, mldsaSecret, empty, empty, mldsaRandom)
end)
add("mldsa65-verify", function()
	MlDsa.verify(MlDsa.ML_DSA_65, mldsaPublic, empty, empty, mldsaSignature)
end)
-- Only preparation samples directly into the packed matrix. The prepared verifier
-- reads that matrix without invoking the sampler.
add("mldsa65-prepare", function()
	MlDsa.prepare(MlDsa.ML_DSA_65, mldsaPublic)
end)
local dsaSets: { [string]: MlDsa.Set } =
	{ ["44"] = MlDsa.ML_DSA_44, ["65"] = MlDsa.ML_DSA_65, ["87"] = MlDsa.ML_DSA_87 }
for name, set in dsaSets do
	local public, secret = MlDsa.keyPair(set, mldsaSeed)
	local signed = MlDsa.sign(set, secret, empty, empty, mldsaRandom)
	local prepared = MlDsa.prepare(set, public)
	add(`mldsa{name}-verify-prepared`, function()
		assert(MlDsa.verify(set, prepared, empty, empty, signed, prepared))
	end)
end
add("mldsa-ntt", function()
	for _ = 1, 16 do
		MlDsa.ntt(polynomial, 0)
	end
end)
add("mldsa-intt", function()
	for _ = 1, 16 do
		MlDsa.intt(polynomial, 0)
	end
end)
local mldsaProducts = buffer.create(3 * 2048)
add("mldsa-intt-product", function()
	for _ = 1, 16 do
		MlDsa.inttProduct(mldsaProducts, 0, 2048, 4096)
	end
end)
add("xoodyak-seal", function()
	Xoodyak.seal(key16, nonce16, data, empty)
end)
add("xoodyak-hash", function()
	Xoodyak.hash(data)
end)
add("schwaemm-seal", function()
	Sparkle.schwaemmSeal(key16, nonce32, data, empty)
end)
add("esch256", function()
	Sparkle.esch256(data)
end)

for _, operation in operations do
	operation.run()
	local best = math.huge
	for _ = 1, 8 do
		local start = os.clock()
		operation.run()
		best = math.min(best, os.clock() - start)
	end
	print(string.format("%s=%.9f", operation.name, best))
end

--!strict
-- Each marked line must be reported by the type checker.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Munire = require(ReplicatedStorage.Munire)
local Lite = require(ReplicatedStorage.Munire.Lite)

local key = buffer.create(32)
local hasher = Munire.newSha256()
local preparedMac = Munire.chaskey12.prepare(key)

local function wrong()
	Lite.sha256(false) -- error: message must be Bytes
	Lite.newSha512():update(5) -- error: update takes Bytes
	Lite.csprng.nextBytes(32) -- error: no csprng on the Lite entry
	print(Munire.Lite) -- error: Lite is a child module, not a field of the export table
	Munire.csprng.fromSeed(42) -- error: seed must be Bytes
	Munire.csprng.fromSeed(key).reseed() -- error: seeded reseed requires entropy
	Munire.csprng.addEntropyProvider(42) -- error: provider must be a function
	local badMessage = Munire.sha256(1) -- error: message must be Bytes
	local badDigest: string = Munire.sha256("abc") -- error: a digest is a buffer
	Munire.sha3_224(false) -- error: message must be Bytes
	Munire.sha3_256() -- error: message is required
	Munire.sha3_384(1) -- error: message must be Bytes
	local badSha3: string = Munire.sha3_512("abc") -- error: a digest is a buffer
	Munire.shake128(key) -- error: length is required
	Munire.shake256("abc", "32") -- error: length must be a number
	Munire.newSha3_256():update(5) -- error: update takes Bytes
	Munire.newSha3_512():finish() -- error: unknown method
	print(badSha3)
	local badKey = Munire.encrypt(nil, "text") -- error: key is required
	local badOpen: buffer = Munire.decrypt(key, "sealed") -- error: decrypt can return nil
	local badAad = Munire.chacha20poly1305.seal(key, key, "text", 5) -- error: aad must be Bytes?
	local badReduced = Munire.chacha8poly1305.seal(key, key) -- error: missing plaintext
	local badReducedOpen: buffer = Munire.chacha12poly1305.open(key, key, "sealed") -- error: open can return nil
	local badCounter = Munire.chacha12.xor(key, key, "text", "0") -- error: counter must be number?
	local badStreamOut: string = Munire.chacha20.xor(key, key, "text") -- error: xor returns a buffer
	local badCipher: buffer = Munire.aesgcm.open(key, key, "sealed") -- error: open can return nil
	local badLength = Munire.hkdfSha256(key, "", "", "32") -- error: length must be a number
	Munire.blake3Xof("abc") -- error: length is required
	Munire.blake3Keyed(key, "abc", false) -- error: length must be number?
	Munire.verifyBlake3Keyed(key, "abc", 0) -- error: tag must be Bytes
	Munire.blake3DeriveKey("context", 42) -- error: material must be Bytes
	Munire.newBlake3Keyed() -- error: key is required
	Munire.newBlake3DeriveKey(nil) -- error: context must be Bytes
	local badPbkdf2Password = Munire.pbkdf2Sha256(123, "salt", 1, 32) -- error: password must be Bytes
	local badPbkdf2Salt = Munire.pbkdf2Sha256("pw", nil, 1, 32) -- error: salt must be Bytes
	local badPbkdf2Iters = Munire.pbkdf2Sha512("pw", "salt", "1000", 32) -- error: iterations must be a number
	local badPbkdf2Out: string = Munire.pbkdf2Sha512("pw", "salt", 1, 32) -- error: pbkdf2 returns a buffer
	local badAsconMessage = Munire.asconHash256(1) -- error: message must be Bytes
	local badAsconXofLength = Munire.asconXof128("abc") -- error: length is required
	local badAsconCxofCustom = Munire.asconCxof128("abc", 32, 5) -- error: customization must be Bytes?
	local badAsconOpen: buffer = Munire.asconAead128.open(key, key, "sealed") -- error: open can return nil
	local badTag: buffer = Munire.verifyHmacSha256(key, "text", key) -- error: a verifier returns a boolean
	local badChaskeyKey = Munire.chaskey12.mac(42, "text") -- error: key must be Bytes
	local badChaskeyTag: string = Munire.chaskey12.mac(key, "text") -- error: tag is a buffer
	local badPrepared = preparedMac.mac() -- error: message is required
	local badPreparedVerify: buffer = preparedMac.verify("text", key) -- error: verify returns a boolean
	local badShared: buffer = Munire.x25519.sharedSecret(key, key) -- error: sharedSecret can return nil
	local badKemCiphertext: buffer = Munire.mlkem768.encapsulate(key) -- error: encapsulate can return nil
	local badKemShared: buffer = Munire.mlkem768.decapsulate(key, key) -- error: decapsulate can return nil
	local badKemSeed = Munire.mlkem512.keyPairFromSeed(64) -- error: seed must be Bytes
	local badDsaSeed = Munire.mldsa44.keyPairFromSeed(32) -- error: seed must be Bytes
	local badDsaSig: string = Munire.mldsa65.sign(key, "text") -- error: sign returns a buffer
	local badDsaCtx = Munire.mldsa65.sign(key, "text", 5) -- error: context must be Bytes?
	local badDsaVerify: buffer = Munire.mldsa87.verify(key, "text", key) -- error: verify returns a boolean
	local badKemPrepare: Munire.Encapsulator = Munire.mlkem768.prepare(key) -- error: prepare can return nil
	local badDsaPrepare: Munire.DsaVerifier = Munire.mldsa65.prepare(key) -- error: prepare can return nil
	local badPreparedEncapsulate = (Munire.mlkem512.prepare(key) :: Munire.Encapsulator)(key) -- error: takes no arguments
	local badKmacLength = Munire.kmac128(key, "text", "32") -- error: length must be a number
	local badKmacVerify: buffer = Munire.verifyKmac256(key, "text", key) -- error: verify returns a boolean
	local badBlake2bLength = Munire.blake2b("text", "64") -- error: length must be a number?
	local badSha384: string = Munire.sha384("text") -- error: digests are buffers
	local badVerify: string = Munire.ed25519.verify(key, "text", key) -- error: verify returns a boolean
	local badText = Munire.encoding.unhex(key) -- error: decoders take strings
	local badHex: buffer = Munire.encoding.hex(key) -- error: hex returns a string
	local badSum: string = Munire.checksum.crc32("text") -- error: a checksum is a number
	hasher:update(5) -- error: update takes Bytes
	hasher:finish() -- error: unknown method
	print(hasher._state) -- error: private fields are not part of the type
	print(Munire.sha1) -- error: unknown function
	-- Xoodyak and SPARKLE (NIST LWC finalists)
	local badXoodyak: buffer = Munire.xoodyak.open(key, key, "sealed") -- error: open can return nil
	local badSchwaemm = Munire.schwaemm256128.seal(key, key, "text", 5) -- error: aad must be Bytes?
	local badXoodyakHash = Munire.xoodyakHash(1) -- error: message must be Bytes
	local badEschHash: string = Munire.esch256("abc") -- error: a digest is a buffer
	local xoodyakHasher = Munire.newXoodyakHash()
	local eschHasher = Munire.newEsch256()
	xoodyakHasher:update(5) -- error: update takes Bytes
	eschHasher:finish() -- error: unknown method
	print(badXoodyak, badSchwaemm, badXoodyakHash, badEschHash)
	print(badMessage, badDigest, badKey, badOpen, badAad, badReduced, badReducedOpen, badCounter, badStreamOut)
	print(badCipher, badLength, badTag, badShared)
	print(badPbkdf2Password, badPbkdf2Salt, badPbkdf2Iters, badPbkdf2Out)
	print(badChaskeyKey, badChaskeyTag, badPrepared, badPreparedVerify)
	print(badAsconMessage, badAsconXofLength, badAsconCxofCustom, badAsconOpen)
	print(badVerify, badText, badHex, badSum)
end

return wrong

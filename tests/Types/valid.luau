--!strict
-- Must type-check with no errors.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Munire = require(ReplicatedStorage.Munire)
local Lite = require(ReplicatedStorage.Munire.Lite)

local version: string = Munire.VERSION

-- Every byte input takes a string or a buffer.
local text: Munire.Bytes = "text"
local raw: Munire.Bytes = buffer.create(32)

local sealed: buffer = Munire.encrypt(raw, text)
local withAad: buffer = Munire.encrypt(raw, text, "header")
local opened: buffer? = Munire.decrypt(raw, sealed, "header")
if opened then
	print(buffer.len(opened))
end
local same: boolean = Munire.equal(sealed, withAad)

local liteText: Lite.Bytes = text
local liteHasher: Lite.Hasher = Lite.newSha512()
local fullHasher: Munire.Hasher = liteHasher
fullHasher:update(liteText)
local liteEncoding: Lite.Encoding = Munire.encoding
local liteChecksum: Lite.Checksum = Munire.checksum
local liteSealed: buffer = Lite.encrypt(raw, liteText)
local liteOpened: buffer? = Munire.decrypt(raw, liteSealed)
print(Lite.VERSION, liteEncoding.hex(liteHasher:digest()), liteChecksum.adler32(liteText), liteOpened)

local system: Munire.SystemRandom = Munire.csprng
system.addEntropyProvider(function()
	return raw
end)
system.reseed()
system.reseed(text)
local random: Munire.Random = system.fromSeed(raw)
local bytes: buffer = random.nextBytes(32)
local roll: number = system.nextInteger(1, 6)
local fraction: number = random.nextNumber()
random.shuffle({ "a", "b" })
system.shuffle({ 1, 2, 3 })
random.reseed(text)
random.wipe()
system.wipe()

local ciphers: { Munire.Aead } = {
	Munire.chacha8poly1305,
	Munire.chacha12poly1305,
	Munire.chacha20poly1305,
	Munire.xchacha20poly1305,
	Munire.aesgcm,
	Munire.asconAead128,
}
for _, cipher in ciphers do
	local body: buffer = cipher.seal(raw, raw, text)
	local plaintext: buffer? = cipher.open(raw, raw, body, "aad")
	print(plaintext)
end

local streams: { Munire.StreamCipher } = { Munire.chacha8, Munire.chacha12, Munire.chacha20 }
for _, stream in streams do
	local out: buffer = stream.xor(raw, raw, text)
	local again: buffer = stream.xor(text, raw, out, 1)
	print(again)
end

local digests: { buffer } = {
	Munire.sha256(text),
	Munire.sha512(raw),
	Munire.sha3_224(text),
	Munire.sha3_256(raw),
	Munire.sha3_384(text),
	Munire.sha3_512(raw),
	Munire.shake128(text, 0),
	Munire.shake256(raw, 256),
	Munire.blake2s(text),
	Munire.blake3(raw),
	Munire.blake3Xof(text, 64),
	Munire.blake3Keyed(raw, text),
	Munire.blake3Keyed(raw, raw, 16),
	Munire.blake3DeriveKey(text, raw),
	Munire.blake3DeriveKey(raw, text, 48),
	Munire.asconHash256(text),
	Munire.asconXof128(text, 64),
	Munire.asconCxof128(raw, 48),
	Munire.asconCxof128(text, 48, "custom"),
}

-- All hashers share one type.
local hashers: { Munire.Hasher } = {
	Munire.newSha256(),
	Munire.newSha512(),
	Munire.newSha3_256(),
	Munire.newSha3_512(),
	Munire.newBlake2s(),
	Munire.newBlake3(),
	Munire.newAsconHash256(),
}
local blake3Valid: boolean = Munire.verifyBlake3Keyed(raw, text, raw)
table.insert(hashers, Munire.newBlake3Keyed(raw))
table.insert(hashers, Munire.newBlake3DeriveKey(text))
for _, hasher in hashers do
	hasher:update("part")
	hasher:update(buffer.create(1))
	local digest: buffer = hasher:digest()
	print(digest)
end

local tag: buffer = Munire.hmacSha256(raw, text)
local wideTag: buffer = Munire.hmacSha512(text, raw)
local valid: boolean = Munire.verifyHmacSha256(raw, text, tag) and Munire.verifyHmacSha512(text, raw, wideTag)
local chaskey: Munire.Chaskey = Munire.chaskey12
local chaskeyTag: buffer = chaskey.mac(raw, text)
local chaskeyValid: boolean = chaskey.verify(raw, text, chaskeyTag)
local preparedMac: Munire.Mac = chaskey.prepare(text)
local preparedTag: buffer = preparedMac.mac(raw)
local preparedValid: boolean = preparedMac.verify(raw, preparedTag)
local derived: buffer = Munire.hkdfSha256(raw, nil, "purpose", 32)
local derived256: buffer = Munire.pbkdf2Sha256(text, raw, 1000, 32)
local derived512: buffer = Munire.pbkdf2Sha512(raw, text, 1000, 64)

local ed: Munire.Ed25519 = Munire.ed25519
local publicKey: buffer = ed.publicKey(raw)
local signature: buffer = ed.sign(raw, text)
local verified: boolean = ed.verify(publicKey, text, signature)

local x: Munire.X25519 = Munire.x25519
local shared: buffer? = x.sharedSecret(raw, x.publicKey(raw))

local digests: { buffer } = {
	Munire.sha224(text),
	Munire.sha384(raw),
	Munire.hmacSha384(raw, text),
	Munire.hkdfSha512(raw, nil, "purpose", 64),
	Munire.blake2b(text),
	Munire.blake2b(raw, 32),
	Munire.blake2bKeyed(raw, text),
	Munire.blake2bKeyed(raw, text, 32),
	Munire.kmac128(raw, text, 32),
	Munire.kmac256(raw, text, 64, "custom"),
}
local macsValid: boolean = Munire.verifyHmacSha384(raw, text, raw)
	and Munire.verifyBlake2bKeyed(raw, text, raw)
	and Munire.verifyKmac128(raw, text, raw)
	and Munire.verifyKmac256(raw, text, raw, "custom")
local wideHasher: Munire.Hasher = Munire.newSha384()
local blakeHasher: Munire.Hasher = Munire.newBlake2b(32)
wideHasher:update(text)
blakeHasher:update(Munire.newBlake2b():digest())

local kems: { Munire.Kem } = { Munire.mlkem512, Munire.mlkem768, Munire.mlkem1024 }
for _, kem in kems do
	local kemPublic: buffer, kemSecret: buffer = kem.generateKeyPair()
	local seeded: buffer = kem.keyPairFromSeed(raw)
	local kemCiphertext: buffer?, kemShared: buffer? = kem.encapsulate(kemPublic)
	if kemCiphertext then
		local recovered: buffer? = kem.decapsulate(kemSecret, kemCiphertext)
		print(seeded, kemShared, recovered)
	end
	local encapsulator: Munire.Encapsulator? = kem.prepare(kemPublic)
	if encapsulator then
		local preparedCiphertext: buffer, preparedShared: buffer = encapsulator()
		print(preparedCiphertext, preparedShared)
	end
end

local dsas: { Munire.Dsa } = { Munire.mldsa44, Munire.mldsa65, Munire.mldsa87 }
for _, dsa in dsas do
	local dsaPublic: buffer, dsaSecret: buffer = dsa.generateKeyPair()
	local dsaSeedPublic: buffer, dsaSeedSecret: buffer = dsa.keyPairFromSeed(raw)
	local sigNoCtx: buffer = dsa.sign(dsaSecret, text)
	local sigWithCtx: buffer = dsa.sign(dsaSeedSecret, raw, "context")
	local okNoCtx: boolean = dsa.verify(dsaPublic, text, sigNoCtx)
	local okWithCtx: boolean = dsa.verify(dsaSeedPublic, raw, sigWithCtx, "context")
	print(okNoCtx, okWithCtx)
	local verifier: Munire.DsaVerifier? = dsa.prepare(dsaPublic)
	if verifier then
		local okPrepared: boolean = verifier(text, sigNoCtx) and verifier(raw, sigWithCtx, "context")
		print(okPrepared)
	end
end

local encoding: Munire.Encoding = Munire.encoding
local encoded: string = encoding.hex(raw) .. encoding.base64(text) .. encoding.base64url(raw)
local decoded: { buffer } = { encoding.unhex("00"), encoding.unbase64(""), encoding.unbase64url("") }

local checksum: Munire.Checksum = Munire.checksum
local sum: number = checksum.crc32(text) + checksum.adler32(raw)

-- Xoodyak and SPARKLE (NIST LWC finalists)
local lwcCiphers: { Munire.Aead } = { Munire.xoodyak, Munire.schwaemm256128 }
for _, cipher in lwcCiphers do
	local body: buffer = cipher.seal(raw, raw, text)
	local plaintext: buffer? = cipher.open(raw, raw, body, "aad")
	print(plaintext)
end
local lwcDigests: { buffer } = { Munire.xoodyakHash(text), Munire.esch256(raw) }
local lwcHashers: { Munire.Hasher } = { Munire.newXoodyakHash(), Munire.newEsch256() }
for _, hasher in lwcHashers do
	hasher:update("part")
	hasher:update(buffer.create(1))
	local digest: buffer = hasher:digest()
	print(digest)
end

return {
	version,
	bytes,
	roll,
	fraction,
	same,
	digests,
	valid,
	blake3Valid,
	chaskeyValid,
	preparedValid,
	derived,
	derived256,
	derived512,
	verified,
	shared,
	encoded,
	decoded,
	sum,
	lwcDigests,
} :: { any }

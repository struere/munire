--!strict
-- Must type-check with no errors.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Munire = require(ReplicatedStorage.Munire)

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

local ciphers: { Munire.Aead } = { Munire.chacha20poly1305, Munire.xchacha20poly1305, Munire.aesgcm }
for _, cipher in ciphers do
	local body: buffer = cipher.seal(raw, raw, text)
	local plaintext: buffer? = cipher.open(raw, raw, body, "aad")
	print(plaintext)
end

local digests: { buffer } = { Munire.sha256(text), Munire.sha512(raw), Munire.blake2s(text), Munire.blake3(raw) }

-- All hashers share one type.
local hashers: { Munire.Hasher } = { Munire.newSha256(), Munire.newSha512(), Munire.newBlake2s(), Munire.newBlake3() }
for _, hasher in hashers do
	hasher:update("part")
	hasher:update(buffer.create(1))
	local digest: buffer = hasher:digest()
	print(digest)
end

local tag: buffer = Munire.hmacSha256(raw, text)
local wideTag: buffer = Munire.hmacSha512(text, raw)
local valid: boolean = Munire.verifyHmacSha256(raw, text, tag) and Munire.verifyHmacSha512(text, raw, wideTag)
local derived: buffer = Munire.hkdfSha256(raw, nil, "purpose", 32)

local ed: Munire.Ed25519 = Munire.ed25519
local publicKey: buffer = ed.publicKey(raw)
local signature: buffer = ed.sign(raw, text)
local verified: boolean = ed.verify(publicKey, text, signature)

local x: Munire.X25519 = Munire.x25519
local shared: buffer? = x.sharedSecret(raw, x.publicKey(raw))

local encoding: Munire.Encoding = Munire.encoding
local encoded: string = encoding.hex(raw) .. encoding.base64(text) .. encoding.base64url(raw)
local decoded: { buffer } = { encoding.unhex("00"), encoding.unbase64(""), encoding.unbase64url("") }

local checksum: Munire.Checksum = Munire.checksum
local sum: number = checksum.crc32(text) + checksum.adler32(raw)

return { version, same, digests, valid, derived, verified, shared, encoded, decoded, sum } :: { any }

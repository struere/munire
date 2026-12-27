--!strict
-- Each marked line must be reported by the type checker.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Munire = require(ReplicatedStorage.Munire)

local key = buffer.create(32)
local hasher = Munire.newSha256()

local function wrong()
	local badMessage = Munire.sha256(1) -- error: message must be Bytes
	local badDigest: string = Munire.sha256("abc") -- error: a digest is a buffer
	local badKey = Munire.encrypt(nil, "text") -- error: key is required
	local badOpen: buffer = Munire.decrypt(key, "sealed") -- error: decrypt can return nil
	local badAad = Munire.chacha20poly1305.seal(key, key, "text", 5) -- error: aad must be Bytes?
	local badCipher: buffer = Munire.aesgcm.open(key, key, "sealed") -- error: open can return nil
	local badLength = Munire.hkdfSha256(key, "", "", "32") -- error: length must be a number
	local badTag: buffer = Munire.verifyHmacSha256(key, "text", key) -- error: a verifier returns a boolean
	local badShared: buffer = Munire.x25519.sharedSecret(key, key) -- error: sharedSecret can return nil
	local badVerify: string = Munire.ed25519.verify(key, "text", key) -- error: verify returns a boolean
	local badText = Munire.encoding.unhex(key) -- error: decoders take strings
	local badHex: buffer = Munire.encoding.hex(key) -- error: hex returns a string
	local badSum: string = Munire.checksum.crc32("text") -- error: a checksum is a number
	hasher:update(5) -- error: update takes Bytes
	hasher:finish() -- error: unknown method
	print(hasher._state) -- error: private fields are not part of the type
	print(Munire.sha1) -- error: unknown function
	print(badMessage, badDigest, badKey, badOpen, badAad, badCipher, badLength, badTag, badShared)
	print(badVerify, badText, badHex, badSum)
end

return wrong

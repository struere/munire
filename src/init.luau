--!strict

-- Munire: hashing, authenticated encryption, signatures and key agreement for Roblox and
-- standalone Luau. See docs/API.md for the guide and docs/DESIGN.md for the reasoning.
--
-- Lite is the other public entry. Generator and hasher calls check their own arguments.

local AesGcm = require("@self/AesGcm")
local Ascon = require("@self/Ascon")
local Blake2b = require("@self/Blake2b")
local Blake2s = require("@self/Blake2s")
local Blake3 = require("@self/Blake3")
local ChaCha20Poly1305 = require("@self/ChaCha20Poly1305")
local Chaskey = require("@self/Chaskey")
local Csprng = require("@self/Csprng")
local Ed25519 = require("@self/Ed25519")
local Hmac = require("@self/Hmac")
local Input = require("@self/Input")
local MlDsa = require("@self/MlDsa")
local MlKem = require("@self/MlKem")
local Native = require("@self/Native")
local Sha256 = require("@self/Sha256")
local Sha3 = require("@self/Sha3")
local Sha512 = require("@self/Sha512")
local X25519 = require("@self/X25519")

-- Xoodyak and SPARKLE (NIST LWC finalists)
local Sparkle = require("@self/Sparkle")
local Xoodyak = require("@self/Xoodyak")

-- Preserve the engine probe order when the full entry is loaded first.
require("@self/NativeSha256")
local engineBlake3 = Native.blake3(Blake3.hash)
local Lite = require("@self/Lite")

export type Bytes = Lite.Bytes
export type Random = Csprng.Random
export type SystemRandom = Csprng.SystemRandom
export type Hasher = Lite.Hasher

-- A cipher that needs a nonce from the caller, never reused with the same key.
export type Aead = {
	seal: (key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?) -> buffer,
	open: (key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?) -> buffer?,
}

-- XORs data with the keystream. Gives confidentiality only, no authentication.
export type StreamCipher = {
	xor: (key: Bytes, nonce: Bytes, data: Bytes, counter: number?) -> buffer,
}

-- A message authentication code with its key already set up.
export type Mac = {
	mac: (message: Bytes) -> buffer,
	verify: (message: Bytes, tag: Bytes) -> boolean,
}

export type Chaskey = {
	prepare: (key: Bytes) -> Mac,
	mac: (key: Bytes, message: Bytes) -> buffer,
	verify: (key: Bytes, message: Bytes, tag: Bytes) -> boolean,
}

export type Verifier = (message: Bytes, signature: Bytes) -> boolean

export type Ed25519 = {
	prepare: (publicKey: Bytes) -> Verifier?,
	publicKey: (seed: Bytes) -> buffer,
	sign: (seed: Bytes, message: Bytes) -> buffer,
	verify: (publicKey: Bytes, message: Bytes, signature: Bytes) -> boolean,
}

-- Key encapsulation. Only the holder of the secret key recovers the shared secret.
export type Kem = MlKem.Kem

-- Encapsulates to a prepared public key: `kem.prepare(publicKey)`.
export type Encapsulator = MlKem.Encapsulator

-- Post-quantum signatures, with an optional context of up to 255 bytes.
export type Dsa = MlDsa.Dsa

-- Verifies under a prepared public key: `dsa.prepare(publicKey)`.
export type DsaVerifier = MlDsa.Verifier

export type X25519 = {
	publicKey: (privateKey: Bytes) -> buffer,
	sharedSecret: (privateKey: Bytes, peerPublicKey: Bytes) -> buffer?,
}

export type Encoding = Lite.Encoding
export type Checksum = Lite.Checksum

local bytes = Input.bytes
local matches = Input.matches
local EMPTY = buffer.create(0)

local HKDF512_LIMIT = Hmac.HKDF512_LIMIT
local PBKDF2_MAX_ITERATIONS = Hmac.PBKDF2_MAX_ITERATIONS
local PBKDF2_MAX_LENGTH = Hmac.PBKDF2_MAX_LENGTH
local pbkdf2Sha256Impl = Hmac.pbkdf2Sha256
local pbkdf2Sha512Impl = Hmac.pbkdf2Sha512

-- Authenticated encryption -----------------------------------------------------------------

local MAX_COUNTER = 0xffffffff

local function checkCounter(counter: unknown, api: string, dataLength: number): number
	if counter == nil then
		return 0
	end
	if type(counter) ~= "number" or not (counter >= 0 and counter <= MAX_COUNTER and counter % 1 == 0) then
		error(`Munire.{api}: counter must be an integer from 0 to {MAX_COUNTER}, got {counter}`, 3)
	end
	local blocks = (dataLength + 63) // 64
	if counter + blocks > MAX_COUNTER + 1 then
		error(`Munire.{api}: counter must not exceed {MAX_COUNTER} for {dataLength} bytes starting at {counter}`, 3)
	end
	return if counter == 0 then 0 else counter
end

local function chachaAead(
	name: string,
	sealFn: (buffer, buffer, buffer, buffer) -> buffer,
	openFn: (buffer, buffer, buffer, buffer) -> buffer?
): Aead
	local sealApi = `{name}.seal`
	local openApi = `{name}.open`
	return {
		seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
			return sealFn(
				bytes(key, sealApi, "key", 32),
				bytes(nonce, sealApi, "nonce", 12),
				bytes(plaintext, sealApi, "plaintext"),
				if aad == nil then EMPTY else bytes(aad, sealApi, "aad")
			)
		end,
		open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
			return openFn(
				bytes(key, openApi, "key", 32),
				bytes(nonce, openApi, "nonce", 12),
				bytes(sealed, openApi, "sealed"),
				if aad == nil then EMPTY else bytes(aad, openApi, "aad")
			)
		end,
	}
end

local function chachaStream(name: string, xorFn: (buffer, buffer, buffer, number) -> buffer): StreamCipher
	local api = `{name}.xor`
	return {
		xor = function(key: Bytes, nonce: Bytes, data: Bytes, counter: number?): buffer
			local keyBytes = bytes(key, api, "key", 32)
			local nonceBytes = bytes(nonce, api, "nonce", 12)
			local dataBytes = bytes(data, api, "data")
			return xorFn(keyBytes, nonceBytes, dataBytes, checkCounter(counter, api, buffer.len(dataBytes)))
		end,
	}
end

local chacha8poly1305: Aead = chachaAead("chacha8poly1305", ChaCha20Poly1305.seal8, ChaCha20Poly1305.open8)
local chacha12poly1305: Aead = chachaAead("chacha12poly1305", ChaCha20Poly1305.seal12, ChaCha20Poly1305.open12)
local chacha20poly1305: Aead = chachaAead("chacha20poly1305", ChaCha20Poly1305.seal, ChaCha20Poly1305.open)

local chacha8: StreamCipher = chachaStream("chacha8", ChaCha20Poly1305.xor8)
local chacha12: StreamCipher = chachaStream("chacha12", ChaCha20Poly1305.xor12)
local chacha20: StreamCipher = chachaStream("chacha20", ChaCha20Poly1305.xor20)

local xchacha20poly1305: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		local api = "xchacha20poly1305.seal"
		return ChaCha20Poly1305.xseal(
			bytes(key, api, "key", 32),
			bytes(nonce, api, "nonce", 24),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		local api = "xchacha20poly1305.open"
		return ChaCha20Poly1305.xopen(
			bytes(key, api, "key", 32),
			bytes(nonce, api, "nonce", 24),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

local function isAesKey(key: buffer): boolean
	local size = buffer.len(key)
	return size == 16 or size == 24 or size == 32
end

local aesgcm: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		if
			type(key) == "buffer"
			and type(nonce) == "buffer"
			and type(plaintext) == "buffer"
			and (aad == nil or type(aad) == "buffer")
		then
			local keySize = buffer.len(key)
			if (keySize == 32 or keySize == 16 or keySize == 24) and buffer.len(nonce) == 12 then
				return AesGcm.seal(key, nonce, plaintext, if aad == nil then EMPTY else aad :: buffer)
			end
		end
		local api = "aesgcm.seal"
		local keyBytes = bytes(key, api, "key")
		if not isAesKey(keyBytes) then
			error(`Munire.{api}: key must be 16, 24 or 32 bytes, got {buffer.len(keyBytes)}`, 2)
		end
		return AesGcm.seal(
			keyBytes,
			bytes(nonce, api, "nonce", 12),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		if
			type(key) == "buffer"
			and type(nonce) == "buffer"
			and type(sealed) == "buffer"
			and (aad == nil or type(aad) == "buffer")
		then
			local keySize = buffer.len(key)
			if (keySize == 32 or keySize == 16 or keySize == 24) and buffer.len(nonce) == 12 then
				return AesGcm.open(key, nonce, sealed, if aad == nil then EMPTY else aad :: buffer)
			end
		end
		local api = "aesgcm.open"
		local keyBytes = bytes(key, api, "key")
		if not isAesKey(keyBytes) then
			error(`Munire.{api}: key must be 16, 24 or 32 bytes, got {buffer.len(keyBytes)}`, 2)
		end
		return AesGcm.open(
			keyBytes,
			bytes(nonce, api, "nonce", 12),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

-- Xoodyak and SPARKLE (NIST LWC finalists) -------------------------------------------------

local xoodyak: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		local api = "xoodyak.seal"
		return Xoodyak.seal(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 16),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		local api = "xoodyak.open"
		return Xoodyak.open(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 16),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

local function xoodyakHash(message: Bytes): buffer
	return Xoodyak.hash(bytes(message, "xoodyakHash", "message"))
end

local schwaemm256128: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		local api = "schwaemm256128.seal"
		return Sparkle.schwaemmSeal(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 32),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		local api = "schwaemm256128.open"
		return Sparkle.schwaemmOpen(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 32),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

local function esch256(message: Bytes): buffer
	return Sparkle.esch256(bytes(message, "esch256", "message"))
end

local asconAead128: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		local api = "asconAead128.seal"
		return Ascon.seal(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 16),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		local api = "asconAead128.open"
		return Ascon.open(
			bytes(key, api, "key", 16),
			bytes(nonce, api, "nonce", 16),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

-- Hashes, message authentication and key derivation ----------------------------------------

local function sha224(message: Bytes): buffer
	return Sha256.hash224(bytes(message, "sha224", "message"))
end

local function sha384(message: Bytes): buffer
	return Sha512.hash384(bytes(message, "sha384", "message"))
end

local function hmacSha384(key: Bytes, message: Bytes): buffer
	return Hmac.sha384(bytes(key, "hmacSha384", "key"), bytes(message, "hmacSha384", "message"))
end

local function verifyHmacSha384(key: Bytes, message: Bytes, tag: Bytes): boolean
	local api = "verifyHmacSha384"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	return matches(Hmac.sha384(keyBytes, messageBytes), tagBytes)
end

local function hkdfSha512(ikm: Bytes, salt: Bytes?, info: Bytes?, length: number): buffer
	local api = "hkdfSha512"
	local ikmBytes = bytes(ikm, api, "ikm")
	local saltBytes = if salt == nil then EMPTY else bytes(salt, api, "salt")
	local infoBytes = if info == nil then EMPTY else bytes(info, api, "info")
	if type(length) ~= "number" or not (length >= 0 and length <= HKDF512_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {HKDF512_LIMIT}, got {length}`, 2)
	end
	return Hmac.hkdfSha512(ikmBytes, saltBytes, infoBytes, length)
end

-- KMAC (SP 800-185). Raises at level 2 in each caller: -O2 inlines local functions.
local function badKmacLength(length: any): boolean
	return type(length) ~= "number" or not (length >= 0 and length <= Sha3.XOF_LENGTH_LIMIT and length % 1 == 0)
end

local function kmac128(key: Bytes, message: Bytes, length: number, customization: Bytes?): buffer
	local api = "kmac128"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local customBytes = if customization == nil then EMPTY else bytes(customization, api, "customization")
	if badKmacLength(length) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.kmac(168, keyBytes, messageBytes, length, customBytes)
end

local function kmac256(key: Bytes, message: Bytes, length: number, customization: Bytes?): buffer
	local api = "kmac256"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local customBytes = if customization == nil then EMPTY else bytes(customization, api, "customization")
	if badKmacLength(length) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.kmac(136, keyBytes, messageBytes, length, customBytes)
end

-- A tag of 16 to 64 bytes is checked as the KMAC of that length. Others are refused, so that
-- the sender of a tag cannot choose a short one.
local function verifyKmac128(key: Bytes, message: Bytes, tag: Bytes, customization: Bytes?): boolean
	local api = "verifyKmac128"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	local customBytes = if customization == nil then EMPTY else bytes(customization, api, "customization")
	local length = buffer.len(tagBytes)
	return length >= 16
		and length <= 64
		and matches(Sha3.kmac(168, keyBytes, messageBytes, length, customBytes), tagBytes)
end

local function verifyKmac256(key: Bytes, message: Bytes, tag: Bytes, customization: Bytes?): boolean
	local api = "verifyKmac256"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	local customBytes = if customization == nil then EMPTY else bytes(customization, api, "customization")
	local length = buffer.len(tagBytes)
	return length >= 16
		and length <= 64
		and matches(Sha3.kmac(136, keyBytes, messageBytes, length, customBytes), tagBytes)
end

local function sha3_224(message: Bytes): buffer
	if type(message) == "buffer" then
		return Sha3.sponge(message, 144, 0x06, 28)
	end
	return Sha3.sponge(bytes(message, "sha3_224", "message"), 144, 0x06, 28)
end

local function sha3_256(message: Bytes): buffer
	if type(message) == "buffer" then
		return Sha3.sponge(message, 136, 0x06, 32)
	end
	return Sha3.sponge(bytes(message, "sha3_256", "message"), 136, 0x06, 32)
end

local function sha3_384(message: Bytes): buffer
	if type(message) == "buffer" then
		return Sha3.sponge(message, 104, 0x06, 48)
	end
	return Sha3.sponge(bytes(message, "sha3_384", "message"), 104, 0x06, 48)
end

local function sha3_512(message: Bytes): buffer
	if type(message) == "buffer" then
		return Sha3.sponge(message, 72, 0x06, 64)
	end
	return Sha3.sponge(bytes(message, "sha3_512", "message"), 72, 0x06, 64)
end

local function shake128(message: Bytes, length: number): buffer
	local api = "shake128"
	local messageBytes = if type(message) == "buffer" then message else bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Sha3.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.sponge(messageBytes, 168, 0x1f, length)
end

local function shake256(message: Bytes, length: number): buffer
	local api = "shake256"
	local messageBytes = if type(message) == "buffer" then message else bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Sha3.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.sponge(messageBytes, 136, 0x1f, length)
end

-- BLAKE2b (RFC 7693). The digest length is part of the parameter block, so each length gives
-- an unrelated digest. Raises at level 2 in each caller: -O2 inlines local functions.
local function badBlake2bLength(length: any): boolean
	return type(length) ~= "number" or not (length >= 1 and length <= 64 and length % 1 == 0)
end

local function blake2b(message: Bytes, length: number?): buffer
	local messageBytes = bytes(message, "blake2b", "message")
	if length ~= nil and badBlake2bLength(length) then
		error(`Munire.blake2b: length must be an integer from 1 to 64, got {length}`, 2)
	end
	return Blake2b.hash(messageBytes, length or 64, EMPTY)
end

local function newBlake2b(length: number?): Hasher
	if length ~= nil and badBlake2bLength(length) then
		error(`Munire.newBlake2b: length must be an integer from 1 to 64, got {length}`, 2)
	end
	return Blake2b.new(length or 64, EMPTY) :: any
end

local function blake2bKeyed(key: Bytes, message: Bytes, length: number?): buffer
	local api = "blake2bKeyed"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local keyLength = buffer.len(keyBytes)
	if keyLength < 1 or keyLength > 64 then
		error(`Munire.{api}: key must be from 1 to 64 bytes, got {keyLength}`, 2)
	end
	if length ~= nil and badBlake2bLength(length) then
		error(`Munire.{api}: length must be an integer from 1 to 64, got {length}`, 2)
	end
	return Blake2b.hash(messageBytes, length or 64, keyBytes)
end

-- A tag of 16 to 64 bytes is checked as the keyed BLAKE2b of that length. Others are refused.
local function verifyBlake2bKeyed(key: Bytes, message: Bytes, tag: Bytes): boolean
	local api = "verifyBlake2bKeyed"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	local keyLength = buffer.len(keyBytes)
	if keyLength < 1 or keyLength > 64 then
		error(`Munire.{api}: key must be from 1 to 64 bytes, got {keyLength}`, 2)
	end
	local length = buffer.len(tagBytes)
	return length >= 16 and length <= 64 and matches(Blake2b.hash(messageBytes, length, keyBytes), tagBytes)
end

local function blake2s(message: Bytes): buffer
	return Blake2s.hash(bytes(message, "blake2s", "message"))
end

local function blake3(message: Bytes): buffer
	if type(message) == "buffer" then
		return engineBlake3(message)
	end
	return engineBlake3(bytes(message, "blake3", "message"))
end

-- Raises at level 2 in each caller: -O2 inlines local functions, so a deeper level is unreliable.
local function badBlake3Length(length: any): boolean
	return type(length) ~= "number" or not (length >= 0 and length <= 1073741824 and length % 1 == 0)
end

local function blake3Xof(message: Bytes, length: number): buffer
	local api = "blake3Xof"
	local messageBytes = bytes(message, api, "message")
	if badBlake3Length(length) then
		error(`Munire.{api}: length must be an integer from 0 to 1073741824, got {length}`, 2)
	end
	return Blake3.xof(messageBytes, length)
end

local function blake3Keyed(key: Bytes, message: Bytes, length: number?): buffer
	local api = "blake3Keyed"
	local keyBytes = if type(key) == "buffer" and buffer.len(key) == 32 then key else bytes(key, api, "key", 32)
	local messageBytes = if type(message) == "buffer" then message else bytes(message, api, "message")
	if length ~= nil and badBlake3Length(length) then
		error(`Munire.{api}: length must be an integer from 0 to 1073741824, got {length}`, 2)
	end
	return Blake3.keyed(keyBytes, messageBytes, length or 32)
end

local function verifyBlake3Keyed(key: Bytes, message: Bytes, tag: Bytes): boolean
	local api = "verifyBlake3Keyed"
	local keyBytes, messageBytes = bytes(key, api, "key", 32), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	local length = buffer.len(tagBytes)
	return length >= 16 and length <= 64 and matches(Blake3.keyed(keyBytes, messageBytes, length), tagBytes)
end

local function blake3DeriveKey(context: Bytes, material: Bytes, length: number?): buffer
	local api = "blake3DeriveKey"
	local contextBytes, materialBytes = bytes(context, api, "context"), bytes(material, api, "material")
	if length ~= nil and badBlake3Length(length) then
		error(`Munire.{api}: length must be an integer from 0 to 1073741824, got {length}`, 2)
	end
	return Blake3.deriveKey(contextBytes, materialBytes, length or 32)
end

local function newBlake3Keyed(key: Bytes): Hasher
	return Blake3.newKeyed(bytes(key, "newBlake3Keyed", "key", 32)) :: any
end

local function newBlake3DeriveKey(context: Bytes): Hasher
	return Blake3.newDeriveKey(bytes(context, "newBlake3DeriveKey", "context")) :: any
end

local function asconHash256(message: Bytes): buffer
	return Ascon.hash256(bytes(message, "asconHash256", "message"))
end

local function asconXof128(message: Bytes, length: number): buffer
	local api = "asconXof128"
	local messageBytes = bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Ascon.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Ascon.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Ascon.xof128(messageBytes, length)
end

local function asconCxof128(message: Bytes, length: number, customization: Bytes?): buffer
	local api = "asconCxof128"
	local messageBytes = bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Ascon.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Ascon.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	local customBytes = if customization == nil then EMPTY else bytes(customization, api, "customization")
	if buffer.len(customBytes) > Ascon.CXOF_CUSTOM_LIMIT then
		error(
			`Munire.{api}: customization must be at most {Ascon.CXOF_CUSTOM_LIMIT} bytes, got {buffer.len(customBytes)}`,
			2
		)
	end
	return Ascon.cxof128(messageBytes, length, customBytes)
end

local chaskey12: Chaskey = {
	prepare = function(key: Bytes): Mac
		local prepared = Chaskey.prepare(bytes(key, "chaskey12.prepare", "key", 16))
		return table.freeze({
			mac = function(message: Bytes): buffer
				return Chaskey.macPrepared(prepared, bytes(message, "chaskey12 prepared mac", "message"))
			end,
			verify = function(message: Bytes, tag: Bytes): boolean
				local api = "chaskey12 prepared verify"
				return Chaskey.verifyPrepared(prepared, bytes(message, api, "message"), bytes(tag, api, "tag"))
			end,
		})
	end,
	mac = function(key: Bytes, message: Bytes): buffer
		local api = "chaskey12.mac"
		return Chaskey.mac(bytes(key, api, "key", 16), bytes(message, api, "message"))
	end,
	verify = function(key: Bytes, message: Bytes, tag: Bytes): boolean
		local api = "chaskey12.verify"
		return Chaskey.verify(bytes(key, api, "key", 16), bytes(message, api, "message"), bytes(tag, api, "tag"))
	end,
}

local function pbkdf2Sha256(password: Bytes, salt: Bytes, iterations: number, length: number): buffer
	local api = "pbkdf2Sha256"
	local passwordBytes = if type(password) == "buffer" then password else bytes(password, api, "password")
	local saltBytes = if type(salt) == "buffer" then salt else bytes(salt, api, "salt")
	if
		type(iterations) ~= "number"
		or not (iterations >= 1 and iterations <= PBKDF2_MAX_ITERATIONS and iterations % 1 == 0)
	then
		error(`Munire.{api}: iterations must be an integer from 1 to {PBKDF2_MAX_ITERATIONS}, got {iterations}`, 2)
	end
	if type(length) ~= "number" or not (length >= 1 and length <= PBKDF2_MAX_LENGTH and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 1 to {PBKDF2_MAX_LENGTH}, got {length}`, 2)
	end
	local out = pbkdf2Sha256Impl(passwordBytes, saltBytes, iterations, length)
	if type(password) == "string" then
		buffer.fill(passwordBytes, 0, 0)
	end
	return out
end

local function pbkdf2Sha512(password: Bytes, salt: Bytes, iterations: number, length: number): buffer
	local api = "pbkdf2Sha512"
	local passwordBytes = if type(password) == "buffer" then password else bytes(password, api, "password")
	local saltBytes = if type(salt) == "buffer" then salt else bytes(salt, api, "salt")
	if
		type(iterations) ~= "number"
		or not (iterations >= 1 and iterations <= PBKDF2_MAX_ITERATIONS and iterations % 1 == 0)
	then
		error(`Munire.{api}: iterations must be an integer from 1 to {PBKDF2_MAX_ITERATIONS}, got {iterations}`, 2)
	end
	if type(length) ~= "number" or not (length >= 1 and length <= PBKDF2_MAX_LENGTH and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 1 to {PBKDF2_MAX_LENGTH}, got {length}`, 2)
	end
	local out = pbkdf2Sha512Impl(passwordBytes, saltBytes, iterations, length)
	if type(password) == "string" then
		buffer.fill(passwordBytes, 0, 0)
	end
	return out
end

-- Signatures and key agreement -------------------------------------------------------------

local ed25519: Ed25519 = {
	prepare = function(publicKey: Bytes): Verifier?
		local prepared = Ed25519.prepare(bytes(publicKey, "ed25519.prepare", "publicKey"))
		if not prepared then
			return nil
		end
		return function(message: Bytes, signature: Bytes): boolean
			local api = "ed25519 prepared verifier"
			return Ed25519.verifyPrepared(prepared, bytes(message, api, "message"), bytes(signature, api, "signature"))
		end
	end,
	publicKey = function(seed: Bytes): buffer
		return Ed25519.publicKey(bytes(seed, "ed25519.publicKey", "seed", 32))
	end,
	sign = function(seed: Bytes, message: Bytes): buffer
		local api = "ed25519.sign"
		return Ed25519.sign(bytes(seed, api, "seed", 32), bytes(message, api, "message"))
	end,
	verify = function(publicKey: Bytes, message: Bytes, signature: Bytes): boolean
		local api = "ed25519.verify"
		return Ed25519.verify(
			bytes(publicKey, api, "publicKey"),
			bytes(message, api, "message"),
			bytes(signature, api, "signature")
		)
	end,
}

-- ML-KEM draws its seeds and messages, and ML-DSA its seeds and signing randomness, from the
-- system generator.
local kems = MlKem.create(Csprng.system.nextBytes)
local dsas = MlDsa.create(Csprng.system.nextBytes)

local x25519: X25519 = {
	publicKey = function(privateKey: Bytes): buffer
		return X25519.publicKey(bytes(privateKey, "x25519.publicKey", "privateKey", 32))
	end,
	sharedSecret = function(privateKey: Bytes, peerPublicKey: Bytes): buffer?
		local api = "x25519.sharedSecret"
		return X25519.sharedSecret(
			bytes(privateKey, api, "privateKey", 32),
			bytes(peerPublicKey, api, "peerPublicKey", 32)
		)
	end,
}

local v1 = {
	VERSION = Lite.VERSION,

	encrypt = Lite.encrypt,
	decrypt = Lite.decrypt,
	equal = Lite.equal,
	csprng = Csprng.system,

	chacha8poly1305 = table.freeze(chacha8poly1305),
	chacha12poly1305 = table.freeze(chacha12poly1305),
	chacha20poly1305 = table.freeze(chacha20poly1305),
	xchacha20poly1305 = table.freeze(xchacha20poly1305),
	aesgcm = table.freeze(aesgcm),
	asconAead128 = table.freeze(asconAead128),

	chacha8 = table.freeze(chacha8),
	chacha12 = table.freeze(chacha12),
	chacha20 = table.freeze(chacha20),

	sha224 = sha224,
	sha256 = Lite.sha256,
	sha384 = sha384,
	sha512 = Lite.sha512,
	sha3_224 = sha3_224,
	sha3_256 = sha3_256,
	sha3_384 = sha3_384,
	sha3_512 = sha3_512,
	shake128 = shake128,
	shake256 = shake256,
	blake2b = blake2b,
	blake2bKeyed = blake2bKeyed,
	verifyBlake2bKeyed = verifyBlake2bKeyed,
	blake2s = blake2s,
	blake3 = blake3,
	blake3Xof = blake3Xof,
	blake3Keyed = blake3Keyed,
	verifyBlake3Keyed = verifyBlake3Keyed,
	blake3DeriveKey = blake3DeriveKey,
	newBlake3Keyed = newBlake3Keyed,
	newBlake3DeriveKey = newBlake3DeriveKey,
	asconHash256 = asconHash256,
	asconXof128 = asconXof128,
	asconCxof128 = asconCxof128,
	-- The implementations carry private fields, which the public type leaves out.
	newSha256 = Lite.newSha256,
	newSha384 = (Sha512.new384 :: any) :: () -> Hasher,
	newSha512 = Lite.newSha512,
	newSha3_256 = (Sha3.new256 :: any) :: () -> Hasher,
	newSha3_512 = (Sha3.new512 :: any) :: () -> Hasher,
	newBlake2b = newBlake2b,
	newBlake2s = (Blake2s.new :: any) :: () -> Hasher,
	newBlake3 = (Blake3.new :: any) :: () -> Hasher,
	newAsconHash256 = (Ascon.newHash256 :: any) :: () -> Hasher,

	hmacSha256 = Lite.hmacSha256,
	hmacSha384 = hmacSha384,
	hmacSha512 = Lite.hmacSha512,
	verifyHmacSha256 = Lite.verifyHmacSha256,
	verifyHmacSha384 = verifyHmacSha384,
	verifyHmacSha512 = Lite.verifyHmacSha512,
	kmac128 = kmac128,
	verifyKmac128 = verifyKmac128,
	kmac256 = kmac256,
	verifyKmac256 = verifyKmac256,
	chaskey12 = table.freeze(chaskey12),
	hkdfSha256 = Lite.hkdfSha256,
	hkdfSha512 = hkdfSha512,
	pbkdf2Sha256 = pbkdf2Sha256,
	pbkdf2Sha512 = pbkdf2Sha512,

	ed25519 = table.freeze(ed25519),
	x25519 = table.freeze(x25519),
	mlkem512 = kems.mlkem512,
	mlkem768 = kems.mlkem768,
	mlkem1024 = kems.mlkem1024,
	mldsa44 = dsas.mldsa44,
	mldsa65 = dsas.mldsa65,
	mldsa87 = dsas.mldsa87,

	encoding = Lite.encoding,
	checksum = Lite.checksum,

	-- Xoodyak and SPARKLE (NIST LWC finalists)
	xoodyak = table.freeze(xoodyak),
	xoodyakHash = xoodyakHash,
	newXoodyakHash = (Xoodyak.newHash :: any) :: () -> Hasher,
	schwaemm256128 = table.freeze(schwaemm256128),
	esch256 = esch256,
	newEsch256 = (Sparkle.newEsch256 :: any) :: () -> Hasher,
}

-- Preserve the original entry points and their exact types and identities.
local api = table.clone(v1)
api.v1 = table.freeze(v1)
return table.freeze(api)

--!strict

-- Munire: hashing, authenticated encryption, signatures and key agreement for Roblox and
-- standalone Luau. See docs/API.md for the guide and docs/DESIGN.md for the reasoning.
--
-- This module is the only public one. Generator and hasher calls check their own arguments.

local AesGcm = require("@self/AesGcm")
local Ascon = require("@self/Ascon")
local Blake2s = require("@self/Blake2s")
local Blake3 = require("@self/Blake3")
local ChaCha20Poly1305 = require("@self/ChaCha20Poly1305")
local Chaskey = require("@self/Chaskey")
local Checksum = require("@self/Checksum")
local Csprng = require("@self/Csprng")
local Ed25519 = require("@self/Ed25519")
local Encoding = require("@self/Encoding")
local Envelope = require("@self/Envelope")
local Hmac = require("@self/Hmac")
local Input = require("@self/Input")
local Native = require("@self/Native")
local Sha256 = require("@self/Sha256")
local Sha512 = require("@self/Sha512")
local Sha3 = require("@self/Sha3")
local X25519 = require("@self/X25519")

-- Xoodyak and SPARKLE (NIST LWC finalists)
local Sparkle = require("@self/Sparkle")
local Xoodyak = require("@self/Xoodyak")

local VERSION = "0.1.0"

-- Raw bytes. Strings are not normalized or converted.
export type Bytes = string | buffer
export type Random = Csprng.Random
export type SystemRandom = Csprng.SystemRandom

-- An incremental hash. `digest` does not finalize it, so either method may follow.
export type Hasher = {
	update: (self: Hasher, data: Bytes) -> (),
	digest: (self: Hasher) -> buffer,
}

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

export type X25519 = {
	publicKey: (privateKey: Bytes) -> buffer,
	sharedSecret: (privateKey: Bytes, peerPublicKey: Bytes) -> buffer?,
}

export type Encoding = {
	hex: (data: Bytes) -> string,
	unhex: (text: string) -> buffer,
	base64: (data: Bytes) -> string,
	unbase64: (text: string) -> buffer,
	base64url: (data: Bytes) -> string,
	unbase64url: (text: string) -> buffer,
}

export type Checksum = {
	crc32: (data: Bytes) -> number,
	adler32: (data: Bytes) -> number,
}

local bytes = Input.bytes
local EMPTY = buffer.create(0)

local engineSha256 = Native.sha256(Sha256.hash)
local engineBlake3 = Native.blake3(Blake3.hash)
local engineBase64 = Native.base64(Encoding.base64)
local HKDF_LIMIT = Hmac.HKDF_LIMIT
local hkdfSha256Impl = Hmac.hkdfSha256
local PBKDF2_MAX_ITERATIONS = Hmac.PBKDF2_MAX_ITERATIONS
local PBKDF2_MAX_LENGTH = Hmac.PBKDF2_MAX_LENGTH
local pbkdf2Sha256Impl = Hmac.pbkdf2Sha256
local pbkdf2Sha512Impl = Hmac.pbkdf2Sha512

-- Compares two buffers, without an early exit if their lengths match. Luau gives no timing
-- guarantee.
local function matches(a: buffer, b: buffer): boolean
	local length = buffer.len(a)
	if length ~= buffer.len(b) then
		return false
	end
	local difference = 0
	for offset = 0, length - 1 do
		difference = bit32.bor(difference, bit32.bxor(buffer.readu8(a, offset), buffer.readu8(b, offset)))
	end
	return difference == 0
end

local function equal(a: Bytes, b: Bytes): boolean
	return matches(bytes(a, "equal", "a"), bytes(b, "equal", "b"))
end

-- Authenticated encryption -----------------------------------------------------------------

local function encrypt(key: Bytes, plaintext: Bytes, aad: Bytes?): buffer
	return Envelope.seal(
		bytes(key, "encrypt", "key", 32),
		bytes(plaintext, "encrypt", "plaintext"),
		if aad == nil then EMPTY else bytes(aad, "encrypt", "aad"),
		Native.uniqueSalt()
	)
end

local function decrypt(key: Bytes, sealed: Bytes, aad: Bytes?): buffer?
	return Envelope.open(
		bytes(key, "decrypt", "key", 32),
		bytes(sealed, "decrypt", "sealed"),
		if aad == nil then EMPTY else bytes(aad, "decrypt", "aad")
	)
end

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

local function sha256(message: Bytes): buffer
	if type(message) == "buffer" then
		return engineSha256(message)
	end
	return engineSha256(bytes(message, "sha256", "message"))
end

local function sha512(message: Bytes): buffer
	if type(message) == "buffer" then
		return Sha512.hash(message)
	end
	return Sha512.hash(bytes(message, "sha512", "message"))
end

local function sha3_224(message: Bytes): buffer
	return Sha3.sponge(bytes(message, "sha3_224", "message"), 144, 0x06, 28)
end

local function sha3_256(message: Bytes): buffer
	return Sha3.sponge(bytes(message, "sha3_256", "message"), 136, 0x06, 32)
end

local function sha3_384(message: Bytes): buffer
	return Sha3.sponge(bytes(message, "sha3_384", "message"), 104, 0x06, 48)
end

local function sha3_512(message: Bytes): buffer
	return Sha3.sponge(bytes(message, "sha3_512", "message"), 72, 0x06, 64)
end

local function shake128(message: Bytes, length: number): buffer
	local api = "shake128"
	local messageBytes = bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Sha3.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.sponge(messageBytes, 168, 0x1f, length)
end

local function shake256(message: Bytes, length: number): buffer
	local api = "shake256"
	local messageBytes = bytes(message, api, "message")
	if type(length) ~= "number" or not (length >= 0 and length <= Sha3.XOF_LENGTH_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Sha3.XOF_LENGTH_LIMIT}, got {length}`, 2)
	end
	return Sha3.sponge(messageBytes, 136, 0x1f, length)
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
	local keyBytes, messageBytes = bytes(key, api, "key", 32), bytes(message, api, "message")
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

local function hmacSha256(key: Bytes, message: Bytes): buffer
	return Hmac.sha256(bytes(key, "hmacSha256", "key"), bytes(message, "hmacSha256", "message"))
end

local function hmacSha512(key: Bytes, message: Bytes): buffer
	return Hmac.sha512(bytes(key, "hmacSha512", "key"), bytes(message, "hmacSha512", "message"))
end

local function verifyHmacSha256(key: Bytes, message: Bytes, tag: Bytes): boolean
	local api = "verifyHmacSha256"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	return matches(Hmac.sha256(keyBytes, messageBytes), tagBytes)
end

local function verifyHmacSha512(key: Bytes, message: Bytes, tag: Bytes): boolean
	local api = "verifyHmacSha512"
	local keyBytes, messageBytes = bytes(key, api, "key"), bytes(message, api, "message")
	local tagBytes = bytes(tag, api, "tag")
	return matches(Hmac.sha512(keyBytes, messageBytes), tagBytes)
end

local function hkdfSha256(ikm: Bytes, salt: Bytes?, info: Bytes?, length: number): buffer
	local api = "hkdfSha256"
	local ikmBytes = if type(ikm) == "buffer" then ikm else bytes(ikm, api, "ikm")
	local saltBytes = if salt == nil then EMPTY elseif type(salt) == "buffer" then salt else bytes(salt, api, "salt")
	local infoBytes = if info == nil then EMPTY elseif type(info) == "buffer" then info else bytes(info, api, "info")
	if type(length) ~= "number" or not (length >= 0 and length <= HKDF_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {HKDF_LIMIT}, got {length}`, 2)
	end
	return hkdfSha256Impl(ikmBytes, saltBytes, infoBytes, length)
end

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

-- Encoding and checksums -------------------------------------------------------------------

local function decoder(name: string, decode: (string) -> (buffer?, string?)): (string) -> buffer
	return function(text: string): buffer
		if type(text) ~= "string" then
			Input.text(text, name)
		end
		local data, problem = decode(text)
		if not data then
			error(`Munire.{name}: {problem}`, 2)
		end
		return data
	end
end

local encoding: Encoding = {
	hex = function(data: Bytes): string
		return Encoding.hex(bytes(data, "encoding.hex", "data"))
	end,
	unhex = decoder("encoding.unhex", Encoding.unhex),
	base64 = function(data: Bytes): string
		if type(data) == "buffer" then
			return engineBase64(data)
		end
		return engineBase64(bytes(data, "encoding.base64", "data"))
	end,
	unbase64 = decoder("encoding.unbase64", Encoding.unbase64),
	base64url = function(data: Bytes): string
		if type(data) == "buffer" then
			return Encoding.base64url(data)
		end
		return Encoding.base64url(bytes(data, "encoding.base64url", "data"))
	end,
	unbase64url = decoder("encoding.unbase64url", Encoding.unbase64url),
}

local checksum: Checksum = {
	crc32 = function(data: Bytes): number
		return Checksum.crc32(bytes(data, "checksum.crc32", "data"))
	end,
	adler32 = function(data: Bytes): number
		return Checksum.adler32(bytes(data, "checksum.adler32", "data"))
	end,
}

return table.freeze({
	VERSION = VERSION,

	encrypt = encrypt,
	decrypt = decrypt,
	equal = equal,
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

	sha256 = sha256,
	sha512 = sha512,
	sha3_224 = sha3_224,
	sha3_256 = sha3_256,
	sha3_384 = sha3_384,
	sha3_512 = sha3_512,
	shake128 = shake128,
	shake256 = shake256,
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
	newSha256 = (Sha256.new :: any) :: () -> Hasher,
	newSha512 = (Sha512.new :: any) :: () -> Hasher,
	newSha3_256 = (Sha3.new256 :: any) :: () -> Hasher,
	newSha3_512 = (Sha3.new512 :: any) :: () -> Hasher,
	newBlake2s = (Blake2s.new :: any) :: () -> Hasher,
	newBlake3 = (Blake3.new :: any) :: () -> Hasher,
	newAsconHash256 = (Ascon.newHash256 :: any) :: () -> Hasher,

	hmacSha256 = hmacSha256,
	hmacSha512 = hmacSha512,
	verifyHmacSha256 = verifyHmacSha256,
	verifyHmacSha512 = verifyHmacSha512,
	chaskey12 = table.freeze(chaskey12),
	hkdfSha256 = hkdfSha256,
	pbkdf2Sha256 = pbkdf2Sha256,
	pbkdf2Sha512 = pbkdf2Sha512,

	ed25519 = table.freeze(ed25519),
	x25519 = table.freeze(x25519),

	encoding = table.freeze(encoding),
	checksum = table.freeze(checksum),

	-- Xoodyak and SPARKLE (NIST LWC finalists)
	xoodyak = table.freeze(xoodyak),
	xoodyakHash = xoodyakHash,
	newXoodyakHash = (Xoodyak.newHash :: any) :: () -> Hasher,
	schwaemm256128 = table.freeze(schwaemm256128),
	esch256 = esch256,
	newEsch256 = (Sparkle.newEsch256 :: any) :: () -> Hasher,
})

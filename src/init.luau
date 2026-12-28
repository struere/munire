--!strict

-- Munire: hashing, authenticated encryption, signatures and key agreement for Roblox and
-- standalone Luau. See docs/API.md for the guide and docs/DESIGN.md for the reasoning.
--
-- This module is the only public one. It checks every argument and gives the others buffers
-- of the right size, so they do not check again.

local AesGcm = require("@self/AesGcm")
local Blake2s = require("@self/Blake2s")
local Blake3 = require("@self/Blake3")
local ChaCha20Poly1305 = require("@self/ChaCha20Poly1305")
local Checksum = require("@self/Checksum")
local Ed25519 = require("@self/Ed25519")
local Encoding = require("@self/Encoding")
local Envelope = require("@self/Envelope")
local Hmac = require("@self/Hmac")
local Input = require("@self/Input")
local Native = require("@self/Native")
local Sha256 = require("@self/Sha256")
local Sha512 = require("@self/Sha512")
local X25519 = require("@self/X25519")

local VERSION = "0.1.0"

-- Raw bytes. Strings are not normalized or converted.
export type Bytes = string | buffer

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

local chacha20poly1305: Aead = {
	seal = function(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
		local api = "chacha20poly1305.seal"
		return ChaCha20Poly1305.seal(
			bytes(key, api, "key", 32),
			bytes(nonce, api, "nonce", 12),
			bytes(plaintext, api, "plaintext"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
	open = function(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
		local api = "chacha20poly1305.open"
		return ChaCha20Poly1305.open(
			bytes(key, api, "key", 32),
			bytes(nonce, api, "nonce", 12),
			bytes(sealed, api, "sealed"),
			if aad == nil then EMPTY else bytes(aad, api, "aad")
		)
	end,
}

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

-- Hashes, message authentication and key derivation ----------------------------------------

local function sha256(message: Bytes): buffer
	return engineSha256(bytes(message, "sha256", "message"))
end

local function sha512(message: Bytes): buffer
	return Sha512.hash(bytes(message, "sha512", "message"))
end

local function blake2s(message: Bytes): buffer
	return Blake2s.hash(bytes(message, "blake2s", "message"))
end

local function blake3(message: Bytes): buffer
	return engineBlake3(bytes(message, "blake3", "message"))
end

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
	local ikmBytes = bytes(ikm, api, "ikm")
	local saltBytes = if salt == nil then EMPTY else bytes(salt, api, "salt")
	local infoBytes = if info == nil then EMPTY else bytes(info, api, "info")
	if type(length) ~= "number" or not (length >= 0 and length <= Hmac.HKDF_LIMIT and length % 1 == 0) then
		error(`Munire.{api}: length must be an integer from 0 to {Hmac.HKDF_LIMIT}, got {length}`, 2)
	end
	return Hmac.hkdfSha256(ikmBytes, saltBytes, infoBytes, length)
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
		local data, problem = decode(Input.text(text, name))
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
		return engineBase64(bytes(data, "encoding.base64", "data"))
	end,
	unbase64 = decoder("encoding.unbase64", Encoding.unbase64),
	base64url = function(data: Bytes): string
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

	chacha20poly1305 = table.freeze(chacha20poly1305),
	xchacha20poly1305 = table.freeze(xchacha20poly1305),
	aesgcm = table.freeze(aesgcm),

	sha256 = sha256,
	sha512 = sha512,
	blake2s = blake2s,
	blake3 = blake3,
	-- The implementations carry private fields, which the public type leaves out.
	newSha256 = (Sha256.new :: any) :: () -> Hasher,
	newSha512 = (Sha512.new :: any) :: () -> Hasher,
	newBlake2s = (Blake2s.new :: any) :: () -> Hasher,
	newBlake3 = (Blake3.new :: any) :: () -> Hasher,

	hmacSha256 = hmacSha256,
	hmacSha512 = hmacSha512,
	verifyHmacSha256 = verifyHmacSha256,
	verifyHmacSha512 = verifyHmacSha512,
	hkdfSha256 = hkdfSha256,

	ed25519 = table.freeze(ed25519),
	x25519 = table.freeze(x25519),

	encoding = table.freeze(encoding),
	checksum = table.freeze(checksum),
})

--!strict

-- The lightweight public entry. The full entry re-exports these same functions and tables.
local Checksum = require("./Checksum")
local Encoding = require("./Encoding")
local Envelope = require("./Envelope")
local Hmac = require("./Hmac")
local Input = require("./Input")
local Native = require("./Native")
local engineSha256 = require("./NativeSha256")
local Sha256 = require("./Sha256")
local Sha512 = require("./Sha512")

local VERSION = "0.4.0"

-- Raw bytes. Strings are not normalized or converted.
export type Bytes = Input.Bytes

-- An incremental hash. `digest` does not finalize it, so either method may follow.
export type Hasher = {
	update: (self: Hasher, data: Bytes) -> (),
	digest: (self: Hasher) -> buffer,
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

local matches = Input.matches
local engineBase64 = Native.base64(Encoding.base64)
local HKDF_LIMIT = Hmac.HKDF_LIMIT
local hkdfSha256Impl = Hmac.hkdfSha256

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

	sha256 = sha256,
	sha512 = sha512,
	-- The implementations carry private fields, which the public type leaves out.
	newSha256 = (Sha256.new :: any) :: () -> Hasher,
	newSha512 = (Sha512.new :: any) :: () -> Hasher,

	hmacSha256 = hmacSha256,
	hmacSha512 = hmacSha512,
	verifyHmacSha256 = verifyHmacSha256,
	verifyHmacSha512 = verifyHmacSha512,
	hkdfSha256 = hkdfSha256,

	encoding = table.freeze(encoding),
	checksum = table.freeze(checksum),
})

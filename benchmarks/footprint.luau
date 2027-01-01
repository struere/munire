--!strict
-- Prints what loading one library costs, then what its calls allocate, as CSV. Loading can only
-- be measured once per process, so run it once for each library:
--   luau [--codegen] -O2 benchmarks/footprint.luau -a <munire|original|previous|rbx-cryptography> [cold]
local arguments: { string? } = { ... }
local library = arguments[1] or "munire"
local load = require
local reference = library == "rbx-cryptography"

collectgarbage("collect")
local before = gcinfo()
local start = os.clock()
local Munire: any
if reference then
	-- Load the modules Munire is compared with. The package root is lazy and would hide them.
	local sha256 = load("../build/compat/Hashing/SHA2/SHA256")
	local sha512 = load("../build/compat/Hashing/SHA2/SHA512")
	local sha3 = load("../build/compat/Hashing/SHA3")
	local blake3 = load("../build/compat/Hashing/Blake3")
	-- Resolve lazy HMAC and HKDF during load, as Munire loads Hmac with the package.
	local _hmac256, _hkdf, _hmac512 = sha256.NewHMAC, sha256.HKDF, sha512.NewHMAC
	local aes = load("../build/compat/Encryption/AES")
	local chacha = load("../build/compat/Encryption/AEAD").ChaCha20Poly1305
	local ed25519 = load("../build/compat/Verification/Ed25519")
	local x25519 = load("../build/compat/Verification/X25519")
	local base64 = load("../build/compat/Utilities/Base64")
	local empty = buffer.create(0)
	local function join(cipher: any, nonce: buffer, data: buffer): buffer
		local ciphertext, tag = cipher.Encrypt(data, nonce, empty)
		local size = buffer.len(data)
		local out = buffer.create(size + 16)
		buffer.copy(out, 0, ciphertext)
		buffer.copy(out, size, tag)
		return out
	end
	Munire = {
		ed25519 = {
			publicKey = ed25519.PublicKey,
			sign = function(key: buffer, message: buffer)
				return ed25519.NewSigner(key).Sign(message)
			end,
			verify = function(publicKey: buffer, message: buffer, signature: buffer)
				local verifier = ed25519.NewVerifier(publicKey)
				return verifier ~= nil and verifier.Verify(message, signature)
			end,
			prepare = function(publicKey: buffer): ((buffer, buffer) -> boolean)?
				local verifier = ed25519.NewVerifier(publicKey)
				if not verifier then
					return nil
				end
				return function(message: buffer, signature: buffer): boolean
					return verifier.Verify(message, signature)
				end
			end,
		},
		x25519 = {
			sharedSecret = function(privateKey: buffer, peer: buffer)
				local handle = x25519.NewPeer(peer)
				return if handle then handle.Exchange(privateKey) else nil
			end,
		},
		sha256 = sha256.Digest,
		sha512 = sha512.Digest,
		sha3_224 = sha3.SHA3_224.Digest,
		sha3_256 = sha3.SHA3_256.Digest,
		sha3_384 = sha3.SHA3_384.Digest,
		sha3_512 = sha3.SHA3_512.Digest,
		shake128 = sha3.SHAKE128.Digest,
		shake256 = sha3.SHAKE256.Digest,
		blake3 = blake3.Digest,
		hmacSha256 = function(key: buffer, message: buffer)
			return sha256.NewHMAC(key).Compute(message)
		end,
		hkdfSha256 = function(ikm: buffer, salt: buffer?, info: buffer?, length: number)
			return sha256.HKDF(ikm, length, info, salt)
		end,
		chacha20poly1305 = {
			seal = function(key: buffer, nonce: buffer, data: buffer)
				return join(chacha.New(key), nonce, data)
			end,
		},
		aesgcm = {
			seal = function(key: buffer, nonce: buffer, data: buffer)
				return join(aes.New(key), nonce, data)
			end,
		},
		encoding = {
			unbase64 = function(text: string)
				return assert(base64.Decode(buffer.fromstring(text)))
			end,
		},
	}
else
	Munire = load(if library == "munire" then "../src" else "../build/" .. library)
end
local loaded = os.clock() - start
print("library,measure,value")
print(string.format("%s,load ms,%.3f", library, loaded * 1000))
collectgarbage("collect")
print(`{library},retained KiB after load,{gcinfo() - before}`)

local key, nonce, data = buffer.create(32), buffer.create(12), buffer.create(1024)
buffer.fill(key, 0, 7)
local public, signature = nil, nil
local function measure(name: string, call: () -> ()): { any }
	return { name, call }
end
local first: { { any } } = {
	measure("ed25519.publicKey", function()
		public = Munire.ed25519.publicKey(key)
	end),
	measure("ed25519.sign", function()
		signature = Munire.ed25519.sign(key, data)
	end),
	measure("ed25519.verify", function()
		Munire.ed25519.verify(public, data, signature)
	end),
	measure("x25519.sharedSecret", function()
		Munire.x25519.sharedSecret(key, public)
	end),
	measure("sha256", function()
		Munire.sha256(data)
	end),
	measure("sha512", function()
		Munire.sha512(data)
	end),
	measure("blake3", function()
		Munire.blake3(data)
	end),
	measure("hmacSha256", function()
		Munire.hmacSha256(key, data)
	end),
	measure("hkdfSha256", function()
		Munire.hkdfSha256(key, nil, nil, 64)
	end),
	measure("chacha20poly1305.seal", function()
		Munire.chacha20poly1305.seal(key, nonce, data)
	end),
	measure("aesgcm.seal", function()
		Munire.aesgcm.seal(key, nonce, data)
	end),
}
if library == "munire" then
	table.insert(
		first,
		measure("csprng.nextBytes", function()
			Munire.csprng.nextBytes(32)
		end)
	)
end
if Munire.sha3_256 then
	for _, name in { "sha3_224", "sha3_256", "sha3_384", "sha3_512" } do
		table.insert(
			first,
			measure(name, function()
				Munire[name](data)
			end)
		)
	end
	for _, name in { "shake128", "shake256" } do
		table.insert(
			first,
			measure(name, function()
				Munire[name](data, 256)
			end)
		)
	end
end
if Munire.chacha12poly1305 then
	table.insert(
		first,
		measure("chacha12poly1305.seal", function()
			Munire.chacha12poly1305.seal(key, nonce, data)
		end)
	)
	table.insert(
		first,
		measure("chacha8poly1305.seal", function()
			Munire.chacha8poly1305.seal(key, nonce, data)
		end)
	)
end
if Munire.chacha20 then
	table.insert(
		first,
		measure("chacha20.xor", function()
			Munire.chacha20.xor(key, nonce, data, 0)
		end)
	)
	table.insert(
		first,
		measure("chacha12.xor", function()
			Munire.chacha12.xor(key, nonce, data, 0)
		end)
	)
	table.insert(
		first,
		measure("chacha8.xor", function()
			Munire.chacha8.xor(key, nonce, data, 0)
		end)
	)
end
if Munire.chaskey12 then
	local chaskeyKey = buffer.create(16)
	buffer.fill(chaskeyKey, 0, 7)
	local preparedMac = Munire.chaskey12.prepare(chaskeyKey)
	table.insert(
		first,
		measure("chaskey12.mac", function()
			Munire.chaskey12.mac(chaskeyKey, data)
		end)
	)
	table.insert(
		first,
		measure("chaskey12 prepared mac", function()
			preparedMac.mac(data)
		end)
	)
end
if Munire.asconAead128 then
	local lwcKey, asconNonce, xoodyakNonce, schwaemmNonce =
		buffer.create(16), buffer.create(16), buffer.create(16), buffer.create(32)
	buffer.fill(lwcKey, 0, 7)
	table.insert(
		first,
		measure("asconAead128.seal", function()
			Munire.asconAead128.seal(lwcKey, asconNonce, data)
		end)
	)
	table.insert(
		first,
		measure("xoodyak.seal", function()
			Munire.xoodyak.seal(lwcKey, xoodyakNonce, data)
		end)
	)
	table.insert(
		first,
		measure("schwaemm256128.seal", function()
			Munire.schwaemm256128.seal(lwcKey, schwaemmNonce, data)
		end)
	)
	table.insert(
		first,
		measure("asconHash256", function()
			Munire.asconHash256(data)
		end)
	)
	table.insert(
		first,
		measure("asconXof128", function()
			Munire.asconXof128(data, 32)
		end)
	)
	table.insert(
		first,
		measure("xoodyakHash", function()
			Munire.xoodyakHash(data)
		end)
	)
	table.insert(
		first,
		measure("esch256", function()
			Munire.esch256(data)
		end)
	)
end
if not reference then
	table.insert(
		first,
		measure("crc32", function()
			Munire.checksum.crc32(data)
		end)
	)
end
table.insert(
	first,
	measure("unbase64", function()
		Munire.encoding.unbase64("TXVuaXJl")
	end)
)
for _, entry in first do
	local at = os.clock()
	entry[2]()
	print(string.format("%s,first %s us,%.1f", library, entry[1], (os.clock() - at) * 1e6))
end
collectgarbage("collect")
print(`{library},retained KiB after first calls,{gcinfo() - before}`)

if Munire.ed25519.prepare then
	local heap = gcinfo()
	local startPrepare = os.clock()
	local verify = assert(Munire.ed25519.prepare(public))
	local prepared = os.clock()
	local afterPrepare = gcinfo()
	assert(verify(data, signature))
	local verified = os.clock()
	local afterVerify = gcinfo()
	-- Munire builds the verifier's table on the call after the first valid signature.
	assert(verify(data, signature))
	local second = os.clock()
	local afterSecond = gcinfo()
	print(string.format("%s,first prepare us,%.1f", library, (prepared - startPrepare) * 1e6))
	print(string.format("%s,first prepared verify us,%.1f", library, (verified - prepared) * 1e6))
	print(string.format("%s,second prepared verify us,%.1f", library, (second - verified) * 1e6))
	print(`{library},sampled heap growth KiB during setup,{math.max(afterPrepare, afterVerify, afterSecond) - heap}`)
	collectgarbage("collect")
	print(`{library},retained KiB with verifier and base table,{gcinfo() - heap}`)
	table.insert(
		first,
		measure("prepared verify", function()
			assert(verify(data, signature))
		end)
	)
end

-- Repeated process launches can skip the unrelated allocation workload.
if arguments[2] == "cold" then
	return
end

-- The collector may run in the middle, which makes the count drop, so keep the largest growth.
for _, entry in first do
	local most = 0
	for _ = 1, 20 do
		collectgarbage("collect")
		local from = gcinfo()
		for _ = 1, 64 do
			entry[2]()
		end
		most = math.max(most, gcinfo() - from)
	end
	print(string.format("%s,allocated bytes per %s,%.0f", library, entry[1], most * 1024 / 64))
end

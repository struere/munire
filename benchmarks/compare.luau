--!strict
-- Compares Munire with its previous version and rbx-cryptography, as CSV.
-- Run benchmarks/prepare.py first. See benchmarks/README.md.
local Munire = require("../src")

-- Prepared files are ignored by Git, so the type checker must not look for them.
local function prepared(path: string): any
	local load = require
	return load("../build/" .. path)
end
local Previous: typeof(Munire) = prepared("previous")
local Aes = prepared("compat/Encryption/AES")
local ChaCha = prepared("compat/Encryption/AEAD").ChaCha20Poly1305
local ReferenceEd25519 = prepared("compat/Verification/Ed25519")
local ReferenceX25519 = prepared("compat/Verification/X25519")
local ReferenceHashes = {
	["SHA-256"] = prepared("compat/Hashing/SHA2/SHA256").Digest,
	["SHA-512"] = prepared("compat/Hashing/SHA2/SHA512").Digest,
	["BLAKE3"] = prepared("compat/Hashing/Blake3").Digest,
}

local LIBRARIES = { "previous", "munire", "rbx-cryptography" }
local ROUNDS = 6
local SAMPLE_SECONDS = 0.04

local key, nonce, aad = buffer.create(32), buffer.create(12), buffer.create(0)
buffer.fill(key, 0, 7)
local counter = 0
local function advance()
	counter += 1
	buffer.writeu32(nonce, 0, counter)
end

type Run = () -> any
type Runs = { [string]: Run }

local function printable(value: any): string
	return if type(value) == "buffer" then buffer.tostring(value) else tostring(value)
end

-- Prints calls per second as MiB/s for `size` bytes per call, or as microseconds per call.
local function compare(name: string, size: number?, runs: Runs)
	local initial = counter
	local expected = printable(runs.munire())
	local samples: { [string]: { number } } = {}
	for library, run in runs do
		counter = initial
		assert(printable(run()) == expected, `{name}: {library} gives a different result`)
		for _ = 1, 4 do
			run()
		end
		samples[library] = {}
	end

	for round = 1, ROUNDS do
		for step = 1, #LIBRARIES do
			local library = LIBRARIES[(step + round) % #LIBRARIES + 1]
			local run = runs[library]
			if not run then
				continue
			end
			local start = os.clock()
			local count = 0
			repeat
				run()
				count += 1
			until os.clock() - start >= SAMPLE_SECONDS
			local seconds = (os.clock() - start) / count
			table.insert(samples[library], if size then size / 1048576 / seconds else seconds * 1e6)
		end
	end

	for _, library in LIBRARIES do
		local values = samples[library]
		if values then
			table.sort(values)
			print(
				string.format(
					"%s,%s,%s,%s,%.2f,%.2f,%.2f",
					name,
					if size then tostring(size) else "",
					library,
					if size then "MiB/s" else "us",
					values[1],
					(values[ROUNDS // 2] + values[ROUNDS // 2 + 1]) / 2,
					values[ROUNDS]
				)
			)
		end
	end
end

print("operation,bytes,library,unit,min,median,max")
for _, size in { 64, 1024, 65536 } do
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, i % 251)
	end

	for _, entry in
		{ { "SHA-256", "sha256" }, { "SHA-512", "sha512" }, { "BLAKE2s", "blake2s" }, { "BLAKE3", "blake3" } }
	do
		local name, field = entry[1], entry[2]
		local current, before = (Munire :: any)[field], (Previous :: any)[field]
		local reference = (ReferenceHashes :: any)[name]
		compare(name, size, {
			munire = function()
				return current(data)
			end,
			previous = function()
				return before(data)
			end,
			["rbx-cryptography"] = if reference
				then function()
					return reference(data)
				end
				else nil :: any,
		})
	end

	compare("HMAC-SHA256", size, {
		munire = function()
			return Munire.hmacSha256(key, data)
		end,
		previous = function()
			return Previous.hmacSha256(key, data)
		end,
	})

	-- The reference returns the tag separately, so join it to do the same work.
	local function join(cipher: any): buffer
		local ciphertext, tag = cipher.Encrypt(data, nonce, aad)
		local out = buffer.create(size + 16)
		buffer.copy(out, 0, ciphertext)
		buffer.copy(out, size, tag)
		return out
	end
	compare("ChaCha20-Poly1305", size, {
		munire = function()
			advance()
			return Munire.chacha20poly1305.seal(key, nonce, data, aad)
		end,
		previous = function()
			advance()
			return Previous.chacha20poly1305.seal(key, nonce, data, aad)
		end,
		["rbx-cryptography"] = function()
			advance()
			return join(ChaCha.New(key))
		end,
	})
	compare("AES-256-GCM", size, {
		munire = function()
			advance()
			return Munire.aesgcm.seal(key, nonce, data, aad)
		end,
		previous = function()
			advance()
			return Previous.aesgcm.seal(key, nonce, data, aad)
		end,
		["rbx-cryptography"] = function()
			advance()
			return join(Aes.New(key))
		end,
	})
	-- Salted, so compare what it decrypts to.
	local sealed = Munire.encrypt(key, data)
	compare("decrypt", size, {
		munire = function()
			return Munire.decrypt(key, sealed)
		end,
	})

	compare("Base64", size, {
		munire = function()
			return Munire.encoding.base64(data)
		end,
		previous = function()
			return Previous.encoding.base64(data)
		end,
	})
end

local message = buffer.create(64)
local publicKey, signature = Munire.ed25519.publicKey(key), Munire.ed25519.sign(key, message)
local peer = Munire.x25519.publicKey(string.rep("x", 32))
compare("Ed25519 public key", nil, {
	munire = function()
		return Munire.ed25519.publicKey(key)
	end,
	previous = function()
		return Previous.ed25519.publicKey(key)
	end,
	["rbx-cryptography"] = function()
		return ReferenceEd25519.PublicKey(key)
	end,
})
compare("Ed25519 sign", nil, {
	munire = function()
		return Munire.ed25519.sign(key, message)
	end,
	previous = function()
		return Previous.ed25519.sign(key, message)
	end,
	["rbx-cryptography"] = function()
		return ReferenceEd25519.NewSigner(key).Sign(message)
	end,
})
compare("Ed25519 verify", nil, {
	munire = function()
		return Munire.ed25519.verify(publicKey, message, signature)
	end,
	previous = function()
		return Previous.ed25519.verify(publicKey, message, signature)
	end,
	["rbx-cryptography"] = function()
		return ReferenceEd25519.NewVerifier(publicKey).Verify(message, signature)
	end,
})
compare("X25519 public key", nil, {
	munire = function()
		return Munire.x25519.publicKey(key)
	end,
	previous = function()
		return Previous.x25519.publicKey(key)
	end,
	["rbx-cryptography"] = function()
		return ReferenceX25519.PublicKey(key)
	end,
})
compare("X25519 shared secret", nil, {
	munire = function()
		return Munire.x25519.sharedSecret(key, peer)
	end,
	previous = function()
		return Previous.x25519.sharedSecret(key, peer)
	end,
	["rbx-cryptography"] = function()
		return ReferenceX25519.NewPeer(peer).Exchange(key)
	end,
})

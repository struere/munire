--!strict
-- Compares Munire with earlier versions of itself and with rbx-cryptography, as CSV.
-- Run benchmarks/prepare.py first. See benchmarks/README.md.
--   luau [--codegen] -O2 benchmarks/compare.luau -a <group> [rounds] [ms] [sizes] [snapshot] [shared]
-- `group` is hash, mac, aead, xor, envelope, curve, encoding, checksum, stream, random or all. Use prepared or changing for separate curve workloads. `sizes` is
-- primary (64 B, 1 KiB, 64 KiB), small, or large. An optional snapshot under build/, such as pass10/start, replaces previous.
-- Pass none as the snapshot to time only original, munire and the reference.
-- `shared` times only the rows the reference also has, without the original.
local Munire = require("../src")

local arguments: { string? } = { ... }
local GROUP = arguments[1] or "all"
local ROUNDS = tonumber(arguments[2] or "6") :: number
local SAMPLE_SECONDS = tonumber(arguments[3] or "40") :: number / 1000
local SIZES: { [string]: { number } } = {
	primary = { 64, 1024, 65536 },
	small = { 0, 1, 16, 32, 55, 56, 63, 65, 128, 256, 512 },
	large = { 1025, 4096, 16384, 262144, 1048576, 4194304, 16777216 },
}
local sizes = assert(SIZES[arguments[4] or "primary"], "sizes: primary, small or large")

-- Prepared files are ignored by Git, so the type checker must not look for them.
local function prepared(path: string): any
	local load = require
	return load("../build/" .. path)
end
local Original: typeof(Munire) = prepared("original")
-- An optional pre-edit source snapshot under build/, such as ed-before3, rw-start or pass10/start.
-- "checkpoint" names build/curve-start. "none" skips both previous and a checkpoint.
local snapshotArg = arguments[5]
local skipPrior = snapshotArg == "none"
local sharedOnly = arguments[6] == "shared"
local snapshot = if skipPrior then nil else snapshotArg
local checkpoint = snapshot ~= nil
local previousName = if checkpoint then "checkpoint" else "previous"
local Previous: typeof(Munire) = if skipPrior
	then Munire
	else prepared(if snapshot == "checkpoint" then "curve-start" elseif snapshot then snapshot else "previous")
local Aes = prepared("compat/Encryption/AES")
local ChaCha = prepared("compat/Encryption/AEAD")
local Ed25519 = prepared("compat/Verification/Ed25519")
local X25519 = prepared("compat/Verification/X25519")
-- NewHMAC and HKDF come from the SHA-2 modules and call Hashing/HMAC and Hashing/HKDF.
local RefSha256 = prepared("compat/Hashing/SHA2/SHA256")
local RefSha512 = prepared("compat/Hashing/SHA2/SHA512")
local RefBase64 = prepared("compat/Utilities/Base64")
local HASHES: { [string]: { string } } = {
	["SHA-256"] = { "sha256", "Hashing/SHA2/SHA256" },
	["SHA-512"] = { "sha512", "Hashing/SHA2/SHA512" },
	["BLAKE2s"] = { "blake2s" },
	["BLAKE3"] = { "blake3", "Hashing/Blake3" },
}

-- "split" is rbx-cryptography without joining the ciphertext and tag that it returns apart.
local LIBRARIES: { string } = if sharedOnly
	then { previousName, "munire", "rbx-cryptography" }
	else { previousName, "original", "munire", "rbx-cryptography", "rbx-cryptography split" }

local key, nonce, longNonce = buffer.create(32), buffer.create(12), buffer.create(24)
local chaskeyKey = buffer.create(16)
local lwcKey, asconNonce, xoodyakNonce, schwaemmNonce =
	buffer.create(16), buffer.create(16), buffer.create(16), buffer.create(32)
local empty = buffer.create(0)
local hkdfSalt, hkdfInfo = buffer.fromstring("salt"), buffer.fromstring("info")
buffer.fill(key, 0, 7)
buffer.fill(chaskeyKey, 0, 7)
buffer.fill(lwcKey, 0, 7)
-- Prepared Chaskey keeps key setup outside the timed call.
local chaskeyPrepared = Munire.chaskey12.prepare(chaskeyKey)
local counter = 0
local function advance()
	counter += 1
	buffer.writeu32(nonce, 0, counter)
	buffer.writeu32(longNonce, 0, counter)
	buffer.writeu32(asconNonce, 0, counter)
	buffer.writeu32(xoodyakNonce, 0, counter)
	buffer.writeu32(schwaemmNonce, 0, counter)
end

type Run = () -> any
type Runs = { [string]: Run }

local function printable(value: any): string
	return if type(value) == "buffer" then buffer.tostring(value) else tostring(value)
end

local function quantile(sorted: { number }, fraction: number): number
	local position = 1 + (#sorted - 1) * fraction
	local below = position // 1
	local above = math.min(below + 1, #sorted)
	return sorted[below] + (sorted[above] - sorted[below]) * (position - below)
end

-- Prints nanoseconds per call. Check equality before timing, or validate each random
-- result separately. The library that goes first rotates between rounds.
local function compare(name: string, size: number?, runs: Runs, validRandom: ((any) -> boolean)?)
	if sharedOnly and not runs["rbx-cryptography"] then
		return
	end
	local initial = counter
	local expected = if validRandom then nil else printable(runs.munire())
	local present: { string } = {}
	local samples: { [string]: { number } } = {}
	for _, library in LIBRARIES do
		local run = runs[library]
		if run then
			counter = initial
			if validRandom then
				assert(validRandom(run()), `{name}: {library} gives an invalid result`)
			elseif library ~= "rbx-cryptography split" then
				assert(printable(run()) == expected, `{name}: {library} gives a different result`)
			end
			local start = os.clock()
			repeat
				run()
			until os.clock() - start >= SAMPLE_SECONDS / 2
			table.insert(present, library)
			samples[library] = {}
		end
	end

	for round = 1, ROUNDS do
		for step = 1, #present do
			local library = present[(step + round) % #present + 1]
			local run = runs[library]
			local start = os.clock()
			local count = 0
			repeat
				run()
				count += 1
			until os.clock() - start >= SAMPLE_SECONDS
			table.insert(samples[library], (os.clock() - start) / count * 1e9)
		end
	end

	for _, library in present do
		local values = samples[library]
		table.sort(values)
		print(
			string.format(
				"%s,%s,%s,%d,%.1f,%.1f,%.1f,%.1f,%.1f",
				name,
				if size then tostring(size) else "",
				library,
				ROUNDS,
				values[1],
				quantile(values, 0.25),
				quantile(values, 0.5),
				quantile(values, 0.75),
				values[ROUNDS]
			)
		)
	end
end

local function wants(group: string): boolean
	return GROUP == "all" or GROUP == group
end

-- Runs the same call on every version of Munire that has it.
local function versions(call: (library: typeof(Munire)) -> any, sincePrevious: boolean?): Runs
	local runs: Runs = {
		munire = function()
			return call(Munire)
		end,
		original = function()
			return call(Original)
		end,
	}
	local includePrior = if skipPrior
		then false
		elseif checkpoint then true
		else sincePrevious and (arguments[4] or "primary") == "primary"
	if includePrior then
		runs[previousName] = function()
			return call(Previous)
		end
	end
	return runs
end

print("operation,bytes,library,rounds,min_ns,q1_ns,median_ns,q3_ns,max_ns")
if wants("random") then
	local reference = prepared("compat/Utilities/CSPRNG")
	local function bytes(size: number)
		local runs: Runs = {
			munire = function()
				return Munire.csprng.nextBytes(size)
			end,
		}
		if checkpoint and (Previous :: any).csprng then
			runs[previousName] = function()
				return Previous.csprng.nextBytes(size)
			end
		end
		-- The reference requires a positive byte count.
		if size > 0 then
			runs["rbx-cryptography"] = function()
				return reference.RandomBytes(size)
			end
		end
		compare("CSPRNG bytes", size, runs, function(result)
			return type(result) == "buffer" and buffer.len(result) == size
		end)
	end
	if sizes == SIZES.primary then
		bytes(32)
	end
	for _, size in sizes do
		bytes(size)
	end
	for _, max in { 100, 2 ^ 40 } do
		compare(if max == 100 then "CSPRNG integer 1..100" else "CSPRNG integer 1..2^40", nil, {
			munire = function()
				return Munire.csprng.nextInteger(1, max)
			end,
			["rbx-cryptography"] = function()
				return reference.RandomInt(1, max)
			end,
		}, function(result)
			return type(result) == "number" and result >= 1 and result <= max and result % 1 == 0
		end)
	end
	compare("CSPRNG number", nil, {
		munire = Munire.csprng.nextNumber,
		["rbx-cryptography"] = reference.Random,
	}, function(result)
		return type(result) == "number" and result >= 0 and result < 1
	end)
end

for _, size in sizes do
	local data = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(data, i, i % 251)
	end
	local text = buffer.tostring(data)

	if wants("hash") then
		for _, name in { "SHA-256", "SHA-512", "BLAKE2s", "BLAKE3" } do
			local field, module = HASHES[name][1], HASHES[name][2]
			local runs = versions(function(library)
				return (library :: any)[field](data)
			end, true)
			if module then
				local digest = prepared("compat/" .. module).Digest
				runs["rbx-cryptography"] = function()
					return digest(data)
				end
			end
			compare(name, size, runs)
		end
		compare(
			"SHA-256 of a string",
			size,
			versions(function(library)
				return library.sha256(text)
			end)
		)
		if size == 64 or size == 1024 or size == 65536 then
			local reference = prepared("compat/Hashing/Blake3")
			compare("BLAKE3 keyed", size, {
				munire = function()
					return Munire.blake3Keyed(key, data)
				end,
				["rbx-cryptography"] = function()
					local keyed = reference.NewKeyed(key)
					local tag = keyed.Digest(data)
					keyed.Clear()
					return tag
				end,
			})
		end
		local sha3 = prepared("compat/Hashing/SHA3")
		-- A snapshot from before SHA-3 existed has no row of its own.
		local function withSnapshot(runs: Runs, field: string, call: (any) -> any): Runs
			if checkpoint and (Previous :: any)[field] then
				runs[previousName] = function()
					return call(Previous)
				end
			end
			return runs
		end
		compare(
			"SHA3-256",
			size,
			withSnapshot(
				{
					munire = function()
						return Munire.sha3_256(data)
					end,
					["rbx-cryptography"] = function()
						return sha3.SHA3_256.Digest(data)
					end,
				},
				"sha3_256",
				function(library)
					return library.sha3_256(data)
				end
			)
		)
		compare(
			"SHA3-512",
			size,
			withSnapshot(
				{
					munire = function()
						return Munire.sha3_512(data)
					end,
					["rbx-cryptography"] = function()
						return sha3.SHA3_512.Digest(data)
					end,
				},
				"sha3_512",
				function(library)
					return library.sha3_512(data)
				end
			)
		)
		compare(
			"SHAKE128 to 256 bytes",
			size,
			withSnapshot(
				{
					munire = function()
						return Munire.shake128(data, 256)
					end,
					["rbx-cryptography"] = function()
						return sha3.SHAKE128.Digest(data, 256)
					end,
				},
				"shake128",
				function(library)
					return library.shake128(data, 256)
				end
			)
		)
		-- Lightweight hashes exist only on the current tree.
		compare("asconHash256", size, {
			munire = function()
				return Munire.asconHash256(data)
			end,
		})
		compare("asconXof128", size, {
			munire = function()
				return Munire.asconXof128(data, 32)
			end,
		})
		compare("xoodyakHash", size, {
			munire = function()
				return Munire.xoodyakHash(data)
			end,
		})
		compare("esch256", size, {
			munire = function()
				return Munire.esch256(data)
			end,
		})
	end

	if wants("stream") then
		for _, name in { "SHA-256", "SHA-512", "BLAKE2s", "BLAKE3" } do
			local constructor = "new"
				.. string.upper(string.sub(HASHES[name][1], 1, 1))
				.. string.sub(HASHES[name][1], 2)
			local part = buffer.create(100)
			compare(
				name .. " in parts of 100",
				size,
				versions(function(library)
					local hasher = (library :: any)[constructor]()
					for _ = 1, size // 100 do
						hasher:update(part)
					end
					return hasher:digest()
				end)
			)
		end
	end

	if wants("mac") then
		local hmac256 = versions(function(library)
			return library.hmacSha256(key, data)
		end, true)
		-- Create a handle for each call, as Munire derives the key for each call.
		hmac256["rbx-cryptography"] = function()
			return RefSha256.NewHMAC(key).Compute(data)
		end
		compare("HMAC-SHA256", size, hmac256)
		local hmac512 = versions(function(library)
			return library.hmacSha512(key, data)
		end, true)
		hmac512["rbx-cryptography"] = function()
			return RefSha512.NewHMAC(key).Compute(data)
		end
		compare("HMAC-SHA512", size, hmac512)
		-- Reduced-round and prepared MACs exist only on the current tree.
		compare("Chaskey-12", size, {
			munire = function()
				return Munire.chaskey12.mac(chaskeyKey, data)
			end,
		})
		compare("Chaskey-12 prepared", size, {
			munire = function()
				return chaskeyPrepared.mac(data)
			end,
		})
	end

	if wants("aead") then
		-- The reference returns the tag separately, so join it to do the same work.
		local function join(cipher: any, iv: buffer): buffer
			local ciphertext, tag = cipher.Encrypt(data, iv, empty)
			local out = buffer.create(size + 16)
			buffer.copy(out, 0, ciphertext)
			buffer.copy(out, size, tag)
			return out
		end
		local function ciphers(field: string, reference: any, iv: buffer, sincePrevious: boolean?): Runs
			local runs = versions(function(library)
				advance()
				return (library :: any)[field].seal(key, iv, data, empty)
			end, sincePrevious)
			runs["rbx-cryptography"] = function()
				advance()
				return join(reference.New(key), iv)
			end
			runs["rbx-cryptography split"] = function()
				advance()
				return (reference.New(key).Encrypt(data, iv, empty))
			end
			return runs
		end
		compare("ChaCha20-Poly1305", size, ciphers("chacha20poly1305", ChaCha.ChaCha20Poly1305, nonce, true))
		compare("ChaCha12-Poly1305", size, {
			munire = function()
				advance()
				return Munire.chacha12poly1305.seal(key, nonce, data, empty)
			end,
		})
		compare("ChaCha8-Poly1305", size, {
			munire = function()
				advance()
				return Munire.chacha8poly1305.seal(key, nonce, data, empty)
			end,
		})
		compare("XChaCha20-Poly1305", size, ciphers("xchacha20poly1305", ChaCha.XChaCha20Poly1305, longNonce))
		compare("AES-256-GCM", size, ciphers("aesgcm", Aes, nonce, true))
		compare("asconAead128", size, {
			munire = function()
				advance()
				return Munire.asconAead128.seal(lwcKey, asconNonce, data, empty)
			end,
		})
		compare("xoodyak", size, {
			munire = function()
				advance()
				return Munire.xoodyak.seal(lwcKey, xoodyakNonce, data, empty)
			end,
		})
		compare("schwaemm256128", size, {
			munire = function()
				advance()
				return Munire.schwaemm256128.seal(lwcKey, schwaemmNonce, data, empty)
			end,
		})
		local sealed = Munire.chacha20poly1305.seal(key, nonce, data)
		local iv = buffer.fromstring(buffer.tostring(nonce))
		compare(
			"ChaCha20-Poly1305 open",
			size,
			versions(function(library)
				return library.chacha20poly1305.open(key, iv, sealed)
			end)
		)
		local asconSealed = Munire.asconAead128.seal(lwcKey, asconNonce, data, empty)
		local asconIv = buffer.fromstring(buffer.tostring(asconNonce))
		compare("asconAead128 open", size, {
			munire = function()
				return Munire.asconAead128.open(lwcKey, asconIv, asconSealed, empty)
			end,
		})
	end

	if wants("xor") then
		for _, name in { "chacha20", "chacha12", "chacha8" } do
			compare(`{name}.xor`, size, {
				munire = function()
					advance()
					return (Munire :: any)[name].xor(key, nonce, data, 0)
				end,
			})
		end
	end

	if wants("envelope") then
		-- Salted, so compare what it decrypts to.
		local sealed = Munire.encrypt(key, data)
		compare(
			"encrypt",
			size,
			versions(function(library)
				return buffer.len(library.encrypt(key, data))
			end)
		)
		compare(
			"decrypt",
			size,
			versions(function(library)
				return library.decrypt(key, sealed)
			end)
		)
	end

	if wants("encoding") and size <= 1048576 then
		for _, field in { "hex", "base64", "base64url" } do
			local encoded = (Munire.encoding :: any)[field](data)
			local encode = versions(function(library)
				return (library.encoding :: any)[field](data)
			end)
			local decode = versions(function(library)
				return (library.encoding :: any)["un" .. field](encoded)
			end)
			if field == "base64" then
				-- The reference returns a buffer. Compare checks the bytes.
				encode["rbx-cryptography"] = function()
					return RefBase64.Encode(data)
				end
				local encodedBytes = buffer.fromstring(encoded)
				decode["rbx-cryptography"] = function()
					return assert(RefBase64.Decode(encodedBytes))
				end
			end
			compare(field, size, encode)
			compare("un" .. field, size, decode)
		end
	end

	if wants("checksum") then
		for _, field in { "crc32", "adler32" } do
			compare(
				field,
				size,
				versions(function(library)
					return (library.checksum :: any)[field](data)
				end)
			)
		end
		local copy = buffer.fromstring(text)
		compare(
			"equal",
			size,
			versions(function(library)
				return library.equal(data, copy)
			end)
		)
	end
end

if wants("hash") then
	local reference = prepared("compat/Hashing/Blake3")
	local context = buffer.fromstring("Munire benchmark BLAKE3 derive key")
	compare("BLAKE3 derive key", 32, {
		munire = function()
			return Munire.blake3DeriveKey(context, key)
		end,
		["rbx-cryptography"] = function()
			local deriver = reference.NewDeriver(context)
			local result = deriver.Derive(key)
			deriver.Clear()
			return result
		end,
	})
end

if wants("mac") then
	for _, length in { 32, 256 } do
		local runs = versions(function(library)
			-- Both libraries get the same prebuilt salt and info buffers, so neither pays a
			-- string conversion the other does not. Before Pass 11 only Munire got strings.
			return library.hkdfSha256(key, hkdfSalt, hkdfInfo, length)
		end)
		runs["rbx-cryptography"] = function()
			return RefSha256.HKDF(key, length, hkdfInfo, hkdfSalt)
		end
		compare(`HKDF-SHA256 to {length} bytes`, nil, runs)
	end
	-- PBKDF2 exists only on the current tree.
	compare("PBKDF2-HMAC-SHA256 1000 iterations", nil, {
		munire = function()
			return Munire.pbkdf2Sha256(key, hkdfSalt, 1000, 32)
		end,
	})
	compare("PBKDF2-HMAC-SHA512 1000 iterations", nil, {
		munire = function()
			return Munire.pbkdf2Sha512(key, hkdfSalt, 1000, 32)
		end,
	})
end

if GROUP == "prepared" then
	local message = buffer.create(64)
	local pk, sig = Munire.ed25519.publicKey(key), Munire.ed25519.sign(key, message)
	local setup: Runs = {}
	local first: Runs = {}
	local twice: Runs = {}
	local warmed: Runs = {}
	local function include(name: string, ed: typeof(Munire.ed25519))
		local verify = assert(ed.prepare(pk))
		setup[name] = function()
			return ed.prepare(pk) ~= nil
		end
		first[name] = function()
			return assert(ed.prepare(pk))(message, sig)
		end
		twice[name] = function()
			local fresh = assert(ed.prepare(pk))
			return fresh(message, sig) and fresh(message, sig)
		end
		warmed[name] = function()
			return verify(message, sig)
		end
	end
	include("munire", Munire.ed25519)
	if checkpoint then
		assert(Previous.ed25519.prepare, "prepared checkpoint must support ed25519.prepare")
		include(previousName, Previous.ed25519)
	end
	local ref = Ed25519.NewVerifier(pk)
	setup["rbx-cryptography"] = function()
		return Ed25519.NewVerifier(pk) ~= nil
	end
	first["rbx-cryptography"] = function()
		return Ed25519.NewVerifier(pk).Verify(message, sig)
	end
	twice["rbx-cryptography"] = function()
		local fresh = Ed25519.NewVerifier(pk)
		return fresh.Verify(message, sig) and fresh.Verify(message, sig)
	end
	warmed["rbx-cryptography"] = function()
		return ref.Verify(message, sig)
	end
	for _, run in warmed do
		for _ = 1, 3 do
			assert(run())
		end
	end
	compare("Prepare", nil, setup)
	compare("Prepare and verify once", 64, first)
	compare("Prepare and verify twice", 64, twice)
	compare("Warmed verify", 64, warmed)
end

if wants("curve") or GROUP == "changing" then
	type Input = { key: buffer, message: buffer, publicKey: buffer, signature: buffer, peer: buffer }
	local inputs: { Input } = {}
	for i = 1, if GROUP == "changing" then 64 else 1 do
		local seed, message, other = buffer.create(32), buffer.create(64), buffer.fromstring(string.rep("x", 32))
		buffer.fill(seed, 0, 7)
		if i > 1 then
			buffer.writeu32(seed, 4, i)
			buffer.writeu32(message, 0, i)
			buffer.writeu32(other, 4, i)
		end
		inputs[i] = {
			key = seed,
			message = message,
			publicKey = Munire.ed25519.publicKey(seed),
			signature = Munire.ed25519.sign(seed, message),
			peer = Munire.x25519.publicKey(other),
		}
	end
	local calls: { { name: string, call: (library: typeof(Munire), input: Input) -> any, reference: (input: Input) -> any } } =
		{
			{
				name = "Ed25519 public key",
				call = function(library, input)
					return library.ed25519.publicKey(input.key)
				end,
				reference = function(input)
					return Ed25519.PublicKey(input.key)
				end,
			},
			{
				name = "Ed25519 sign",
				call = function(library, input)
					return library.ed25519.sign(input.key, input.message)
				end,
				reference = function(input)
					return Ed25519.NewSigner(input.key).Sign(input.message)
				end,
			},
			{
				name = "Ed25519 verify",
				call = function(library, input)
					return library.ed25519.verify(input.publicKey, input.message, input.signature)
				end,
				reference = function(input)
					return Ed25519.NewVerifier(input.publicKey).Verify(input.message, input.signature)
				end,
			},
			{
				name = "X25519 public key",
				call = function(library, input)
					return library.x25519.publicKey(input.key)
				end,
				reference = function(input)
					return X25519.PublicKey(input.key)
				end,
			},
			{
				name = "X25519 shared secret",
				call = function(library, input)
					return library.x25519.sharedSecret(input.key, input.peer)
				end,
				reference = function(input)
					return X25519.NewPeer(input.peer).Exchange(input.key)
				end,
			},
		}
	for _, entry in calls do
		if GROUP == "changing" then
			for _, input in inputs do
				local expected = printable(entry.call(Munire, input))
				assert(expected == printable(entry.reference(input)))
				assert(expected == printable(entry.call(Original, input)))
				if not skipPrior then
					assert(expected == printable(entry.call(Previous, input)))
				end
			end
		end
		if GROUP ~= "changing" then
			local runs = versions(function(library)
				return entry.call(library, inputs[1])
			end, true)
			runs["rbx-cryptography"] = function()
				return entry.reference(inputs[1])
			end
			compare(entry.name, nil, runs)
			continue
		end
		local function rotate(call: (Input) -> any): Run
			-- compare resets counter for each implementation's equality check.
			return function()
				counter = counter % #inputs + 1
				return call(inputs[counter])
			end
		end
		local runs: Runs = { ["rbx-cryptography"] = rotate(entry.reference) }
		local libraries: { [string]: typeof(Munire) } = { munire = Munire, original = Original }
		if not skipPrior then
			libraries[previousName] = Previous
		end
		for name in libraries do
			local library = libraries[name]
			runs[name] = rotate(function(input)
				return entry.call(library, input)
			end)
		end
		compare(entry.name, nil, runs)
	end
end

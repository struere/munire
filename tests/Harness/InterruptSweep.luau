--!strict
-- The operations of every module but AES-GCM, and two checks on them that a stopped call
-- leaves nothing behind that a later call can notice:
--   poisoned scratch   Every byte that calls write in the buffers a module keeps is set to
--                      junk before each operation, which must still give its usual result.
--   interruption       An operation is stopped at a chosen buffer call, and the same call and
--                      other operations must then give their usual results.
local Interrupt = require("./Interrupt")

-- `setup(module, v)` prepares variant `v` and returns the call to stop. The result may come
-- from a second function, for calls that return nothing. `once` marks calls that change an
-- object of the caller's, so that a stopped one cannot simply be repeated. `covers` names the
-- export, unless the operation's own name starts with it. `varies` marks calls that depend on
-- random bytes, so that one may finish before the chosen point. `allVariants` extends the
-- warm sweep to every variant when each uses a different kernel.
type Operation = {
	name: string,
	setup: (any, number) -> (() -> ...any, (() -> ...any)?),
	once: boolean?,
	covers: string?,
	varies: boolean?,
	allVariants: boolean?,
}
type Operations = { Operation }

-- How to sweep a module.
type Plan = {
	module: string,
	operations: (any) -> Operations,
	variants: number,
	-- Interruption points for each operation, in a module used before and in a new one.
	warm: number,
	cold: number,
	-- How many operations run after each stop.
	recoveries: number,
	-- Forces one of the module's two kernels.
	kernels: { string }?,
	force: (((string) -> any, string) -> ())?,
	-- Exports that are not operations: hooks for specs, parameters and steps of other modules.
	exempt: { string }?,
}

local function filled(length: number, byte: number): buffer
	local b = buffer.create(length)
	buffer.fill(b, 0, byte)
	return b
end

local key, otherKey = filled(32, 0x73), filled(32, 0x54)
local key16 = filled(16, 0x8d)
local nonce12, nonce16 = filled(12, 0x32), filled(16, 0x64)
local nonce24, nonce32 = filled(24, 0x52), filled(32, 0x54)
local empty = buffer.create(0)

-- Variant 1 is short and follows most interruptions, which hit variant 2. That one leaves a
-- nearly full last block at every block size. The rest sit around block boundaries.
local LENGTHS = { 3, 383, 0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 55, 56, 63, 64, 65, 71, 72, 73, 103, 104, 111 }
for _, n in { 112, 119, 120, 127, 128, 129, 135, 136, 137, 143, 144, 167, 168, 169, 191, 192, 239, 255, 256, 257, 272 } do
	table.insert(LENGTHS, n)
end
local messages, tails = {}, {}
for i, length in LENGTHS do
	messages[i] = filled(length, 0x41 + i * 3)
	tails[i] = filled(if i == 1 then 1 elseif i == 2 then 63 else (length * 7 + i) % 67, 0xc5 - i)
end
-- Too long a list for the curves and the lattices, which hash their messages with SHA-2 and SHA-3.
local SYMMETRIC = #LENGTHS

local function message(v: number): buffer
	return messages[v]
end
local function aad(v: number): buffer
	return tails[v]
end

local function call(ops: Operations, name: string, run: (any, number) -> ...any, covers: string?): Operation
	local op: Operation = {
		name = name,
		covers = covers,
		setup = function(m, v)
			return function()
				return run(m, v)
			end
		end,
	}
	table.insert(ops, op)
	return op
end

local function hasher(ops: Operations, name: string, new: (any) -> any, covers: string?)
	table.insert(ops, {
		name = name .. " update",
		covers = covers,
		once = true,
		setup = function(m, v)
			local hash = new(m)
			hash:update(messages[1])
			return function()
				hash:update(message(v))
			end, function()
				return hash:digest()
			end
		end,
	})
	-- A digest leaves its hasher as it was, even one that stops.
	table.insert(ops, {
		name = name .. " digest",
		covers = covers,
		setup = function(m, v)
			local hash = new(m)
			hash:update(message(v))
			return function()
				return hash:digest()
			end
		end,
	})
end

local function hashes(names: { string }, constructors: { string }): Operations
	local ops: Operations = {}
	for _, name in names do
		call(ops, name, function(m, v)
			return m[name](message(v))
		end)
	end
	for _, name in constructors do
		hasher(ops, name, function(m)
			return m[name]()
		end)
	end
	return ops
end

local function altered(b: buffer): buffer
	local copy = buffer.create(buffer.len(b))
	buffer.copy(copy, 0, b)
	local last = buffer.len(b) - 1
	buffer.writeu8(copy, last, bit32.bxor(buffer.readu8(copy, last), 1))
	return copy
end

-- `get` finds the two functions in the module, so that the public entry can use this too.
local function aead(
	ops: Operations,
	clean: any,
	name: string,
	get: (any) -> ((...any) -> any, (...any) -> any),
	nonceSize: number,
	aeadKey: buffer,
	covers: { string }
)
	local nonce = filled(nonceSize, 0x32)
	local sealed = {}
	local function seal(m: any, v: number): buffer
		local run = get(m)
		return if nonceSize > 0
			then run(aeadKey, nonce, message(v), aad(v))
			else run(aeadKey, message(v), aad(v), nonce24)
	end
	local function open(m: any, v: number, input: buffer): buffer?
		local _, run = get(m)
		return if nonceSize > 0 then run(aeadKey, nonce, input, aad(v)) else run(aeadKey, input, aad(v))
	end
	local function sealedFor(v: number): buffer
		sealed[v] = sealed[v] or seal(clean, v)
		return sealed[v]
	end
	call(ops, name .. " seal", seal, covers[1])
	call(ops, name .. " open", function(m, v)
		return open(m, v, sealedFor(v))
	end, covers[2])
	call(ops, name .. " reject", function(m, v)
		return open(m, v, altered(sealedFor(v))) == nil
	end, covers[2])
end

local function aeadOf(ops: Operations, clean: any, seal: string, open: string, size: number, aeadKey: buffer)
	aead(ops, clean, `{seal}/{open}`, function(m)
		return m[seal], m[open]
	end, size, aeadKey, { seal, open })
end

local function forceOwn(moduleName: string): ((string) -> any, string) -> ()
	return function(load, kernel)
		load(moduleName).useKernel(kernel)
	end
end

local function forceCurve(load: (string) -> any, kernel: string)
	load("Invert25519").forceKernel(kernel)
end

local function valueEqual(a: any, b: any): boolean
	if type(a) ~= type(b) then
		return false
	elseif type(a) == "buffer" then
		return buffer.tostring(a) == buffer.tostring(b)
	elseif type(a) == "table" then
		for k, v in a do
			if not valueEqual(v, b[k]) then
				return false
			end
		end
		for k in b do
			if a[k] == nil then
				return false
			end
		end
		return true
	end
	return a == b
end

local plans: { [string]: Plan } = {}

-- A whole sweep of a fast module.
local function plan(name: string, operations: (any) -> Operations, exempt: { string }?): Plan
	plans[name] = {
		module = name,
		operations = operations,
		variants = SYMMETRIC,
		warm = 400,
		cold = 1,
		recoveries = 1000,
		exempt = exempt,
	}
	return plans[name]
end

plan("Sha256", function()
	local ops = hashes({ "hash", "hash224" }, { "new" })
	-- Steps that HMAC and HKDF call directly.
	call(ops, "finish", function(m, v)
		local state = buffer.create(32)
		m.reset(state)
		m.finish(state, message(v), 0, 0)
		return state
	end)
	call(ops, "finishRaw", function(m, v)
		local state = buffer.create(32)
		m.reset(state)
		m.finishRaw(state, message(v), 0, 0)
		return state
	end)
	table.insert(ops, {
		name = "absorb/close",
		once = true,
		setup = function(m, v)
			local hash = m.new()
			m.absorb(hash, messages[1])
			return function()
				m.absorb(hash, message(v))
			end, function()
				return m.close(hash)
			end
		end,
	})
	return ops
end, { "compress", "reset", "wipeTail", "close" })

plan("Sha512", function()
	local ops = hashes({ "hash", "hash384" }, { "new", "new384" })
	call(ops, "finish", function(m, v)
		local state = buffer.create(64)
		m.reset(state)
		m.finish(state, message(v), 0, 0)
		return state
	end)
	call(ops, "hashPrefixed", function(m, v)
		return m.hashPrefixed(key, message(v))
	end)
	return ops
end, { "compress", "reset", "reset384" })

local sha3 = plan("Sha3", function()
	local ops = hashes({}, { "new256", "new512" })
	for _, rate in { 144, 136, 104, 72 } do
		call(ops, "sponge/sha3 " .. rate, function(m, v)
			return m.sponge(message(v), rate, 6, 100 - rate // 2)
		end)
	end
	-- Variant 2 normally spans several blocks. Stop the short path too, with both
	-- padding bits in the last byte, then recover with an empty message.
	local single = filled(135, 0x93)
	call(ops, "sponge/single", function(m, v)
		return m.sponge(if v == 2 then single else empty, 136, 6, 32)
	end)
	for _, rate in { 168, 136 } do
		call(ops, "sponge/shake " .. rate, function(m, v)
			return m.sponge(message(v), rate, 31, if v == 2 then rate + 7 else 10 + v)
		end)
		call(ops, "kmac/" .. rate, function(m, v)
			return m.kmac(rate, key, message(v), if v == 2 then rate + 7 else 16 + v, aad(v))
		end)
	end
	call(ops, "permute", function(m, v)
		local state = filled(200, v)
		m.permute(state)
		return state
	end)
	call(ops, "spongeInto", function(m, v)
		local out = buffer.create(32)
		m.spongeInto(out, 0, 32, message(v), 0, buffer.len(message(v)), 136, 6)
		return out
	end)
	local function squeezed(m: any, state: buffer): buffer
		-- Compare the bytes a sampler sees, including the conversion out of the two planes.
		local out = buffer.create(168)
		m.xofSqueeze(state, out, true)
		return out
	end
	call(ops, "xofStart", function(m, v)
		local state = buffer.create(200)
		m.xofStart(state, message(v), 168, 31)
		return squeezed(m, state)
	end)
	call(ops, "xofSeed/xofFork", function(m, v)
		local seed, state = buffer.create(200), buffer.create(200)
		m.xofSeed(seed, key, 0, 32, 168)
		m.xofFork(state, seed, 32, v)
		return squeezed(m, state)
	end)
	for _, name in { "xofSqueeze", "xofSqueezePublic", "xofInto", "xofWipe" } do
		table.insert(ops, {
			name = name,
			once = true,
			setup = function(m, v)
				local state = buffer.create(200)
				m.xofStart(state, message(v), 168, 31)
				local out = buffer.create(168)
				return function()
					if name == "xofInto" then
						m[name](state, out, 0, buffer.len(out), 168)
					elseif name == "xofWipe" then
						m[name](state)
						return state
					else
						m[name](state, out, false)
					end
					return out
				end
			end,
		})
	end
	return ops
end, { "xofFork", "ready", "useKernel", "kernel" })
sha3.kernels, sha3.force = { "buffer", "locals" }, forceOwn("Sha3")
sha3.warm, sha3.cold, sha3.recoveries = 60, 20, 5

plan("Blake2s", function()
	return hashes({ "hash" }, { "new" })
end)

plan("Blake2b", function()
	local ops: Operations = {}
	for _, k in { empty, key } do
		local suffix = if k == key then "/keyed" else ""
		call(ops, "hash" .. suffix, function(m, v)
			return m.hash(message(v), 48, k)
		end)
		hasher(ops, "new" .. suffix, function(m)
			return m.new(48, k)
		end)
	end
	return ops
end)

plan("Blake3", function()
	local ops = hashes({ "hash" }, { "new" })
	local tree = filled(2053, 0x83)
	call(ops, "xof", function(m, v)
		return m.xof(if v == 2 then tree else message(v), if v == 2 then 133 else 16 + v)
	end)
	call(ops, "keyed", function(m, v)
		return m.keyed(key, message(v), 32)
	end)
	-- Pushing the fourth chunk fills all three slots just before the pairwise merges.
	-- The last chunk needs an intermediate chaining value and a block reused by root.
	local keyedTree = filled(4 * 1024 + 65, 0x5c)
	call(ops, "keyed/tree", function(m, v)
		return m.keyed(key, if v == 2 then keyedTree else message(v), 31)
	end)
	call(ops, "deriveKey", function(m, v)
		return m.deriveKey(aad(v), message(v), 32)
	end)
	hasher(ops, "newKeyed", function(m)
		return m.newKeyed(key)
	end)
	hasher(ops, "newDeriveKey", function(m)
		return m.newDeriveKey(aad(1))
	end)
	return ops
end)

local hmac = plan("Hmac", function()
	local ops: Operations = {}
	-- Variant 2 is longer than a SHA-256 block, so it is hashed, and nearly fills one of SHA-512.
	local keys = { filled(1, 0xe5), filled(127, 0xcb) }
	for i, length in { 0, 31, 32, 63, 64, 65, 111, 128, 129 } do
		keys[i + 2] = filled(length, 0x21 * i)
	end
	local function keyOf(v: number): buffer
		return keys[(v - 1) % #keys + 1]
	end
	local function lengthOf(v: number): number
		return if v == 1 then 7 elseif v == 2 then 65 else v * 3
	end
	for _, name in { "sha256", "sha384", "sha512" } do
		call(ops, name, function(m, v)
			return m[name](keyOf(v), message(v))
		end)
	end
	call(ops, "sha256Parts", function(m, v)
		return m.sha256Parts(keyOf(v), { message(v), aad(v) })
	end)
	for _, name in { "hkdfSha256", "hkdfSha512" } do
		call(ops, name, function(m, v)
			return m[name](message(v), keyOf(v), aad(v), lengthOf(v))
		end)
	end
	for _, name in { "pbkdf2Sha256", "pbkdf2Sha512" } do
		call(ops, name, function(m, v)
			return m[name](keyOf(v), message(v), if v == 2 then 2 else 1, lengthOf(v))
		end)
	end
	return ops
end)
hmac.warm = 250

plan("ChaCha20Poly1305", function(clean)
	local ops: Operations = {}
	aeadOf(ops, clean, "seal", "open", 12, key)
	aeadOf(ops, clean, "seal8", "open8", 12, key)
	aeadOf(ops, clean, "seal12", "open12", 12, key)
	aeadOf(ops, clean, "xseal", "xopen", 24, key)
	for _, name in { "xor8", "xor12", "xor20" } do
		call(ops, name, function(m, v)
			return m[name](key, nonce12, message(v), 3)
		end)
	end
	call(ops, "poly1305", function(m, v)
		return m.poly1305(key, filled(16 * v, 0xc9))
	end)
	return ops
end, { "xsealTo", "xopenFrom", "workIsZero" })

plan("Envelope", function(clean)
	local ops: Operations = {}
	aeadOf(ops, clean, "seal", "open", 0, key)
	return ops
end)

plan("Ascon", function(clean)
	local ops = hashes({ "hash256" }, { "newHash256" })
	aeadOf(ops, clean, "seal", "open", 16, key16)
	call(ops, "xof128", function(m, v)
		return m.xof128(message(v), if v == 2 then 48 else 8 + v)
	end)
	call(ops, "cxof128", function(m, v)
		return m.cxof128(message(v), if v == 2 then 48 else 8 + v, aad(v))
	end)
	return ops
end)

plan("Xoodyak", function(clean)
	local ops = hashes({ "hash" }, { "newHash" })
	aeadOf(ops, clean, "seal", "open", 16, key16)
	return ops
end, { "isScratchZero" })

plan("Sparkle", function(clean)
	local ops = hashes({ "esch256" }, { "newEsch256" })
	aeadOf(ops, clean, "schwaemmSeal", "schwaemmOpen", 32, key16)
	return ops
end, { "isScratchZero" })

plan("Chaskey", function(clean)
	local ops: Operations = {}
	call(ops, "prepare", function(m)
		return m.prepare(key16)
	end)
	call(ops, "mac", function(m, v)
		return m.mac(key16, message(v))
	end)
	call(ops, "verify", function(m, v)
		local tag = clean.mac(key16, message(v))
		return m.verify(key16, message(v), tag), m.verify(key16, message(v), altered(tag))
	end)
	for _, name in { "macPrepared", "verifyPrepared" } do
		table.insert(ops, {
			name = name,
			setup = function(m, v)
				local prepared = m.prepare(key16)
				local tag = clean.mac(key16, message(v))
				return function()
					return m[name](prepared, message(v), tag)
				end
			end,
		})
	end
	return ops
end)

local encoding = plan("Encoding", function(clean)
	local ops = hashes({ "hex", "base64", "base64url" }, {})
	for _, codec in { "hex", "base64", "base64url" } do
		call(ops, "un" .. codec, function(m, v)
			return m["un" .. codec](clean[codec](message(v)))
		end)
	end
	return ops
end, { "useKernel", "kernel" })
encoding.kernels, encoding.force, encoding.cold = { "native", "interpreted" }, forceOwn("Encoding"), 200
encoding.warm = 200

plan("Checksum", function()
	return hashes({ "crc32", "adler32" }, {})
end).cold = 400

-- Output of the system generator varies, so these check only its form. The interruption spec of
-- the generator itself follows its stream, and adds providers.
local function systemDraws(ops: Operations, prefix: string, get: (any) -> any)
	local calls: { [string]: (any, number) -> ...any } = {
		nextBytes = function(gen, v)
			return buffer.len(gen.nextBytes(if v == 2 then 2100 else 20 + v))
		end,
		nextNumber = function(gen)
			local value = gen.nextNumber()
			return value >= 0 and value < 1
		end,
		nextInteger = function(gen, v)
			local value = gen.nextInteger(5, 5 + v)
			return value >= 5 and value <= 5 + v
		end,
		shuffle = function(gen)
			local array = { 1, 2, 3, 4, 5 }
			gen.shuffle(array)
			table.sort(array)
			return array
		end,
		reseed = function(gen, v)
			gen.reseed(message(v))
			return buffer.len(gen.nextBytes(5))
		end,
		wipe = function(gen)
			gen.wipe()
			return buffer.len(gen.nextBytes(5))
		end,
	}
	local names = {}
	for name in calls do
		table.insert(names, name)
	end
	table.sort(names)
	for _, name in names do
		call(ops, prefix .. "." .. name, function(m, v)
			return calls[name](get(m), v)
		end).varies = true
	end
end

local csprng = plan("Csprng", function()
	local ops: Operations = {}
	local function seeded(name: string, run: (any, number) -> ...any)
		table.insert(ops, {
			name = name,
			covers = "system.fromSeed",
			once = true,
			setup = function(m, v)
				local gen = m.system.fromSeed(key)
				return function()
					return run(gen, v)
				end
			end,
		})
	end
	call(ops, "fromSeed", function(m, v)
		return m.system.fromSeed(message(v)).nextBytes(40)
	end, "system.fromSeed")
	seeded("nextBytes", function(gen, v)
		return gen.nextBytes(if v == 1 then 5 elseif v == 2 then 2100 else 993 - v), gen.nextBytes(33)
	end)
	seeded("nextNumber", function(gen)
		return gen.nextNumber()
	end)
	seeded("nextInteger", function(gen, v)
		return gen.nextInteger(0, 2 ^ v), gen.nextInteger(0, 3 ^ (v % 33)), gen.nextInteger(0, 61)
	end)
	seeded("shuffle", function(gen)
		local array = { 1, 2, 3, 4, 5 }
		gen.shuffle(array)
		return array
	end)
	seeded("reseed", function(gen, v)
		gen.reseed(message(v))
		return gen.nextBytes(5)
	end)
	seeded("wipe", function(gen)
		gen.wipe()
		return (pcall(gen.nextBytes, 1))
	end)
	systemDraws(ops, "system", function(m)
		return m.system
	end)
	return ops
end, { "system.addEntropyProvider", "inspect", "testStream", "useKernel", "kernel" })
csprng.kernels, csprng.force = { "native", "interpreted" }, forceOwn("Csprng")
csprng.warm, csprng.cold = 200, 200

local x25519 = plan("X25519", function(clean)
	local peer = clean.publicKey(otherKey)
	local ops: Operations = {}
	call(ops, "publicKey", function(m, v)
		return m.publicKey(if v == 1 then key else otherKey)
	end)
	call(ops, "sharedSecret", function(m, v)
		return m.sharedSecret(if v == 1 then key else otherKey, peer)
	end)
	return ops
end)

local ed25519 = plan("Ed25519", function(clean)
	local public = clean.publicKey(key)
	local signatures = { clean.sign(key, message(1)), clean.sign(key, message(2)) }
	local ops: Operations = {}
	call(ops, "publicKey", function(m, v)
		return m.publicKey(if v == 1 then key else otherKey)
	end)
	call(ops, "sign", function(m, v)
		return m.sign(key, message(v))
	end)
	call(ops, "verify", function(m, v)
		return m.verify(public, message(v), signatures[v])
	end)
	call(ops, "verify reject", function(m, v)
		return m.verify(public, message(v), signatures[3 - v])
	end)
	call(ops, "prepare", function(m)
		return m.prepare(public) ~= nil
	end)
	table.insert(ops, {
		name = "verifyPrepared",
		setup = function(m, v)
			local prepared = assert(m.prepare(public))
			return function()
				return m.verifyPrepared(prepared, message(v), signatures[v])
			end
		end,
	})
	return ops
end, { "reduce", "multiplyAdd" })
for _, curve in { x25519, ed25519 } do
	curve.kernels, curve.force = { "native", "interpreted" }, forceCurve
	curve.variants, curve.warm, curve.cold, curve.recoveries = 2, 60, 30, 2
end

local function random(n: number): buffer
	return filled(n, 0x54)
end

-- The variants of the lattice schemes are their parameter sets. Stopping the middle or largest
-- one before the smallest leaves the most behind in the shared workspace.
local function lattice(
	name: string,
	kind: string,
	operations: (any, (any, number) -> any) -> Operations,
	exempt: { string }
)
	local sets = if kind == "mlkem" then { 512, 1024, 768 } else { 44, 87, 65 }
	local apis: { [any]: any } = {}
	local result = plan(name, function(clean)
		return operations(clean, function(m, v)
			apis[m] = apis[m] or m.create(random)
			return apis[m][kind .. sets[v]]
		end)
	end, exempt)
	result.kernels = { "buffer", "locals" }
	result.force = forceOwn("Sha3")
	result.variants, result.warm, result.cold, result.recoveries = 3, 24, 8, 2
end

-- `create` returns the public tables, whose functions are the operations.
lattice("MlKem", "mlkem", function(clean, api)
	local ops: Operations = {}
	local pks, sks, ciphertexts = {}, {}, {}
	for v = 1, 3 do
		pks[v], sks[v] = api(clean, v).generateKeyPair()
		ciphertexts[v] = assert(api(clean, v).encapsulate(pks[v]))
	end
	call(ops, "generateKeyPair", function(m, v)
		return api(m, v).generateKeyPair()
	end, "create")
	call(ops, "keyPairFromSeed", function(m, v)
		return api(m, v).keyPairFromSeed(filled(64, 0x3a))
	end, "create")
	call(ops, "encapsulate", function(m, v)
		return api(m, v).encapsulate(pks[v])
	end)
	call(ops, "decapsulate", function(m, v)
		return api(m, v).decapsulate(sks[v], ciphertexts[v])
	end)
	call(ops, "decapsulate reject", function(m, v)
		return api(m, v).decapsulate(sks[v], altered(ciphertexts[v]))
	end)
	call(ops, "prepare", function(m, v)
		return api(m, v).prepare(pks[v]) ~= nil
	end)
	table.insert(ops, {
		name = "encapsulatePrepared",
		allVariants = true,
		setup = function(m, v)
			local encapsulate = assert(api(m, v).prepare(pks[v]))
			return function()
				return encapsulate()
			end
		end,
	})
	return ops
end, {
	"keyPair",
	"checkPublicKey",
	"checkSecretKey",
	"ntt",
	"intt",
})

lattice("MlDsa", "mldsa", function(clean, api)
	local ops: Operations = {}
	local pks, sks, signatures = {}, {}, {}
	for v = 1, 3 do
		pks[v], sks[v] = api(clean, v).generateKeyPair()
		signatures[v] = api(clean, v).sign(sks[v], message(v))
	end
	call(ops, "generateKeyPair", function(m, v)
		return api(m, v).generateKeyPair()
	end, "create")
	call(ops, "keyPairFromSeed", function(m, v)
		return api(m, v).keyPairFromSeed(key)
	end, "create")
	call(ops, "sign", function(m, v)
		return api(m, v).sign(sks[v], message(v))
	end)
	call(ops, "verify", function(m, v)
		return api(m, v).verify(pks[v], message(v), signatures[v])
	end)
	call(ops, "verify reject", function(m, v)
		return api(m, v).verify(pks[v], aad(v), signatures[v])
	end)
	call(ops, "prepare", function(m, v)
		return api(m, v).prepare(pks[v]) ~= nil
	end)
	table.insert(ops, {
		name = "verifyPrepared",
		covers = "prepare",
		allVariants = true,
		setup = function(m, v)
			local verify = assert(api(m, v).prepare(pks[v]))
			return function()
				return verify(message(v), signatures[v]), verify(aad(v), signatures[v])
			end
		end,
	})
	return ops
end, {
	"keyPair",
	"checkSecretKey",
	"decompose",
	"ntt",
	"intt",
	"inttProduct",
})

-- The public entry, whose functions check arguments and call the modules above. The same scratch
-- is swept in depth there, so a few points for each function are enough here.
local public = plan("init", function(clean)
	local ops: Operations = {}
	local function at(m: any, path: string): any
		for name in string.gmatch(path, "[^%.]+") do
			m = m[name]
		end
		return m
	end
	local function add(path: string, run: ((...any) -> ...any, number) -> ...any): Operation
		return call(ops, path, function(m, v)
			return run(at(m, path), v)
		end)
	end
	-- A tag check must accept the clean module's tag and refuse an altered one.
	local function tagged(make: string, check: string, macKey: buffer, ...: any)
		local extra = { ... }
		add(make, function(f, v)
			return f(macKey, message(v), table.unpack(extra))
		end)
		add(check, function(f, v)
			local tag = at(clean, make)(macKey, message(v), table.unpack(extra))
			return f(macKey, message(v), tag), f(macKey, message(v), altered(tag))
		end)
	end

	for _, name in
		{
			"sha224",
			"sha256",
			"sha384",
			"sha512",
			"sha3_224",
			"sha3_256",
			"sha3_384",
			"sha3_512",
			"blake2b",
			"blake2s",
			"blake3",
			"asconHash256",
			"xoodyakHash",
			"esch256",
			"encoding.hex",
			"encoding.base64",
			"encoding.base64url",
			"checksum.crc32",
			"checksum.adler32",
		}
	do
		add(name, function(f, v)
			return f(message(v)), f(buffer.tostring(aad(v)))
		end)
	end
	for _, name in { "hex", "base64", "base64url" } do
		add("encoding.un" .. name, function(f, v)
			return f(clean.encoding[name](message(v)))
		end)
	end
	for _, name in { "shake128", "shake256", "blake3Xof", "asconXof128", "asconCxof128" } do
		add(name, function(f, v)
			return f(message(v), 20 * v)
		end)
	end
	for _, name in
		{
			"newSha256",
			"newSha384",
			"newSha512",
			"newSha3_256",
			"newSha3_512",
			"newBlake2b",
			"newBlake2s",
			"newBlake3",
			"newAsconHash256",
			"newXoodyakHash",
			"newEsch256",
		}
	do
		hasher(ops, name, function(m)
			return m[name]()
		end)
	end
	for _, name in { "newBlake3Keyed", "newBlake3DeriveKey" } do
		hasher(ops, name, function(m)
			return m[name](key)
		end)
	end

	tagged("hmacSha256", "verifyHmacSha256", key)
	tagged("hmacSha384", "verifyHmacSha384", key)
	tagged("hmacSha512", "verifyHmacSha512", key)
	tagged("blake2bKeyed", "verifyBlake2bKeyed", key)
	tagged("blake3Keyed", "verifyBlake3Keyed", key)
	tagged("kmac128", "verifyKmac128", key, 32)
	tagged("kmac256", "verifyKmac256", key, 32)
	tagged("chaskey12.mac", "chaskey12.verify", key16)
	add("chaskey12.prepare", function(f, v)
		local mac = f(key16)
		local tag = mac.mac(message(v))
		return tag, mac.verify(message(v), tag), mac.verify(message(v), altered(tag))
	end)
	add("blake3DeriveKey", function(f, v)
		return f(aad(v), message(v))
	end)
	for _, name in { "hkdfSha256", "hkdfSha512" } do
		add(name, function(f, v)
			return f(message(v), aad(v), key, 30 * v), f(message(v), nil, nil, 30)
		end)
	end
	for _, name in { "pbkdf2Sha256", "pbkdf2Sha512" } do
		add(name, function(f, v)
			return f(message(v), aad(v), v, 30 * v)
		end)
	end
	add("equal", function(f, v)
		return f(message(v), buffer.tostring(message(v))), f(message(v), aad(v))
	end)

	for name, size in
		{
			chacha8poly1305 = 12,
			chacha12poly1305 = 12,
			chacha20poly1305 = 12,
			xchacha20poly1305 = 24,
			asconAead128 = 16,
			xoodyak = 16,
			schwaemm256128 = 32,
		}
	do
		aead(ops, clean, name, function(m)
			return m[name].seal, m[name].open
		end, size, if size == 12 or size == 24 then key else key16, { name .. ".seal", name .. ".open" })
	end
	-- Each call to `encrypt` uses a new salt, so check that the result decrypts.
	call(ops, "encrypt", function(m, v)
		return clean.decrypt(key, m.encrypt(key, message(v), aad(v)), aad(v))
	end)
	add("decrypt", function(f, v)
		local sealed = clean.encrypt(key, message(v), aad(v))
		return f(key, sealed, aad(v)), f(key, altered(sealed), aad(v)) == nil
	end)
	for _, name in { "chacha8", "chacha12", "chacha20" } do
		add(name .. ".xor", function(f, v)
			return f(key, nonce12, message(v), v)
		end)
	end
	systemDraws(ops, "csprng", function(m)
		return m.csprng
	end)
	add("csprng.fromSeed", function(f, v)
		return f(message(v)).nextBytes(40)
	end)

	local publicKey = clean.ed25519.publicKey(key)
	local signature = clean.ed25519.sign(key, message(1))
	add("ed25519.publicKey", function(f)
		return f(key)
	end)
	add("ed25519.sign", function(f, v)
		return f(key, message(v))
	end)
	add("ed25519.verify", function(f)
		return f(publicKey, message(1), signature), f(publicKey, message(2), signature)
	end)
	add("ed25519.prepare", function(f)
		local verify = f(publicKey)
		return verify(message(1), signature), verify(message(1), signature), verify(message(2), signature)
	end)
	add("x25519.publicKey", function(f)
		return f(key)
	end)
	add("x25519.sharedSecret", function(f)
		return f(key, clean.x25519.publicKey(otherKey))
	end)

	-- These draw from the system generator, so check that the results work.
	for _, size in { 512, 768, 1024 } do
		local name = "mlkem" .. size
		local kem = clean[name]
		local pk, sk = kem.keyPairFromSeed(filled(64, 0x3a))
		local ciphertext = kem.encapsulate(pk)
		local function agrees(c: buffer?, secret: buffer?): boolean
			return valueEqual(kem.decapsulate(sk, assert(c)), secret)
		end
		add(name .. ".generateKeyPair", function(f)
			local newPublic, newSecret = f()
			local c, secret = kem.encapsulate(newPublic)
			return valueEqual(kem.decapsulate(newSecret, assert(c)), secret)
		end).varies =
			true
		add(name .. ".keyPairFromSeed", function(f)
			return f(filled(64, 0x3a))
		end)
		add(name .. ".encapsulate", function(f)
			return agrees(f(pk))
		end).varies = true
		add(name .. ".decapsulate", function(f)
			return f(sk, ciphertext), f(sk, altered(ciphertext))
		end)
		add(name .. ".prepare", function(f)
			return agrees(f(pk)())
		end).varies = true
	end
	for _, size in { 44, 65, 87 } do
		local name = "mldsa" .. size
		local dsa = clean[name]
		local pk, sk = dsa.keyPairFromSeed(key)
		local sig = dsa.sign(sk, message(1))
		add(name .. ".generateKeyPair", function(f)
			local newPublic, newSecret = f()
			return dsa.verify(newPublic, message(1), dsa.sign(newSecret, message(1)))
		end).varies =
			true
		add(name .. ".keyPairFromSeed", function(f)
			return f(key)
		end)
		add(name .. ".sign", function(f)
			return dsa.verify(pk, message(2), f(sk, message(2)))
		end).varies = true
		add(name .. ".verify", function(f)
			return f(pk, message(1), sig), f(pk, message(2), sig)
		end)
		add(name .. ".prepare", function(f)
			local verify = f(pk)
			return verify(message(1), sig), verify(message(2), sig)
		end)
	end
	return ops
end, { "aesgcm.seal", "aesgcm.open", "csprng.addEntropyProvider" })
public.variants, public.warm, public.cold, public.recoveries = 2, 4, 0, 2

type Values = { [number]: any, n: number }

local function same(wanted: Values, got: Values): boolean
	local matches = wanted.n == got.n
	for r = 1, wanted.n do
		matches = matches and valueEqual(wanted[r], got[r])
	end
	return matches
end

local function complete(run: () -> ...any, result: (() -> ...any)?): ...any
	if result then
		run()
		return result()
	end
	return run()
end

-- Requires every function a module exports, in nested tables too, to be an operation or listed
-- as something else.
local function checkCoverage(target: Plan, module: any, ops: Operations)
	local known = {}
	for _, name in target.exempt or {} do
		known[name] = false
	end
	for _, op in ops do
		known[op.covers or string.match(op.name, "^[%w_%.]+") :: string] = true
	end
	local function visit(value: any, path: string)
		if type(value) == "function" then
			assert(known[path] ~= nil, `{target.module}.{path} is not in the interruption sweep`)
			known[path] = nil
		elseif type(value) == "table" and path ~= "v1" then
			for name, inner in value do
				if type(name) == "string" then
					visit(inner, if path == "" then name else `{path}.{name}`)
				end
			end
		end
	end
	visit(module, "")
	local stale = next(known)
	assert(stale == nil, `{target.module}.{stale} does not exist`)
end

local function sweep(target: Plan, only: string?, limit: number?): (number, number, number)
	local name = target.module
	local clean = Interrupt.new("clean").load(name)
	local ops = target.operations(clean)
	checkCoverage(target, clean, ops)
	local expected: { { Values } } = {}
	for i, op in ops do
		expected[i] = {}
		for v = 1, target.variants do
			expected[i][v] = table.pack(complete(op.setup(clean, v))) :: any
		end
	end

	local poisoned, checked, operations = 0, 0, 0
	local function prepared(mode: Interrupt.Mode?, kernel: string): (any, any)
		local probe = Interrupt.new(mode)
		local m = probe.load(name)
		if kernel ~= "" then
			assert(target.force)(probe.load, kernel)
		end
		return probe, m
	end

	local scratchBytes = 0
	local function poisonAll(kernel: string)
		local probe, m = prepared("poison", kernel)
		local function everything(check: (Operation, number, number) -> ())
			for i, op in ops do
				for v = 1, target.variants do
					check(op, i, v)
				end
			end
		end
		-- The first pass builds the lazy tables, which count as constants, and sizes any
		-- workspace. The second finds what each call writes in buffers the module kept.
		everything(function(op, _, v)
			complete(op.setup(m, v))
		end)
		probe.track()
		everything(function(op, _, v)
			complete(op.setup(m, v))
		end)
		for _, value in { 0xff, 0x01 } do
			everything(function(op, i, v)
				-- Before the setup and after, so that neither can clean up for the other.
				probe.poison(value)
				local run, result = op.setup(m, v)
				scratchBytes = probe.poison(value)
				local ok, err = pcall(function()
					local got = table.pack(complete(run, result)) :: any
					if not same(expected[i][v], got) then
						error("result changed", 0)
					end
				end)
				if not ok then
					error(
						string.format(
							"%s.%s variant %d%s with scratch full of 0x%02x: %s",
							name,
							op.name,
							v,
							if kernel == "" then "" else " (" .. kernel .. " kernel)",
							value,
							tostring(err)
						),
						0
					)
				end
				poisoned += 1
			end)
		end
	end

	-- Stops operation `i` at call `k`, then runs it again and runs others.
	local function check(probe, m, i: number, variant: number, k: number, after: boolean, total: number, mode: string)
		local run = ops[i].setup(m, variant)
		probe.begin(k, after)
		local ok, err = pcall(run)
		local count, fn = probe.finish()
		if ok and count == k - 1 then
			-- The lattice schemes hold their workspace weakly, so whether a call makes a new one
			-- depends on the garbage collector.
			k = count
			run = ops[i].setup(m, variant)
			probe.begin(k, after)
			ok, err = pcall(run)
			count, fn = probe.finish()
		end
		if ok and ops[i].varies and count < k then
			return
		end
		local function where(): string
			return string.format(
				"%s.%s variant %d, %s, stopped %s %s (call %d of %d)",
				name,
				ops[i].name,
				variant,
				mode,
				if after then "after" else "before",
				fn,
				k,
				total
			)
		end
		assert(
			not ok and err == Interrupt.STOP and count == k,
			string.format("%s: missed the interruption (%s)", where(), tostring(err))
		)
		-- Start at a different operation each time: one that succeeds can clean up for the
		-- next. Position 0 is the stopped call itself.
		local places = #ops + 1
		for offset = 0, math.min(target.recoveries, places) - 1 do
			local j = (k + offset) % places
			if j == 0 and ops[i].once then
				continue
			end
			local got: Values
			local recovered, problem = pcall(function()
				if j == 0 then
					got = table.pack(run()) :: any
				else
					got = table.pack(complete(ops[j].setup(m, 1))) :: any
				end
			end)
			local label = if j == 0 then "the same call" else ops[j].name
			assert(recovered, string.format("%s: then %s raised %s", where(), label, tostring(problem)))
			assert(
				same(if j == 0 then expected[i][variant] else expected[j][1], got),
				string.format("%s: then %s changed its result", where(), label)
			)
		end
		checked += 1
	end

	local warmCap = limit or target.warm
	for _, kernel in target.kernels or { "" } do
		if not only then
			poisonAll(kernel)
		end
		local probe, m = prepared(nil, kernel)
		for _, op in ops do
			complete(op.setup(m, 1))
			complete(op.setup(m, 2))
		end
		for i, op in ops do
			if only and only ~= op.name then
				continue
			end
			local label = if kernel == "" then "warm" else "warm, " .. kernel .. " kernel"
			for _, variant in if op.allVariants then { 1, 2, 3 } else { 2 } do
				local cap = if variant == 2 then warmCap else math.min(8, warmCap)
				local run = op.setup(m, variant)
				probe.begin(0, false, true)
				run()
				local total = probe.finish()
				for index, k in Interrupt.points(total, cap, probe.visited()) do
					-- A stop after call k differs from one before call k + 1 only in what the code
					-- between them changed. Short traces get both at every call.
					check(probe, m, i, variant, k, index % 2 == 0, total, label)
					if total <= cap then
						check(probe, m, i, variant, k, index % 2 == 1, total, label)
					end
				end
			end
		end
	end

	-- First calls, which also build lazy tables and pick the kernel. Each needs new modules.
	for i, op in ops do
		if only and only ~= op.name then
			continue
		end
		local first, victim = prepared(nil, "")
		local run = op.setup(victim, 2)
		first.begin(0, false, true)
		run()
		local total = first.finish()
		for index, k in Interrupt.points(total, limit or target.cold, first.visited()) do
			local probe, m = prepared(nil, "")
			check(probe, m, i, 2, k, index % 2 == 0, total, "first call")
		end
		operations += 1
	end
	print(
		string.format(
			"%s: %d operations, %d calls with %d bytes of scratch poisoned, %d interruptions",
			name,
			operations,
			poisoned,
			scratchBytes,
			checked
		)
	)
	return operations, poisoned, checked
end

-- Sweeps the named modules, or as the arguments of the spec say: a module or "*", an operation
-- or "*", and how many points to stop each operation at.
local function run(names: { string }, args: { string })
	local operations, poisoned, checked = 0, 0, 0
	for _, name in names do
		if not args[1] or args[1] == "*" or args[1] == name then
			local only = if args[2] == "*" then nil else args[2]
			local o, p, c = sweep(assert(plans[name]), only, tonumber(args[3]))
			operations += o
			poisoned += p
			checked += c
		end
	end
	assert(operations > 0, "nothing matched")
	print(
		string.format(
			"interruption sweep passed (%d operations, %d poisoned calls, %d interruptions)",
			operations,
			poisoned,
			checked
		)
	)
end

return { run = run, sweep = sweep, aead = aead, call = call, altered = altered, filled = filled }

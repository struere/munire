--!strict
-- Test-only instrumentation for ML-KEM cleanup. Nothing here ships with Munire.
--
-- Loads `Input`, `Sha3`, `KeccakInterpreted` and `MlKem` from a source folder under Lune with
-- a `buffer` library that records every buffer they make, while loading and during each call.
-- After every call:
--   * each buffer made while loading is back to its state after load: tables unchanged, and
--     scratch (Sha3's state and padding, ML-KEM's sampling states and hash inputs) all zero;
--   * each buffer made during the call is either one the call returned or all zero;
--   * each buffer an earlier call made and did not return is still all zero, since the module
--     may work in one again;
--   * each buffer the random source handed out is all zero again.
-- `soiled` runs a call with junk in all of that scratch, as one that a script timeout stopped
-- would leave it, where only the results matter.
-- Buffers are found by when they were made, not by name, so the same check runs on the
-- minified source, whose locals Darklua renames.
--
-- Custom environments turn off native code, so never time anything here.

local fs = require("@lune/fs")
local luau = require("@lune/luau")

local MlKemScratch = {}

-- The modules' buffers in the order they make them while loading.
MlKemScratch.LAYOUT = {
	{ "Sha3 WORK", 200 },
	{ "Sha3 OTHER", 200 },
	{ "Sha3 RC", 256 },
	{ "Sha3 KMAC_NAME", 4 },
	{ "XOF_STATE", 200 },
	{ "XOF_BLOCK", 168 },
	{ "MATRIX_SEEDED", 200 },
	{ "NOISE_SEEDED", 200 },
	{ "NOISE_WORDS", 192 },
	{ "SEEDS", 64 },
	{ "MESSAGE", 32 },
	{ "FORWARD_ZETAS", 224 },
	{ "INVERSE_ZETAS", 224 },
	{ "GAMMAS", 128 },
}

export type Instrumented = {
	module: any,
	sha3: any,
	-- Makes the random source return `length` bytes instead of the number asked for, or raise.
	misbehave: (length: number?, raise: boolean?) -> (),
	kems: any,
	-- Runs `call` and returns the problems found afterwards. `keep` lists the sizes of buffers
	-- the call may keep without returning them, such as a prepared key's expansion: each must
	-- be made exactly once.
	check: (label: string, call: () -> ...any, keep: { number }?) -> { string },
	-- Runs `call` with every scratch buffer and earlier workspace full of junk, then clears them.
	soiled: (call: () -> ()) -> (),
	-- `check`, with each allocation of `call` failing in turn, as when memory runs out.
	starved: (label: string, call: () -> ...any) -> { string },
}

-- Loads the modules from `folder`, which holds them as .luau files or their minified forms,
-- or from `sources`, a table of module name to source text.
-- `kernel` forces Sha3's Keccak kernel, "buffer" or "locals"; without it the first use picks.
function MlKemScratch.load(folder: string, sources: { [string]: string }?, kernel: string?): Instrumented
	local loading = true
	local loaded: { buffer } = {}
	local during: { buffer } = {}
	local proxy = table.clone(buffer)
	local function record(made: buffer): buffer
		table.insert(if loading then loaded else during, made)
		return made
	end
	-- The number of buffers that may still be made before one fails, if any must.
	local spare: number? = nil
	proxy.create = function(size: number): buffer
		if spare then
			if spare == 0 then
				spare = nil
				error("not enough memory")
			end
			spare -= 1
		end
		return record(buffer.create(size))
	end
	proxy.fromstring = function(text: string): buffer
		return record(buffer.fromstring(text))
	end

	local cache: { [string]: any } = {}
	local function load(name: string): any
		if cache[name] == nil then
			local source = if sources and sources[name] then sources[name] else fs.readFile(`{folder}/{name}.luau`)
			local environment: { [string]: any } = { buffer = proxy }
			environment.require = function(target: string): any
				local child = string.match(target, "^%./(%w+)$")
				assert(child, `MlKemScratch: cannot require {target} from {name}`)
				return load(child :: string)
			end
			cache[name] = luau.load(source, { debugName = `{folder}/{name}.luau`, environment = environment })()
		end
		return cache[name]
	end
	local module = load("MlKem")
	if kernel then
		load("Sha3").useKernel(kernel)
	end

	-- The random source counts up from a seed, so that runs are repeatable, and remembers
	-- what it handed out.
	local handed: { buffer } = {}
	local counter = 0
	local wrongLength: number?, raising = nil, false
	local function random(n: number): buffer
		if raising then
			error("random source failed")
		end
		local out = buffer.create(wrongLength or n)
		n = buffer.len(out)
		for i = 0, n - 1 do
			counter += 1
			buffer.writeu8(out, i, (counter * 151 + 7) % 256)
		end
		table.insert(handed, out)
		return out
	end
	local kems = module.create(random)
	loading = false

	assert(
		#loaded == #MlKemScratch.LAYOUT,
		`{folder} made {#loaded} buffers while loading, expected {#MlKemScratch.LAYOUT}; update MlKemScratch.LAYOUT`
	)
	local snapshot = {}
	for index, made in loaded do
		local name, size = MlKemScratch.LAYOUT[index][1], MlKemScratch.LAYOUT[index][2]
		assert(buffer.len(made) == size, `{folder}: buffer {index} ({name}) is {buffer.len(made)} bytes, not {size}`)
		snapshot[index] = buffer.tostring(made)
	end

	local function zero(data: buffer): boolean
		for offset = 0, buffer.len(data) - 1 do
			if buffer.readu8(data, offset) ~= 0 then
				return false
			end
		end
		return true
	end

	-- Workspaces from earlier calls, held here so that the module keeps using them.
	local earlier: { buffer } = {}

	local function check(label: string, call: () -> ...any, keep: { number }?): { string }
		table.clear(during)
		table.clear(handed)
		local results = table.pack(pcall(call))
		local problems = {}
		local returned: { [buffer]: boolean } = {}
		for index = 2, results.n do
			if type(results[index]) == "buffer" then
				returned[results[index]] = true
			end
		end
		for index, made in loaded do
			if buffer.tostring(made) ~= snapshot[index] then
				table.insert(problems, `{label}: {MlKemScratch.LAYOUT[index][1]} differs from its state after load`)
			end
		end
		for index, made in earlier do
			if not zero(made) then
				table.insert(
					problems,
					`{label}: workspace {index} of an earlier call ({buffer.len(made)} bytes) is not zero`
				)
			end
		end
		local kept = if keep then table.clone(keep) else {}
		for index, made in during do
			local at = if returned[made] then nil else table.find(kept, buffer.len(made))
			if at then
				table.remove(kept, at)
			elseif not returned[made] and not zero(made) then
				table.insert(
					problems,
					`{label}: buffer {index} made during the call ({buffer.len(made)} bytes) is not zero`
				)
			elseif not returned[made] and buffer.len(made) >= 4096 then
				table.insert(earlier, made)
			end
		end
		for _, size in kept do
			table.insert(problems, `{label}: no kept buffer of {size} bytes`)
		end
		for index, made in handed do
			if not zero(made) then
				table.insert(problems, `{label}: random draw {index} ({buffer.len(made)} bytes) is not zero`)
			end
		end
		return problems
	end

	local function soiled(call: () -> ())
		local junk: { { any } } = {}
		for index, made in loaded do
			if zero(made) then
				table.insert(junk, { made, buffer.len(made) })
			elseif MlKemScratch.LAYOUT[index][1] == "Sha3 RC" then
				table.insert(junk, { made, 40 })
			end
		end
		for _, made in earlier do
			table.insert(junk, { made, buffer.len(made) })
		end
		-- Doubles of ordinary size, so that junk left in a sum shows in the result.
		for _, item in junk do
			for offset = 0, item[2] - 8, 8 do
				buffer.writef64(item[1], offset, 1001 + offset)
			end
		end
		call()
		for _, item in junk do
			buffer.fill(item[1], 0, 0, item[2])
		end
	end

	-- Fails the first allocation of `call`, then only the second, and so on until it succeeds.
	local function starved(label: string, call: () -> ...any): { string }
		local problems = {}
		for allowed = 0, 100 do
			spare = allowed
			for _, problem in check(`{label}, allocation {allowed + 1} failing`, call) do
				table.insert(problems, problem)
			end
			local reached = spare == nil
			spare = nil
			if not reached then
				if allowed == 0 then
					table.insert(problems, `{label}: allocates nothing`)
				end
				return problems
			end
		end
		error(`{label}: still failing after 100 allocations`)
	end

	local function misbehave(length: number?, raise: boolean?)
		wrongLength, raising = length, raise == true
	end

	return {
		module = module,
		sha3 = load("Sha3"),
		kems = kems,
		check = check,
		soiled = soiled,
		starved = starved,
		misbehave = misbehave,
	}
end

local function pattern(length: number, start: number): buffer
	local data = buffer.create(length)
	for offset = 0, length - 1 do
		buffer.writeu8(data, offset, (start + offset * 7) % 256)
	end
	return data
end

local function flip(data: buffer, offset: number): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data)
	buffer.writeu8(out, offset, bit32.bxor(buffer.readu8(out, offset), 1))
	return out
end

-- Runs every operation on every parameter set, interleaved, and checks the results against
-- the unmodified module in `reference`, so that a mutation cannot pass by computing nothing.
-- With `stopEarly`, returns after the first parameter set that shows a problem.
function MlKemScratch.run(instrumented: Instrumented, reference: any, stopEarly: boolean?): { string }
	local problems: { string } = {}
	local function run(label: string, call: () -> ...any, keep: { number }?)
		for _, problem in instrumented.check(label, call, keep) do
			table.insert(problems, problem)
		end
	end
	local module, kems = instrumented.module, instrumented.kems
	-- Cold start first. Until SHA-3 picks its kernel, the pick's allocation is the first of an
	-- operation, and failing it, or any allocation after it, must leave nothing behind.
	if instrumented.sha3.kernel() == nil then
		local seed = pattern(64, 41)
		for _, problem in
			instrumented.starved("cold ML-KEM-512 keyPair", function()
				return module.keyPair(module.ML_KEM_512, seed)
			end)
		do
			table.insert(problems, problem)
		end
	end
	-- The incremental XOF on its own, since inside ML-KEM a later hash also clears the scratch.
	run("SHAKE128 incremental", function()
		local sha3 = instrumented.sha3
		local state, block = buffer.create(200), buffer.create(168)
		sha3.xofStart(state, pattern(34, 3), 168, 0x1f)
		sha3.xofSqueeze(state, block, true)
		sha3.xofSqueeze(state, block, false)
		-- The second block, bytes 168 to 171 of SHAKE128, from Python hashlib.
		local first = buffer.readu32(block, 0)
		sha3.xofWipe(state)
		buffer.fill(block, 0, 0)
		if first ~= 0x6615a38a then
			table.insert(problems, `SHAKE128 incremental: wrong result {string.format("%08x", first)}`)
		end
	end)
	for _, name in { "512", "768", "1024" } do
		local set = module[`ML_KEM_{name}`]
		local refSet = reference[`ML_KEM_{name}`]
		local kem = kems[`mlkem{name}`]
		local seed = pattern(64, tonumber(name) :: number)
		local ek, dk = reference.keyPair(refSet, seed)
		local m = pattern(32, 9)
		local c, k = reference.encapsulate(refSet, ek, m)
		local function same(a: any, b: buffer, what: string)
			if type(a) ~= "buffer" or buffer.tostring(a) ~= buffer.tostring(b) then
				table.insert(problems, `ML-KEM-{name} {what}: wrong result`)
			end
		end
		run(`ML-KEM-{name} keyPair`, function()
			local a, b = module.keyPair(set, seed)
			same(a, ek, "keyPair")
			same(b, dk, "keyPair")
			return a, b
		end)
		run(`ML-KEM-{name} keyPairFromSeed string`, function()
			local a, b = kem.keyPairFromSeed(buffer.tostring(seed))
			same(a, ek, "keyPairFromSeed")
			return a, b
		end)
		run(`ML-KEM-{name} generateKeyPair`, function()
			return kem.generateKeyPair()
		end)
		run(`ML-KEM-{name} encapsulate`, function()
			local a, b = module.encapsulate(set, ek, m)
			same(a, c, "encapsulate")
			same(b, k, "encapsulate")
			return a, b
		end)
		run(`ML-KEM-{name} public encapsulate`, function()
			return kem.encapsulate(ek)
		end)
		run(`ML-KEM-{name} public encapsulate string`, function()
			return kem.encapsulate(buffer.tostring(ek))
		end)
		run(`ML-KEM-{name} rejected public key`, function()
			local a, b = kem.encapsulate(buffer.tostring(ek) .. "!")
			if a ~= nil or b ~= nil then
				table.insert(problems, `ML-KEM-{name} rejected public key: wrong result`)
			end
		end)
		run(`ML-KEM-{name} decapsulate`, function()
			local a = kem.decapsulate(dk, c)
			same(a, k, "decapsulate")
			return a
		end)
		run(`ML-KEM-{name} decapsulate string`, function()
			local a = kem.decapsulate(buffer.tostring(dk), buffer.tostring(c))
			same(a, k, "decapsulate string")
			return a
		end)
		-- Prepared keys keep one buffer, their expansion, and leave nothing else behind.
		local expansion = (set.k * set.k + set.k) * 512 + 32
		local refPrepared = reference.prepare(refSet, ek)
		run(`ML-KEM-{name} prepare`, function()
			local a = module.prepare(set, ek)
			same(a, refPrepared, "prepare")
			return a
		end)
		run(`ML-KEM-{name} encapsulatePrepared`, function()
			local a, b = module.encapsulatePrepared(set, refPrepared, m)
			same(a, c, "encapsulatePrepared")
			same(b, k, "encapsulatePrepared")
			return a, b
		end)
		-- An operation that runs out of memory has put no secret anywhere yet.
		for label, call in
			{
				keyPair = function()
					return module.keyPair(set, seed)
				end,
				encapsulate = function()
					return module.encapsulate(set, ek, m)
				end,
				encapsulatePrepared = function()
					return module.encapsulatePrepared(set, refPrepared, m)
				end,
				decapsulate = function()
					return module.decapsulate(set, dk, c)
				end,
			} :: { [string]: () -> ...any }
		do
			for _, problem in instrumented.starved(`ML-KEM-{name} {label}`, call) do
				table.insert(problems, problem)
			end
		end
		-- Whatever an interrupted call left in the scratch, the next one gives the right result.
		instrumented.soiled(function()
			local a, b = module.keyPair(set, seed)
			same(a, ek, "keyPair on soiled scratch")
			same(b, dk, "keyPair on soiled scratch")
		end)
		instrumented.soiled(function()
			local a, b = module.encapsulate(set, ek, m)
			same(a, c, "encapsulate on soiled scratch")
			same(b, k, "encapsulate on soiled scratch")
		end)
		instrumented.soiled(function()
			same(module.decapsulate(set, dk, c), k, "decapsulate on soiled scratch")
			same(
				module.decapsulate(set, dk, flip(c, 1)),
				reference.decapsulate(refSet, dk, flip(c, 1)),
				"rejection on soiled scratch"
			)
		end)
		instrumented.soiled(function()
			same(module.prepare(set, ek), refPrepared, "prepare on soiled scratch")
			local a, b = module.encapsulatePrepared(set, refPrepared, m)
			same(a, c, "encapsulatePrepared on soiled scratch")
			same(b, k, "encapsulatePrepared on soiled scratch")
			if not module.checkSecretKey(set, dk) then
				table.insert(problems, `ML-KEM-{name} checkSecretKey on soiled scratch: wrong result`)
			end
		end)
		for _, form in { "buffer", "string" } do
			local encapsulate
			run(`ML-KEM-{name} public prepare {form}`, function()
				encapsulate = kem.prepare(if form == "string" then buffer.tostring(ek) else ek)
			end, { expansion })
			run(`ML-KEM-{name} prepared encapsulator from {form}`, function()
				local a, b = encapsulate()
				local shared = reference.decapsulate(refSet, dk, a)
				same(b, shared, "prepared encapsulator")
				return a, b
			end)
			for _, length in { 0, 31, 33 } do
				instrumented.misbehave(length)
				run(`ML-KEM-{name} prepared encapsulator {length}-byte draw`, function()
					if pcall(encapsulate) then
						table.insert(problems, `ML-KEM-{name} prepared encapsulator {length}-byte draw: no error`)
					end
				end)
			end
			instrumented.misbehave(nil)
		end
		run(`ML-KEM-{name} public prepare rejected`, function()
			local overflow = buffer.tostring(ek)
			overflow = string.char(0xff, 0xff) .. string.sub(overflow, 3)
			if kem.prepare(overflow) ~= nil or kem.prepare(buffer.tostring(ek) .. "!") ~= nil then
				table.insert(problems, `ML-KEM-{name} public prepare rejected: wrong result`)
			end
		end)
		for _, at in { 0, buffer.len(c) - 1 } do
			local damaged = flip(c, at)
			local rejected = reference.decapsulate(refSet, dk, damaged)
			run(`ML-KEM-{name} implicit rejection at {at}`, function()
				local a = kem.decapsulate(dk, damaged)
				same(a, rejected, "implicit rejection")
				return a
			end)
		end
		-- Mistakes in the arguments raise before anything is copied.
		local function expectError(label: string, call: () -> ())
			run(label, function()
				local ok = pcall(call)
				if ok then
					table.insert(problems, `{label}: no error`)
				end
			end)
		end
		expectError(`ML-KEM-{name} short seed string`, function()
			kem.keyPairFromSeed(string.rep("s", 63))
		end)
		expectError(`ML-KEM-{name} short secret key string`, function()
			kem.decapsulate(string.rep("s", buffer.len(dk) - 1), c)
		end)
		expectError(`ML-KEM-{name} secret key string with a bad ciphertext`, function()
			kem.decapsulate(buffer.tostring(dk), false :: any)
		end)
		-- A random source that returns the wrong number of bytes, or raises.
		for _, length in { 0, 31, 63, 65 } do
			instrumented.misbehave(length)
			expectError(`ML-KEM-{name} {length}-byte key generation draw`, function()
				kem.generateKeyPair()
			end)
			expectError(`ML-KEM-{name} {length}-byte encapsulation draw`, function()
				kem.encapsulate(buffer.tostring(ek))
			end)
		end
		instrumented.misbehave(nil, true)
		expectError(`ML-KEM-{name} raising random source`, function()
			kem.encapsulate(buffer.tostring(ek))
		end)
		instrumented.misbehave(nil)
		local broken = flip(dk, buffer.len(dk) - 40)
		run(`ML-KEM-{name} hash check`, function()
			return kem.decapsulate(buffer.tostring(broken), buffer.tostring(c))
		end)
		run(`ML-KEM-{name} checkSecretKey`, function()
			if not module.checkSecretKey(set, dk) then
				table.insert(problems, `ML-KEM-{name} checkSecretKey: wrong result`)
			end
		end)
		if stopEarly and #problems > 0 then
			break
		end
	end
	return problems
end

return MlKemScratch

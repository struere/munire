--!strict
-- Test-only instrumentation for ML-DSA cleanup. Nothing here ships with Munire.
--
-- Loads `Input`, `Sha3`, `KeccakInterpreted` and `MlDsa` from a source folder under Lune with
-- a `buffer` library that records every buffer they make, while loading and during each call.
-- After every call:
--   * each buffer made while loading is back to its state after load: tables unchanged, and
--     scratch (Sha3's state and padding, ML-DSA's sampling state and inputs)
--     all zero;
--   * each buffer made during the call is either one the call returned or all zero;
--   * each buffer an earlier call made and did not return is still all zero, since the module
--     may work in one again;
--   * each buffer the random source handed out is all zero again.
-- That holds for calls that raise too. `starved` makes each allocation of a call fail in turn.
-- `soiled` runs a call with junk in all of that scratch, as one that a script timeout stopped
-- would leave it, where only the results matter.
-- Buffers are found by when they were made, not by name, so the same check runs on the
-- minified source, whose locals Darklua renames.

local fs = require("@lune/fs")
local luau = require("@lune/luau")

local MlDsaScratch = {}

MlDsaScratch.LAYOUT = {
	{ "Sha3 WORK", 200 },
	{ "Sha3 OTHER", 200 },
	{ "Sha3 RC", 256 },
	{ "Sha3 KMAC_NAME", 4 },
	{ "XOF_STATE", 200 },
	{ "BLOCK128", 168 },
	{ "BLOCK256", 136 },
	{ "MATRIX_SEEDED", 200 },
	{ "PRIVATE_SEEDED", 200 },
	{ "SAMPLED", 640 },
	{ "SEEDS", 128 },
	{ "FORWARD_ZETAS", 5504 },
	{ "INVERSE_ZETAS", 1920 },
	{ "EMPTY", 0 },
}

export type Instrumented = {
	module: any,
	sha3: any,
	misbehave: (length: number?, raise: boolean?) -> (),
	dsas: any,
	-- `keep` lists the sizes of buffers the call may keep without returning them, such as a
	-- prepared key's expansion: each must be made exactly once.
	check: (label: string, call: () -> ...any, keep: { number }?) -> { string },
	-- Runs `call` with every scratch buffer and earlier workspace full of junk, then clears them.
	soiled: (call: () -> ()) -> (),
	-- `check`, with each allocation of `call` failing in turn, as when memory runs out.
	starved: (label: string, call: () -> ...any) -> { string },
}

-- Loads the modules from `folder`, or from `sources`, a table of module name to source text.
-- `kernel` forces Sha3's Keccak kernel, "buffer" or "locals"; without it the first use picks.
function MlDsaScratch.load(folder: string, sources: { [string]: string }?, kernel: string?): Instrumented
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
				assert(child, `MlDsaScratch: cannot require {target} from {name}`)
				return load(child :: string)
			end
			cache[name] = luau.load(source, { debugName = `{folder}/{name}.luau`, environment = environment })()
		end
		return cache[name]
	end
	local module = load("MlDsa")
	if kernel then
		load("Sha3").useKernel(kernel)
	end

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
			buffer.writeu8(out, i, (counter * 137 + 11) % 256)
		end
		table.insert(handed, out)
		return out
	end
	local dsas = module.create(random)
	loading = false

	assert(
		#loaded == #MlDsaScratch.LAYOUT,
		`{folder} made {#loaded} buffers while loading, expected {#MlDsaScratch.LAYOUT}; update MlDsaScratch.LAYOUT`
	)
	local snapshot = {}
	for index, made in loaded do
		local name, size = MlDsaScratch.LAYOUT[index][1], MlDsaScratch.LAYOUT[index][2]
		assert(buffer.len(made) == size, `{folder}: buffer {index} ({name}) is {buffer.len(made)} bytes, not {size}`)
		snapshot[index] = buffer.tostring(made)
	end

	local function zero(data: buffer): boolean
		local size = buffer.len(data)
		for offset = 0, size - 8, 8 do
			if buffer.readu32(data, offset) ~= 0 or buffer.readu32(data, offset + 4) ~= 0 then
				return false
			end
		end
		for offset = size - size % 8, size - 1 do
			if buffer.readu8(data, offset) ~= 0 then
				return false
			end
		end
		return true
	end
	-- Large buffers from earlier calls, held here so that the module keeps using them.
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
				table.insert(problems, `{label}: {MlDsaScratch.LAYOUT[index][1]} differs from its state after load`)
			end
		end
		for index, made in earlier do
			if not zero(made) then
				table.insert(
					problems,
					`{label}: large buffer {index} of an earlier call ({buffer.len(made)} bytes) is not zero`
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
			elseif not returned[made] and buffer.len(made) >= 2048 then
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
			elseif MlDsaScratch.LAYOUT[index][1] == "Sha3 RC" then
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
		dsas = dsas,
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

local function copy(data: buffer): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data)
	return out
end

function MlDsaScratch.run(instrumented: Instrumented, reference: any, stopEarly: boolean?): { string }
	local problems: { string } = {}
	local function run(label: string, call: () -> ...any, keep: { number }?)
		if stopEarly and #problems > 0 then
			return
		end
		for _, problem in instrumented.check(label, call, keep) do
			table.insert(problems, problem)
		end
	end
	local module, dsas = instrumented.module, instrumented.dsas
	-- Cold start first. Until SHA-3 picks its kernel, the pick's allocation is the first of an
	-- operation, and failing it, or any allocation after it, must leave nothing behind.
	if instrumented.sha3.kernel() == nil then
		local seed = pattern(32, 41)
		for _, problem in
			instrumented.starved("cold ML-DSA-44 keyPair", function()
				return module.keyPair(module.ML_DSA_44, seed)
			end)
		do
			table.insert(problems, problem)
		end
	end

	run("SHAKE128 incremental", function()
		local sha3 = instrumented.sha3
		local state, block = buffer.create(200), buffer.create(168)
		sha3.xofStart(state, pattern(34, 3), 168, 0x1f)
		sha3.xofSqueeze(state, block, true)
		sha3.xofSqueeze(state, block, false)
		local first = buffer.readu32(block, 0)
		sha3.xofWipe(state)
		buffer.fill(block, 0, 0)
		if first ~= 0x6615a38a then
			table.insert(problems, `SHAKE128 incremental: wrong result {string.format("%08x", first)}`)
		end
	end)

	for _, name in { "44", "65", "87" } do
		local set = module[`ML_DSA_{name}`]
		local refSet = reference[`ML_DSA_{name}`]
		local dsa = dsas[`mldsa{name}`]
		local seed = pattern(32, tonumber(name) :: number)
		local msg = pattern(29, 5)
		local ctx = pattern(9, 17)
		-- Chosen so that the first sign accepts on its first pass, so that an omitted wipe is
		-- seen before a second pass would overwrite it.
		local rnd = pattern(32, if name == "44" then 68 elseif name == "65" then 61 else 73)
		local pk, sk = reference.keyPair(refSet, seed)
		local sig = reference.sign(refSet, sk, msg, ctx, rnd)

		local function same(a: any, b: buffer, what: string)
			if type(a) ~= "buffer" or buffer.tostring(a) ~= buffer.tostring(b) then
				table.insert(problems, `ML-DSA-{name} {what}: wrong result`)
			end
		end

		run(`ML-DSA-{name} keyPair`, function()
			local a, b = module.keyPair(set, seed)
			same(a, pk, "keyPair")
			same(b, sk, "keyPair")
			return a, b
		end)
		run(`ML-DSA-{name} keyPairFromSeed string`, function()
			local a, b = dsa.keyPairFromSeed(buffer.tostring(seed))
			same(a, pk, "keyPairFromSeed")
			same(b, sk, "keyPairFromSeed")
			return a, b
		end)
		run(`ML-DSA-{name} generateKeyPair`, function()
			return dsa.generateKeyPair()
		end)
		run(`ML-DSA-{name} deterministic sign`, function()
			local a = module.sign(set, sk, msg, ctx, rnd)
			same(a, sig, "sign")
			return a
		end)
		run(`ML-DSA-{name} public sign buffer`, function()
			local a = dsa.sign(sk, msg, ctx)
			if not reference.verify(refSet, pk, msg, ctx, a) then
				table.insert(problems, `ML-DSA-{name} public sign buffer: invalid signature`)
			end
			return a
		end)
		run(`ML-DSA-{name} public sign strings`, function()
			local a = dsa.sign(buffer.tostring(sk), buffer.tostring(msg), buffer.tostring(ctx))
			if not reference.verify(refSet, pk, msg, ctx, a) then
				table.insert(problems, `ML-DSA-{name} public sign strings: invalid signature`)
			end
			return a
		end)
		run(`ML-DSA-{name} verify buffer`, function()
			if not dsa.verify(pk, msg, sig, ctx) then
				table.insert(problems, `ML-DSA-{name} verify buffer: rejected valid signature`)
			end
		end)
		run(`ML-DSA-{name} verify strings`, function()
			if
				not dsa.verify(buffer.tostring(pk), buffer.tostring(msg), buffer.tostring(sig), buffer.tostring(ctx))
			then
				table.insert(problems, `ML-DSA-{name} verify strings: rejected valid signature`)
			end
		end)
		-- Prepared keys keep one buffer, their expansion, and leave nothing else behind.
		local expansion = (set.k * set.l + set.k) * 1024 + 64
		local refPrepared = reference.prepare(refSet, pk)
		run(`ML-DSA-{name} prepare`, function()
			local a = module.prepare(set, pk)
			same(a, refPrepared, "prepare")
			return a
		end)
		run(`ML-DSA-{name} verify prepared`, function()
			if not module.verify(set, refPrepared, msg, ctx, sig, refPrepared) then
				table.insert(problems, `ML-DSA-{name} verify prepared: rejected valid signature`)
			end
		end)
		for _, form in { "buffer", "string" } do
			local verify
			run(`ML-DSA-{name} public prepare {form}`, function()
				verify = dsa.prepare(if form == "string" then buffer.tostring(pk) else pk)
			end, { expansion })
			run(`ML-DSA-{name} prepared verifier from {form}, buffers`, function()
				if not verify(msg, sig, ctx) then
					table.insert(problems, `ML-DSA-{name} prepared verifier: rejected valid signature`)
				end
			end)
			run(`ML-DSA-{name} prepared verifier from {form}, strings`, function()
				if not verify(buffer.tostring(msg), buffer.tostring(sig), buffer.tostring(ctx)) then
					table.insert(problems, `ML-DSA-{name} prepared verifier strings: rejected valid signature`)
				end
			end)
			run(`ML-DSA-{name} prepared verifier from {form}, wrong challenge`, function()
				local bad = buffer.tostring(sig)
				bad = string.char(bit32.bxor(string.byte(bad, 1), 1)) .. string.sub(bad, 2)
				if verify(buffer.tostring(msg), bad, buffer.tostring(ctx)) then
					table.insert(problems, `ML-DSA-{name} prepared verifier: accepted wrong challenge`)
				end
			end)
		end
		run(`ML-DSA-{name} public prepare rejected`, function()
			if dsa.prepare(buffer.tostring(pk) .. "!") ~= nil then
				table.insert(problems, `ML-DSA-{name} public prepare rejected: wrong result`)
			end
		end)
		-- Rejected signature Paths: wrong challenge, z norm violation, and partial malformed hints.
		run(`ML-DSA-{name} verify wrong challenge`, function()
			local bad = copy(sig)
			buffer.writeu8(bad, 0, bit32.bxor(buffer.readu8(bad, 0), 1))
			if dsa.verify(pk, msg, bad, ctx) then
				table.insert(problems, `ML-DSA-{name} verify wrong challenge: accepted`)
			end
		end)
		run(`ML-DSA-{name} verify z overflow`, function()
			local bad = copy(sig)
			local zAt = set.challengeSize
			buffer.writeu16(bad, zAt, 0)
			buffer.writeu8(bad, zAt + 2, 0)
			if dsa.verify(pk, msg, bad, ctx) then
				table.insert(problems, `ML-DSA-{name} verify z overflow: accepted`)
			end
		end)
		run(`ML-DSA-{name} verify malformed hints after writing one`, function()
			local bad = copy(sig)
			local hintAt = set.challengeSize + 32 * set.l * set.zBits
			buffer.fill(bad, hintAt, 0, set.omega + set.k)
			buffer.writeu8(bad, hintAt, 9)
			buffer.writeu8(bad, hintAt + 1, 3)
			for i = 0, set.k - 1 do
				buffer.writeu8(bad, hintAt + set.omega + i, 2)
			end
			if dsa.verify(pk, msg, bad, ctx) then
				table.insert(problems, `ML-DSA-{name} verify malformed hints: accepted`)
			end
		end)

		local function expectError(label: string, call: () -> ())
			run(label, function()
				local ok = pcall(call)
				if ok then
					table.insert(problems, `{label}: no error`)
				end
			end)
		end

		-- `sign` raises on these before it puts a secret in the workspace or anywhere else.
		for _, length in { 0, 31 } do
			expectError(`ML-DSA-{name} sign with {length} random bytes`, function()
				module.sign(set, sk, msg, ctx, pattern(length, 3))
			end)
		end
		expectError(`ML-DSA-{name} sign of a message that is no buffer`, function()
			module.sign(set, sk, false :: any, ctx, rnd)
		end)
		expectError(`ML-DSA-{name} keyPair from a short seed`, function()
			module.keyPair(set, pattern(31, 3))
		end)
		if not (stopEarly and #problems > 0) then
			for label, call in
				{
					keyPair = function()
						return module.keyPair(set, seed)
					end,
					sign = function()
						return module.sign(set, sk, msg, ctx, rnd)
					end,
				} :: { [string]: () -> ...any }
			do
				for _, problem in instrumented.starved(`ML-DSA-{name} {label}`, call) do
					table.insert(problems, problem)
				end
			end
			-- Whatever an interrupted call left in the scratch, the next one gives the right result.
			instrumented.soiled(function()
				local a, b = module.keyPair(set, seed)
				same(a, pk, "keyPair on soiled scratch")
				same(b, sk, "keyPair on soiled scratch")
			end)
			instrumented.soiled(function()
				same(module.sign(set, sk, msg, ctx, rnd), sig, "sign on soiled scratch")
			end)
			instrumented.soiled(function()
				if not module.verify(set, pk, msg, ctx, sig) then
					table.insert(problems, `ML-DSA-{name} verify on soiled scratch: rejected valid signature`)
				end
			end)
			instrumented.soiled(function()
				same(module.prepare(set, pk), refPrepared, "prepare on soiled scratch")
				if not module.verify(set, refPrepared, msg, ctx, sig, refPrepared) then
					table.insert(problems, `ML-DSA-{name} verify prepared on soiled scratch: rejected valid signature`)
				end
			end)
		end

		-- Damaged secret key string must wipe both rnd and the copied sk buffer before raising.
		local broken = copy(sk)
		buffer.writeu16(broken, 128, 0xffff)
		expectError(`ML-DSA-{name} damaged secret key string`, function()
			dsa.sign(buffer.tostring(broken), buffer.tostring(msg), buffer.tostring(ctx))
		end)
		expectError(`ML-DSA-{name} short seed string`, function()
			dsa.keyPairFromSeed(string.rep("s", 31))
		end)
		expectError(`ML-DSA-{name} short secret key string`, function()
			dsa.sign(string.rep("s", buffer.len(sk) - 1), msg)
		end)
		expectError(`ML-DSA-{name} secret key string with overlong context`, function()
			dsa.sign(buffer.tostring(sk), buffer.tostring(msg), string.rep("c", 256))
		end)
		expectError(`ML-DSA-{name} secret key string with bad message`, function()
			dsa.sign(buffer.tostring(sk), false :: any)
		end)

		for _, length in { 0, 31, 33, 64 } do
			instrumented.misbehave(length)
			expectError(`ML-DSA-{name} {length}-byte key generation draw`, function()
				dsa.generateKeyPair()
			end)
			expectError(`ML-DSA-{name} {length}-byte sign draw`, function()
				dsa.sign(buffer.tostring(sk), buffer.tostring(msg))
			end)
		end
		instrumented.misbehave(nil, true)
		expectError(`ML-DSA-{name} raising random source`, function()
			dsa.sign(buffer.tostring(sk), buffer.tostring(msg))
		end)
		expectError(`ML-DSA-{name} raising random source for a key`, function()
			dsa.generateKeyPair()
		end)
		instrumented.misbehave(nil)

		if stopEarly and #problems > 0 then
			break
		end
	end
	return problems
end

return MlDsaScratch

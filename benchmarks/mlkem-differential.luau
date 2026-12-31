--!strict
-- ML-KEM against rbx-cryptography 6.1.0, both ways, then timings. Run after
-- benchmarks/prepare.py, pinned on Windows:
--   luau [--codegen] -O2 benchmarks/mlkem-differential.luau -a [rounds] [older or -] [previous MlKem path]
-- Keys made by one library are encapsulated by the other and decapsulated by the first, and
-- both must give the same implicit-rejection secret. `older` is an optional path, relative to
-- this file, to another copy with KeyGen, Encapsulate and Decapsulate tables per set, such as
-- the one Sensation Hub carried; it is checked the same way and timed for ML-KEM-512.
local MlKem = require("../src/MlKem")
local load = require
local Reference = load("../build/compat/Verification/MLKEM")

local arguments: { string? } = { ... }
local rounds = tonumber(arguments[1] or "25") :: number
local Older: any = if arguments[2] and arguments[2] ~= "-" then load(arguments[2] :: string) else nil

-- Optional snapshot of Munire for paired regression measurements.
local previous: any = if arguments[3] then load(arguments[3] :: string) else nil
local seed = 4242
local function pattern(n: number): buffer
	local b = buffer.create(n)
	for i = 0, n - 1 do
		seed = (1664525 * seed + 1013904223) % 4294967296
		buffer.writeu8(b, i, bit32.rshift(seed, 24))
	end
	return b
end
local function same(a: buffer, b: buffer): boolean
	return buffer.tostring(a) == buffer.tostring(b)
end
local function join(a: buffer, b: buffer): buffer
	local out = buffer.create(64)
	buffer.copy(out, 0, a)
	buffer.copy(out, 32, b)
	return out
end

local SETS: { { any } } = {
	{ "ML-KEM-512", MlKem.ML_KEM_512, Reference.MLKEM512, Older and Older.MLKEM_512 },
	{ "ML-KEM-768", MlKem.ML_KEM_768, Reference.MLKEM768, Older and Older.MLKEM_768 },
	{ "ML-KEM-1024", MlKem.ML_KEM_1024, Reference.MLKEM1024, Older and Older.MLKEM_1024 },
}

for _, row in SETS do
	local name, set, ref, older = row[1], row[2], row[3], row[4]
	for i = 1, 16 do
		local d, z, m = pattern(32), pattern(32), pattern(32)
		-- Munire keys, reference encapsulation, Munire decapsulation.
		local ek, dk = MlKem.keyPair(set, join(d, z))
		local refEk, refDk = ref.KeyGen(d, z)
		assert(same(ek, refEk) and same(dk, refDk), `{name} key generation differs`)
		local c, k = assert(ref.NewEncapsulationKey(ek)).EncapsulateWithSeed(m)
		assert(same(MlKem.decapsulate(set, dk, c), k), `{name} Munire cannot decapsulate the reference`)
		-- Reference keys, Munire encapsulation, reference decapsulation.
		local c2, k2 = MlKem.encapsulate(set, refEk, m)
		assert(same(c2, c) and same(k2, k), `{name} encapsulation differs`)
		local refShared = assert(ref.NewDecapsulationKey(refDk).Decapsulate(c2))
		assert(same(refShared, k2), `{name} reference cannot decapsulate Munire`)
		-- Both reject a damaged ciphertext the same way.
		local damaged = buffer.create(buffer.len(c))
		buffer.copy(damaged, 0, c)
		local at = (i * 97) % buffer.len(c)
		buffer.writeu8(damaged, at, bit32.bxor(buffer.readu8(damaged, at), 2 ^ (i % 8)))
		local mine = MlKem.decapsulate(set, dk, damaged)
		local theirs = assert(ref.NewDecapsulationKey(refDk).Decapsulate(damaged))
		assert(same(mine, theirs) and not same(mine, k), `{name} implicit rejection differs`)
		if previous then
			local oldEk, oldDk = previous.keyPair(set, join(d, z))
			local oldC, oldK = previous.encapsulate(set, oldEk, m)
			assert(same(oldEk, ek) and same(oldDk, dk) and same(oldC, c) and same(oldK, k))
			assert(same(previous.decapsulate(set, oldDk, c), k))
			assert(same(previous.decapsulate(set, oldDk, damaged), mine))
		end
		if older then
			local oldEk, oldDk = older.KeyGen(d, z)
			assert(same(oldEk, ek) and same(oldDk, dk), `{name} older key generation differs`)
			local oldC, oldK = older.Encapsulate(m, ek)
			assert(same(oldC, c) and same(oldK, k), `{name} older encapsulation differs`)
			assert(same(older.Decapsulate(c, dk), k), `{name} older decapsulation differs`)
		end
	end
	print(`{name}: 16 keys agree in both directions, including implicit rejection`)
end

local function quantile(sorted: { number }, q: number): number
	local position = 1 + (#sorted - 1) * q
	local low = math.floor(position)
	local high = math.min(low + 1, #sorted)
	return sorted[low] + (sorted[high] - sorted[low]) * (position - low)
end

type Op = { name: string, set: string, runs: { [string]: () -> () } }
local ops: { Op } = {}
for _, row in SETS do
	local name, set, ref, older = row[1], row[2], row[3], row[4]
	local d, z, m = pattern(32), pattern(32), pattern(32)
	local s = join(d, z)
	local ek, dk = MlKem.keyPair(set, s)
	local c, shared = MlKem.encapsulate(set, ek, m)
	if previous then
		local oldEk, oldDk = previous.keyPair(set, s)
		local oldC, oldK = previous.encapsulate(set, oldEk, m)
		assert(same(ek, oldEk) and same(dk, oldDk) and same(c, oldC) and same(shared, oldK))
		assert(same(MlKem.decapsulate(set, dk, c), oldK) and same(previous.decapsulate(set, dk, c), oldK))
		local function pair(label: string, run: (any) -> ())
			table.insert(ops, {
				name = label,
				set = name,
				runs = {
					munire = function()
						run(MlKem)
					end,
					previous = function()
						run(previous)
					end,
				},
			})
		end
		pair("key generation", function(api)
			api.keyPair(set, s)
		end)
		pair("encapsulation", function(api)
			api.encapsulate(set, ek, m)
		end)
		pair("decapsulation", function(api)
			api.decapsulate(set, dk, c)
		end)
		pair("exchange", function(api)
			local e, k = api.keyPair(set, s)
			local cc = api.encapsulate(set, e, m)
			api.decapsulate(set, k, cc)
		end)
		continue
	end
	local refEncaps = assert(ref.NewEncapsulationKey(ek))
	local refDecaps = ref.NewDecapsulationKey(dk)
	-- The reference's key objects expand the matrix once and keep it. Munire does so only for a
	-- prepared public key. The plain rows build them inside the timed call, as a single
	-- exchange would. The "kept key" rows reuse them, and Munire's prepared key for
	-- encapsulation. Munire keeps nothing for decapsulation.
	local prepared = MlKem.prepare(set, ek)
	local preparedC, preparedK = MlKem.encapsulatePrepared(set, prepared, m)
	assert(same(preparedC, c) and same(preparedK, shared), `{name} prepared encapsulation differs`)
	local exchange: { [string]: () -> () } = {
		munire = function()
			local e, k = MlKem.keyPair(set, s)
			local cc = MlKem.encapsulate(set, e, m)
			MlKem.decapsulate(set, k, cc)
		end,
		reference = function()
			local e, k = ref.KeyGen(d, z)
			local cc = assert(ref.NewEncapsulationKey(e)).EncapsulateWithSeed(m)
			ref.NewDecapsulationKey(k).Decapsulate(cc)
		end,
	}
	if older and name == "ML-KEM-512" then
		exchange.older = function()
			local e, k = older.KeyGen(d, z)
			local cc = older.Encapsulate(m, e)
			older.Decapsulate(cc, k)
		end
	end
	table.insert(ops, {
		name = "key generation",
		set = name,
		runs = {
			munire = function()
				MlKem.keyPair(set, s)
			end,
			reference = function()
				ref.KeyGen(d, z)
			end,
		},
	})
	table.insert(ops, {
		name = "encapsulation",
		set = name,
		runs = {
			munire = function()
				MlKem.encapsulate(set, ek, m)
			end,
			reference = function()
				assert(ref.NewEncapsulationKey(ek)).EncapsulateWithSeed(m)
			end,
		},
	})
	table.insert(ops, {
		name = "decapsulation",
		set = name,
		runs = {
			munire = function()
				MlKem.decapsulate(set, dk, c)
			end,
			reference = function()
				ref.NewDecapsulationKey(dk).Decapsulate(c)
			end,
		},
	})
	table.insert(ops, { name = "exchange", set = name, runs = exchange })
	table.insert(ops, {
		name = "key preparation",
		set = name,
		runs = {
			munire = function()
				MlKem.prepare(set, ek)
			end,
			reference = function()
				assert(ref.NewEncapsulationKey(ek))
			end,
		},
	})
	table.insert(ops, {
		name = "encapsulation with kept key",
		set = name,
		runs = {
			munire = function()
				MlKem.encapsulatePrepared(set, prepared, m)
			end,
			reference = function()
				refEncaps.EncapsulateWithSeed(m)
			end,
		},
	})
	table.insert(ops, {
		name = "decapsulation with kept key",
		set = name,
		runs = {
			munire = function()
				MlKem.decapsulate(set, dk, c)
			end,
			reference = function()
				refDecaps.Decapsulate(c)
			end,
		},
	})
end

-- CSV: set, operation, library, median, first quartile, third quartile, in microseconds.
print("set,operation,library,median_us,q1_us,q3_us")
for _, op in ops do
	local names: { string } = {}
	for library in op.runs do
		table.insert(names, library)
	end
	table.sort(names)
	local samples: { [string]: { number } } = {}
	for _, library in names do
		samples[library] = {}
		op.runs[library]()
	end
	-- Rotate the order each round so neither library always runs first.
	for round = 1, rounds do
		for offset = 0, #names - 1 do
			local library = names[(round + offset) % #names + 1]
			local start = os.clock()
			op.runs[library]()
			table.insert(samples[library], os.clock() - start)
		end
	end
	for _, library in names do
		local sorted = samples[library]
		table.sort(sorted)
		print(
			string.format(
				"%s,%s,%s,%.2f,%.2f,%.2f",
				op.set,
				op.name,
				library,
				quantile(sorted, 0.5) * 1e6,
				quantile(sorted, 0.25) * 1e6,
				quantile(sorted, 0.75) * 1e6
			)
		)
	end
end

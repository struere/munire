--!strict
-- ML-DSA against rbx-cryptography 6.1.0, both ways, then timings. Run after
-- benchmarks/prepare.py, pinned on Windows:
--   luau [--codegen] -O2 benchmarks/mldsa-differential.luau -a [rounds] [previous module path relative to benchmarks/]
-- Keys must match, each library must accept the other's signatures, deterministic signatures
-- must match, and both must reject a damaged one.
local MlDsa = require("../src/MlDsa")
local load = require
local Reference = load("../build/compat/Verification/MLDSA")

local arguments: { string? } = { ... }
local rounds = tonumber(arguments[1] or "15") :: number

-- With a prior MlDsa module, retain the reference preflight and time the
-- prior implementation in place of the reference on identical inputs.
local previous = if arguments[2] then load(arguments[2] :: string) else nil
local seed = 777
local function pattern(n: number): buffer
	local b = buffer.create(n)
	for i = 0, n - 1 do
		seed = (1664525 * seed + 1013904223) % 4294967296
		buffer.writeu8(b, i, bit32.rshift(seed, 24))
	end
	return b
end
local function same(a: buffer?, b: buffer?): boolean
	return a ~= nil and b ~= nil and buffer.tostring(a) == buffer.tostring(b)
end

local SETS: { { any } } = {
	{ "ML-DSA-44", MlDsa.ML_DSA_44, Reference.MLDSA44 },
	{ "ML-DSA-65", MlDsa.ML_DSA_65, Reference.MLDSA65 },
	{ "ML-DSA-87", MlDsa.ML_DSA_87, Reference.MLDSA87 },
}

for index, row in SETS do
	local name, set, ref = row[1], row[2], row[3]
	local old = if previous then ({ previous.ML_DSA_44, previous.ML_DSA_65, previous.ML_DSA_87 })[index] else nil
	for i = 1, 8 do
		local xi = pattern(32)
		local message, context, rnd = pattern(i * 37), pattern(i * 5 % 40), pattern(32)
		local pk, sk = MlDsa.keyPair(set, xi)
		local refPk, refSk = ref.KeyGen(xi)
		assert(same(pk, refPk) and same(sk, refSk), `{name} key generation differs`)
		local signer = assert(ref.NewSigner(sk))
		local verifier = assert(ref.NewVerifier(pk))
		local mine = MlDsa.sign(set, sk, message, context, rnd)
		local theirs = assert(signer.SignWithRandom(message, rnd, context))
		assert(same(mine, theirs), `{name} hedged signatures differ`)
		if previous then
			local oldPk, oldSk = previous.keyPair(old, xi)
			assert(same(oldPk, pk) and same(oldSk, sk))
			assert(same(previous.sign(old, sk, message, context, rnd), mine))
			assert(previous.verify(old, pk, message, context, mine))
		end
		local zero = buffer.create(32)
		assert(same(MlDsa.sign(set, sk, message, context, zero), signer.SignDeterministic(message, context)))
		assert(MlDsa.verify(set, pk, message, context, theirs), `{name} Munire rejects the reference`)
		assert(verifier.Verify(message, mine, context), `{name} the reference rejects Munire`)
		local damaged = buffer.create(buffer.len(mine))
		buffer.copy(damaged, 0, mine)
		local at = (i * 211) % buffer.len(mine)
		buffer.writeu8(damaged, at, bit32.bxor(buffer.readu8(damaged, at), 2 ^ (i % 8)))
		assert(not MlDsa.verify(set, pk, message, context, damaged), `{name} Munire accepts a damaged signature`)
		assert(not verifier.Verify(message, damaged, context), `{name} the reference accepts a damaged one`)
	end
	print(`{name}: 8 keys agree, signatures match and verify both ways, damage rejected by both`)
end

local function quantile(sorted: { number }, q: number): number
	local position = 1 + (#sorted - 1) * q
	local low = math.floor(position)
	local high = math.min(low + 1, #sorted)
	return sorted[low] + (sorted[high] - sorted[low]) * (position - low)
end

-- The reference keeps an expanded matrix in its signer and verifier objects. The plain rows build
-- them inside the timed call, as Munire's single calls do. The "kept key" rows reuse them, and
-- Munire's prepared key for verification. Munire keeps nothing for signing.
print("set,operation,library,median_us,q1_us,q3_us")
for index, row in SETS do
	local name, set, ref = row[1], row[2], row[3]
	local old = if previous then ({ previous.ML_DSA_44, previous.ML_DSA_65, previous.ML_DSA_87 })[index] else nil
	local xi, message, context, rnd = pattern(32), pattern(100), pattern(8), pattern(32)
	local pk, sk = MlDsa.keyPair(set, xi)
	local signature = MlDsa.sign(set, sk, message, context, rnd)
	local refSigner = assert(ref.NewSigner(sk))
	local refVerifier = assert(ref.NewVerifier(pk))
	local prepared = MlDsa.prepare(set, pk)
	assert(MlDsa.verify(set, prepared, message, context, signature, prepared), `{name} prepared verification`)
	local ops: { { any } } = {
		{
			"key generation",
			function()
				MlDsa.keyPair(set, xi)
			end,
			function()
				ref.KeyGen(xi)
			end,
		},
		{
			"signing",
			function()
				MlDsa.sign(set, sk, message, context, rnd)
			end,
			function()
				assert(ref.NewSigner(sk)).SignWithRandom(message, rnd, context)
			end,
		},
		{
			"verification",
			function()
				MlDsa.verify(set, pk, message, context, signature)
			end,
			function()
				assert(ref.NewVerifier(pk)).Verify(message, signature, context)
			end,
		},
		{
			"signing with kept key",
			function()
				MlDsa.sign(set, sk, message, context, rnd)
			end,
			function()
				refSigner.SignWithRandom(message, rnd, context)
			end,
		},
		{
			"key preparation",
			function()
				MlDsa.prepare(set, pk)
			end,
			function()
				assert(ref.NewVerifier(pk))
			end,
		},
		{
			"verification with kept key",
			function()
				MlDsa.verify(set, prepared, message, context, signature, prepared)
			end,
			function()
				refVerifier.Verify(message, signature, context)
			end,
		},
	}
	if previous then
		local oldPk, oldSk = previous.keyPair(old, xi)
		assert(same(oldPk, pk) and same(oldSk, sk))
		assert(same(previous.sign(old, sk, message, context, rnd), signature))
		assert(previous.verify(old, pk, message, context, signature))
		ops[1][3] = function()
			previous.keyPair(old, xi)
		end
		ops[2][3] = function()
			previous.sign(old, sk, message, context, rnd)
		end
		ops[3][3] = function()
			previous.verify(old, pk, message, context, signature)
		end
		ops = { ops[1], ops[2], ops[3] }
	end
	for _, op in ops do
		local mine: { number }, theirs: { number } = {}, {}
		op[2]()
		op[3]()
		for round = 1, rounds do
			local first, second = op[2], op[3]
			if round % 2 == 0 then
				first, second = second, first
			end
			local start = os.clock()
			first()
			local a = os.clock() - start
			start = os.clock()
			second()
			local b = os.clock() - start
			table.insert(if round % 2 == 0 then theirs else mine, a)
			table.insert(if round % 2 == 0 then mine else theirs, b)
		end
		table.sort(mine)
		table.sort(theirs)
		for _, entry in
			{
				{ label = "munire", list = mine },
				{ label = if previous then "previous" else "reference", list = theirs },
			}
		do
			local list = entry.list
			print(
				string.format(
					"%s,%s,%s,%.2f,%.2f,%.2f",
					name,
					op[1],
					entry.label,
					quantile(list, 0.5) * 1e6,
					quantile(list, 0.25) * 1e6,
					quantile(list, 0.75) * 1e6
				)
			)
		end
	end
end

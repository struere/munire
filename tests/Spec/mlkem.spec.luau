--!strict
-- ML-KEM (FIPS 203): NIST ACVP and Wycheproof vectors, an independent Rust implementation,
-- the public API's argument checks and error rules, and Munire's own guarantees.
-- mlkem-tamper.spec.luau alters every byte of a ciphertext, and mlkem-arith.spec.luau checks
-- the arithmetic over its input ranges.
local M = require("../../src")
local MlKem = require("../../src/MlKem")
local Acvp = require("./vectors/mlkem_acvp")
local Wycheproof = require("./vectors/wycheproof_mlkem")
local Rust = require("../Interop/mlkem_kat_vectors")

local hex, unhex = M.encoding.hex, M.encoding.unhex
type Kem = typeof(M.mlkem512)

local SETS: { [number]: { set: MlKem.Set, kem: Kem, name: string } } = {
	[512] = { set = MlKem.ML_KEM_512, kem = M.mlkem512, name = "mlkem512" },
	[768] = { set = MlKem.ML_KEM_768, kem = M.mlkem768, name = "mlkem768" },
	[1024] = { set = MlKem.ML_KEM_1024, kem = M.mlkem1024, name = "mlkem1024" },
}
local SIZES = {
	[512] = { 800, 1632, 768 },
	[768] = { 1184, 2400, 1088 },
	[1024] = { 1568, 3168, 1568 },
}

local function copy(data: buffer): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data)
	return out
end

local function join(a: buffer, b: buffer): buffer
	local out = buffer.create(buffer.len(a) + buffer.len(b))
	buffer.copy(out, 0, a)
	buffer.copy(out, buffer.len(a), b)
	return out
end

local function expectError(pattern: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `expected an error matching {pattern}`)
	assert(string.find(tostring(err), pattern, 1, true), tostring(err))
end

local count = 0

-- Every deterministic encapsulation below also runs from a prepared key and must give the same
-- ciphertext and secret, and every key `encapsulate` refuses must prepare to nil.
local preparedChecks = 0
local function encapsulateBoth(set: MlKem.Set, ek: buffer, m: buffer): (buffer, buffer)
	local c, k = MlKem.encapsulate(set, ek, m)
	local pc, pk = MlKem.encapsulatePrepared(set, MlKem.prepare(set, ek), m)
	assert(buffer.tostring(pc) == buffer.tostring(c) and buffer.tostring(pk) == buffer.tostring(k), "prepared differs")
	preparedChecks += 1
	return c, k
end

-- Sizes in the standard's table.
for bits, row in SETS do
	local sizes = SIZES[bits]
	assert(row.set.publicKeySize == sizes[1] and row.set.secretKeySize == sizes[2])
	assert(row.set.ciphertextSize == sizes[3])
	assert(table.isfrozen(row.kem) and table.isfrozen(row.set))
end

-- NIST ACVP ----------------------------------------------------------------------------------

for _, v in Acvp.keyGen do
	local row = SETS[v.set]
	local ek, dk = row.kem.keyPairFromSeed(unhex(v.d .. v.z))
	assert(hex(ek) == v.ek and hex(dk) == v.dk, `ACVP keyGen {v.tcId}`)
	count += 1
end
for _, v in Acvp.encap do
	local row = SETS[v.set]
	local c, k = encapsulateBoth(row.set, unhex(v.ek), unhex(v.m))
	assert(hex(c) == v.c and hex(k) == v.k, `ACVP encap {v.tcId}`)
	count += 1
end
-- Half of these are altered ciphertexts that must give the implicit-rejection secret.
for _, v in Acvp.decap do
	local row = SETS[v.set]
	assert(hex(assert(row.kem.decapsulate(unhex(v.dk), unhex(v.c)))) == v.k, `ACVP decap {v.tcId}`)
	count += 1
end
for _, v in Acvp.encapKeyCheck do
	local row = SETS[v.set]
	local ek = unhex(v.ek)
	assert(MlKem.checkPublicKey(row.set, ek) == v.valid, `ACVP encapsulation key check {v.tcId}`)
	local c, k = row.kem.encapsulate(ek)
	assert((c ~= nil) == v.valid and (k ~= nil) == v.valid, `ACVP encapsulation key check {v.tcId}`)
	assert((row.kem.prepare(ek) ~= nil) == v.valid, `ACVP encapsulation key check {v.tcId} prepared`)
	preparedChecks += 1
	count += 1
end
for _, v in Acvp.decapKeyCheck do
	local row = SETS[v.set]
	local dk = unhex(v.dk)
	assert(MlKem.checkSecretKey(row.set, dk) == v.valid, `ACVP decapsulation key check {v.tcId}`)
	local c = buffer.create(row.set.ciphertextSize)
	if v.valid then
		assert(row.kem.decapsulate(dk, c), `ACVP decapsulation key check {v.tcId}`)
	else
		expectError(`Munire.{row.name}.decapsulate: secretKey failed its hash check`, row.kem.decapsulate, dk, c)
	end
	count += 1
end

-- Wycheproof ---------------------------------------------------------------------------------

for _, v in Wycheproof do
	local row = SETS[v.set]
	local label = `Wycheproof {v.set} {v.file} {v.id}`
	if v.file == "keygen_seed" then
		local ek, dk = row.kem.keyPairFromSeed(unhex(assert(v.seed)))
		assert(hex(ek) == v.ek and hex(dk) == v.dk, label)
	elseif v.file == "encaps" then
		local ek, m = unhex(assert(v.ek)), unhex(assert(v.m))
		if v.result == "valid" then
			assert(MlKem.checkPublicKey(row.set, ek), label)
			local c, k = encapsulateBoth(row.set, ek, m)
			assert(hex(c) == v.c and hex(k) == v.k, label)
		else
			assert(not MlKem.checkPublicKey(row.set, ek), label)
			local c, k = row.kem.encapsulate(ek)
			assert(c == nil and k == nil, label)
			assert(row.kem.prepare(ek) == nil, label)
			preparedChecks += 1
		end
	elseif v.file == "decaps" then
		local seed, c = unhex(assert(v.seed)), unhex(assert(v.c))
		if buffer.len(seed) ~= 64 then
			assert(v.result == "invalid", label)
			expectError(`Munire.{row.name}.keyPairFromSeed: seed must be 64 bytes`, row.kem.keyPairFromSeed, seed)
		else
			local ek, dk = row.kem.keyPairFromSeed(seed)
			if v.ek then
				assert(hex(ek) == v.ek, label)
			end
			local k = row.kem.decapsulate(dk, c)
			if v.result == "valid" then
				assert(k and hex(k) == v.k, label)
			else
				assert(k == nil and buffer.len(c) ~= row.set.ciphertextSize, label)
			end
		end
	elseif v.file == "semi_expanded" then
		local dk, c = unhex(assert(v.dk)), unhex(assert(v.c))
		if v.result == "valid" then
			assert(hex(assert(row.kem.decapsulate(dk, c))) == v.k, label)
		elseif v.flags == "IncorrectCiphertextLength" then
			assert(row.kem.decapsulate(dk, c) == nil, label)
		elseif v.flags == "IncorrectDecapsulationKeyLength" then
			expectError(
				`Munire.{row.name}.decapsulate: secretKey must be {row.set.secretKeySize} bytes`,
				row.kem.decapsulate,
				dk,
				c
			)
		else
			assert(v.flags == "InvalidDecapsulationKey", label)
			expectError(`Munire.{row.name}.decapsulate: secretKey failed its hash check`, row.kem.decapsulate, dk, c)
		end
	else
		error(`unknown Wycheproof file {v.file}`)
	end
	count += 1
end

-- RustCrypto ml-kem 0.3.8 ----------------------------------------------------------------------

for name, cases in Rust do
	local row = SETS[assert(tonumber(name))]
	for index, v in cases do
		local label = `RustCrypto {name} case {index}`
		local ek, dk = row.kem.keyPairFromSeed(unhex(v.d .. v.z))
		assert(hex(ek) == v.ek and hex(dk) == v.dk, label)
		local c, k = encapsulateBoth(row.set, ek, unhex(v.m))
		assert(hex(c) == v.c and hex(k) == v.k, label)
		assert(hex(assert(row.kem.decapsulate(dk, c))) == v.k, label)
		local bad = unhex(v.c_bad)
		local rejected = assert(row.kem.decapsulate(dk, bad))
		assert(hex(rejected) == v.k_bad, label)
		assert(hex(M.shake256(join(unhex(v.z), bad), 32)) == v.k_bad, label)
		count += 1
	end
end

-- The public API -----------------------------------------------------------------------------

for bits, row in SETS do
	local kem, set, name = row.kem, row.set, row.name
	local pkSize, skSize, ctSize = set.publicKeySize, set.secretKeySize, set.ciphertextSize

	-- Random keys and encapsulations round-trip and differ each time.
	local pk, sk = kem.generateKeyPair()
	local pk2, sk2 = kem.generateKeyPair()
	assert(buffer.len(pk) == pkSize and buffer.len(sk) == skSize)
	assert(buffer.tostring(pk) ~= buffer.tostring(pk2) and buffer.tostring(sk) ~= buffer.tostring(sk2))
	local c1, k1 = kem.encapsulate(pk)
	local c2, k2 = kem.encapsulate(pk)
	assert(c1 and k1 and c2 and k2)
	assert(buffer.len(c1) == ctSize and buffer.len(k1) == 32)
	assert(buffer.tostring(c1) ~= buffer.tostring(c2) and buffer.tostring(k1) ~= buffer.tostring(k2))
	assert(M.equal(assert(kem.decapsulate(sk, c1)), k1) and M.equal(assert(kem.decapsulate(sk, c2)), k2))
	-- The other key gives the implicit-rejection secret, not an error.
	local other = assert(kem.decapsulate(sk2, c1))
	assert(not M.equal(other, k1))
	assert(M.equal(other, M.shake256(join(buffer.fromstring(buffer.tostring(sk2):sub(-32)), c1), 32)))

	-- Strings and buffers give the same results, and inputs are left unchanged.
	local seed = buffer.create(64)
	for i = 0, 63 do
		buffer.writeu8(seed, i, (i * 29 + bits) % 256)
	end
	local seedCopy = buffer.tostring(seed)
	local ek, dk = kem.keyPairFromSeed(seed)
	local ekS, dkS = kem.keyPairFromSeed(seedCopy)
	assert(buffer.tostring(seed) == seedCopy)
	assert(M.equal(ek, ekS) and M.equal(dk, dkS) and ek ~= ekS and dk ~= dkS)
	local c, k = MlKem.encapsulate(set, ek, buffer.create(32))
	local ekBefore, dkBefore, cBefore = buffer.tostring(ek), buffer.tostring(dk), buffer.tostring(c)
	assert(M.equal(assert(kem.decapsulate(dk, c)), k))
	assert(M.equal(assert(kem.decapsulate(buffer.tostring(dk), buffer.tostring(c))), k))
	local cRandom = assert(kem.encapsulate(buffer.tostring(ek)))
	assert(M.equal(assert(kem.decapsulate(dk, cRandom)), assert(kem.decapsulate(dk, buffer.tostring(cRandom)))))
	assert(buffer.tostring(ek) == ekBefore and buffer.tostring(dk) == dkBefore and buffer.tostring(c) == cBefore)

	-- Returned buffers are independent of each other and of the inputs.
	buffer.fill(ekS, 0, 0)
	buffer.fill(dkS, 0, 0)
	assert(buffer.tostring(ek) == ekBefore and buffer.tostring(dk) == dkBefore)
	local first = assert(kem.decapsulate(dk, c))
	local second = assert(kem.decapsulate(dk, c))
	assert(first ~= second)
	buffer.fill(first, 0, 0)
	assert(M.equal(second, k))

	-- The secret key holds the public key, its hash and z at the standard offsets.
	assert(buffer.tostring(dk):sub(384 * set.k + 1, 768 * set.k + 32) == ekBefore)
	assert(M.equal(buffer.tostring(dk):sub(768 * set.k + 33, 768 * set.k + 64), M.sha3_256(ek)))
	assert(buffer.tostring(dk):sub(-32) == seedCopy:sub(33))

	-- Public keys and ciphertexts of every length near the right one are rejected with nil.
	for _, size in { 0, 1, 32, pkSize - 3, pkSize - 2, pkSize - 1, pkSize + 1, pkSize + 2, pkSize + 3, 2 * pkSize } do
		local data = buffer.create(size)
		local a, b = kem.encapsulate(data)
		assert(a == nil and b == nil, `{name}.encapsulate accepted {size} bytes`)
		assert(not MlKem.checkPublicKey(set, data))
	end
	for _, size in { 0, 1, 32, ctSize - 3, ctSize - 2, ctSize - 1, ctSize + 1, ctSize + 2, ctSize + 3, 2 * ctSize } do
		assert(kem.decapsulate(dk, buffer.create(size)) == nil, `{name}.decapsulate accepted {size} bytes`)
	end
	-- Secret keys and seeds of the wrong length are the caller's mistake, so they raise.
	for _, size in { 0, 1, 32, skSize - 3, skSize - 1, skSize + 1, skSize + 3 } do
		expectError(
			`Munire.{name}.decapsulate: secretKey must be {skSize} bytes, got {size}`,
			kem.decapsulate,
			buffer.create(size),
			c
		)
	end
	for _, size in { 0, 1, 32, 48, 63, 65, 96 } do
		expectError(
			`Munire.{name}.keyPairFromSeed: seed must be 64 bytes, got {size}`,
			kem.keyPairFromSeed,
			buffer.create(size)
		)
	end
	-- Every 12-bit value from q to 4,095, at the edges of the first and last polynomials and in
	-- both halves of a 3-byte pair, fails the modulus check. q - 1 passes.
	local positions = { 0, 1, 254, 255, 256, 256 * set.k - 2, 256 * set.k - 1 }
	for _, position in positions do
		local at = (position // 2) * 3
		for value = 3328, 4095 do
			local data = copy(ek)
			local packed = buffer.readu16(data, at) + buffer.readu8(data, at + 2) * 65536
			if position % 2 == 0 then
				packed = bit32.bor(bit32.band(packed, 0xfff000), value)
			else
				packed = bit32.bor(bit32.band(packed, 0xfff), bit32.lshift(value, 12))
			end
			buffer.writeu16(data, at, bit32.band(packed, 0xffff))
			buffer.writeu8(data, at + 2, bit32.rshift(packed, 16))
			local a, b = kem.encapsulate(data)
			assert((a ~= nil) == (value < 3329) and (b ~= nil) == (value < 3329), `{name} value {value} at {position}`)
		end
	end
	-- The hash check covers the stored public key and its hash. Changing z or the secret vector
	-- passes it: z alters only implicit rejection, and the secret vector gives a wrong secret.
	for _, at in { 384 * set.k, 768 * set.k + 31, 768 * set.k + 32, 768 * set.k + 63 } do
		local damaged = copy(dk)
		buffer.writeu8(damaged, at, bit32.bxor(buffer.readu8(damaged, at), 1))
		expectError(
			`Munire.{name}.decapsulate: secretKey failed its hash check, so it is damaged`,
			kem.decapsulate,
			damaged,
			c
		)
		expectError(
			`Munire.{name}.decapsulate: secretKey failed its hash check`,
			kem.decapsulate,
			buffer.tostring(damaged),
			c
		)
		assert(not MlKem.checkSecretKey(set, damaged))
	end
	do
		local damaged = copy(dk)
		buffer.writeu8(damaged, skSize - 1, bit32.bxor(buffer.readu8(damaged, skSize - 1), 1))
		assert(M.equal(assert(kem.decapsulate(damaged, c)), k))
		buffer.writeu8(damaged, 0, bit32.bxor(buffer.readu8(damaged, 0), 1))
		assert(not M.equal(assert(kem.decapsulate(damaged, c)), k))
	end

	-- Wrong types always raise, naming the argument.
	local wrong: { any } = { false, true, 0, 1.5, {}, print, "nil" }
	for _, value in wrong do
		local bad = if value == "nil" then nil else value
		local got = type(bad)
		expectError(
			`Munire.{name}.keyPairFromSeed: seed must be a string or buffer, got {got}`,
			kem.keyPairFromSeed,
			bad
		)
		expectError(`Munire.{name}.encapsulate: publicKey must be a string or buffer, got {got}`, kem.encapsulate, bad)
		expectError(
			`Munire.{name}.decapsulate: secretKey must be a string or buffer, got {got}`,
			kem.decapsulate,
			bad,
			c
		)
		expectError(
			`Munire.{name}.decapsulate: ciphertext must be a string or buffer, got {got}`,
			kem.decapsulate,
			dk,
			bad
		)
		-- Even when the other argument is also wrong, or would already decide the result.
		expectError(
			`Munire.{name}.decapsulate: ciphertext must be a string or buffer, got {got}`,
			kem.decapsulate,
			"short",
			bad
		)
		expectError(
			`Munire.{name}.decapsulate: ciphertext must be a string or buffer, got {got}`,
			kem.decapsulate,
			buffer.tostring(dk),
			bad
		)
	end
	count += 1
end

-- Interleaved calls across sets and operations give the same results as fresh calls.
do
	local seeds: { { any } }, expected: { { any } } = {}, {}
	for index, bits in { 512, 768, 1024, 768, 512, 1024 } do
		local seed = buffer.create(64)
		buffer.writeu32(seed, 0, index)
		seeds[index] = { bits, seed }
		local row = SETS[bits]
		local ek, dk = row.kem.keyPairFromSeed(seed)
		local c, k = MlKem.encapsulate(row.set, ek, seed)
		expected[index] = { ek, dk, c, k }
	end
	local pending: { { any } } = {}
	for index, entry in seeds do
		local row = SETS[entry[1]]
		pending[index] = { row.kem.keyPairFromSeed(entry[2]) }
	end
	for index, entry in seeds do
		local row = SETS[entry[1]]
		local ek, dk = pending[index][1], pending[index][2]
		local want = expected[index]
		assert(M.equal(ek, want[1]) and M.equal(dk, want[2]))
		local c, k = MlKem.encapsulate(row.set, ek, entry[2])
		assert(M.equal(c, want[3]) and M.equal(k, want[4]))
	end
	for index, entry in seeds do
		local row = SETS[entry[1]]
		local want = expected[index]
		assert(M.equal(assert(row.kem.decapsulate(want[2], want[3])), want[4]))
	end
end

-- Prepared keys -----------------------------------------------------------------------------

for bits, row in SETS do
	local kem, set, name = row.kem, row.set, row.name
	local pkSize = set.publicKeySize
	local seed = buffer.create(64)
	for i = 0, 63 do
		buffer.writeu8(seed, i, (i * 41 + bits) % 256)
	end
	local ek, dk = kem.keyPairFromSeed(seed)
	local ekBefore = buffer.tostring(ek)

	-- Each call encapsulates afresh, to the key it was prepared from, and the key is unchanged.
	local encapsulate = assert(kem.prepare(ek))
	assert(buffer.tostring(ek) == ekBefore)
	local c1, k1 = encapsulate()
	local c2, k2 = encapsulate()
	assert(buffer.len(c1) == set.ciphertextSize and buffer.len(k1) == 32)
	assert(not M.equal(c1, c2) and not M.equal(k1, k2) and c1 ~= c2)
	assert(M.equal(assert(kem.decapsulate(dk, c1)), k1) and M.equal(assert(kem.decapsulate(dk, c2)), k2))

	-- The prepared function keeps its own expansion: changing or clearing the caller's key
	-- afterwards changes nothing. A string key prepares the same way.
	buffer.fill(ek, 0, 0)
	local c3, k3 = encapsulate()
	assert(M.equal(assert(kem.decapsulate(dk, c3)), k3))
	buffer.copy(ek, 0, buffer.fromstring(ekBefore))
	local fromString = assert(kem.prepare(ekBefore))
	local c4, k4 = fromString()
	assert(M.equal(assert(kem.decapsulate(dk, c4)), k4))

	-- Returned buffers are independent of each other and of later calls.
	buffer.fill(c1, 0, 0)
	buffer.fill(k1, 0, 0)
	assert(M.equal(assert(kem.decapsulate(dk, c2)), k2))

	-- Wrong lengths and keys that fail the modulus check prepare to nil. Wrong types raise.
	for _, size in { 0, 1, 32, pkSize - 3, pkSize - 1, pkSize + 1, pkSize + 3, 2 * pkSize } do
		assert(kem.prepare(buffer.create(size)) == nil, `{name}.prepare accepted {size} bytes`)
		assert(kem.prepare(string.rep("\0", size)) == nil, `{name}.prepare accepted {size} bytes`)
	end
	local overflow = copy(ek)
	buffer.writeu16(overflow, 0, bit32.bor(bit32.band(buffer.readu16(overflow, 0), 0xf000), 3329))
	assert(kem.encapsulate(overflow) == nil and kem.prepare(overflow) == nil)
	local wrong: { any } = { false, true, 0, 1.5, {}, print, "nil" }
	for _, value in wrong do
		local bad = if value == "nil" then nil else value
		expectError(`Munire.{name}.prepare: publicKey must be a string or buffer, got {type(bad)}`, kem.prepare, bad)
	end
	count += 1
end

-- Prepared keys of every set, used in turn with plain calls between, give the same results as
-- fresh calls. Deterministic, through the module.
do
	local keys: { { any } } = {}
	for index, bits in { 512, 768, 1024, 768, 512, 1024 } do
		local row = SETS[bits]
		local seed = buffer.create(64)
		buffer.writeu32(seed, 0, index + 100)
		local ek, dk = row.kem.keyPairFromSeed(seed)
		keys[index] = { row, ek, dk, MlKem.prepare(row.set, ek), seed }
	end
	for round = 1, 2 do
		for index, entry in keys do
			local row, ek, dk, prepared, m = entry[1], entry[2], entry[3], entry[4], entry[5]
			buffer.writeu8(m, 40, round)
			local c, k = MlKem.encapsulatePrepared(row.set, prepared, m)
			row.kem.encapsulate(ek)
			local c2, k2 = MlKem.encapsulate(row.set, ek, m)
			assert(M.equal(c, c2) and M.equal(k, k2) and M.equal(assert(row.kem.decapsulate(dk, c)), k))
		end
	end
end

-- A prepared encapsulator draws fresh randomness each call, and reports a bad random source.
do
	local wrongLength, raising = false, false
	local kems = MlKem.create(function(n: number): buffer
		if raising then
			error("random source failed")
		end
		return buffer.create(if wrongLength then n - 1 else n)
	end)
	local ek = M.mlkem768.keyPairFromSeed(buffer.create(64))
	local encapsulate = assert(kems.mlkem768.prepare(ek))
	wrongLength = true
	expectError("Munire.mlkem768 prepared encapsulator: the random source did not return 32 bytes", encapsulate)
	wrongLength, raising = false, true
	expectError("random source failed", encapsulate)
	raising = false
	local c, k = encapsulate()
	local c2, k2 = MlKem.encapsulate(MlKem.ML_KEM_768, ek, buffer.create(32))
	assert(M.equal(c, c2) and M.equal(k, k2))
end

-- Errors point at the line that made the call.
do
	local function expectHere(name: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		local here = `mlkem.spec[%w%.]*:{line + 1}: Munire%.`
		assert(not ok and string.find(tostring(err), here), `{name}: {err}`)
	end
	local _, dk = M.mlkem512.keyPairFromSeed(buffer.create(64))
	local damaged = copy(dk)
	buffer.writeu8(damaged, 1599, 1)
	expectHere("keyPairFromSeed", debug.info(1, "l"), function()
		M.mlkem512.keyPairFromSeed("short")
	end)
	expectHere("encapsulate", debug.info(1, "l"), function()
		M.mlkem768.encapsulate(nil :: any)
	end)
	expectHere("decapsulate", debug.info(1, "l"), function()
		M.mlkem1024.decapsulate("short", "")
	end)
	expectHere("decapsulate hash check", debug.info(1, "l"), function()
		M.mlkem512.decapsulate(damaged, "")
	end)
	expectHere("prepare", debug.info(1, "l"), function()
		M.mlkem768.prepare(nil :: any)
	end)
	local broken = MlKem.create(function(): buffer
		return buffer.create(0)
	end)
	local encapsulate = assert(broken.mlkem512.prepare((M.mlkem512.keyPairFromSeed(buffer.create(64)))))
	expectHere("prepared encapsulator", debug.info(1, "l"), function()
		encapsulate()
	end)
end

print(`mlkem spec passed ({count} vector and API groups, {preparedChecks} also through a prepared key)`)

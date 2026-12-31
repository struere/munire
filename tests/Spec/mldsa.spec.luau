--!strict
-- ML-DSA (FIPS 204): NIST ACVP and Wycheproof vectors, an independent Rust implementation,
-- the public API's argument checks and error rules, malformed hints and out-of-range keys,
-- and Munire's own guarantees. mldsa-tamper.spec.luau alters signature bits and bytes, and
-- mldsa-arith.spec.luau checks the arithmetic over its input ranges.
local M = require("../../src")
local MlDsa = require("../../src/MlDsa")
local Acvp = require("./vectors/mldsa_acvp")
local Wycheproof = require("./vectors/wycheproof_mldsa")
local Rust = require("../Interop/mldsa_kat_vectors")

local hex, unhex = M.encoding.hex, M.encoding.unhex
type Dsa = typeof(M.mldsa44)

local SETS: { [number]: { set: MlDsa.Set, dsa: Dsa, name: string } } = {
	[44] = { set = MlDsa.ML_DSA_44, dsa = M.mldsa44, name = "mldsa44" },
	[65] = { set = MlDsa.ML_DSA_65, dsa = M.mldsa65, name = "mldsa65" },
	[87] = { set = MlDsa.ML_DSA_87, dsa = M.mldsa87, name = "mldsa87" },
}
local SIZES = {
	[44] = { 1312, 2560, 2420 },
	[65] = { 1952, 4032, 3309 },
	[87] = { 2592, 4896, 4627 },
}

local EMPTY = buffer.create(0)
local ZERO32 = buffer.create(32)

local function copy(data: buffer): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data)
	return out
end

local function expectError(pattern: string, fn: (...any) -> ...any, ...: any)
	local ok, err = pcall(fn, ...)
	assert(not ok, `expected an error matching {pattern}`)
	assert(string.find(tostring(err), pattern, 1, true), tostring(err))
end

local count = 0

-- Every verification below also runs through a prepared key, which must agree. A public key
-- of the wrong length prepares to nil, which counts as a rejection.
local preparedChecks = 0
local function verifyBoth(
	row: { set: MlDsa.Set, dsa: Dsa, name: string },
	pk: buffer,
	message: buffer,
	sig: buffer,
	context: buffer?
): boolean
	local plain = row.dsa.verify(pk, message, sig, context)
	local verifier = row.dsa.prepare(pk)
	local prepared = if verifier then verifier(message, sig, context) else false
	assert(prepared == plain, `{row.name}: the prepared key disagrees with verify`)
	assert((verifier == nil) == (buffer.len(pk) ~= row.set.publicKeySize))
	preparedChecks += 1
	return plain
end

-- Sizes in the standard's table.
for level, row in SETS do
	local sizes = SIZES[level]
	assert(row.set.publicKeySize == sizes[1] and row.set.secretKeySize == sizes[2])
	assert(row.set.signatureSize == sizes[3])
	assert(table.isfrozen(row.dsa) and table.isfrozen(row.set))
end

-- NIST ACVP ----------------------------------------------------------------------------------

for _, v in Acvp.keyGen do
	local row = SETS[v.set]
	local pk, sk = row.dsa.keyPairFromSeed(unhex(v.seed))
	assert(hex(pk) == v.pk and hex(sk) == v.sk, `ACVP keyGen {v.tcId}`)
	count += 1
end

for _, v in Acvp.sigGen do
	local row = SETS[v.set]
	local ctx = if v.interface == "external" then unhex(assert(v.context)) else nil
	local rnd = if v.deterministic then ZERO32 else unhex(assert(v.rnd))
	local sig = MlDsa.sign(row.set, unhex(v.sk), unhex(v.message), ctx, rnd)
	assert(hex(sig) == v.signature, `ACVP sigGen {v.tcId}`)
	count += 1
end

for _, v in Acvp.sigVer do
	local row = SETS[v.set]
	local pk, message, signature = unhex(v.pk), unhex(v.message), unhex(v.signature)
	local ok
	if v.interface == "external" then
		ok = verifyBoth(row, pk, message, signature, unhex(assert(v.context)))
	elseif buffer.len(pk) ~= row.set.publicKeySize or buffer.len(signature) ~= row.set.signatureSize then
		ok = false
	else
		ok = MlDsa.verify(row.set, pk, message, nil, signature)
		local prepared = MlDsa.prepare(row.set, pk)
		assert(
			MlDsa.verify(row.set, prepared, message, nil, signature, prepared) == ok,
			`ACVP sigVer {v.tcId} prepared`
		)
		preparedChecks += 1
	end
	assert(ok == v.valid, `ACVP sigVer {v.tcId} ({tostring(v.reason)})`)
	count += 1
end

-- Wycheproof ---------------------------------------------------------------------------------

for _, v in Wycheproof do
	local row = SETS[v.set]
	local label = `Wycheproof {v.set} {v.file} {v.id}`
	local message = unhex(v.message)
	local context = if v.context ~= nil then unhex(v.context) else nil
	if v.file == "verify" then
		local pk = unhex(assert(v.pk))
		local sig = unhex(v.signature or "")
		if v.flags == "InvalidContext" then
			assert(v.result == "invalid" and context ~= nil and buffer.len(context) > 255, label)
			expectError(
				`Munire.{row.name}.verify: context must be at most 255 bytes`,
				row.dsa.verify,
				pk,
				message,
				sig,
				context
			)
			expectError(
				`Munire.{row.name} prepared verifier: context must be at most 255 bytes`,
				assert(row.dsa.prepare(pk)),
				message,
				sig,
				context
			)
		else
			assert(verifyBoth(row, pk, message, sig, context) == (v.result == "valid"), label)
		end
	elseif v.file == "sign_seed" then
		local seed = unhex(assert(v.seed))
		if v.result == "valid" then
			local pk, sk = row.dsa.keyPairFromSeed(seed)
			if v.pk then
				assert(hex(pk) == v.pk, label)
			end
			local rnd = if v.rnd then unhex(v.rnd) else ZERO32
			local sig = MlDsa.sign(row.set, sk, message, context or EMPTY, rnd)
			assert(hex(sig) == v.signature, label)
			assert(row.dsa.verify(pk, message, sig, context), label)
		elseif v.flags == "IncorrectPrivateKeyLength" then
			expectError(`Munire.{row.name}.keyPairFromSeed: seed must be 32 bytes`, row.dsa.keyPairFromSeed, seed)
		else
			assert(v.flags == "InvalidContext" and context ~= nil and buffer.len(context) > 255, label)
			local _, sk = row.dsa.keyPairFromSeed(seed)
			expectError(`Munire.{row.name}.sign: context must be at most 255 bytes`, row.dsa.sign, sk, message, context)
		end
	elseif v.file == "sign_noseed" then
		local sk = unhex(assert(v.sk))
		if v.result == "valid" then
			assert(MlDsa.checkSecretKey(row.set, sk), label)
			local rnd = if v.rnd then unhex(v.rnd) else ZERO32
			local sig = MlDsa.sign(row.set, sk, message, context or EMPTY, rnd)
			assert(hex(sig) == v.signature, label)
			if v.pk then
				assert(row.dsa.verify(unhex(v.pk), message, sig, context), label)
			end
		elseif v.flags == "IncorrectPrivateKeyLength" then
			expectError(
				`Munire.{row.name}.sign: secretKey must be {row.set.secretKeySize} bytes`,
				row.dsa.sign,
				sk,
				message,
				context
			)
		elseif v.flags == "InvalidContext" then
			expectError(`Munire.{row.name}.sign: context must be at most 255 bytes`, row.dsa.sign, sk, message, context)
		else
			assert(v.flags == "InvalidPrivateKey", label)
			assert(not MlDsa.checkSecretKey(row.set, sk), label)
			expectError(
				`Munire.{row.name}.sign: secretKey has coefficients out of range, so it is damaged`,
				row.dsa.sign,
				sk,
				message,
				context
			)
		end
	else
		error(`unknown Wycheproof file {v.file}`)
	end
	count += 1
end

-- RustCrypto ml-dsa 0.1.3 --------------------------------------------------------------------

for name, cases in Rust do
	local row = SETS[assert(tonumber(name))]
	for index, v in cases do
		local label = `RustCrypto {name} case {index}`
		local pk, sk = row.dsa.keyPairFromSeed(unhex(v.seed))
		assert(hex(pk) == v.pk and hex(sk) == v.sk, label)
		local msg, ctx, rnd = unhex(v.message), unhex(v.context), unhex(v.rnd)
		local sig = MlDsa.sign(row.set, sk, msg, ctx, rnd)
		local det = MlDsa.sign(row.set, sk, msg, ctx, ZERO32)
		assert(hex(sig) == v.signature and hex(det) == v.signature_det, label)
		assert(verifyBoth(row, pk, msg, sig, ctx) and verifyBoth(row, pk, msg, det, ctx), label)
		assert(not verifyBoth(row, pk, msg, unhex(v.bad_signature), ctx), label)
		assert(not verifyBoth(row, pk, msg, sig, unhex(v.wrong_context)), label)
		count += 1
	end
end

-- The public API -----------------------------------------------------------------------------

-- Packs `value` into the `index`-th `bits`-bit slot from byte `base` of `target`.
local function writePacked(target: buffer, base: number, bits: number, index: number, value: number)
	local bitPos = index * bits
	local bytePos = base + bitPos // 8
	local shift = bitPos % 8
	local word = buffer.readu16(target, bytePos)
	local mask = bit32.lshift(bit32.lshift(1, bits) - 1, shift)
	word = bit32.bor(bit32.band(word, bit32.bnot(mask)), bit32.lshift(value, shift))
	buffer.writeu16(target, bytePos, word)
end

for level, row in SETS do
	local dsa, set, name = row.dsa, row.set, row.name
	local pkSize, skSize, sigSize = set.publicKeySize, set.secretKeySize, set.signatureSize

	-- Random keys and hedged signatures round-trip and differ each time.
	local pk, sk = dsa.generateKeyPair()
	local pk2, sk2 = dsa.generateKeyPair()
	assert(buffer.len(pk) == pkSize and buffer.len(sk) == skSize)
	assert(buffer.tostring(pk) ~= buffer.tostring(pk2) and buffer.tostring(sk) ~= buffer.tostring(sk2))
	local s1 = dsa.sign(sk, "hello")
	local s2 = dsa.sign(sk, "hello")
	assert(buffer.len(s1) == sigSize and buffer.len(s2) == sigSize)
	assert(buffer.tostring(s1) ~= buffer.tostring(s2))
	assert(dsa.verify(pk, "hello", s1) and dsa.verify(pk, "hello", s2))
	assert(not dsa.verify(pk2, "hello", s1) and not dsa.verify(pk, "hello!", s1))

	-- Omitting context is identical to an empty context; 255-byte context works.
	assert(dsa.verify(pk, "hello", s1, "") and not dsa.verify(pk, "hello", s1, "ctx"))
	local maxCtx = string.rep("c", 255)
	local sMax = dsa.sign(sk, "hello", maxCtx)
	assert(dsa.verify(pk, "hello", sMax, maxCtx) and not dsa.verify(pk, "hello", sMax))

	-- Strings and buffers give the same results, and inputs are left unchanged.
	local seed = buffer.create(32)
	for i = 0, 31 do
		buffer.writeu8(seed, i, (i * 31 + level) % 256)
	end
	local seedCopy = buffer.tostring(seed)
	local kPk, kSk = dsa.keyPairFromSeed(seed)
	local kPkS, kSkS = dsa.keyPairFromSeed(seedCopy)
	assert(buffer.tostring(seed) == seedCopy)
	assert(M.equal(kPk, kPkS) and M.equal(kSk, kSkS) and kPk ~= kPkS and kSk ~= kSkS)

	local msgBuf = buffer.fromstring("payload")
	local ctxBuf = buffer.fromstring("domain")
	local pkBefore, skBefore = buffer.tostring(kPk), buffer.tostring(kSk)
	local detSig = MlDsa.sign(set, kSk, msgBuf, ctxBuf, ZERO32)
	local sigBefore = buffer.tostring(detSig)
	assert(dsa.verify(kPk, msgBuf, detSig, ctxBuf))
	assert(dsa.verify(pkBefore, "payload", sigBefore, "domain"))
	local pubSig = dsa.sign(skBefore, "payload", "domain")
	assert(dsa.verify(kPk, msgBuf, pubSig, ctxBuf))
	assert(buffer.tostring(kPk) == pkBefore and buffer.tostring(kSk) == skBefore)
	assert(buffer.tostring(msgBuf) == "payload" and buffer.tostring(ctxBuf) == "domain")
	assert(buffer.tostring(detSig) == sigBefore)

	-- Returned buffers are independent of each other and of inputs.
	buffer.fill(kPkS, 0, 0)
	buffer.fill(kSkS, 0, 0)
	assert(buffer.tostring(kPk) == pkBefore and buffer.tostring(kSk) == skBefore)
	buffer.fill(pubSig, 0, 0)
	assert(buffer.tostring(detSig) == sigBefore)

	-- The secret key starts with rho (matching pk), K and tr = SHAKE256(pk, 64).
	assert(skBefore:sub(1, 32) == pkBefore:sub(1, 32))
	assert(M.equal(skBefore:sub(65, 128), M.shake256(kPk, 64)))

	-- Public keys and signatures of every length near the right one return false, never raising.
	for _, badLen in { 0, 1, 32, pkSize - 3, pkSize - 2, pkSize - 1, pkSize + 1, pkSize + 2, pkSize + 3, 2 * pkSize } do
		assert(not dsa.verify(buffer.create(badLen), msgBuf, detSig, ctxBuf), `{name}.verify accepted pk of {badLen}`)
	end
	for _, badLen in
		{ 0, 1, 32, sigSize - 3, sigSize - 2, sigSize - 1, sigSize + 1, sigSize + 2, sigSize + 3, 2 * sigSize }
	do
		assert(
			not dsa.verify(kPk, msgBuf, buffer.create(badLen), ctxBuf),
			`{name}.verify accepted signature of {badLen}`
		)
	end

	-- Secret keys, seeds and contexts out of size bounds raise.
	for _, badLen in { 0, 1, 32, skSize - 3, skSize - 1, skSize + 1, skSize + 3 } do
		expectError(
			`Munire.{name}.sign: secretKey must be {skSize} bytes, got {badLen}`,
			dsa.sign,
			buffer.create(badLen),
			msgBuf
		)
	end
	for _, badLen in { 0, 1, 16, 31, 33, 64 } do
		expectError(
			`Munire.{name}.keyPairFromSeed: seed must be 32 bytes, got {badLen}`,
			dsa.keyPairFromSeed,
			buffer.create(badLen)
		)
	end
	for _, badLen in { 256, 257, 512 } do
		local longCtx = buffer.create(badLen)
		expectError(
			`Munire.{name}.sign: context must be at most 255 bytes, got {badLen}`,
			dsa.sign,
			kSk,
			msgBuf,
			longCtx
		)
		expectError(
			`Munire.{name}.verify: context must be at most 255 bytes, got {badLen}`,
			dsa.verify,
			kPk,
			msgBuf,
			detSig,
			longCtx
		)
	end

	-- Damaged secret key: every out-of-range s1/s2 packed value at the edges of s1 and s2 raises.
	local maxPacked = bit32.lshift(1, set.etaBits) - 1
	local totalSecretCoeffs = 256 * (set.l + set.k)
	for _, index in { 0, 1, 255, 256 * set.l, totalSecretCoeffs - 2, totalSecretCoeffs - 1 } do
		for badValue = 2 * set.eta + 1, maxPacked do
			local damaged = copy(kSk)
			writePacked(damaged, 128, set.etaBits, index, badValue)
			assert(not MlDsa.checkSecretKey(set, damaged))
			expectError(
				`Munire.{name}.sign: secretKey has coefficients out of range, so it is damaged`,
				dsa.sign,
				damaged,
				msgBuf
			)
		end
	end

	-- Every malformed hint encoding returns false and never raises.
	local hintAt = set.challengeSize + 32 * set.l * set.zBits
	local omega = set.omega
	-- 1. Stop index > omega.
	for i = 0, set.k - 1 do
		local bad = copy(detSig)
		buffer.writeu8(bad, hintAt + omega + i, omega + 1)
		assert(not dsa.verify(kPk, msgBuf, bad, ctxBuf))
	end
	-- 2. Decreasing stop indices (stop[0] = 2, stop[1] = 1).
	do
		local bad = copy(detSig)
		buffer.fill(bad, hintAt, 0, omega + set.k)
		buffer.writeu8(bad, hintAt, 1)
		buffer.writeu8(bad, hintAt + 1, 5)
		buffer.writeu8(bad, hintAt + omega, 2)
		for i = 1, set.k - 1 do
			buffer.writeu8(bad, hintAt + omega + i, 1)
		end
		assert(not dsa.verify(kPk, msgBuf, bad, ctxBuf))
	end
	-- 3. Duplicate and decreasing positions within one polynomial's hint list.
	for _, pair in { { 7, 7 }, { 9, 4 } } do
		local bad = copy(detSig)
		buffer.fill(bad, hintAt, 0, omega + set.k)
		buffer.writeu8(bad, hintAt, pair[1])
		buffer.writeu8(bad, hintAt + 1, pair[2])
		for i = 0, set.k - 1 do
			buffer.writeu8(bad, hintAt + omega + i, 2)
		end
		assert(not dsa.verify(kPk, msgBuf, bad, ctxBuf))
	end
	-- 4. Non-zero padding byte in every unused slot up to omega - 1.
	local usedHints = buffer.readu8(detSig, hintAt + omega + set.k - 1)
	assert(usedHints < omega)
	for slot = usedHints, omega - 1 do
		local bad = copy(detSig)
		buffer.writeu8(bad, hintAt + slot, 1)
		assert(not dsa.verify(kPk, msgBuf, bad, ctxBuf))
	end

	-- z infinity-norm boundary: packed value 0 encodes +gamma1, packed beta encodes +(gamma1 - beta),
	-- and packed 2*gamma1 - beta encodes -(gamma1 - beta); all three must be rejected cleanly.
	local zAt = set.challengeSize
	for _, packedValue in { 0, set.beta, 2 * set.gamma1 - set.beta } do
		local bad = copy(detSig)
		local mask = bit32.lshift(1, set.zBits) - 1
		local low16 = bit32.band(packedValue, 0xffff)
		local high = bit32.rshift(packedValue, 16)
		local highMask = bit32.rshift(mask, 16)
		buffer.writeu16(bad, zAt, low16)
		buffer.writeu8(bad, zAt + 2, bit32.bor(bit32.band(buffer.readu8(bad, zAt + 2), bit32.bnot(highMask)), high))
		assert(not dsa.verify(kPk, msgBuf, bad, ctxBuf))
	end

	-- Wrong types always raise, naming the argument, even when an earlier length would return false.
	local wrong: { any } = { false, true, 0, 1.5, {}, print, "nil" }
	for _, value in wrong do
		local bad = if value == "nil" then nil else value
		local got = type(bad)
		expectError(
			`Munire.{name}.keyPairFromSeed: seed must be a string or buffer, got {got}`,
			dsa.keyPairFromSeed,
			bad
		)
		expectError(`Munire.{name}.sign: secretKey must be a string or buffer, got {got}`, dsa.sign, bad, msgBuf)
		expectError(`Munire.{name}.sign: message must be a string or buffer, got {got}`, dsa.sign, kSk, bad)
		expectError(`Munire.{name}.sign: message must be a string or buffer, got {got}`, dsa.sign, "short", bad)
		expectError(
			`Munire.{name}.verify: publicKey must be a string or buffer, got {got}`,
			dsa.verify,
			bad,
			msgBuf,
			detSig
		)
		expectError(
			`Munire.{name}.verify: message must be a string or buffer, got {got}`,
			dsa.verify,
			"short",
			bad,
			detSig
		)
		expectError(
			`Munire.{name}.verify: signature must be a string or buffer, got {got}`,
			dsa.verify,
			"short",
			msgBuf,
			bad
		)
		if bad ~= nil then
			expectError(`Munire.{name}.sign: context must be a string or buffer, got {got}`, dsa.sign, kSk, msgBuf, bad)
			expectError(
				`Munire.{name}.verify: context must be a string or buffer, got {got}`,
				dsa.verify,
				"short",
				msgBuf,
				detSig,
				bad
			)
		end
	end
	count += 1
end

-- Interleaved calls across sets and operations give the same results as fresh calls.
do
	local jobs: { { any } }, expected: { { any } } = {}, {}
	for index, level in { 44, 65, 87, 65, 44, 87 } do
		local seed = buffer.create(32)
		buffer.writeu32(seed, 0, index)
		local row = SETS[level]
		local pk, sk = row.dsa.keyPairFromSeed(seed)
		local sig = MlDsa.sign(row.set, sk, seed, seed, seed)
		jobs[index] = { level, seed }
		expected[index] = { pk, sk, sig }
	end
	local keys: { { any } } = {}
	for index, job in jobs do
		keys[index] = { SETS[job[1]].dsa.keyPairFromSeed(job[2]) }
	end
	for index, job in jobs do
		local row = SETS[job[1]]
		local want = expected[index]
		assert(M.equal(keys[index][1], want[1]) and M.equal(keys[index][2], want[2]))
		local sig = MlDsa.sign(row.set, keys[index][2], job[2], job[2], job[2])
		assert(M.equal(sig, want[3]))
	end
	for index, job in jobs do
		local row = SETS[job[1]]
		local want = expected[index]
		assert(row.dsa.verify(want[1], job[2], want[3], job[2]))
	end
end

-- Errors point at the line that made the call.
do
	local function expectHere(name: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		local here = `mldsa.spec[%w%.]*:{line + 1}: Munire%.`
		assert(not ok and string.find(tostring(err), here), `{name}: {err}`)
	end
	local _, sk = M.mldsa44.keyPairFromSeed(ZERO32)
	local damaged = copy(sk)
	buffer.writeu8(damaged, 128, 0xff)
	expectHere("keyPairFromSeed", debug.info(1, "l"), function()
		M.mldsa44.keyPairFromSeed("short")
	end)
	expectHere("sign", debug.info(1, "l"), function()
		M.mldsa65.sign("short", "")
	end)
	expectHere("sign damaged key", debug.info(1, "l"), function()
		M.mldsa44.sign(damaged, "")
	end)
	expectHere("verify", debug.info(1, "l"), function()
		M.mldsa87.verify("", "", "", string.rep("x", 256))
	end)
	expectHere("prepare", debug.info(1, "l"), function()
		M.mldsa65.prepare(nil :: any)
	end)
	local verify = assert(M.mldsa44.prepare((M.mldsa44.keyPairFromSeed(ZERO32))))
	expectHere("prepared verifier", debug.info(1, "l"), function()
		verify("", "", string.rep("x", 256))
	end)
end

-- The generated transforms against Algorithms 41 and 42 written out with exact remainders,
-- on random inputs and at the extremes each accepts: |x| <= 2^24 for the forward transform,
-- below 2^49 for the inverse, and products of reduced coefficients for the fused one.
do
	local Q, HALF = 8380417, 4190208
	local function mulmod(a: number, b: number): number
		-- Exact: split b so each partial product stays below 2^53.
		local high, low = b // 4096, b % 4096
		return ((a * high % Q) * 4096 + a * low) % Q
	end
	local zetas = table.create(256, 0)
	for m = 0, 255 do
		local r = 0
		for bit = 0, 7 do
			r = r * 2 + (m // 2 ^ bit) % 2
		end
		local z = 1
		for _ = 1, r do
			z = mulmod(z, 1753)
		end
		zetas[m + 1] = z
	end
	local function forward(w: { number })
		local m, len = 0, 128
		while len >= 1 do
			for start = 0, 255, 2 * len do
				m += 1
				for j = start, start + len - 1 do
					local t = mulmod(zetas[m + 1], w[j + len + 1])
					w[j + len + 1] = (w[j + 1] - t) % Q
					w[j + 1] = (w[j + 1] + t) % Q
				end
			end
			len //= 2
		end
	end
	local function inverse(w: { number })
		local m, len = 256, 1
		while len < 256 do
			for start = 0, 255, 2 * len do
				m -= 1
				local z = Q - zetas[m + 1]
				for j = start, start + len - 1 do
					local t = w[j + 1]
					w[j + 1] = (t + w[j + len + 1]) % Q
					w[j + len + 1] = mulmod(z, (t - w[j + len + 1]) % Q)
				end
			end
			len *= 2
		end
		for j = 1, 256 do
			w[j] = mulmod(8347681, w[j])
		end
	end
	local function centered(x: number): number
		x %= Q
		return if x > HALF then x - Q else x
	end
	local state = 2463534242
	local function draw(range: number): number
		state = bit32.bxor(state, bit32.lshift(state, 13))
		state = bit32.bxor(state, bit32.rshift(state, 17))
		state = bit32.bxor(state, bit32.lshift(state, 5))
		local high = state
		state = bit32.bxor(state, bit32.lshift(state, 13))
		state = bit32.bxor(state, bit32.rshift(state, 17))
		state = bit32.bxor(state, bit32.lshift(state, 5))
		return (high * 2 ^ 32 + state) % (2 * range + 1) - range
	end
	local work = buffer.create(3 * 2048)
	local function fill(at: number, kind: number, range: number): { number }
		local values = table.create(256, 0)
		for i = 0, 255 do
			local x = if kind == 0
				then draw(range)
				elseif kind == 1 then range
				elseif kind == 2 then -range
				else (if i % 2 == 0 then range else -range)
			buffer.writef64(work, at + i * 8, x)
			values[i + 1] = x % Q
		end
		return values
	end
	local function same(at: number, want: { number }, what: string)
		for i = 0, 255 do
			assert(buffer.readf64(work, at + i * 8) == centered(want[i + 1]), `{what}: coefficient {i}`)
		end
	end
	for trial = 0, 23 do
		local kind = if trial < 4 then trial else 0
		local a = fill(0, kind, 2 ^ 24)
		MlDsa.ntt(work, 0)
		forward(a)
		same(0, a, `ntt trial {trial}`)
		local b = fill(0, kind, 2 ^ 49 - 1)
		MlDsa.intt(work, 0)
		inverse(b)
		same(0, b, `intt trial {trial}`)
		local x = fill(2048, kind, HALF)
		local y = fill(4096, if kind == 3 then 2 else kind, HALF)
		local product = table.create(256, 0)
		for i = 1, 256 do
			product[i] = mulmod(x[i], y[i])
		end
		MlDsa.inttProduct(work, 0, 2048, 4096)
		inverse(product)
		same(0, product, `inttProduct trial {trial}`)
		-- In place over one of its inputs, as signing never does but the contract allows.
		MlDsa.inttProduct(work, 2048, 2048, 4096)
		same(2048, product, `inttProduct in place trial {trial}`)
		count += 1
	end
end

-- Prepared keys -----------------------------------------------------------------------------

for level, row in SETS do
	local dsa, set, name = row.dsa, row.set, row.name
	local pkSize, sigSize = set.publicKeySize, set.signatureSize
	local seed = buffer.create(32)
	for i = 0, 31 do
		buffer.writeu8(seed, i, (i * 53 + level) % 256)
	end
	local pk, sk = dsa.keyPairFromSeed(seed)
	local pkBefore = buffer.tostring(pk)
	local verify = assert(dsa.prepare(pk))
	assert(buffer.tostring(pk) == pkBefore)
	local s1 = dsa.sign(sk, "hello")
	local s2 = dsa.sign(sk, "hello", "ctx")
	local maxCtx = string.rep("c", 255)
	local s3 = dsa.sign(sk, buffer.fromstring("hello"), maxCtx)
	assert(verify("hello", s1) and verify("hello", s1, "") and verify(buffer.fromstring("hello"), buffer.tostring(s1)))
	assert(verify("hello", s2, "ctx") and verify("hello", s2, buffer.fromstring("ctx")) and not verify("hello", s2))
	assert(verify("hello", s3, maxCtx) and not verify("hello", s1, "ctx") and not verify("hello!", s1))
	-- A verifier answers each call on its own, after a false one too.
	assert(
		not verify("hello", s2) and verify("hello", s1) and not verify("hello", s1, "x") and verify("hello", s2, "ctx")
	)

	-- The verifier keeps its own expansion: clearing the caller's key changes nothing, and a
	-- string key prepares the same way. Arguments are left unchanged.
	buffer.fill(pk, 0, 0)
	assert(verify("hello", s1))
	buffer.copy(pk, 0, buffer.fromstring(pkBefore))
	local fromString = assert(dsa.prepare(pkBefore))
	local s1Before = buffer.tostring(s1)
	assert(fromString("hello", s1) and buffer.tostring(s1) == s1Before)
	local _, otherSk = dsa.keyPairFromSeed(buffer.create(32))
	assert(not verify("hello", dsa.sign(otherSk, "hello")))

	-- Wrong lengths: a public key prepares to nil, a signature verifies false. Wrong types and
	-- long contexts raise, naming the argument.
	for _, size in { 0, 1, 32, pkSize - 3, pkSize - 1, pkSize + 1, pkSize + 3, 2 * pkSize } do
		assert(dsa.prepare(buffer.create(size)) == nil, `{name}.prepare accepted {size} bytes`)
		assert(dsa.prepare(string.rep("\0", size)) == nil, `{name}.prepare accepted {size} bytes`)
	end
	for _, size in { 0, 1, sigSize - 3, sigSize - 1, sigSize + 1, sigSize + 3, 2 * sigSize } do
		local long = buffer.create(size)
		buffer.copy(long, 0, s1, 0, math.min(size, sigSize))
		assert(not verify("hello", long), `{name} prepared verifier accepted {size} bytes`)
	end
	local wrong: { any } = { false, true, 0, 1.5, {}, print, "nil" }
	for _, value in wrong do
		local bad = if value == "nil" then nil else value
		local got = type(bad)
		expectError(`Munire.{name}.prepare: publicKey must be a string or buffer, got {got}`, dsa.prepare, bad)
		local api = `Munire.{name} prepared verifier`
		expectError(`{api}: message must be a string or buffer, got {got}`, verify, bad, s1)
		expectError(`{api}: signature must be a string or buffer, got {got}`, verify, "hello", bad)
		expectError(`{api}: message must be a string or buffer, got {got}`, verify, bad, "short")
		if bad ~= nil then
			expectError(`{api}: context must be a string or buffer, got {got}`, verify, "hello", s1, bad)
		end
	end
	for _, size in { 256, 300 } do
		expectError(
			`Munire.{name} prepared verifier: context must be at most 255 bytes, got {size}`,
			verify,
			"hello",
			"short",
			string.rep("c", size)
		)
	end

	-- Every stored value is an exact integer in the range the design states: matrix entries in
	-- [0, q), and transformed t1 within the NTT's output bound, so 32-bit floats lose nothing.
	local prepared = MlDsa.prepare(set, pk)
	local entries = set.k * set.l
	assert(buffer.len(prepared) == (entries + set.k) * 1024 + 64)
	for i = 0, entries + set.k - 1 do
		for j = 0, 255 do
			local x = buffer.readf32(prepared, i * 1024 + j * 4)
			assert(x == math.floor(x), `{name} prepared value {i}:{j} is not an integer`)
			if i < entries then
				assert(x >= 0 and x < 8380417, `{name} matrix entry {i}:{j} out of range`)
			else
				assert(math.abs(x) <= 4190208, `{name} t1 value {i}:{j} out of range`)
			end
		end
	end
	assert(M.equal(buffer.readstring(prepared, (entries + set.k) * 1024, 64), M.shake256(pk, 64)))
	count += 1
end

-- Prepared keys of every set, used in turn with plain calls between, agree with fresh calls.
do
	local keys: { { any } } = {}
	for index, level in { 44, 65, 87, 65, 44, 87 } do
		local row = SETS[level]
		local seed = buffer.create(32)
		buffer.writeu32(seed, 0, index + 200)
		local pk, sk = row.dsa.keyPairFromSeed(seed)
		local message = `message {index}`
		keys[index] = { row, pk, assert(row.dsa.prepare(pk)), message, row.dsa.sign(sk, message) }
	end
	for _ = 1, 2 do
		for index, entry in keys do
			local row, pk, verify, message, signature = entry[1], entry[2], entry[3], entry[4], entry[5]
			local other = keys[index % #keys + 1]
			assert(verify(message, signature) and row.dsa.verify(pk, message, signature))
			assert(not verify(other[4], other[5]))
		end
	end
end

print(`mldsa spec passed ({count} vector and API groups, {preparedChecks} also through a prepared key)`)

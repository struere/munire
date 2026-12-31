--!strict
-- Sampled bit alterations across every part of an ML-DSA signature (the commitment hash,
-- every polynomial of z, and every byte of the hint encoding), plus alterations to the
-- message, context and public key, must all make `verify` return false without raising. A
-- verifier prepared from the key must reject each altered signature, message and context too,
-- and one prepared from each altered key must reject the signature.
local M = require("../../src")
local MlDsa = require("../../src/MlDsa")

local SETS: { { set: MlDsa.Set, dsa: typeof(M.mldsa44) } } = {
	{ set = MlDsa.ML_DSA_44, dsa = M.mldsa44 },
	{ set = MlDsa.ML_DSA_65, dsa = M.mldsa65 },
	{ set = MlDsa.ML_DSA_87, dsa = M.mldsa87 },
}

local total = 0
for index, entry in SETS do
	local set, dsa = entry.set, entry.dsa
	local seed = buffer.create(32)
	local rnd = buffer.create(32)
	for i = 0, 31 do
		buffer.writeu8(seed, i, (i * 97 + index) % 256)
		buffer.writeu8(rnd, i, (i * 53 + index * 7) % 256)
	end
	local pk, sk = dsa.keyPairFromSeed(seed)
	local message = buffer.fromstring("munire ml-dsa tamper target message")
	local context = buffer.fromstring("munire/v1")
	local sig = MlDsa.sign(set, sk, message, context, rnd)
	assert(dsa.verify(pk, message, sig, context))
	local verify = assert(dsa.prepare(pk))
	assert(verify(message, sig, context))

	local sigSize = set.signatureSize
	local cSize = set.challengeSize
	local polyZBytes = 32 * set.zBits
	local hintAt = cSize + set.l * polyZBytes

	local seen: { [number]: boolean } = {}
	local offsets: { number } = {}
	local function mark(at: number)
		if at >= 0 and at < sigSize and not seen[at] then
			seen[at] = true
			table.insert(offsets, at)
		end
	end

	-- Every fourth byte of c_tilde plus its edges.
	mark(0)
	mark(cSize - 1)
	for at = 0, cSize - 1, 4 do
		mark(at)
	end
	-- Start, interior and end of every polynomial in z.
	for r = 0, set.l - 1 do
		local base = cSize + r * polyZBytes
		mark(base)
		mark(base + 1)
		mark(base + polyZBytes // 3)
		mark(base + (2 * polyZBytes) // 3)
		mark(base + polyZBytes - 1)
	end
	-- Every byte of the hint section (positions and stop indices).
	for at = hintAt, sigSize - 1 do
		mark(at)
	end

	for step, at in offsets do
		local mask = bit32.lshift(1, (step - 1) % 8)
		local original = buffer.readu8(sig, at)
		buffer.writeu8(sig, at, bit32.bxor(original, mask))
		assert(not dsa.verify(pk, message, sig, context), `{set.name} signature byte {at} bit {(step - 1) % 8}`)
		assert(not verify(message, sig, context), `{set.name} prepared, signature byte {at}`)
		buffer.writeu8(sig, at, original)
		total += 1
	end

	-- Message, context and public key (rho and t1) single-bit alterations.
	for _, target in
		{
			{ buf = message, spots = { 0, 17, buffer.len(message) - 1 } },
			{ buf = context, spots = { 0, 4, buffer.len(context) - 1 } },
			{ buf = pk, spots = { 0, 31, 32, 320, buffer.len(pk) - 1 } },
		}
	do
		for step, at in target.spots do
			local mask = bit32.lshift(1, (step - 1) % 8)
			local original = buffer.readu8(target.buf, at)
			buffer.writeu8(target.buf, at, bit32.bxor(original, mask))
			assert(not dsa.verify(pk, message, sig, context), `{set.name} companion byte {at}`)
			local check = if target.buf == pk then assert(dsa.prepare(pk)) else verify
			assert(not check(message, sig, context), `{set.name} prepared, companion byte {at}`)
			buffer.writeu8(target.buf, at, original)
			total += 1
		end
	end
	assert(dsa.verify(pk, message, sig, context) and verify(message, sig, context))
end

print(`mldsa tamper spec passed ({total} altered inputs rejected)`)

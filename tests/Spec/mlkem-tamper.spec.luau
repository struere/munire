--!strict
-- Every byte of an ML-KEM ciphertext, altered in turn, gives the implicit-rejection secret
-- J(z || c), computed here with SHAKE256 alone: never nil, never an error, never K.
local M = require("../../src")
local MlKem = require("../../src/MlKem")

local total = 0
for index, kem in { M.mlkem512, M.mlkem768, M.mlkem1024 } do
	local set = ({ MlKem.ML_KEM_512, MlKem.ML_KEM_768, MlKem.ML_KEM_1024 })[index]
	local seed = buffer.create(64)
	for i = 0, 63 do
		buffer.writeu8(seed, i, (i * 131 + index) % 256)
	end
	local ek, dk = kem.keyPairFromSeed(seed)
	local m = buffer.create(32)
	buffer.fill(m, 0, 0x5a + index)
	local c, k = MlKem.encapsulate(set, ek, m)
	local size = buffer.len(c)
	local probe = buffer.create(32 + size)
	buffer.copy(probe, 0, seed, 32, 32)
	buffer.copy(probe, 32, c)
	for at = 0, size - 1 do
		-- Vary the bit so that every position in a byte is covered across the sweep.
		local mask = bit32.lshift(1, at % 8)
		local original = buffer.readu8(c, at)
		buffer.writeu8(c, at, bit32.bxor(original, mask))
		buffer.writeu8(probe, 32 + at, bit32.bxor(original, mask))
		local secret = kem.decapsulate(dk, c)
		assert(secret, `{set.name} byte {at}: nil`)
		assert(not M.equal(secret, k), `{set.name} byte {at}: accepted`)
		assert(M.equal(secret, M.shake256(probe, 32)), `{set.name} byte {at}: not J(z || c)`)
		buffer.writeu8(c, at, original)
		buffer.writeu8(probe, 32 + at, original)
		total += 1
	end
	assert(M.equal(assert(kem.decapsulate(dk, c)), k))
end
print(`mlkem tamper spec passed ({total} altered ciphertexts)`)

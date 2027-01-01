--!strict
-- Checks both AES-GCM kernels in src/AesGcm.luau: the native nested-2-arg kernel and the
-- interpreter-shaped multi-arg kernel in src/AesGcmInterpreted.luau. Both must agree on
-- AES-128, AES-192 and AES-256 across every GHASH tier boundary (short, nibbles, Half-Shoup),
-- partial blocks, empty/AAD-only/PT-only inputs, and tamper rejection. With no kernel forced,
-- the next seal or open must pick one.

local AesGcm = require("../../src/AesGcm")
local Munire = require("../../src")

local KERNELS = { "native", "interpreted" }

local function fromHex(text: string): buffer
	local out = buffer.create(#text // 2)
	for i = 0, buffer.len(out) - 1 do
		buffer.writeu8(out, i, tonumber(string.sub(text, i * 2 + 1, i * 2 + 2), 16) :: number)
	end
	return out
end

local function makeBytes(length: number, seed: number): buffer
	local out = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(out, i, (seed + i * 37 + i // 17) % 256)
	end
	return out
end

local function flipByte(data: buffer, index: number): buffer
	local copy = buffer.create(buffer.len(data))
	buffer.copy(copy, 0, data)
	buffer.writeu8(copy, index, bit32.bxor(buffer.readu8(copy, index), 1))
	return copy
end

-- 1. Known-answer vectors (OpenSSL) under each forced kernel.
local knownNonce = fromHex("cafebabefacedbaddecaf888")
local KNOWN = {
	{
		key = "000102030405060708090a0b0c0d0e0f",
		pt = "4d756e697265206b6e6f776e2d616e737765722074657374",
		aad = "",
		sealed = "c40ca9dff792a16ac47fbee6709bce94f16e4a042f8ec3d17d629f7ce3f5c5cb9329c97d56f450bf",
	},
	{
		key = "000102030405060708090a0b0c0d0e0f1011121314151617",
		pt = "",
		aad = "",
		sealed = "eddf5e41fa9ee2454001a59c774a3de8",
	},
	{
		key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		pt = "00112233445566778899aabbccddeeff",
		aad = "6164646974696f6e616c2064617461",
		sealed = "8ab28215ee2f296cce92f766b7c067c06ea929f2385e5dc7f7e6f46bcb4cb3d7",
	},
}
for _, name in KERNELS do
	AesGcm.useKernel(name)
	assert(AesGcm.kernel() == name, `useKernel did not select {name}`)
	for _, vec in KNOWN do
		local key, pt, aad = fromHex(vec.key), fromHex(vec.pt), fromHex(vec.aad)
		local expected = fromHex(vec.sealed)
		local sealed = Munire.aesgcm.seal(key, knownNonce, pt, aad)
		assert(buffer.tostring(sealed) == buffer.tostring(expected), `{name}: known-answer seal mismatch`)
		local opened = Munire.aesgcm.open(key, knownNonce, sealed, aad)
		assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt), `{name}: known-answer open mismatch`)
	end
end

-- 2. Exact cross-kernel agreement across key sizes, GHASH thresholds, page rollover (256 blocks = 4096 B) and tails.
local SIZES = { 0, 1, 15, 16, 17, 31, 64, 127, 128, 129, 255, 1024, 4079, 4080, 4095, 4096, 4097, 8192 }
for _, keySize in { 16, 24, 32 } do
	local key = makeBytes(keySize, keySize * 3)
	for _, total in SIZES do
		local nonce = makeBytes(12, total + keySize)
		local splits = { 0, total, total // 3 }
		local seen: { [number]: boolean } = {}
		for _, aadLen in splits do
			if not seen[aadLen] then
				seen[aadLen] = true
				local ptLen = total - aadLen
				local pt = makeBytes(ptLen, 101 + total)
				local aad = makeBytes(aadLen, 211 + aadLen)

				AesGcm.useKernel("native")
				local sealedN = AesGcm.seal(key, nonce, pt, aad)
				local openedN = AesGcm.open(key, nonce, sealedN, aad)
				assert(openedN ~= nil and buffer.tostring(openedN) == buffer.tostring(pt), "native round-trip")

				AesGcm.useKernel("interpreted")
				local sealedI = AesGcm.seal(key, nonce, pt, aad)
				assert(
					buffer.tostring(sealedN) == buffer.tostring(sealedI),
					`kernel seal mismatch AES-{keySize * 8} pt={ptLen} aad={aadLen}`
				)
				local openedI = AesGcm.open(key, nonce, sealedI, aad)
				assert(openedI ~= nil and buffer.tostring(openedI) == buffer.tostring(pt), "interpreted round-trip")

				-- Tamper checks agree on both kernels.
				local badTag = flipByte(sealedN, buffer.len(sealedN) - 1)
				for _, name in KERNELS do
					AesGcm.useKernel(name)
					assert(AesGcm.open(key, nonce, badTag, aad) == nil, `{name}: accepted tampered tag`)
					if ptLen > 0 then
						assert(
							AesGcm.open(key, nonce, flipByte(sealedN, 0), aad) == nil,
							`{name}: accepted tampered ciphertext`
						)
					end
					if aadLen > 0 then
						assert(
							AesGcm.open(key, nonce, sealedN, flipByte(aad, aadLen - 1)) == nil,
							`{name}: accepted tampered aad`
						)
					end
				end
			end
		end
	end
end

-- 3. Unforced pick through both entry points.
local key32, nonce12, pt64, empty = makeBytes(32, 1), makeBytes(12, 2), makeBytes(64, 3), buffer.create(0)
local validSealed = Munire.aesgcm.seal(key32, nonce12, pt64, empty)
local picked = ""
for _, entry in
	{
		{
			name = "seal",
			run = function()
				assert(buffer.tostring(AesGcm.seal(key32, nonce12, pt64, empty)) == buffer.tostring(validSealed))
			end,
		},
		{
			name = "open",
			run = function()
				local opened = AesGcm.open(key32, nonce12, validSealed, empty)
				assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt64))
			end,
		},
	}
do
	AesGcm.useKernel(nil)
	assert(AesGcm.kernel() == nil, "useKernel(nil) did not reset the pick")
	entry.run()
	local choice = AesGcm.kernel()
	assert(choice == "native" or choice == "interpreted", `{entry.name} did not pick a kernel`)
	picked = choice :: string
end
assert(not pcall(AesGcm.useKernel, "other"), "an unknown kernel is refused")

print(`aesgcm-kernels spec passed (both kernels agree; this run picked {picked})`)

--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex
local unhex = Munire.encoding.unhex

local function pattern(length: number, seed: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (seed + i * 37) % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

local function flipByte(buf: buffer, index: number): buffer
	local out = clone(buf)
	buffer.writeu8(out, index, bit32.bxor(buffer.readu8(out, index), 1))
	return out
end

-- RFC 8439 section 2.8.2 (ChaCha20-Poly1305 AEAD), cross-checked against Node 22 node:crypto and RFC 8439.
do
	local key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	local nonce = unhex("070000004041424344454647")
	local aad = unhex("50515253c0c1c2c3c4c5c6c7")
	local pt = buffer.fromstring(
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
	)
	local expectedCt =
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
	local expectedTag = "1ae10b594f09e26a7e902ecbd0600691"
	local sealed = Munire.chacha20poly1305.seal(key, nonce, pt, aad)
	assert(hex(sealed) == expectedCt .. expectedTag, "RFC 8439 2.8.2 seal")
	local opened = Munire.chacha20poly1305.open(key, nonce, sealed, aad)
	assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt), "RFC 8439 2.8.2 open")
end

-- RFC 8439 appendix A.5, copied from the RFC and confirmed with Node 22 node:crypto.
do
	local key = unhex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
	local nonce = unhex("000000000102030405060708")
	local aad = unhex("f33388860000000000004e91")
	local pt = unhex(
		"496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120"
			.. "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
			.. "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e"
			.. "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072"
			.. "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320"
			.. "2fe2809c776f726b20696e2070726f67726573732e2fe2809d"
	)
	local expected = "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0"
		.. "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
		.. "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9"
		.. "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
		.. "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130"
		.. "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b"
		.. "eead9d67890cbb22392336fea1851f38"
	assert(hex(Munire.chacha20poly1305.seal(key, nonce, pt, aad)) == expected, "RFC 8439 A.5 seal")
	local opened = Munire.chacha20poly1305.open(key, nonce, unhex(expected), aad)
	assert(opened ~= nil and hex(opened) == hex(pt), "RFC 8439 A.5 open")
end

-- draft-irtf-cfrg-xchacha-03 appendix A.3.1 (XChaCha20-Poly1305 AEAD).
-- Cross-checked via independent HChaCha20 + Node 22 chacha20-poly1305; ciphertext prefix bd6d179d and tag prefix c0875924 match published draft.
do
	local key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	local nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
	local aad = unhex("50515253c0c1c2c3c4c5c6c7")
	local pt = buffer.fromstring(
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
	)
	local expectedCt =
		"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e"
	local expectedTag = "c0875924c1c7987947deafd8780acf49"
	local sealed = Munire.xchacha20poly1305.seal(key, nonce, pt, aad)
	assert(hex(sealed) == expectedCt .. expectedTag, "draft-irtf-cfrg-xchacha-03 A.3.1 seal")
	local opened = Munire.xchacha20poly1305.open(key, nonce, sealed, aad)
	assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt), "draft-irtf-cfrg-xchacha-03 A.3.1 open")
end

-- NIST GCM test cases (McGrew and Viega) 1-4, 7-10, 13-16 (all 96-bit IV cases).
-- Cross-checked against Node 22 node:crypto (aes-128/192/256-gcm); Test Cases 4 and 16 tags also confirmed against published NIST SP 800-38D vectors.
local GCM_VECTORS: { { id: number, key: string, iv: string, pt: string, aad: string, ct: string, tag: string } } = {
	{
		id = 1,
		key = string.rep("00", 16),
		iv = string.rep("00", 12),
		pt = "",
		aad = "",
		ct = "",
		tag = "58e2fccefa7e3061367f1d57a4e7455a",
	},
	{
		id = 2,
		key = string.rep("00", 16),
		iv = string.rep("00", 12),
		pt = string.rep("00", 16),
		aad = "",
		ct = "0388dace60b6a392f328c2b971b2fe78",
		tag = "ab6e47d42cec13bdf53a67b21257bddf",
	},
	{
		id = 3,
		key = "feffe9928665731c6d6a8f9467308308",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
		aad = "",
		ct = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
		tag = "4d5c2af327cd64a62cf35abd2ba6fab4",
	},
	{
		id = 4,
		key = "feffe9928665731c6d6a8f9467308308",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
		aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
		ct = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
		tag = "5bc94fbc3221a5db94fae95ae7121a47",
	},
	{
		id = 7,
		key = string.rep("00", 24),
		iv = string.rep("00", 12),
		pt = "",
		aad = "",
		ct = "",
		tag = "cd33b28ac773f74ba00ed1f312572435",
	},
	{
		id = 8,
		key = string.rep("00", 24),
		iv = string.rep("00", 12),
		pt = string.rep("00", 16),
		aad = "",
		ct = "98e7247c07f0fe411c267e4384b0f600",
		tag = "2ff58d80033927ab8ef4d4587514f0fb",
	},
	{
		id = 9,
		key = "feffe9928665731c6d6a8f9467308308feffe9928665731c",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
		aad = "",
		ct = "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256",
		tag = "9924a7c8587336bfb118024db8674a14",
	},
	{
		id = 10,
		key = "feffe9928665731c6d6a8f9467308308feffe9928665731c",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
		aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
		ct = "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
		tag = "2519498e80f1478f37ba55bd6d27618c",
	},
	{
		id = 13,
		key = string.rep("00", 32),
		iv = string.rep("00", 12),
		pt = "",
		aad = "",
		ct = "",
		tag = "530f8afbc74536b9a963b4f1c4cb738b",
	},
	{
		id = 14,
		key = string.rep("00", 32),
		iv = string.rep("00", 12),
		pt = string.rep("00", 16),
		aad = "",
		ct = "cea7403d4d606b6e074ec5d3baf39d18",
		tag = "d0d1c8a799996bf0265b98b5d48ab919",
	},
	{
		id = 15,
		key = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
		aad = "",
		ct = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
		tag = "b094dac5d93471bdec1a502270e3cc6c",
	},
	{
		id = 16,
		key = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
		iv = "cafebabefacedbaddecaf888",
		pt = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
		aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
		ct = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
		tag = "76fc6ece0f4e1768cddf8853bb2d551b",
	},
}

for _, v in GCM_VECTORS do
	local key, iv, pt, aad = unhex(v.key), unhex(v.iv), unhex(v.pt), unhex(v.aad)
	local sealed = Munire.aesgcm.seal(key, iv, pt, aad)
	assert(hex(sealed) == v.ct .. v.tag, `NIST GCM test case {v.id} seal`)
	local opened = Munire.aesgcm.open(key, iv, sealed, aad)
	assert(opened ~= nil and hex(opened) == v.pt, `NIST GCM test case {v.id} open`)
end

-- Round trips, tampering, boundary checks, nil aad, and input immutability across all AEADs.
local ROUNDTRIP_LENGTHS = { 0, 1, 15, 16, 17, 63, 64, 65, 1007, 1008, 1023, 1024, 1025 }

local function testAead(name: string, aead: Munire.Aead, keySize: number, nonceSize: number)
	local key = pattern(keySize, 11)
	local nonce = pattern(nonceSize, 29)

	-- Round trips for plaintext and aad lengths
	for _, len in ROUNDTRIP_LENGTHS do
		local pt = pattern(len, 5)
		local aad = pattern(len, 9)
		local sealed = aead.seal(key, nonce, pt, aad)
		assert(buffer.len(sealed) == len + 16, `{name} len=({len},{len}) sealed size`)
		local opened = aead.open(key, nonce, sealed, aad)
		assert(opened ~= nil and hex(opened) == hex(pt), `{name} len=({len},{len}) round trip`)

		local sealedNoAad = aead.seal(key, nonce, pt, "")
		local openedNil = aead.open(key, nonce, sealedNoAad, nil)
		assert(openedNil ~= nil and hex(openedNil) == hex(pt), `{name} len=({len},0) nil aad open`)

		local sealedNil = aead.seal(key, nonce, pt, nil)
		assert(hex(sealedNil) == hex(sealedNoAad), `{name} len={len} nil aad equals empty`)

		local sealedOnlyAad = aead.seal(key, nonce, "", aad)
		local openedOnlyAad = aead.open(key, nonce, sealedOnlyAad, aad)
		assert(openedOnlyAad ~= nil and buffer.len(openedOnlyAad) == 0, `{name} len=(0,{len}) round trip`)
	end

	-- Tamper with every byte of ciphertext, tag, nonce, and aad on a short message
	local shortPt = buffer.fromstring("short secret msg!")
	local shortAad = buffer.fromstring("header-aad-12")
	local keySnap = hex(key)
	local nonceSnap = hex(nonce)
	local ptSnap = hex(shortPt)
	local aadSnap = hex(shortAad)

	local sealed = aead.seal(key, nonce, shortPt, shortAad)
	local sealedSnap = hex(sealed)
	assert(hex(key) == keySnap, `{name} key unchanged after seal`)
	assert(hex(nonce) == nonceSnap, `{name} nonce unchanged after seal`)
	assert(hex(shortPt) == ptSnap, `{name} plaintext unchanged after seal`)
	assert(hex(shortAad) == aadSnap, `{name} aad unchanged after seal`)

	local opened = aead.open(key, nonce, sealed, shortAad)
	assert(opened ~= nil and hex(opened) == ptSnap, `{name} short open`)
	assert(hex(key) == keySnap, `{name} key unchanged after open`)
	assert(hex(nonce) == nonceSnap, `{name} nonce unchanged after open`)
	assert(hex(sealed) == sealedSnap, `{name} sealed unchanged after open`)
	assert(hex(shortAad) == aadSnap, `{name} aad unchanged after open`)

	for i = 0, buffer.len(sealed) - 1 do
		local label = if i < buffer.len(shortPt) then "ciphertext" else "tag"
		assert(aead.open(key, nonce, flipByte(sealed, i), shortAad) == nil, `{name} tamper {label} byte {i}`)
	end
	for i = 0, buffer.len(nonce) - 1 do
		assert(aead.open(key, flipByte(nonce, i), sealed, shortAad) == nil, `{name} tamper nonce byte {i}`)
	end
	for i = 0, buffer.len(shortAad) - 1 do
		assert(aead.open(key, nonce, sealed, flipByte(shortAad, i)) == nil, `{name} tamper aad byte {i}`)
	end

	-- Truncated and extended sealed data
	for len = 0, buffer.len(sealed) - 1 do
		local trunc = buffer.create(len)
		buffer.copy(trunc, 0, sealed, 0, len)
		assert(aead.open(key, nonce, trunc, shortAad) == nil, `{name} truncated sealed len={len}`)
	end
	local extended = buffer.create(buffer.len(sealed) + 1)
	buffer.copy(extended, 0, sealed)
	assert(aead.open(key, nonce, extended, shortAad) == nil, `{name} extended sealed`)

	-- Swapped aad and plaintext boundary
	local bSealed = aead.seal(key, nonce, "cd", "ab")
	assert(aead.open(key, nonce, bSealed, "a") == nil, `{name} boundary shift aad shorter`)
	assert(aead.open(key, nonce, bSealed, "abc") == nil, `{name} boundary shift aad longer`)
	assert(aead.open(key, nonce, bSealed, "cd") == nil, `{name} boundary swapped aad/pt`)
end

testAead("chacha20poly1305", Munire.chacha20poly1305, 32, 12)
testAead("xchacha20poly1305", Munire.xchacha20poly1305, 32, 24)
testAead("aesgcm-128", Munire.aesgcm, 16, 12)
testAead("aesgcm-192", Munire.aesgcm, 24, 12)
testAead("aesgcm-256", Munire.aesgcm, 32, 12)

-- AES-GCM threshold, partial-tail, odd CTR block counts, and 256-block page wrap.
-- Plaintext >= 4064 B crosses counter 256 (data starts at counter 2).
-- Odd lengths 16k+1..15 exercise a leftover single block after two-block CTR.
do
	local aesSizes = {
		15,
		16,
		17,
		31,
		32,
		33,
		47,
		48,
		49,
		127,
		128,
		129,
		192,
		255,
		256,
		257,
		4048,
		4063,
		4064,
		4065,
		4079,
		4080,
		4081,
		4096,
		4128,
		8193,
	}
	for _, keySize in { 16, 24, 32 } do
		local key = pattern(keySize, keySize)
		local nonce = pattern(12, 0x55 + keySize)
		for _, ptSize in aesSizes do
			local pt = pattern(ptSize, ptSize % 251)
			local aad = pattern(if ptSize % 2 == 0 then 0 else 131, 0x33)
			local sealed = Munire.aesgcm.seal(key, nonce, pt, aad)
			assert(buffer.len(sealed) == ptSize + 16, `aesgcm-{keySize * 8} size={ptSize} len`)
			local opened = Munire.aesgcm.open(key, nonce, sealed, aad)
			assert(opened ~= nil and hex(opened) == hex(pt), `aesgcm-{keySize * 8} size={ptSize} round trip`)
			-- Flipping a byte near the end checks GHASH coverage across the page boundary.
			if ptSize >= 4064 then
				assert(
					Munire.aesgcm.open(key, nonce, flipByte(sealed, ptSize - 1), aad) == nil,
					`aesgcm-{keySize * 8} size={ptSize} tamper tail`
				)
				assert(
					Munire.aesgcm.open(key, nonce, flipByte(sealed, ptSize + 15), aad) == nil,
					`aesgcm-{keySize * 8} size={ptSize} tamper tag`
				)
			end
		end
	end
end

print("aead spec passed")

--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex
local unhex = Munire.encoding.unhex
local E = Munire.ed25519
local Ed = require("../../src/Ed25519")
local X = Munire.x25519

-- Exercise the same fixtures through both public entry points. A prepared key checks
-- signatures as `verify` does until one verifies, then builds its comb on the next call, so
-- test a fresh verifier and one marked as having verified a signature.
local function verifyBoth(pk: buffer, message: Munire.Bytes, signature: buffer): boolean
	local expected = E.verify(pk, message, signature)
	local verify = E.prepare(pk)
	assert((verify ~= nil and verify(message, signature)) == expected, "prepared verification disagrees")
	local prepared = Ed.prepare(pk)
	if prepared then
		prepared.verified = true
		local data = if type(message) == "string" then buffer.fromstring(message) else message
		assert(Ed.verifyPrepared(prepared, data, signature) == expected, "prepared comb disagrees")
		-- A malformed signature is rejected before the comb is needed, and a valid one uses it.
		assert(prepared.comb ~= nil or not expected)
	end
	return expected
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

-- RFC 8032 section 7.1 test vectors for Ed25519 (tests 1, 2, 3, and SHA(abc)).
-- Cross-checked against Node 22 node:crypto and published RFC 8032 section 7.1.
local ED25519_VECTORS: { { name: string, seed: string, msg: string, pk: string, sig: string } } = {
	{
		name = "RFC 8032 TEST 1",
		seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		msg = "",
		pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
	},
	{
		name = "RFC 8032 TEST 2",
		seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		msg = "72",
		pk = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		sig = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
	},
	{
		name = "RFC 8032 TEST 3",
		seed = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		msg = "af82",
		pk = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		sig = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
	},
	{
		name = "RFC 8032 TEST SHA(abc)",
		seed = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
		msg = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
		pk = "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
		sig = "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
	},
}

for _, v in ED25519_VECTORS do
	local seed, msg = unhex(v.seed), unhex(v.msg)
	local pk = E.publicKey(seed)
	assert(hex(pk) == v.pk, `{v.name} publicKey`)
	local sig = E.sign(seed, msg)
	local copy = clone(pk)
	local verify = assert(E.prepare(copy))
	buffer.fill(copy, 0, 0)
	assert(verify(msg, sig) and not verify("wrong", sig) and verify(buffer.tostring(msg), buffer.tostring(sig)))
	assert(assert(E.prepare(buffer.tostring(pk)))(msg, sig))
	assert(hex(sig) == v.sig, `{v.name} sign`)
	assert(verifyBoth(pk, msg, sig), `{v.name} verify`)
	assert(not verifyBoth(pk, "wrong message", sig), `{v.name} reject wrong message`)
end

-- RFC 8032 section 7.1 TEST 1024, copied from the RFC and confirmed with Node 22 node:crypto.
do
	local seed = unhex("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5")
	local message = unhex(
		"08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1"
			.. "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
			.. "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a"
			.. "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
			.. "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10"
			.. "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
			.. "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d"
			.. "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
			.. "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b"
			.. "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
			.. "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b"
			.. "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
			.. "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d"
			.. "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
			.. "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7"
			.. "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
			.. "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09"
			.. "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
			.. "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161"
			.. "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
			.. "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca"
			.. "c60c905c15fc910840b94c00a0b9d0"
	)
	local publicKey = E.publicKey(seed)
	assert(buffer.len(message) == 1023, "RFC 8032 TEST 1024 message length")
	assert(
		hex(publicKey) == "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
		"RFC 8032 TEST 1024 publicKey"
	)
	local signature = E.sign(seed, message)
	assert(
		hex(signature)
			== "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
		"RFC 8032 TEST 1024 sign"
	)
	assert(verifyBoth(publicKey, message, signature), "RFC 8032 TEST 1024 verify")
end

-- Points with a small-order component, constructed in Python. The first signature satisfies
-- S B = R + k A, because k is a multiple of 8, so only the order of A gives it away. The
-- second satisfies the equation only after multiplying by the cofactor.
assert(
	not verifyBoth(
		unhex("988b8b06afc3abd50c44e1396f4587342176485abb80721cfde8385f5e9320ce"),
		"forged 0",
		unhex(
			"f87a22889707d326b221b2dba4102625f99227c2febe06664c8d9409eb213e21ebe834f0f1c8895d8f57baca24af9062f2bbfcb345f7ad2cc4c0e76248b3d801"
		)
	),
	"Ed25519 reject mixed-order A"
)
assert(
	not verifyBoth(
		unhex("f27cb81402e6860c926ff81f393d14340e41a70bc0b0195cf64a90b348cb2fc4"),
		"cofactored",
		unhex(
			"fb15ddd1cd7684fa60e25fe9df39afdc2b12d6908402179723b4d66311f8694a59801140fcee486b475e492354c5922a84a4038e305847e0bcb97938bfedd700"
		)
	),
	"Ed25519 reject mixed-order R"
)

-- Ed25519 malleability, non-canonical encoding, small-order point, length, and bit-flip rejections.
-- Values computed and verified mathematically over GF(2^255 - 19) in Python 3.13.
do
	local pk1 = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	local sig1 = unhex(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	)
	local empty = buffer.create(0)

	-- S + L and S = L (L = 2^252 + 27742317777372353535851937790883648493)
	local sigPlusL = unhex(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901554c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b"
	)
	local sigEqL = unhex(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
	)
	assert(not verifyBoth(pk1, empty, sigPlusL), "Ed25519 reject S + L")
	assert(not verifyBoth(pk1, empty, sigEqL), "Ed25519 reject S = L")

	-- Non-canonical y in A and in R (y = p, p+1, (p+1)|2^255)
	local nonCanonYs = {
		{ name = "y=p", hex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ name = "y=p+1", hex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ name = "y=(p+1)|2^255", hex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" },
	}
	for _, nc in nonCanonYs do
		local pt = unhex(nc.hex)
		assert(E.prepare(pt) == nil)
		assert(not verifyBoth(pt, empty, sig1), `Ed25519 reject non-canonical A ({nc.name})`)
		local badSig = clone(sig1)
		buffer.copy(badSig, 0, pt, 0, 32)
		assert(not verifyBoth(pk1, empty, badSig), `Ed25519 reject non-canonical R ({nc.name})`)
		-- Also reject even with S = 0
		local zeroSig = buffer.create(64)
		buffer.copy(zeroSig, 0, pt, 0, 32)
		assert(not verifyBoth(pk1, empty, zeroSig), `Ed25519 reject non-canonical R with S=0 ({nc.name})`)
	end

	-- All eight small-order points (orders 1, 2, 4, 4, 8, 8, 8, 8) as A and as R
	local smallOrder = {
		"0100000000000000000000000000000000000000000000000000000000000000", -- order 1: (0, 1)
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", -- order 2: (0, -1)
		"0000000000000000000000000000000000000000000000000000000000000000", -- order 4: (i, 0)
		"0000000000000000000000000000000000000000000000000000000000000080", -- order 4: (-i, 0)
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", -- order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", -- order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", -- order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", -- order 8
	}
	for i, ptHex in smallOrder do
		local pt = unhex(ptHex)
		-- Test with both sig1 and trivial S=0 signature (since 0*B = R + 0*A holds for identity/torsion points under cofactorless/weak checks)
		local zeroSig = buffer.create(64)
		buffer.copy(zeroSig, 0, pt, 0, 32)
		assert(E.prepare(pt) == nil)
		assert(not verifyBoth(pt, empty, sig1), `Ed25519 reject small-order A[{i}] with sig1`)
		assert(not verifyBoth(pt, empty, zeroSig), `Ed25519 reject small-order A[{i}] with R=A, S=0`)
		local badR = clone(sig1)
		buffer.copy(badR, 0, pt, 0, 32)
		assert(not verifyBoth(pk1, empty, badR), `Ed25519 reject small-order R[{i}]`)
		assert(not verifyBoth(pt, empty, zeroSig), `Ed25519 reject small-order A[{i}] & R[{i}] with S=0`)
	end

	-- Wrong lengths for publicKey and signature
	for _, len in { 0, 31, 33, 63, 65 } do
		assert(E.prepare(buffer.create(len)) == nil)
		assert(not verifyBoth(buffer.create(len), empty, sig1), `Ed25519 reject publicKey len={len}`)
		assert(not verifyBoth(pk1, empty, buffer.create(len)), `Ed25519 reject signature len={len}`)
	end

	-- Every single-bit flip in R and S of RFC 8032 TEST 1 signature, through a verifier that
	-- has not verified a signature and one that has built its comb.
	local prepared = assert(E.prepare(pk1))
	local combed = assert(E.prepare(pk1))
	assert(combed(empty, sig1) and combed(empty, sig1))
	for byteIdx = 0, 63 do
		for bitIdx = 0, 7 do
			local flipped = clone(sig1)
			buffer.writeu8(flipped, byteIdx, bit32.bxor(buffer.readu8(flipped, byteIdx), bit32.lshift(1, bitIdx)))
			local part = if byteIdx < 32 then "R" else "S"
			assert(not prepared(empty, flipped))
			assert(not combed(empty, flipped))
			assert(not E.verify(pk1, empty, flipped), `Ed25519 reject bit flip in {part} byte={byteIdx} bit={bitIdx}`)
		end
	end
end

-- With the identity as the public key, R = S B is valid for every message. Here S = 1.
assert(
	not verifyBoth(
		unhex("01" .. string.rep("00", 31)),
		"any message",
		unhex("58" .. string.rep("66", 31) .. "01" .. string.rep("00", 31))
	),
	"Ed25519 reject the identity as A"
)
-- An honest key and a correct equation, with the identity as R. Constructed in Python.
assert(
	not verifyBoth(
		unhex("f27cb81402e6860c926ff81f393d14340e41a70bc0b0195cf64a90b348cb2fc4"),
		"identity",
		unhex(
			"0100000000000000000000000000000000000000000000000000000000000000b8abb119d171daab84e74b0c6df8ca87c91a83782499427555637c0a91811b07"
		)
	),
	"Ed25519 reject the identity as R"
)

-- RFC 7748 section 5.2 scalar multiplication vectors and iterations, cross-checked against Node 22 node:crypto and pure Python.
do
	local s1 = X.sharedSecret(
		unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
		unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
	)
	assert(
		s1 ~= nil and hex(s1) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
		"RFC 7748 5.2 vector 1"
	)

	local s2 = X.sharedSecret(
		unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
		unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
	)
	assert(
		s2 ~= nil and hex(s2) == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
		"RFC 7748 5.2 vector 2"
	)

	-- 1 and 1,000 iterations starting with k = u = 9
	local k = buffer.create(32)
	buffer.writeu8(k, 0, 9)
	local u = clone(k)
	for i = 1, 1000 do
		local nextK = X.sharedSecret(k, u)
		assert(nextK ~= nil, `RFC 7748 5.2 iteration {i} returned nil`)
		u = k
		k = nextK
		if i == 1 then
			assert(
				hex(k) == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
				"RFC 7748 5.2 iteration 1"
			)
		elseif i == 1000 then
			assert(
				hex(k) == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
				"RFC 7748 5.2 iteration 1000"
			)
		end
	end
end

-- RFC 7748 section 6.1 Diffie-Hellman key exchange, cross-checked against Node 22 node:crypto and published RFC 7748.
do
	local alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	local bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	local alicePub = X.publicKey(alice)
	local bobPub = X.publicKey(bob)
	assert(
		hex(alicePub) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
		"RFC 7748 6.1 Alice public key"
	)
	assert(
		hex(bobPub) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
		"RFC 7748 6.1 Bob public key"
	)
	local sharedAB = X.sharedSecret(alice, bobPub)
	local sharedBA = X.sharedSecret(bob, alicePub)
	local expectedShared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	assert(sharedAB ~= nil and hex(sharedAB) == expectedShared, "RFC 7748 6.1 Alice->Bob shared secret")
	assert(sharedBA ~= nil and hex(sharedBA) == expectedShared, "RFC 7748 6.1 Bob->Alice shared secret")

	-- High bit of u ignored (bit 255 cleared per RFC 7748 section 5)
	local bobPubHigh = clone(bobPub)
	buffer.writeu8(bobPubHigh, 31, bit32.bor(buffer.readu8(bobPubHigh, 31), 0x80))
	local sharedHigh = X.sharedSecret(alice, bobPubHigh)
	assert(sharedHigh ~= nil and hex(sharedHigh) == expectedShared, "X25519 high bit of u ignored")

	-- Non-canonical u (u = 9 + p reduced mod p equals basepoint u = 9)
	local u9PlusP = unhex("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	local pubFromNonCanon = X.sharedSecret(alice, u9PlusP)
	assert(pubFromNonCanon ~= nil and hex(pubFromNonCanon) == hex(alicePub), "X25519 non-canonical u=9+p reduced mod p")

	-- All small-order peers (canonical and non-canonical / high-bit-set) return nil
	-- Verified via pure-Python Montgomery ladder returning 0x00*32 for each.
	local smallOrderU = {
		{ name = "0", hex = "0000000000000000000000000000000000000000000000000000000000000000" },
		{ name = "1", hex = "0100000000000000000000000000000000000000000000000000000000000000" },
		{ name = "order8_1", hex = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800" },
		{ name = "order8_2", hex = "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157" },
		{ name = "p-1", hex = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ name = "p", hex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ name = "p+1", hex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
		{ name = "2^255+0", hex = "0000000000000000000000000000000000000000000000000000000000000080" },
		{ name = "2^255+1", hex = "0100000000000000000000000000000000000000000000000000000000000080" },
		{ name = "2^255+order8_1", hex = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880" },
		{ name = "2^255+order8_2", hex = "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7" },
		{ name = "2^255+p-1", hex = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" },
	}
	for _, entry in smallOrderU do
		assert(X.sharedSecret(alice, unhex(entry.hex)) == nil, `X25519 small-order peer {entry.name} returns nil`)
	end
end

print("curves spec passed")

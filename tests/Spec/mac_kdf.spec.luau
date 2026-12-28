--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex
local unhex = Munire.encoding.unhex

local function pattern(length: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, i % 251)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

-- RFC 4231 test cases 1 to 7 for HMAC-SHA256 and HMAC-SHA512.
-- Case 5 is truncated to 128 bits (16 bytes / 32 hex chars) in RFC 4231; both the truncated prefix and full digest
-- are cross-checked between Node 22 node:crypto and Python 3.13 hmac.
local RFC4231: {
	{
		name: string,
		key: buffer,
		data: buffer,
		sha256: string,
		sha512: string,
		truncated: boolean?,
	}
} =
	{
		{
			name = "RFC 4231 case 1",
			key = unhex(string.rep("0b", 20)),
			data = buffer.fromstring("Hi There"),
			sha256 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
			sha512 = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
		},
		{
			name = "RFC 4231 case 2",
			key = buffer.fromstring("Jefe"),
			data = buffer.fromstring("what do ya want for nothing?"),
			sha256 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
			sha512 = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
		},
		{
			name = "RFC 4231 case 3",
			key = unhex(string.rep("aa", 20)),
			data = unhex(string.rep("dd", 50)),
			sha256 = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
			sha512 = "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
		},
		{
			name = "RFC 4231 case 4",
			key = unhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
			data = unhex(string.rep("cd", 50)),
			sha256 = "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
			sha512 = "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
		},
		{
			name = "RFC 4231 case 5 (truncated prefix)",
			key = unhex(string.rep("0c", 20)),
			data = buffer.fromstring("Test With Truncation"),
			sha256 = "a3b6167473100ee06e0c796c2955552b",
			sha512 = "415fad6271580a531d4179bc891d87a6",
			truncated = true,
		},
		{
			name = "RFC 4231 case 6",
			key = unhex(string.rep("aa", 131)),
			data = buffer.fromstring("Test Using Larger Than Block-Size Key - Hash Key First"),
			sha256 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
			sha512 = "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
		},
		{
			name = "RFC 4231 case 7",
			key = unhex(string.rep("aa", 131)),
			data = buffer.fromstring(
				"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
			),
			sha256 = "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
			sha512 = "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
		},
	}

for _, v in RFC4231 do
	local tag256 = Munire.hmacSha256(v.key, v.data)
	local tag512 = Munire.hmacSha512(v.key, v.data)
	local hex256 = hex(tag256)
	local hex512 = hex(tag512)
	if v.truncated then
		assert(string.sub(hex256, 1, #v.sha256) == v.sha256, `{v.name} HMAC-SHA256 prefix`)
		assert(string.sub(hex512, 1, #v.sha512) == v.sha512, `{v.name} HMAC-SHA512 prefix`)
		-- Also verify the full un-truncated tag is rejected when truncated prefix is passed
		assert(not Munire.verifyHmacSha256(v.key, v.data, unhex(v.sha256)), `{v.name} verify rejects truncated SHA256`)
		assert(not Munire.verifyHmacSha512(v.key, v.data, unhex(v.sha512)), `{v.name} verify rejects truncated SHA512`)
	else
		assert(hex256 == v.sha256, `{v.name} HMAC-SHA256`)
		assert(hex512 == v.sha512, `{v.name} HMAC-SHA512`)
	end
	assert(Munire.verifyHmacSha256(v.key, v.data, tag256), `{v.name} verifyHmacSha256 valid`)
	assert(Munire.verifyHmacSha512(v.key, v.data, tag512), `{v.name} verifyHmacSha512 valid`)
	assert(
		hex(Munire.hmacSha256(buffer.tostring(v.key), buffer.tostring(v.data))) == hex256,
		`{v.name} HMAC-SHA256 string == buffer`
	)
	assert(
		hex(Munire.hmacSha512(buffer.tostring(v.key), buffer.tostring(v.data))) == hex512,
		`{v.name} HMAC-SHA512 string == buffer`
	)
end

-- Key lengths around SHA-256 (64) and SHA-512 (128) block sizes over "key-boundary-test".
-- Cross-checked between Node 22 node:crypto and Python 3.13 hmac.
local KEY_BOUNDARIES: { { len: number, sha256: string, sha512: string } } = {
	{
		len = 0,
		sha256 = "8e900c97809503f7a14934cef72a961f49f513b0318bc1f3f81efdf3c04a77cc",
		sha512 = "03fb8f0586edde94ea7b05bf1df86c6daa3e85a39167269abc55166409b2a1bbca9cf3f5840b9482ca541aef3d99101cf903d8c261e017e279218c54b2292c68",
	},
	{
		len = 1,
		sha256 = "8e900c97809503f7a14934cef72a961f49f513b0318bc1f3f81efdf3c04a77cc",
		sha512 = "03fb8f0586edde94ea7b05bf1df86c6daa3e85a39167269abc55166409b2a1bbca9cf3f5840b9482ca541aef3d99101cf903d8c261e017e279218c54b2292c68",
	},
	{
		len = 63,
		sha256 = "08991c4ceda09b4ea355e4e144d7008fd9eb55611b7eacf293f51b5558dd235a",
		sha512 = "a89d7a06bda914877fe3016d52c1187dd9170c506d108df9a07b151448ccc9e6be006bc79556dd39499df172713a4c1037ef379d4789d7a52dfdf8dae29aa6cc",
	},
	{
		len = 64,
		sha256 = "f2475a5d6c52b4d0feac2b7068bd84f7df86e812f9d53de520218df5302d01c6",
		sha512 = "100a73ab15314a8c69a1b964bcbee5a790a3c7865157606b20616eceee2caf667e7755e8db0324636219b280ae3c85e7f82e05f4372393f838ee454b4f0c0a2a",
	},
	{
		len = 65,
		sha256 = "ff00152b7905a0a4b7cd6970140659880c531fff434324148bf9dfa75f11e88b",
		sha512 = "a42b93287095f36408f1231ce05a38c42228523ac76b11915bc7ecdb11e7d56136af89287688119d123d866dabbc94c5e5be15a3effb568197316ce0853b896a",
	},
	{
		len = 127,
		sha256 = "88e9bf72f38d6f9497d11118a8c31b72db5942431401515ae1778153f33ad924",
		sha512 = "699b4dc8c4208dd274106424cee35e2282f9cd62ad6d826c3d0b89e5012a3c828be5a7feddb4725f30c501f4714fc072d1d711d00869348f694c93289892db90",
	},
	{
		len = 128,
		sha256 = "1c16cc60d92c1ef5465bb44d7b308348a7bcf7beaeb9a33e8b1d793f0b59b1f0",
		sha512 = "ef8fc66e33edc8d7c50bb385b829ba624add9f0e2b5aafca214cf0507ffca7b1b77dfc273eb680e46fbdcddcaeb7bc313119956b69f5c916dff55d48b24696b3",
	},
	{
		len = 129,
		sha256 = "2a6f54f7556a5a27116e1ac0cf86dd150aa8aed7b737472498dba9031c60e5bf",
		sha512 = "dbfc91b75cd10a9d44bc1d644d3f9f458573bc8fe833981dcd06790cde7cfcea6806de64fd0d4c635d26c41c4cb2e20fb0973e8e7ddb02d30a3df098a7711416",
	},
}

local boundaryMsg = "key-boundary-test"
for _, v in KEY_BOUNDARIES do
	local key = pattern(v.len)
	assert(hex(Munire.hmacSha256(key, boundaryMsg)) == v.sha256, `HMAC-SHA256 keyLen={v.len}`)
	assert(hex(Munire.hmacSha512(key, boundaryMsg)) == v.sha512, `HMAC-SHA512 keyLen={v.len}`)
end

-- Tag tampering at every byte and wrong tag lengths
do
	local key = "verification-key"
	local msg = "verification-message"
	local tag256 = Munire.hmacSha256(key, msg)
	for i = 0, buffer.len(tag256) - 1 do
		local bad = clone(tag256)
		buffer.writeu8(bad, i, bit32.bxor(buffer.readu8(bad, i), 1))
		assert(not Munire.verifyHmacSha256(key, msg, bad), `verifyHmacSha256 tampered byte {i}`)
	end
	for _, badLen in { 0, 1, 16, 31, 33, 64 } do
		assert(not Munire.verifyHmacSha256(key, msg, buffer.create(badLen)), `verifyHmacSha256 wrong len {badLen}`)
	end

	local tag512 = Munire.hmacSha512(key, msg)
	for i = 0, buffer.len(tag512) - 1 do
		local bad = clone(tag512)
		buffer.writeu8(bad, i, bit32.bxor(buffer.readu8(bad, i), 1))
		assert(not Munire.verifyHmacSha512(key, msg, bad), `verifyHmacSha512 tampered byte {i}`)
	end
	for _, badLen in { 0, 1, 32, 63, 65, 128 } do
		assert(not Munire.verifyHmacSha512(key, msg, buffer.create(badLen)), `verifyHmacSha512 wrong len {badLen}`)
	end
end

-- RFC 5869 appendix A cases 1 to 3 for HKDF-SHA256.
-- Cross-checked between Node 22 crypto.hkdfSync and pure-Python RFC 5869 implementation.
local function seq(start: number, count: number): buffer
	local buf = buffer.create(count)
	for i = 0, count - 1 do
		buffer.writeu8(buf, i, start + i)
	end
	return buf
end

local hkdfCase1Ikm = unhex(string.rep("0b", 22))
local hkdfCase1Salt = seq(0x00, 13)
local hkdfCase1Info = seq(0xf0, 10)
local hkdfCase1Okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

assert(hex(Munire.hkdfSha256(hkdfCase1Ikm, hkdfCase1Salt, hkdfCase1Info, 42)) == hkdfCase1Okm, "RFC 5869 case 1")

local hkdfCase2Ikm = seq(0x00, 80)
local hkdfCase2Salt = seq(0x60, 80)
local hkdfCase2Info = seq(0xb0, 80)
local hkdfCase2Okm =
	"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
assert(hex(Munire.hkdfSha256(hkdfCase2Ikm, hkdfCase2Salt, hkdfCase2Info, 82)) == hkdfCase2Okm, "RFC 5869 case 2")

local hkdfCase3Okm = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
assert(hex(Munire.hkdfSha256(hkdfCase1Ikm, "", "", 42)) == hkdfCase3Okm, "RFC 5869 case 3 (empty)")
assert(hex(Munire.hkdfSha256(hkdfCase1Ikm, nil, nil, 42)) == hkdfCase3Okm, "RFC 5869 case 3 (nil == empty)")
assert(hex(Munire.hkdfSha256(hkdfCase1Ikm, nil, "", 42)) == hkdfCase3Okm, "RFC 5869 case 3 (nil salt, empty info)")
assert(hex(Munire.hkdfSha256(hkdfCase1Ikm, "", nil, 42)) == hkdfCase3Okm, "RFC 5869 case 3 (empty salt, nil info)")
assert(
	hex(Munire.hkdfSha256(hkdfCase1Ikm, buffer.create(0), buffer.create(0), 42)) == hkdfCase3Okm,
	"RFC 5869 case 3 (empty buffers)"
)

-- HKDF lengths 0, 1, 31, 32, 33, 8160 (SHA-256 of OKM cross-checked between Node 22 crypto.hkdfSync and Python 3.13)
local HKDF_LENGTHS: { { len: number, okm: string?, sha256: string } } = {
	{ len = 0, okm = "", sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
	{ len = 1, okm = "3c", sha256 = "dabd3aff769f07eb2965401eb029974ebba3407afd02b26ddb564ea5f8efae72" },
	{
		len = 31,
		okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5",
		sha256 = "10ea1b681cfe6ff92ab3f9d25848cb39c6635a88d855d445a21a26f2e9a8b509",
	},
	{
		len = 32,
		okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
		sha256 = "8368ec2ea306ad2d2c4526cb18926e5f2d0fa95f9fb87a640d39e80b2bea41bf",
	},
	{
		len = 33,
		okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34",
		sha256 = "a4f0d7aa02bb5d1a1ae603067574cad28352de571a2fe130df633347ce5babf8",
	},
	{
		len = 8160,
		sha256 = "06ce7419405a88a66ba5c9795579cb05130c85101924d187552a0f7f57deb091",
	},
}

for _, v in HKDF_LENGTHS do
	local okm = Munire.hkdfSha256(hkdfCase1Ikm, hkdfCase1Salt, hkdfCase1Info, v.len)
	assert(buffer.len(okm) == v.len, `HKDF length {v.len} size`)
	if v.okm then
		assert(hex(okm) == v.okm, `HKDF length {v.len} value`)
	end
	assert(hex(Munire.sha256(okm)) == v.sha256, `HKDF length {v.len} sha256`)
end

-- Invalid HKDF lengths must raise
local invalidLengths: { any } = { -1, 8161, 1.5, 0.1, 0 / 0, math.huge, -math.huge, "32", nil, false, {} }
for _, badLen in invalidLengths do
	local ok = pcall(Munire.hkdfSha256, hkdfCase1Ikm, hkdfCase1Salt, hkdfCase1Info, badLen)
	assert(not ok, `HKDF rejects invalid length {tostring(badLen)}`)
end

-- equal compares contents and lengths
do
	assert(Munire.equal("", ""), "equal: both empty")
	assert(Munire.equal("abc", buffer.fromstring("abc")), "equal: string and buffer")
	assert(not Munire.equal("abc", "abcd") and not Munire.equal("abcd", "abc"), "equal: one is a prefix")
	assert(not Munire.equal("", "\0") and not Munire.equal("\0", ""), "equal: empty and NUL")
	local reference = string.rep("\170", 67)
	for i = 1, #reference do
		local changed = string.sub(reference, 1, i - 1) .. "\171" .. string.sub(reference, i + 1)
		assert(not Munire.equal(reference, changed), `equal: differs at byte {i}`)
	end
end

-- Nested one-shot use: a long HMAC key hashes through SHA-256/512, HKDF extract is HMAC,
-- and expand reuses the inner and outer states. Scratch from one call must not leak into
-- the next, including when keys and output lengths change.
do
	local shortKey = pattern(32)
	local longKey256 = pattern(80)
	local longKey512 = pattern(160)
	local msgA = pattern(64)
	local msgB = pattern(200)
	local tagShort = clone(Munire.hmacSha256(shortKey, msgA))
	local tagLong = clone(Munire.hmacSha256(longKey256, msgB))
	local tag512 = clone(Munire.hmacSha512(longKey512, msgA))
	assert(hex(Munire.hmacSha256(shortKey, msgA)) == hex(tagShort), "HMAC-SHA256 reuse short key")
	assert(hex(Munire.hmacSha256(longKey256, msgB)) == hex(tagLong), "HMAC-SHA256 reuse long key")
	assert(hex(Munire.hmacSha512(longKey512, msgA)) == hex(tag512), "HMAC-SHA512 reuse long key")
	assert(hex(Munire.hmacSha256(longKey256, msgA)) ~= hex(tagShort), "HMAC-SHA256 different keys differ")

	local okm32 = clone(Munire.hkdfSha256(shortKey, "salt", "info", 32))
	local okm256 = clone(Munire.hkdfSha256(longKey256, pattern(80), pattern(80), 256))
	local okm0 = Munire.hkdfSha256(shortKey, nil, nil, 0)
	assert(buffer.len(okm0) == 0, "HKDF length 0")
	assert(hex(Munire.hkdfSha256(shortKey, "salt", "info", 32)) == hex(okm32), "HKDF reuse 32")
	assert(hex(Munire.hkdfSha256(longKey256, pattern(80), pattern(80), 256)) == hex(okm256), "HKDF reuse 256")
	assert(hex(Munire.sha256(okm32)) ~= hex(Munire.sha256(okm256)), "HKDF outputs depend on inputs")

	local nested = Munire.hkdfSha256(msgA, longKey256, msgB, 42)
	assert(hex(Munire.hmacSha256(shortKey, msgA)) == hex(tagShort), "HMAC after nested HKDF")
	assert(hex(Munire.hkdfSha256(shortKey, "salt", "info", 32)) == hex(okm32), "HKDF after nested call")
	assert(buffer.len(nested) == 42, "nested HKDF length")

	local later = Munire.hmacSha256(pattern(16), pattern(16))
	assert(hex(tagShort) ~= hex(later), "returned HMAC tag is independent of later calls")
	assert(hex(Munire.hmacSha256(shortKey, msgA)) == hex(tagShort), "held tag still matches")

	-- Wiping: a later call with a different key must not see the previous expand state.
	local wiped = Munire.hkdfSha256(pattern(8), "other-salt", "other-info", 16)
	assert(hex(Munire.hkdfSha256(shortKey, "salt", "info", 32)) == hex(okm32), "HKDF after wipe reuse")
	assert(buffer.len(wiped) == 16, "HKDF short output")
end

print("mac_kdf spec passed")

--!strict
-- Tests for Munire.pbkdf2Sha256 and Munire.pbkdf2Sha512 (RFC 8018 section 5.2).
-- Standalone (no @lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")

local hex = Munire.encoding.hex

local function clone(b: buffer): buffer
	local copy = buffer.create(buffer.len(b))
	buffer.copy(copy, 0, b)
	return copy
end

local function assertErrPrefix(label: string, prefix: string, fn: () -> ())
	local ok, err = pcall(fn :: () -> any)
	assert(not ok, `{label}: expected error, but call succeeded`)
	local msg = tostring(err)
	assert(string.find(msg, prefix, 1, true) ~= nil, `{label}: expected prefix "{prefix}", got: {msg}`)
end

-- 1. RFC 7914 section 11 vectors (PBKDF2-HMAC-SHA256) --------------------------------------

do
	local v1 = Munire.pbkdf2Sha256("passwd", "salt", 1, 64)
	assert(
		hex(v1)
			== "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
		"RFC 7914 section 11 vector 1"
	)

	-- RFC 7914 vector 2 (80,000 iterations) is in pbkdf2-adv.spec.luau, run once.
end

-- 2. Vectors cross-checked with Python 3.12 hashlib.pbkdf2_hmac ----------------------------

type Vector = {
	name: string,
	password: string,
	salt: string,
	iterations: number,
	length: number,
	sha256: string,
	sha512: string,
}

local VECTORS: { Vector } = {
	{
		name = "password/salt c=1 dk=32",
		password = "password",
		salt = "salt",
		iterations = 1,
		length = 32,
		sha256 = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
		sha512 = "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252",
	},
	{
		name = "password/salt c=2 dk=32",
		password = "password",
		salt = "salt",
		iterations = 2,
		length = 32,
		sha256 = "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
		sha512 = "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c",
	},
	{
		name = "password/salt c=4096 dk=32",
		password = "password",
		salt = "salt",
		iterations = 4096,
		length = 32,
		sha256 = "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
		sha512 = "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5",
	},
	{
		name = "long pw+salt c=4096 dk=40",
		password = "passwordPASSWORDpassword",
		salt = "saltSALTsaltSALTsaltSALTsaltSALTsalt",
		iterations = 4096,
		length = 40,
		sha256 = "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
		sha512 = "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd953",
	},
	{
		name = "embedded NUL c=4096 dk=16",
		password = "pass\0word",
		salt = "sa\0lt",
		iterations = 4096,
		length = 16,
		sha256 = "89b69d0516f829893c696226650a8687",
		sha512 = "9d9e9c4cd21fe4be24d5b8244c759665",
	},
	{
		name = "empty pw+salt c=1 dk=32",
		password = "",
		salt = "",
		iterations = 1,
		length = 32,
		sha256 = "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad",
		sha512 = "6d2ecbbbfb2e6dcd7056faf9af6aa06eae594391db983279a6bf27e0eb228614",
	},
	{
		name = "empty pw+salt c=3 dk=70",
		password = "",
		salt = "",
		iterations = 3,
		length = 70,
		sha256 = "b372796454d37ac042a195b62eeb7cfed38ddd92f757e2fee04210df03ac1d2e60cacbca93caf1453900341f0fc38a04e3e767bb0b71f3e0a0ec625c82e3ca1cee1b61d879ac",
		sha512 = "ba78a2c18fe1f3cfffaba0f93ccf85fc342edf2c34ff439f928c464fe04ee9c43d6516594282bf31d9b80ba31d67e6d076cc2e45ba2d5c9d6bca44f288940c5de7c09eb3ab01",
	},
	{
		name = "pw=64 salt=60 c=2 dk=32",
		password = string.rep("a", 64),
		salt = string.rep("s", 60),
		iterations = 2,
		length = 32,
		sha256 = "f06a0733fa2b43e114c885969621e330c92ac1ffe24379fb6251eeeace42a8cd",
		sha512 = "5310ccb52c5bff659d30af2bfcd7801669c9147a732a9259d6561bc97d46d95f",
	},
	{
		name = "pw=65 salt=63 c=2 dk=33",
		password = string.rep("a", 65),
		salt = string.rep("s", 63),
		iterations = 2,
		length = 33,
		sha256 = "dec891d1dcacc9df587de94660c012619af9f460b5fc445b4278058271f0dd6648",
		sha512 = "5168e6edf1a088d5e6b9009d29734fe8ed362a517432190b0df3b69e34aed0ce0e",
	},
	{
		name = "pw=128 salt=124 c=2 dk=64",
		password = string.rep("a", 128),
		salt = string.rep("s", 124),
		iterations = 2,
		length = 64,
		sha256 = "be57c76296ee6b5ad8dda91c902816b0c9de99f3b2c339fdfe3ceb947e478f4b2e141395452627139284e13fe9e2246e85b4295bcef016bfa9f9f22603446f88",
		sha512 = "632f270a2fd8b5ebaa647897f1cd2a8b962183374939b6b21c426d1d5e480ed53e1d9fedf922cb80ec77176ac1bdbe1d4e020ee4860ba18ac6b46946e975b11c",
	},
	{
		name = "pw=129 salt=127 c=2 dk=65",
		password = string.rep("a", 129),
		salt = string.rep("s", 127),
		iterations = 2,
		length = 65,
		sha256 = "ad5a222d8bd508f587fb0195afa243ef45f6dfbbda0c2976b884f1773f67fa4535372742455cc2fb48a105e539227491440b1120f34202bfb41d884a82fbc3317f",
		sha512 = "a01decd4139c75071f547e39562e5b030fedf3fb7862e59415d93b9f5281d8ceef97c36a12f5e7140249f40aadb959fc4dec2c1dedc7db6037c8e48b203043110c",
	},
	{
		name = "pw=131 salt=128 c=3 dk=129",
		password = string.rep("a", 131),
		salt = string.rep("s", 128),
		iterations = 3,
		length = 129,
		sha256 = "3cbe22b51e09255e96af05015fae5ad642506863caa07b84e975e14baf8590971a9bf4121867a05778c145c5b481dcfaefb2daf35e49c27e3394752e808808a7863d327b6ffb7582fc3429793428ee9ed20719c3cd44be9218819e5a1c72cdc1c41d9c74d98f2a96ea933dcc77986fc8e597efbe2922310ba67344ed96323d7667",
		sha512 = "1ddaacd5169d227abde84115fa354aa7f1b8899083b6b060d0be7b256a703c1fe3c25946351193efe708ba53a05c5dc508f715589a4261ff4e1a8da30240e397c01916679623e911ed0a9f7c9eefb357ff5dbfdb9af5b6756914f086601cb1d73ac6c5f257a98073bd2529155779904a6478847069ff196f92c539af647b9ed98c",
	},
	{
		name = "pw=200 salt=200 c=5 dk=100",
		password = string.rep("a", 200),
		salt = string.rep("s", 200),
		iterations = 5,
		length = 100,
		sha256 = "96811a2c34fd4979f9a36e791ff365b21ca82ca7d9f289b867ec99501eafe8b6e7929259079f8a3b0d2cd8039e52008814ef6ed9026b12e930a3a0a34279f72c62d0ddf8c8ffc36cd81d1ee8307abac4089bd4f912ba265d4e41d548f02130e651469880",
		sha512 = "2ad41749a46cd5e1aacf847a06ad44ccf8fea8bba3cd63de6be92cb5fbf1521e989c7d96f2cbd54ed720e4bea74112349ad9d573e8ec2849099350ee5214af77564230f61a46f4a4481c97ae4678629adb95df0893eb6c821737b446e37f3e8da5d6d935",
	},
	{
		name = "passwd/salt c=1 dk=64",
		password = "passwd",
		salt = "salt",
		iterations = 1,
		length = 64,
		sha256 = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
		sha512 = "c74319d99499fc3e9013acff597c23c5baf0a0bec5634c46b8352b793e324723d55caa76b2b25c43402dcfdc06cdcf66f95b7d0429420b39520006749c51a04e",
	},
}

for _, v in VECTORS do
	local out256 = Munire.pbkdf2Sha256(v.password, v.salt, v.iterations, v.length)
	assert(buffer.len(out256) == v.length, `{v.name} SHA-256 length`)
	assert(hex(out256) == v.sha256, `{v.name} SHA-256`)

	local out512 = Munire.pbkdf2Sha512(v.password, v.salt, v.iterations, v.length)
	assert(buffer.len(out512) == v.length, `{v.name} SHA-512 length`)
	assert(hex(out512) == v.sha512, `{v.name} SHA-512`)

	-- Buffer inputs must match string inputs identically.
	local pwBuf = buffer.fromstring(v.password)
	local saltBuf = buffer.fromstring(v.salt)
	assert(hex(Munire.pbkdf2Sha256(pwBuf, saltBuf, v.iterations, v.length)) == v.sha256, `{v.name} SHA-256 buffers`)
	assert(hex(Munire.pbkdf2Sha512(pwBuf, saltBuf, v.iterations, v.length)) == v.sha512, `{v.name} SHA-512 buffers`)
end

-- 3. Prefix property across block boundaries -----------------------------------------------

do
	local full256 = hex(Munire.pbkdf2Sha256("prefix-pw", "prefix-salt", 7, 100))
	local full512 = hex(Munire.pbkdf2Sha512("prefix-pw", "prefix-salt", 7, 140))
	for _, len in { 1, 15, 31, 32, 33, 63, 64, 65, 99 } do
		assert(
			hex(Munire.pbkdf2Sha256("prefix-pw", "prefix-salt", 7, len)) == string.sub(full256, 1, len * 2),
			`SHA-256 prefix len={len}`
		)
		assert(
			hex(Munire.pbkdf2Sha512("prefix-pw", "prefix-salt", 7, len)) == string.sub(full512, 1, len * 2),
			`SHA-512 prefix len={len}`
		)
	end
end

-- 4. Argument validation -------------------------------------------------------------------

do
	local variants: { { name: string, fn: (Munire.Bytes, Munire.Bytes, number, number) -> buffer } } = {
		{ name = "pbkdf2Sha256", fn = Munire.pbkdf2Sha256 },
		{ name = "pbkdf2Sha512", fn = Munire.pbkdf2Sha512 },
	}
	local badBytes: { any } = { nil, 123, true, {}, function() end }
	local badIterations: { any } = { 0, -1, -100, 0.5, 1.1, 0 / 0, math.huge, -math.huge, 2 ^ 31, "1", nil, false, {} }
	local badLengths: { any } =
		{ 0, -1, -100, 0.5, 1.1, 0 / 0, math.huge, -math.huge, 2 ^ 30 + 1, "32", nil, false, {} }

	for _, variant in variants do
		local prefix = `Munire.{variant.name}:`
		local fn: any = variant.fn
		for _, v in badBytes do
			assertErrPrefix(`{variant.name} bad password ({typeof(v)})`, prefix, function()
				fn(v, "salt", 1, 32)
			end)
			assertErrPrefix(`{variant.name} bad salt ({typeof(v)})`, prefix, function()
				fn("pw", v, 1, 32)
			end)
		end
		for _, v in badIterations do
			assertErrPrefix(`{variant.name} bad iterations ({tostring(v)})`, prefix, function()
				fn("pw", "salt", v, 32)
			end)
		end
		for _, v in badLengths do
			assertErrPrefix(`{variant.name} bad length ({tostring(v)})`, prefix, function()
				fn("pw", "salt", 1, v)
			end)
		end
	end
end

-- 5. Aliasing, input immutability, and scratch isolation -----------------------------------

do
	local pw = buffer.fromstring("secret-password-for-aliasing-check")
	local salt = buffer.fromstring("unique-salt-for-aliasing-check")
	local pwSnap, saltSnap = clone(pw), clone(salt)

	for _, entry in
		{
			{ name = "pbkdf2Sha256", fn = Munire.pbkdf2Sha256 },
			{ name = "pbkdf2Sha512", fn = Munire.pbkdf2Sha512 },
		}
	do
		local r1 = entry.fn(pw, salt, 5, 65)
		local expected = hex(r1)
		local r2 = entry.fn(pw, salt, 5, 65)
		assert(r1 ~= r2, `{entry.name}: consecutive calls aliased returned buffer`)
		assert(hex(r2) == expected, `{entry.name}: call 2 differed`)
		buffer.fill(r1, 0, 0xA5)
		assert(hex(r2) == expected, `{entry.name}: overwriting r1 altered r2`)
		local r3 = entry.fn(pw, salt, 5, 65)
		assert(r3 ~= r1 and r3 ~= r2, `{entry.name}: call 3 aliased earlier buffer`)
		assert(hex(r3) == expected, `{entry.name}: overwriting r1 altered call 3`)
		assert(hex(pw) == hex(pwSnap), `{entry.name}: mutated password`)
		assert(hex(salt) == hex(saltSnap), `{entry.name}: mutated salt`)

		-- Self-aliasing: same buffer passed for both password and salt.
		local s1 = entry.fn(pw, pw, 4, 48)
		local s2 = entry.fn(pwSnap, pwSnap, 4, 48)
		assert(s1 ~= s2 and hex(s1) == hex(s2), `{entry.name}: self-aliasing mismatch`)
		assert(hex(pw) == hex(pwSnap), `{entry.name}: self-aliasing mutated input`)
	end

	-- Interleave PBKDF2 with HMAC, HKDF, SHA-256 and SHA-512 to confirm scratch wiping.
	local ref256 = hex(Munire.pbkdf2Sha256(pw, salt, 10, 48))
	local ref512 = hex(Munire.pbkdf2Sha512(pw, salt, 10, 80))
	local refHmac256 = hex(Munire.hmacSha256(pw, salt))
	local refHmac512 = hex(Munire.hmacSha512(pw, salt))
	local refHkdf = hex(Munire.hkdfSha256(pw, salt, "info", 64))

	local a = Munire.pbkdf2Sha256(string.rep("x", 100), string.rep("y", 100), 3, 64)
	local b = Munire.hmacSha256(pw, salt)
	local c = Munire.pbkdf2Sha512(string.rep("z", 150), string.rep("w", 150), 3, 128)
	local d = Munire.hkdfSha256(pw, salt, "info", 64)
	local e = Munire.hmacSha512(pw, salt)
	local f = Munire.pbkdf2Sha256(pw, salt, 10, 48)
	local g = Munire.pbkdf2Sha512(pw, salt, 10, 80)

	assert(buffer.len(a) == 64 and buffer.len(c) == 128, "interleaved lengths")
	assert(hex(b) == refHmac256, "hmacSha256 after pbkdf2Sha256")
	assert(hex(d) == refHkdf, "hkdfSha256 after pbkdf2Sha512")
	assert(hex(e) == refHmac512, "hmacSha512 after pbkdf2")
	assert(hex(f) == ref256, "pbkdf2Sha256 after interleaved calls")
	assert(hex(g) == ref512, "pbkdf2Sha512 after interleaved calls")
end

print("pbkdf2 spec passed")

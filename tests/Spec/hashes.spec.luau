--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex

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

local function slice(buf: buffer, offset: number, count: number): buffer
	local out = buffer.create(count)
	buffer.copy(out, 0, buf, offset, count)
	return out
end

local function flipFirstByte(buf: buffer)
	buffer.writeu8(buf, 0, bit32.bxor(buffer.readu8(buf, 0), 0xff))
end

-- Official FIPS 180-4 / NIST CAVP SHA-256 examples, cross-checked against Python 3.13 hashlib and Node 22 node:crypto.
local SHA256_OFFICIAL: { { label: string, input: string, expected: string } } = {
	{
		label = "SHA-256 empty",
		input = "",
		expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	},
	{
		label = "SHA-256 abc",
		input = "abc",
		expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	},
	{
		label = "SHA-256 448-bit",
		input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
	},
	{
		label = "SHA-256 896-bit",
		input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
		expected = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
	},
}

-- Official FIPS 180-4 / NIST CAVP SHA-512 examples, cross-checked against Python 3.13 hashlib and Node 22 node:crypto.
local SHA512_OFFICIAL: { { label: string, input: string, expected: string } } = {
	{
		label = "SHA-512 empty",
		input = "",
		expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
	},
	{
		label = "SHA-512 abc",
		input = "abc",
		expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
	},
	{
		label = "SHA-512 448-bit",
		input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		expected = "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
	},
	{
		label = "SHA-512 896-bit",
		input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
		expected = "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
	},
}

-- Official RFC 7693 appendix B (BLAKE2s-256) vectors, cross-checked against Python 3.13 hashlib and Node 22 node:crypto.
local BLAKE2S_OFFICIAL: { { label: string, input: string, expected: string } } = {
	{
		label = "BLAKE2s empty",
		input = "",
		expected = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
	},
	{
		label = "BLAKE2s abc (RFC 7693 appendix B)",
		input = "abc",
		expected = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
	},
}

-- Boundary digests over pattern(n) (byte i = i % 251), cross-checked between Python 3.13 hashlib and Node 22 node:crypto.
local SHA256_BOUNDARIES: { [number]: string } = {
	[0] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	[1] = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
	[55] = "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
	[56] = "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
	[57] = "2fe741af801cc238602ac0ec6a7b0c3a8a87c7fc7d7f02a3fe03d1c12eac4d8f",
	[63] = "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
	[64] = "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
	[65] = "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
	[111] = "60780e9451bdc43cf4530ffc95cbb0c4eb24dae2c39f55f334d679e076c08065",
	[112] = "09373f127d34e61dbbaa8bc4499c87074f2ddb10e1b465f506d7d70a15011979",
	[113] = "13aaa9b5fb739cdb0e2af99d9ac0a409390adc4d1cb9b41f1ef94f8552060e92",
	[127] = "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976",
	[128] = "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
	[129] = "5099c6a56203f9687f7d33f4bfdf576d31dc91f6b695ecea38b2770c87631135",
	[255] = "857df204175f077a9986709897f00ee0bcc0449585248e4b42498337e9329999",
	[256] = "5bc31b283cef0072274e97d74916552954c935794536cab632641e5ea071379d",
	[257] = "a2c6cad2ffa699b14538231fef914f45d30440389e6f8d79091efba836165a2b",
	[102400] = "74588b7f0bcc354ac14d9cf199fa3a20c05f0c7293b9075b2f2e146e718de800",
}

local SHA512_BOUNDARIES: { [number]: string } = {
	[0] = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
	[1] = "b8244d028981d693af7b456af8efa4cad63d282e19ff14942c246e50d9351d22704a802a71c3580b6370de4ceb293c324a8423342557d4e5c38438f0e36910ee",
	[55] = "6856647f269c2ee3d8128f0b25427659d880641ef343300dd3cd4679168f58d6527fda70b4ebc854e2065e172b7d58c1536992c0810599259ba84a2b40c65414",
	[56] = "8b12b2f6fe400a51d29656e2b8c42a1bbfe6fcf3e425da430db05d1a2dda14790dee20fa8b22d8762afffe4988a5c98a4430d22a17e41e23d90fa61ab75671a9",
	[57] = "92cb9f2e4eee07c7b32b06cf4917fbe54365f55247cc9b5bc4478d9fada52b07d1c302b3959d0ca9a75a629653ea7c245a8fbba2a265cda4ea70ac5a860a6f3d",
	[63] = "9dc9c5598e55dc42955695320839788e353f1d7f6ba74df74c80a8a52f463c0697f57f68835d1418f4ce9b6530cd79bd0f4c6f7e13c93feb1218c0b65c2c0561",
	[64] = "ee4320ebaf3fdb4f2c832b137200c08e235e0fa7bbd0eb1740c7063ba8a0d151da77e003398e1714a955d475b05e3e950b639503b452ec185de4229bc4873949",
	[65] = "02856cef735f9acec6b9e33f0fbc8f9804d2aa54187f382b8ae842e5d3696c07459aad2a5aed25ea5e117eb1c7ba35da6a7a8adce9e6afe3ad79e9fa42d5bba8",
	[111] = "a1a111449b198d9b1f538bad7f3fc1022b3a5b1a5e90a0bc860de8512746cbc31599e6c834de3a3235327af0b51ff57bf7acf1974a73014d9c3953812edc7c8d",
	[112] = "c5fbd731d19d2ae1180f001be72c2c1aaba1d7b094b3748880e24593b8e117a750e11c1bd867cc2f96dace8c8b74abd2d5c4f236be444e77d30d1916174070b9",
	[113] = "61b2e77db697dfe5571fff3ed06bd60c41e1e7b7c08a80de01cb16526d9a9a52d690dfbe792278a60f6e2b4c57a97c729773f26e258d2393890c985d645f6715",
	[127] = "eab89674feaa34e27aebeeff3c0a4d70070bb872d5e9f186cf1dbbdee517b6e35724d629ff025a5b07185e911ada7e3c8acf830aa0e4f71777bd2d44f504f7f0",
	[128] = "1dffd5e3adb71d45d2245939665521ae001a317a03720a45732ba1900ca3b8351fc5c9b4ca513eba6f80bc7b1d1fdad4abd13491cb824d61b08d8c0e1561b3f7",
	[129] = "1d9da57fbbdab09afb3506ab2d223d06109d65c1c8ad197f50138f714bc4c3f2fe5787922639c680acad1c651f955990425954ce2cba0c5cc83f2667d878eb0f",
	[255] = "e9746a5516961da1fdc8e6c59350cd147b7d80c120cc7ed621399faeb2462c28f34217a13009a8e6a721f538356db9a9b64d9a5412e0fd07d24cac1315d95548",
	[256] = "7ff1cd1e9773a4b7ba1f40e642db0d879bd5f6cc151a7d3401a0bc7778b8270c108b530fb195f2383f4cec8cf05778e6af4db56811673371674cec1524488f83",
	[257] = "9fc68cce815c180c9188fad684397a7e9b423b3dadc3a6d3db74538eaec0c63393df5c79983dd62d137bdde627d9b80afa5fa26a976ed9cdca348c2257d9102b",
	[102400] = "2acda2d1386c8cd9ef01c797cfd154b073e7ea26e4c5741e9f2aee089dc8106cb887526d5bbb04920c2b742b2dab945e2a8db4cd31f58ac945aec9df89b1f18d",
}

local BLAKE2S_BOUNDARIES: { [number]: string } = {
	[0] = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
	[1] = "e34d74dbaf4ff4c6abd871cc220451d2ea2648846c7757fbaac82fe51ad64bea",
	[55] = "f4495470f226c8c214be08fdfad4bc4a2a9dbea9136a210df0d4b64929e6fc14",
	[56] = "e290dd270b467f34ab1c002d340fa016257ff19e5833fdbbf2cb401c3b2817de",
	[57] = "9fc7b5ded3c15042b2a6582dc39be016d24a682d5e61ad1eff9c63309848f706",
	[63] = "e57cb79487dd57902432b250733813bd96a84efce59f650fac26e6696aefafc3",
	[64] = "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e",
	[65] = "1b53ee94aaf34e4b159d48de352c7f0661d0a40edff95a0b1639b4090e974472",
	[111] = "0a4049d57e833b5695fac93dd1fbef3166b44b12ad11248662383ae051e15827",
	[112] = "81dcc0678bb6a765e48c3209654fe90089ce44ff5618477e39ab286476df052b",
	[113] = "e69b3a36a4461912dc08346b11ddcb9db796f885fd01936e662fe29297b099a4",
	[127] = "f18417b39d617ab1c18fdf91ebd0fc6d5516bb34cf39364037bce81fa04cecb1",
	[128] = "1fa877de67259d19863a2a34bcc6962a2b25fcbf5cbecd7ede8f1fa36688a796",
	[129] = "5bd169e67c82c2c2e98ef7008bdf261f2ddf30b1c00f9e7f275bb3e8a28dc9a2",
	[255] = "d96772649409d6df967e34e7aee3902033b81d7d44f1943e0c0a5f8057f774b8",
	[256] = "6b58271b163ae846666204a78e4dc65ab390d510ab1091422cca43577252b016",
	[257] = "e53360e4f163abf9d15a2baa557cd68e803cbf56be042cf0614352b12ab07995",
	[102400] = "c0c1f03110012f42729ac854bca75344b887e7641d2d7d792b77ba7bcbba12e2",
}

-- Official BLAKE3 test_vectors.json pattern (byte i = i % 251), cross-checked against an independent pure-Python BLAKE3 reference implementation.
local BLAKE3_BOUNDARIES: { [number]: string } = {
	[0] = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
	[1] = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
	[63] = "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
	[64] = "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
	[65] = "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
	[127] = "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d",
	[128] = "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
	[129] = "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12",
	[1023] = "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
	[1024] = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
	[1025] = "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
	[2048] = "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
	[2049] = "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
	[3072] = "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
	[3073] = "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
	[102400] = "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
}

local function checkOfficial(
	name: string,
	hashFn: (Munire.Bytes) -> buffer,
	vectors: { { label: string, input: string, expected: string } }
)
	for _, v in vectors do
		assert(hex(hashFn(v.input)) == v.expected, `{v.label} (string)`)
		assert(hex(hashFn(buffer.fromstring(v.input))) == v.expected, `{v.label} (buffer)`)
	end
end

local function checkHashSuite(
	name: string,
	blockSize: number,
	hashFn: (Munire.Bytes) -> buffer,
	newHasher: () -> Munire.Hasher,
	boundaries: { [number]: string },
	extraLengths: { number }?
)
	-- Boundary vectors (string & buffer equality + exact digest)
	for length, expected in boundaries do
		local input = pattern(length)
		local gotBuf = hex(hashFn(input))
		assert(gotBuf == expected, `{name} boundary len={length} (buffer)`)
		if length <= 3073 then
			local gotStr = hex(hashFn(buffer.tostring(input)))
			assert(gotStr == expected, `{name} boundary len={length} (string)`)
		end
	end

	-- Extra lengths (e.g., SHA padding boundaries for BLAKE3 or chunk boundaries for SHA)
	if extraLengths then
		for _, length in extraLengths do
			local input = pattern(length)
			local expected = hex(hashFn(input))
			local h = newHasher()
			h:update(input)
			assert(hex(h:digest()) == expected, `{name} extra len={length} streaming vs one-shot`)
		end
	end

	-- One-shot vs streaming for splits 0, 1, block-1, block, block+1
	local sampleLen = blockSize * 2 + 17
	local sample = pattern(sampleLen)
	local sampleExpected = hex(hashFn(sample))
	for _, split in { 0, 1, blockSize - 1, blockSize, blockSize + 1 } do
		local h = newHasher()
		h:update(slice(sample, 0, split))
		h:update(slice(sample, split, sampleLen - split))
		assert(hex(h:digest()) == sampleExpected, `{name} split={split} (buffer)`)

		local hStr = newHasher()
		hStr:update(buffer.tostring(slice(sample, 0, split)))
		hStr:update(buffer.tostring(slice(sample, split, sampleLen - split)))
		assert(hex(hStr:digest()) == sampleExpected, `{name} split={split} (string)`)
	end

	-- Digest twice gives identical output
	local hDup = newHasher()
	hDup:update(sample)
	local d1 = hDup:digest()
	local d2 = hDup:digest()
	assert(hex(d1) == sampleExpected, `{name} first digest`)
	assert(hex(d2) == sampleExpected, `{name} second digest`)

	-- Mutating the returned digest does not affect subsequent digest() calls
	flipFirstByte(d1)
	assert(hex(hDup:digest()) == sampleExpected, `{name} digest unaffected by mutating returned buffer`)

	-- Update after digest continues hashing cleanly
	local extra = pattern(blockSize + 5)
	local combined = buffer.create(sampleLen + buffer.len(extra))
	buffer.copy(combined, 0, sample)
	buffer.copy(combined, sampleLen, extra)
	local combinedExpected = hex(hashFn(combined))
	hDup:update(extra)
	assert(hex(hDup:digest()) == combinedExpected, `{name} update after digest`)

	-- Two interleaved hashers do not interfere
	local ha, hb = newHasher(), newHasher()
	local a1, a2 = buffer.fromstring("alpha-part-one-"), buffer.fromstring("alpha-part-two-0123456789")
	local b1, b2 = pattern(blockSize + 3), pattern(blockSize - 2)
	ha:update(a1)
	hb:update(b1)
	ha:update(a2)
	local midB = hex(hb:digest())
	assert(midB == hex(hashFn(b1)), `{name} interleaved hb mid`)
	hb:update(b2)
	local fullA = buffer.create(buffer.len(a1) + buffer.len(a2))
	buffer.copy(fullA, 0, a1)
	buffer.copy(fullA, buffer.len(a1), a2)
	local fullB = buffer.create(buffer.len(b1) + buffer.len(b2))
	buffer.copy(fullB, 0, b1)
	buffer.copy(fullB, buffer.len(b1), b2)
	assert(hex(ha:digest()) == hex(hashFn(fullA)), `{name} interleaved ha final`)
	assert(hex(hb:digest()) == hex(hashFn(fullB)), `{name} interleaved hb final`)

	-- Caller mutating the input buffer after update does not corrupt state
	local mutable = pattern(blockSize - 1)
	local expectedMutable = hex(hashFn(clone(mutable)))
	local hMut = newHasher()
	hMut:update(mutable)
	flipFirstByte(mutable)
	assert(hex(hMut:digest()) == expectedMutable, `{name} input mutation after update (short)`)

	local mutableLong = pattern(blockSize + 19)
	local expectedMutableLong = hex(hashFn(clone(mutableLong)))
	local hMutLong = newHasher()
	hMutLong:update(mutableLong)
	flipFirstByte(mutableLong)
	assert(hex(hMutLong:digest()) == expectedMutableLong, `{name} input mutation after update (multi-block)`)
end

checkOfficial("SHA-256", Munire.sha256, SHA256_OFFICIAL)
checkOfficial("SHA-512", Munire.sha512, SHA512_OFFICIAL)
checkOfficial("BLAKE2s", Munire.blake2s, BLAKE2S_OFFICIAL)

checkHashSuite("SHA-256", 64, Munire.sha256, Munire.newSha256, SHA256_BOUNDARIES)
checkHashSuite("SHA-512", 128, Munire.sha512, Munire.newSha512, SHA512_BOUNDARIES)
checkHashSuite("BLAKE2s", 64, Munire.blake2s, Munire.newBlake2s, BLAKE2S_BOUNDARIES)
checkHashSuite("BLAKE3", 64, Munire.blake3, Munire.newBlake3, BLAKE3_BOUNDARIES, { 55, 56, 57, 111, 112, 113 })

-- Also check BLAKE3 streaming across chunk boundaries with 1024-byte and 1-byte splits
do
	local full = pattern(3073)
	local h = Munire.newBlake3()
	h:update(slice(full, 0, 1023))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[1023], "BLAKE3 stream 1023")
	h:update(slice(full, 1023, 1))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[1024], "BLAKE3 stream 1024")
	h:update(slice(full, 1024, 1))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[1025], "BLAKE3 stream 1025")
	h:update(slice(full, 1025, 1023))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[2048], "BLAKE3 stream 2048")
	h:update(slice(full, 2048, 1))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[2049], "BLAKE3 stream 2049")
	h:update(slice(full, 2049, 1023))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[3072], "BLAKE3 stream 3072")
	h:update(slice(full, 3072, 1))
	assert(hex(h:digest()) == BLAKE3_BOUNDARIES[3073], "BLAKE3 stream 3073")
end

-- Two updates that meet anywhere, in messages that end at or beside a block boundary
local ALGORITHMS: { { name: string, block: number, new: () -> Munire.Hasher, hash: (Munire.Bytes) -> buffer } } = {
	{ name = "sha256", block = 64, new = Munire.newSha256, hash = Munire.sha256 },
	{ name = "sha512", block = 128, new = Munire.newSha512, hash = Munire.sha512 },
	{ name = "blake2s", block = 64, new = Munire.newBlake2s, hash = Munire.blake2s },
	{ name = "blake3", block = 64, new = Munire.newBlake3, hash = Munire.blake3 },
}
for _, algorithm in ALGORITHMS do
	for _, total in { algorithm.block - 1, algorithm.block, algorithm.block + 1, algorithm.block * 2 } do
		local message = string.rep("\1\2\3\5\7", total // 5 + 1)
		local expected = Munire.encoding.hex(algorithm.hash(string.sub(message, 1, total)))
		for split = 0, total do
			local hasher = algorithm.new()
			hasher:update(string.sub(message, 1, split))
			hasher:update(string.sub(message, split + 1, total))
			assert(Munire.encoding.hex(hasher:digest()) == expected, `{algorithm.name}: {total} bytes split at {split}`)
		end
	end
end

-- Lengths required for every modified primitive in this pass.
local REQUIRED_LENGTHS = {
	0,
	1,
	2,
	3,
	15,
	16,
	31,
	32,
	33,
	55,
	56,
	63,
	64,
	65,
	111,
	112,
	127,
	128,
	255,
	1000,
	1024,
	1025,
	2048,
	2049,
	3072,
	4097,
	65535,
	65536,
}
for _, algorithm in ALGORITHMS do
	for _, length in REQUIRED_LENGTHS do
		local input = pattern(length)
		local expected = hex(algorithm.hash(input))
		local hasher = algorithm.new()
		hasher:update(input)
		assert(hex(hasher:digest()) == expected, `{algorithm.name} required len={length} streaming vs one-shot`)
		local again = algorithm.hash(input)
		assert(hex(again) == expected, `{algorithm.name} required len={length} repeat`)
		assert(again ~= input, `{algorithm.name} required len={length} fresh digest`)
	end
end

-- FIPS 180-4 example: one million times "a"
assert(
	Munire.encoding.hex(Munire.sha256(string.rep("a", 1000000)))
		== "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
	"SHA-256 of a million a"
)

-- Consecutive one-shot hashes reuse module scratch. Different lengths must not leak, and a
-- held digest must stay independent of the next call.
do
	local first = Munire.sha256(pattern(64))
	local held = buffer.create(32)
	buffer.copy(held, 0, first)
	local second = Munire.sha256(pattern(65))
	assert(hex(Munire.sha256(pattern(64))) == hex(held), "SHA-256 reuse 64")
	assert(hex(first) == hex(held), "SHA-256 digest independent of later calls")
	assert(hex(second) ~= hex(held), "SHA-256 different lengths differ")

	local first512 = Munire.sha512(pattern(64))
	local held512 = buffer.create(64)
	buffer.copy(held512, 0, first512)
	Munire.sha512(pattern(128))
	assert(hex(Munire.sha512(pattern(64))) == hex(held512), "SHA-512 reuse 64")
	assert(hex(first512) == hex(held512), "SHA-512 digest independent of later calls")

	local firstBlake = Munire.blake3(pattern(64))
	local heldBlake = buffer.create(32)
	buffer.copy(heldBlake, 0, firstBlake)
	Munire.blake3(pattern(63))
	Munire.blake3(pattern(65))
	assert(hex(Munire.blake3(pattern(64))) == hex(heldBlake), "BLAKE3 reuse 64")
	assert(hex(firstBlake) == hex(heldBlake), "BLAKE3 digest independent of later calls")
end

print("hashes spec passed")

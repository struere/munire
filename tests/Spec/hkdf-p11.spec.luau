--!strict
-- Pass 11 HKDF-SHA256 and init.luau buffer fast-path strengthening tests.
-- Vectors independently generated with Python 3.13 hmac/hashlib per RFC 5869.
-- Standalone (no Lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")

local hex = Munire.encoding.hex

local function pattern(length: number, seed: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (i * 173 + seed * 37 + 19) % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

local function prefixHex(buf: buffer, maxBytes: number): string
	local count = math.min(buffer.len(buf), maxBytes)
	local out = buffer.create(count)
	if count > 0 then
		buffer.copy(out, 0, buf, 0, count)
	end
	return hex(out)
end

-- 1. Independent RFC 5869 boundary vectors (including salt > 64 hashed-key path, info 55/56/1000, outLen 0..8160)
local VECTORS: {
	{
		label: string,
		ikmLen: number,
		saltLen: number,
		infoLen: number,
		outLen: number,
		prefix: string,
		sha256: string,
	}
} =
	{
		{
			label = "empty all len=0",
			ikmLen = 0,
			saltLen = -1,
			infoLen = 0,
			outLen = 0,
			prefix = "",
			sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			label = "empty all len=32",
			ikmLen = 0,
			saltLen = -1,
			infoLen = 0,
			outLen = 32,
			prefix = "eb70f01dede9afafa449eee1b1286504e1f62388b3f7dd4f956697b0e828fe18",
			sha256 = "e7c7b6e504d22f5cc2c005ad4da2aa09bab703d422193600fe5ca9aca2e6d540",
		},
		{
			label = "empty all len=8160",
			ikmLen = 0,
			saltLen = -1,
			infoLen = 0,
			outLen = 8160,
			prefix = "eb70f01dede9afafa449eee1b1286504e1f62388b3f7dd4f956697b0e828fe18",
			sha256 = "8f06b0d3c135da7d77534048a98ce5d5ed37c379996be1c43f0b8f264ffedde7",
		},
		{
			label = "salt=64 info=0 len=65",
			ikmLen = 32,
			saltLen = 64,
			infoLen = 0,
			outLen = 65,
			prefix = "73c4139f1ef8b74e8a713027c2496ff01aacb0c11af1dfe0313f57eaa523d2de",
			sha256 = "3e22a57cb215a30eb9492520bf96677713a91c44ce27be6c0a39ea467f555d3d",
		},
		{
			label = "salt=65 hashed info=1 len=65",
			ikmLen = 33,
			saltLen = 65,
			infoLen = 1,
			outLen = 65,
			prefix = "99f2700133ccd2dbd3c18e643f23e9f3d1fbb93f1dd255a5fc8ff79d3f3bb5b9",
			sha256 = "1629e919fa104f5b6fdb21d23a19e9ff832242995c84624ddf4fabf217fddf3f",
		},
		{
			label = "salt=200 hashed info=55 len=255",
			ikmLen = 200,
			saltLen = 200,
			infoLen = 55,
			outLen = 255,
			prefix = "9a0854e8195930b5aaeb24f06125cf3cf775ff3d1453c0e53e436013e626f391",
			sha256 = "8f7cb5ab974b62ff410209277c028e7db3451ca8e092bae251de53ced4a3640a",
		},
		{
			label = "salt=200 hashed info=56 len=255",
			ikmLen = 200,
			saltLen = 200,
			infoLen = 56,
			outLen = 255,
			prefix = "bda5a054004bfec991d18c9b4e24d61db5b3f86f339a84ff019ccaa06a512239",
			sha256 = "144ed5cad16d99216b202d2dcecf9a2b61fcd06513ea7ad6bcf436202c9c7425",
		},
		{
			label = "salt=63 info=31 len=31",
			ikmLen = 31,
			saltLen = 63,
			infoLen = 31,
			outLen = 31,
			prefix = "387faba7d6d8729d2d47c84f4e39e07fc02dc159e7865402b337da6ffe5f2b",
			sha256 = "d99e80d55b696c5b41982faaebcf1fbcf9ec5db881e2bb3dd1c11c7ff18ddc51",
		},
		{
			label = "salt=64 info=32 len=32",
			ikmLen = 64,
			saltLen = 64,
			infoLen = 32,
			outLen = 32,
			prefix = "324645a79ecb085172d446d1de9b5c3e451d5887f1d8f7e09b45441396be5844",
			sha256 = "bf78ee56a93c96bfed2dbd5b57950de7ba62e54efb896151786379be9209d518",
		},
		{
			label = "salt=65 info=33 len=33",
			ikmLen = 65,
			saltLen = 65,
			infoLen = 33,
			outLen = 33,
			prefix = "e0a1844aa573f886109943049e3fd7de8f5a5c6aae64d2aa62b8fbdda3933ddf",
			sha256 = "c29b8d295ef28e645186bc8b86d55edb953f94a38a0163e3a9cf1efc2a86dc88",
		},
		{
			label = "salt=0 info=1000 len=8160",
			ikmLen = 1,
			saltLen = 0,
			infoLen = 1000,
			outLen = 8160,
			prefix = "fc209d855e455c5ed43a6c595a7afb0e67608a7f09fd8f00a787f57f0bc4bf4a",
			sha256 = "ccca766a57e6b3826c9d4d6ec6b715c65e543f362d1806c45970596463e85d6a",
		},
		{
			label = "salt=200 info=1000 len=8160",
			ikmLen = 200,
			saltLen = 200,
			infoLen = 1000,
			outLen = 8160,
			prefix = "f923f9aad3b195eff18b1d714b37d306f252b984897e37bf5ec7e346cced035c",
			sha256 = "8fe5558ce39b179e747ad1b871558d14eebaf8e5cc0e6d246c6d77a8aaa92f2a",
		},
		{
			label = "salt=1 info=100 len=64",
			ikmLen = 65,
			saltLen = 1,
			infoLen = 100,
			outLen = 64,
			prefix = "9e653564a712626e1de7f02363b2c36dea19130d28f0c9f564ecb10643e12324",
			sha256 = "83204022f5c9ddf0dacd44ff566ac74726bae35c255f09cc6f29d51c71469337",
		},
	}

for _, v in VECTORS do
	local ikm = pattern(v.ikmLen, 11)
	local salt: buffer? = if v.saltLen < 0 then nil else pattern(v.saltLen, 22)
	local info = pattern(v.infoLen, 33)
	local out = Munire.hkdfSha256(ikm, salt, info, v.outLen)
	assert(buffer.len(out) == v.outLen, `{v.label}: length`)
	assert(prefixHex(out, 32) == v.prefix, `{v.label}: prefix`)
	assert(hex(Munire.sha256(out)) == v.sha256, `{v.label}: sha256`)
	assert(out ~= ikm and out ~= salt and out ~= info, `{v.label}: output aliased input`)
end

-- 2. Info-length growth/shrink thrashing (HKDF_INPUT reallocation) interleaved with hmacSha256 and sha256
do
	local tIkm = pattern(45, 77)
	local tSalt = pattern(70, 88) -- > 64 bytes: exercises hashed-key path inside start()
	local thrash: { { infoLen: number, seed: number, okm: string, mac: string, dig: string } } = {
		{
			infoLen = 0,
			seed = 91,
			okm = "79a95341b37c30f5cba9216a5b6a8cb30721ae528bb26f2b521623b897fe07218e90d70703d3f97f8c0ec6e9dce0664cee35bd2566ad72866cc4328efe6f91a218323003572699e66a81523c6edf1ae3d42eac424f050fa1a2214037a41affbbe0",
			mac = "7348742d9dbdcf4b8b23614ab24d703b1bfcb78455529bbc5c73e4c61c4bdb0a",
			dig = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			infoLen = 1000,
			seed = 92,
			okm = "0b6da76624d20c8d748243b9a9c91f79444545707004f43ee6d204e5564bb7639df7c5235fa2583db8a1bd3b9c95b405f43fbf9191525b643ff66d173d206312bad8b8f47a58a0d8264504d44952862fca11436b9de20a9a86af88926f79cd2078",
			mac = "df3e48ea667ee97817ee252ef5d674e8b7dc9e4a9b51623e98eaa0df7db69ed4",
			dig = "bc4dd8ab4e815f5eb052444609682fe59d58d1641b5f706edd190f0ddcc9f5df",
		},
		{
			infoLen = 1,
			seed = 93,
			okm = "6fba9696a7c3d35e3ed913bde11e6f52fec62ef1613814b8e83caa26a01a85d44c9fc104f0a8a1f32a9a26236bea14c1b052bc49a7b100746d0c4b8d41b0b3a6fc96eb855a1d105c5616c338ff552903d5a5cbf1062923a5c7ceab557816455c61",
			mac = "e9286500827c3da352b20d4c7b2711eccd2306857280370995e77a091db6ef12",
			dig = "aaa8e61e7faf37dd77cc5f907b38146741994b27d5b1978679af68b43f55e7c5",
		},
		{
			infoLen = 500,
			seed = 94,
			okm = "ddf20181a847c5bd41ed2cd7dd1f6ea1148702dc2f75eb5b0343f0938bcd74a584eaf0ff3d8ccbb70f0f33aff0a7798bff356b5e3664f3ffd517cc4277c5f6f563534b82f5d5c08971f365ced0066a350cfd8fa75d1f465b732d51aba4789f21de",
			mac = "c17a5da69d907595f92973a22957380f9be1c81f26b88ae9ceda11f11578ba6f",
			dig = "0492541966c51f57fea989b55126a0f670c3425162600b7f2801e21f7c2afb8a",
		},
		{
			infoLen = 55,
			seed = 95,
			okm = "e2e45ff418e93b6c5a4c4856a890ea270d56d506267e448eddf036b07fcf4b5cc82fc3c628b12f25f9b0d6a9ef8ea77c51fcb269753e63479e193ac9f274c2d7e2824ca6fb29697228197d533e3e2cc2e7c572659a40ac78102cb39271d2238e05",
			mac = "ef3a71241a32ac51b97aa759562b51394022f83bf0395db4472589d913af17a7",
			dig = "0064ed6bea3fd7efeda65e7168d6a0975e1d860da22faca491e377521a2d18d5",
		},
		{
			infoLen = 56,
			seed = 96,
			okm = "19c74b8f0a4d61bc602c3b31428f8d9dab6fd2e6976821fe5822937982a06ffc68ceb882570c14f69b8246353c0a9dde71607e2ae5bde49af2d448791c0022e13bbaa1d273977d03dc024c5d9709b44c2c55bc44d79dfaa3b19aa0940cc6eb840d",
			mac = "22358ba237211062c771cf183d6e32e9edbaac1690d44af6c0e666c8aafa2986",
			dig = "d2f94c560ca5b6ed5b83672231226949b259d64459863f51afd6cbec87b8f996",
		},
		{
			infoLen = 32,
			seed = 97,
			okm = "799f45bba85f194d5fab055a2801b9111d3f50d8fcb5de19eaa9d0d6e94a983629c9e3ee27f1a053b7ad8ab3e65fe471b5b10ab97c3680bb11697913d85aee2c8b43732b7b220121a7a0610e31c142546024f56571f069539b438a485a07d9f232",
			mac = "52ef2b23a62655e20e97a66d8d013fed5a50de61b2078a2f07725988ba2bdbee",
			dig = "18a4c399451bce8ffc796dbbce4f9348ce998efcaf0c4d73fa192d8b36d2a097",
		},
		{
			infoLen = 33,
			seed = 98,
			okm = "ed5e24e0e4301cd386120568291744793b5539bde692e681d3351637f159bf84d15619cd7c58cc30fdbe813d06c6b45d3ce520c645ad0fe3b8d0174ad3f5ac4b8cecb15a9da6a37581ac2177214998d030d8f5d631e9fdee473488bcb6ac5e9b17",
			mac = "b94001f406b63a66e40ac0ed4718cc4321711847a0f365d63fa6be748b348990",
			dig = "ffaf5b79322348cba5cd372f4155f66af6312f841739045eba24c43edf099b95",
		},
		{
			infoLen = 64,
			seed = 99,
			okm = "edfd09c6522de5215316b0b82c5370582c36164f8837bb30f0e04d13bf66ccab5361ec0a0800e42b6d12d346071f793448dc571aef61188756be1f3b7704c68524d0f063c65b4370067f0bea403168e07cc96908b4c11f1359d038131c8fe13574",
			mac = "f49b9096b9b52f63a779356c33eb22b46d5da9c191323e17a5620fd29f364494",
			dig = "c6ec4b2540df93cea37e456831e5634550cef53614503dca89e67d4e2bf09da4",
		},
		{
			infoLen = 0,
			seed = 100,
			okm = "79a95341b37c30f5cba9216a5b6a8cb30721ae528bb26f2b521623b897fe07218e90d70703d3f97f8c0ec6e9dce0664cee35bd2566ad72866cc4328efe6f91a218323003572699e66a81523c6edf1ae3d42eac424f050fa1a2214037a41affbbe0",
			mac = "7348742d9dbdcf4b8b23614ab24d703b1bfcb78455529bbc5c73e4c61c4bdb0a",
			dig = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			infoLen = 1000,
			seed = 101,
			okm = "0726e98424caff986a4fdbada841abf39090586cbdd2763773d552c28ccadb2dec0b7127e52e8e798f8073a549c3bcc9c34eaa41cb25c2daca2b4f472d5c67e6f621ed2867dad8e9cf396e6d0321862ae5fa5af1977e2b8e5a3d72994b235af203",
			mac = "b373aef90531cac988b4e1abe97a1c27c46598af9b3606b9f2d5be0cec2bfba2",
			dig = "e562701705b3b9b05f90cccec6ab70bf2af8514d391e0cecdfd6264fc56aeb47",
		},
		{
			infoLen = 31,
			seed = 102,
			okm = "b33de602844f08218cea2003630a434735983db6944fc050cad8040032aacbd88a93489bb6e127466a19f39077a7cd64140013527b7554ab4b442e7fe800afd8284e51c068941b6b07a970219e1f02f9a7c438f230ad83ed2fd5aa00de4cb34397",
			mac = "b9295901ad8fb785349eba00b546b8120f354c2982125a9fbff53f1f4a5f81f9",
			dig = "238bbb4c1cc99e4ec92bed08ba854d41aaba5371022b1cd1dc43ae34aedd9acd",
		},
		{
			infoLen = 63,
			seed = 103,
			okm = "d367a58e766a29eb477b6e81aadc30628c8bd4393bcdf04a1aa15a7aca94fdd3712dad9bea3d58fd716e16862ff5e789342678318cbb355365111f1b1be1a2a06077d80a8762685b1f429f5d24eb43c51dca9c89d6499e17565b15bff73e5a8104",
			mac = "b9bb0dbfd45cc2db4b433793abb84298c7f74d0070d9ee7051a6d9bd1b9c4477",
			dig = "0e25f78571fd2dd3315f15d36afa339c42454f00e31827a099f687f6b9484976",
		},
		{
			infoLen = 65,
			seed = 104,
			okm = "859088f2d343138aee11f7fd8e323e4ae081813005237b8679b7bd674baba1e178b6fe456bc41cd65cdd0ffad748906fd75dbda339107d2214987ec15b4597bce4bc564bc57ee34c2c8b45b3571a9768a7a85faa2f909168019e8e0a190a2fa8e8",
			mac = "90f3aab7ada61d3d787291d2f2c3756c7dcfaa972c4425e366037edb5b109b7b",
			dig = "f731871e07e8550719065237239a23aa463a386314d0101965982c18637bd23a",
		},
		{
			infoLen = 100,
			seed = 105,
			okm = "fb85a4c1bf1d6b42eb9a7788ff3bfcddce2dc76bd336fffd332e599c2075d006c6a899dd4ce60ea055d2931cc5864ab2867a5fff9e4bc91805d04e0bed35d08caf223f9cc6f41b24076fbbd626f442e4a4262335d3c756395c8f468db713cabd27",
			mac = "01b543884cafb2b4c4f06c9f4aa67ac6129896d69f1b31226631522f4dfdee69",
			dig = "70d74462ca220c111411df285ff295b6c05034db46d5d0f120141cf54145cb6e",
		},
		{
			infoLen = 1,
			seed = 106,
			okm = "5c2aa854b8c9d94989fd052d3d2ccc9749ba76a7b4ab108fab15bb31d3dbcff56f19d55db893a97e43ff135d31f160218756b285a0609eac52a396488c1b0e9fced47123ec668b2284cdd2d7769d0e299d1007871267bdae88671552d87d9cb875",
			mac = "ae8854ba59019f981476dba12c1bc086ccdcf82a45c1b200681f0ecd09e257e8",
			dig = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea",
		},
		{
			infoLen = 0,
			seed = 107,
			okm = "79a95341b37c30f5cba9216a5b6a8cb30721ae528bb26f2b521623b897fe07218e90d70703d3f97f8c0ec6e9dce0664cee35bd2566ad72866cc4328efe6f91a218323003572699e66a81523c6edf1ae3d42eac424f050fa1a2214037a41affbbe0",
			mac = "7348742d9dbdcf4b8b23614ab24d703b1bfcb78455529bbc5c73e4c61c4bdb0a",
			dig = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}
	for i, tc in thrash do
		local info = pattern(tc.infoLen, tc.seed)
		local out = Munire.hkdfSha256(tIkm, tSalt, info, 97)
		local mac = Munire.hmacSha256(tSalt, info)
		local dig = Munire.sha256(info)
		assert(hex(out) == tc.okm, `thrash[{i}] infoLen={tc.infoLen} hkdf`)
		assert(hex(mac) == tc.mac, `thrash[{i}] infoLen={tc.infoLen} hmac`)
		assert(hex(dig) == tc.dig, `thrash[{i}] infoLen={tc.infoLen} sha256`)
		-- Interleave length=0 and length=8160 between info sizes
		assert(buffer.len(Munire.hkdfSha256(tIkm, tSalt, info, 0)) == 0)
		local maxOut = Munire.hkdfSha256(tIkm, tSalt, info, 8160)
		assert(buffer.len(maxOut) == 8160 and prefixHex(maxOut, 97) == tc.okm, `thrash[{i}] max prefix`)
	end
end

-- 3. Self-aliasing (ikm == salt == info), immutability, fresh buffers, and overwrite isolation
do
	local aliasCases: { { len: number, okm: string } } = {
		{
			len = 0,
			okm = "eb70f01dede9afafa449eee1b1286504e1f62388b3f7dd4f956697b0e828fe181e59c2ec0fe6e7e7ac2613b6ab65342a83379969da234240cded3777914db9075568c74fdb8fc92331d5c59e1e2dd77a8c2c63aba7cf2d3457f8ee8620462f8ad7",
		},
		{
			len = 1,
			okm = "b289645c1a75d3a2c76519c2bbf3ed832bf1e641b0aa506683693c88052f043cba8433cc45156e4157982a266b3990ca60fe207f4fa8dc48c24fafdce4d4d25de17517b5b120edb08c840aa7060b35ec0e64d33bf274f227e983f06df94acb39a0",
		},
		{
			len = 31,
			okm = "d41a440959c99225b95d175053a8aa34c7e0d4607c5af4455b70e462ef671a010413ed2ed3fb71d6b8edc229db756afaa75aa197cea18d5234ba3c1e8286eb9d358cfba639a191ed9963bbc0ab06638eb8245fd971bf916bec6689c672cb42f643",
		},
		{
			len = 32,
			okm = "26aab12f585d94b04540a6bd2208c3756406d46f001bd457b1b43356eb582e05b55fbd7a4160bd3b9d76f2c99db8ef042f6e8b8464c039c2c9efc2046bfb7015f1e87cd8d19cce4ae59c3a400bf195b0980a9c1b7c90b476999c251aa7e27f91ab",
		},
		{
			len = 33,
			okm = "c0c5ed1608bf0f09d41006f8c8699fbbfe171e73d7d43d6ec49bfa593179fe93670c34a66372c01813555a093df0961992247ba63e72b2959cc213fcc452f30a6189473aa080a960cc4b534e53b8b5234e58381a75a2e9419cb34b2ef63fe45e36",
		},
		{
			len = 64,
			okm = "b8a28a7a99830bd5c698d98d5a872d36014a34683eb3dfa5d5b452292a17150efc10f85b42bdadce1dc9d6b55808d3f1d782ee32ebdafa5670070da11555059638ef7820bb30adc5954c92b00e5f96e0bb518187288a09ac3f6551a7c18b8ac92f",
		},
		{
			len = 65,
			okm = "8d1ee5b59c9675243cae08c2c379c62be930b5d03c55aa698e9bb313811c171f6f1c6463613e730cb803f1ccf64b32295c84b71cd0ef156eaa069b74638f13163098b19509470f7735eb0125eb90bcf6b0b5605396686966960fc608f8794fb90c",
		},
		{
			len = 200,
			okm = "f3678ad3f81e7a4caa2256e55361c6c4a62570861d452519f3eeecf201101e7bfa8299043c7280cf1080e4aea56cf84784ef098e9f57280e6b63ad4ba3d88b8f7bfdf136cde1591fd61c9d582bc6a43b06391f7e4b97542e5ea00a3c789d618121",
		},
	}
	for _, tc in aliasCases do
		local shared = pattern(tc.len, 44)
		local snap = clone(shared)
		local o1 = Munire.hkdfSha256(shared, shared, shared, 97)
		local o2 = Munire.hkdfSha256(shared, shared, shared, 97)
		assert(o1 ~= o2 and o1 ~= shared and o2 ~= shared, `self-alias len={tc.len} fresh`)
		assert(hex(o1) == tc.okm and hex(o2) == tc.okm, `self-alias len={tc.len} value`)
		assert(buffer.tostring(shared) == buffer.tostring(snap), `self-alias len={tc.len} input unchanged`)
		buffer.fill(o1, 0, 0xff)
		local o3 = Munire.hkdfSha256(shared, shared, shared, 97)
		assert(hex(o2) == tc.okm and hex(o3) == tc.okm, `self-alias len={tc.len} overwrite isolated`)
	end
end

-- 4. init.luau fast paths: exact error messages, caller-line attribution, and string == buffer equivalence
do
	local function expectHere(label: string, expectedBody: string, line: number, fn: () -> ())
		local ok, err = pcall(fn :: () -> any)
		assert(not ok, `{label}: expected error`)
		local gotLine, gotBody = string.match(tostring(err), "^.+:(%d+):%s*(.*)$")
		assert(gotBody == expectedBody, `{label}: got "{tostring(gotBody)}", want "{expectedBody}"`)
		assert(gotLine == tostring(line + 1), `{label}: line {tostring(gotLine)}, want {line + 1} (raw: {err})`)
	end

	local M: any = Munire
	local buf = buffer.fromstring("fast-path")
	for _, bad in
		{
			{ label = "nil", value = nil, t = "nil" },
			{ label = "number", value = 42, t = "number" },
			{ label = "table", value = {}, t = "table" },
		} :: { { label: string, value: any, t: string } }
	do
		local suffix = `must be a string or buffer, got {bad.t}`
		expectHere(`sha256 {bad.label}`, `Munire.sha256: message {suffix}`, debug.info(1, "l"), function()
			M.sha256(bad.value)
		end)
		expectHere(`sha512 {bad.label}`, `Munire.sha512: message {suffix}`, debug.info(1, "l"), function()
			M.sha512(bad.value)
		end)
		expectHere(`blake3 {bad.label}`, `Munire.blake3: message {suffix}`, debug.info(1, "l"), function()
			M.blake3(bad.value)
		end)
		expectHere(`hkdf ikm {bad.label}`, `Munire.hkdfSha256: ikm {suffix}`, debug.info(1, "l"), function()
			M.hkdfSha256(bad.value, buf, buf, 32)
		end)
		if bad.label ~= "nil" then
			expectHere(`hkdf salt {bad.label}`, `Munire.hkdfSha256: salt {suffix}`, debug.info(1, "l"), function()
				M.hkdfSha256(buf, bad.value, buf, 32)
			end)
			expectHere(`hkdf info {bad.label}`, `Munire.hkdfSha256: info {suffix}`, debug.info(1, "l"), function()
				M.hkdfSha256(buf, buf, bad.value, 32)
			end)
		end
	end

	-- Buffer vs string equivalence across block boundaries
	for _, len in { 0, 1, 31, 32, 33, 55, 56, 63, 64, 65, 128, 1025 } do
		local sample = pattern(len, 55)
		local str = buffer.tostring(sample)
		assert(hex(Munire.sha256(sample)) == hex(Munire.sha256(str)), `sha256 str/buf len={len}`)
		assert(hex(Munire.sha512(sample)) == hex(Munire.sha512(str)), `sha512 str/buf len={len}`)
		assert(hex(Munire.blake3(sample)) == hex(Munire.blake3(str)), `blake3 str/buf len={len}`)
		assert(
			hex(Munire.hkdfSha256(sample, sample, sample, 48)) == hex(Munire.hkdfSha256(str, str, str, 48)),
			`hkdf str/buf len={len}`
		)
	end
end

print("hkdf-p11 spec passed")

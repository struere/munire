--!strict

local M = require("../../src")
local hex = M.encoding.hex
local key = "whats the Elvish word for friend"
local context = "BLAKE3 2019-12-27 16:29:52 test vectors context"

-- Official 131-byte vectors, regenerated with Rust blake3 1.8.9 and finalize_xof.
-- https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
local vectors = {
	[0] = {
		hash = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
		keyed = "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f",
		derived = "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0",
	},
	[1] = {
		hash = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5",
		keyed = "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c4e0cf7074885e92b0e3f125978b4154986d4fb202a3f331a3fb6cf349a3a70e49990f98fe4289761c8602c4e6ab1138d31d3b62218078b2f3ba9a88e1d08d0dd4cea11",
		derived = "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c57617111933158950670f9aa8a05d791daae10ac683cbef8faf897c84e6114a59d2173c3f417023a35d6983f2c7dfa57e7fc559ad751dbfb9ffab39c2ef8c4aafebc9ae973a64f0c76551",
	},
	[1023] = {
		hash = "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11a182d27a591b05592b15607500e1e8dd56bc6c7fc063715b7a1d737df5bad3339c56778957d870eb9717b57ea3d9fb68d1b55127bba6a906a4a24bbd5acb2d123a37b28f9e9a81bbaae360d58f85e5fc9d75f7c370a0cc09b6522d9c8d822f2f28f485",
		keyed = "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e890316d2e6d8b8c25b0a5b2180f94fb1a158ef508c3cde45e2966bd796a696d3e13efd86259d756387d9becf5c8bf1ce2192b87025152907b6d8cc33d17826d8b7b9bc97e38c3c85108ef09f013e01c229c20a83d9e8efac5b37470da28575fd755a10",
		derived = "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea59c413264404661e9e4d955409dfe4ad3aa487871bcd454ed12abfe2c2b1eb7757588cf6cb18d2eccad49e018c0d0fec323bec82bf1644c6325717d13ea712e6840d3e6e730d35553f59eff5377a9c350bcc1556694b924b858f329c44ee64b884ef00d",
	},
	[1024] = {
		hash = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e",
		keyed = "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f298a8094b1ad813a9b8614acabac321f24ce61c5a5346eb519520d38ecc43e89b5000236df0597243e4d2493fd626730e2ba17ac4d8824d09d1a4a8f57b8227778e2de",
		derived = "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a6896843027066c23b601d3ddfb391e90d5c8eccdef4ae2a264bce9e612ba15e2bc9d654af1481b2e75dbabe615974f1070bba84d56853265a34330b4766f8e75edd1f4a1650476c10802f22b64bd3919d246ba20a17558bc51c199efdec67e80a227251808d8ce5bad",
	},
	[1025] = {
		hash = "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a",
		keyed = "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1cd5352720113a837ab2452cafbde4d54085d9cf5d21ca613071551b25d52e69d6c81123872b6f19cd3bc1333edf0c52b94de23ba772cf82636cff4542540a7738d5b930",
		derived = "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96dd37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751e7f3ad",
	},
	[2048] = {
		hash = "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf54764d063f23f6f1e32e12958ba5cfeb1bf618ad094266d4fc3c968c2088f677454c288c67ba0dba337b9d91c7e1ba586dc9a5bc2d5e90c14f53a8863ac75655461cea8f9",
		keyed = "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd10173b961cd574288194b23ece278c330fbb8585485e74967f31352a8183aa782b2b22f26cdcadb61eed1a5bc144b8198fbb0c13abbf8e3192c145d0a5c21633b0ef86054f42809df823389ee40811a5910dcbd1018af31c3b43aa55201ed4edaac74fe",
		derived = "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23e2c11a1ebffcea4d80447867b61badb1383d842d4e79645d48dd82ccba290769caa7af8eaa1bd78a2a5e6e94fbdab78d9c7b74e894879f6a515257ccf6f95056f4e25390f24f6b35ffbb74b766202569b1d797f2d4bd9d17524c720107f985f4ddc583",
	},
	[2049] = {
		hash = "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d74103403822a2e0bc1eb193e7aecc9643a76b7bbc0c9f9c52e8783aae98764ca468962b5c2ec92f0c74eb5448d519713e09413719431c802f948dd5d90425a4ecdadece9eb178d80f26efccae630734dff63340285adec2aed3b51073ad3",
		keyed = "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5f9a88abfefdfa1e00b418971f2b39c64ca621e8eb37fceac57fd0c8fc8e117d43b81447be22d5d8186f8f5919ba6bcc6846bd7d50726c06d245672c2ad4f61702c646499ee1173daa061ffe15bf45a631e2946d616a4c345822f1151284712f76b2b0e",
		derived = "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf27316d8e9e79081a80b046b60f6a263616f33ca464bd78d79fa18200d06c7fc9bffd808cc4755277a7d5e09da0f29ed150f6537ea9bed946227ff184cc66a72a5f8c1e4bd8b04e81cf40fe6dc4427ad5678311a61f4ffc39d195589bdbc670f63ae70f4b6",
	},
	[31744] = {
		hash = "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47860cc51f2b0c28a7b77304bd55fe73af663c02d3f52ea053ba43431ca5bab7bfea2f5e9d7121770d88f70ae9649ea713087d1914f7f312147e247f87eb2d4ffef0ac978bf7b6579d57d533355aa20b8b77b13fd09748728a5cc327a8ec470f4013226f",
		keyed = "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a4193a7258db2d9cd32a7a3ecfce46144114b15c2fcb68a618a976bd74515d47be08b628be420b5e830fade7c080e351a076fbc38641ad80c736c8a18fe3c66ce12f95c61c2462a9770d60d0f77115bbcd3782b593016a4e728d4c06cee4505cb0c08a42ec",
		derived = "39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e9759adeb797a3fbf771b1bcea30150a020e317982bf0d6e7d14dd9f064bc11025c25f31e81bd78a921db0174f03dd481d30e93fd8e90f8b2fee209f849f2d2a52f31719a490fb0ba7aea1e09814ee912eba111a9fde9d5c274185f7bae8ba85d300a2b",
	},
	[102400] = {
		hash = "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085e01c59dab908c04c3342b816941a26d69c2605ebee5ec5291cc55e15b76146e6745f0601156c3596cb75065a9c57f35585a52e1ac70f69131c23d611ce11ee4ab1ec2c009012d236648e77be9295dd0426f29b764d65de58eb7d01dd42248204f45f8e",
		keyed = "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7f9dbdd3e1d81dcbca3ba241bb18760f207710b751846faaeb9dff8262710999a59b2aa1aca298a032d94eacfadf1aa192418eb54808db23b56e34213266aa08499a16b354f018fc4967d05f8b9d2ad87a7278337be9693fc638a3bfdbe314574ee6fc4",
		derived = "4652cff7a3f385a6103b5c260fc1593e13c778dbe608efb092fe7ee69df6e9c6d83a3e041bc3a48df2879f4a0a3ed40e7c961c73eff740f3117a0504c2dff4786d44fb17f1549eb0ba585e40ec29bf7732f0b7e286ff8acddc4cb1e23b87ff5d824a986458dcc6a04ac83969b80637562953df51ed1a7e90a7926924d2763778be8560",
	},
}

for size, expected in vectors do
	local input = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(input, i, i % 251)
	end
	local original = buffer.tostring(input)
	assert(hex(M.blake3Xof(input, 131)) == expected.hash, `hash {size}`)
	assert(hex(M.blake3Keyed(key, input, 131)) == expected.keyed, `keyed {size}`)
	assert(hex(M.blake3DeriveKey(context, input, 131)) == expected.derived, `derive {size}`)
	assert(M.equal(M.blake3Xof(original, 32), M.blake3(input)))
	assert(hex(M.blake3Keyed(key, original)) == expected.keyed:sub(1, 64))
	assert(hex(M.blake3DeriveKey(context, original)) == expected.derived:sub(1, 64))
	assert(buffer.tostring(input) == original)

	local keyed, derived = M.newBlake3Keyed(key), M.newBlake3DeriveKey(context)
	local offset = 0
	for _, boundary in { 0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 4096, 8193, size } do
		local stop = math.min(boundary, size)
		local part = original:sub(offset + 1, stop)
		keyed:update(part)
		derived:update(buffer.fromstring(part))
		offset = stop
		if stop == size then
			break
		end
		local prefix = original:sub(1, stop)
		assert(M.equal(keyed:digest(), M.blake3Keyed(key, prefix)))
		assert(M.equal(derived:digest(), M.blake3DeriveKey(context, prefix)))
	end
	assert(hex(keyed:digest()) == expected.keyed:sub(1, 64), `stream keyed {size}`)
	assert(hex(derived:digest()) == expected.derived:sub(1, 64), `stream derive {size}`)
end

-- Exercise both final-block shapes, including a root made of two child chaining values.
for _, size in { 0, 64, 65, 128, 2049 } do
	local message = string.rep("x", size)
	local hash = buffer.tostring(M.blake3Xof(message, 131))
	local mac = buffer.tostring(M.blake3Keyed(key, message, 131))
	local derived = buffer.tostring(M.blake3DeriveKey(context, message, 131))
	for _, length in { 0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129 } do
		assert(M.equal(M.blake3Xof(message, length), hash:sub(1, length)))
		assert(M.equal(M.blake3Keyed(key, message, length), mac:sub(1, length)))
		assert(M.equal(M.blake3DeriveKey(context, message, length), derived:sub(1, length)))
		local tag = mac:sub(1, length)
		assert(M.verifyBlake3Keyed(key, message, tag) == (length >= 16 and length <= 64))
	end
end

local tag = M.blake3Keyed(key, "abc", 64)
assert(M.verifyBlake3Keyed(key, "abc", tag))
assert(not M.verifyBlake3Keyed(key, "abd", tag))
assert(not M.verifyBlake3Keyed(buffer.create(32), "abc", tag))
for i = 0, 63 do
	local byte = buffer.readu8(tag, i)
	buffer.writeu8(tag, i, bit32.bxor(byte, 1))
	assert(not M.verifyBlake3Keyed(key, "abc", tag))
	buffer.writeu8(tag, i, byte)
end

-- Constructors capture their key or context. Mutating an input or digest later is safe.
local keyBytes, contextBytes = buffer.fromstring(key), buffer.fromstring(context)
local keyed, derived = M.newBlake3Keyed(keyBytes), M.newBlake3DeriveKey(contextBytes)
assert(M.equal(keyBytes, key) and M.equal(contextBytes, context))
buffer.fill(keyBytes, 0, 0)
buffer.fill(contextBytes, 0, 0)
local text = string.rep("y", 4097)
local data = buffer.fromstring(text)
keyed:update(data)
derived:update(data)
assert(M.equal(data, text))
buffer.fill(data, 0, 0)
buffer.fill(keyed:digest(), 0, 0)
buffer.fill(derived:digest(), 0, 0)
assert(M.equal(keyed:digest(), M.blake3Keyed(key, text)))
assert(M.equal(derived:digest(), M.blake3DeriveKey(context, text)))
for _, length in { 0, 16, 32, 64, 131 } do
	assert(M.blake3Xof(data, length) ~= M.blake3Xof(data, length))
	assert(M.blake3Keyed(keyBytes, data, length) ~= M.blake3Keyed(keyBytes, data, length))
	assert(M.blake3DeriveKey(contextBytes, data, length) ~= M.blake3DeriveKey(contextBytes, data, length))
end
assert(M.equal(keyBytes, buffer.create(32)) and M.equal(contextBytes, buffer.create(#context)))
assert(M.equal(data, buffer.create(#text)))
for _, label in { "", text } do
	local stream = M.newBlake3DeriveKey(label)
	stream:update("abc")
	assert(M.equal(stream:digest(), M.blake3DeriveKey(label, "abc")))
end

local function rejects(name: string, ...: any)
	local ok, err = pcall((M :: any)[name], ...)
	assert(not ok and string.find(tostring(err), `Munire.{name}:`, 1, true), `{name}: {err}`)
end

rejects("blake3Xof", "")
rejects("blake3Xof", false, 32)
rejects("blake3Keyed", key, false)
rejects("blake3DeriveKey", false, "")
rejects("blake3DeriveKey", context, false)
rejects("newBlake3DeriveKey", false)
rejects("verifyBlake3Keyed", key, false, "")
rejects("verifyBlake3Keyed", key, "", false)
for _, invalid in { false, "", buffer.create(31), buffer.create(33) } :: { any } do
	rejects("blake3Keyed", invalid, "")
	rejects("newBlake3Keyed", invalid)
	rejects("verifyBlake3Keyed", invalid, "", "")
end
for _, length in { false, "32", -1, 0.5, 0 / 0, math.huge, 1073741825 } :: { any } do
	rejects("blake3Xof", "", length)
	rejects("blake3Keyed", key, "", length)
	rejects("blake3DeriveKey", context, "", length)
end

print("blake3 modes spec passed")

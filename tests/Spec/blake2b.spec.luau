--!strict

local Blake2b = require("../../src/Blake2b")
local kat = require("./vectors/blake2b-kat")

local empty = buffer.create(0)
local abc = buffer.fromstring("abc")

-- Generated with hashlib.blake2b(message, digest_size=length).
local abcDigests = {
	"6b",
	"ae1e",
	"8c45ed",
	"63906248",
	"44229fc0ef",
	"13c9497c2425",
	"d5355e84cd8e92",
	"d8bb14d833d59559",
	"70687daa6157af27dc",
	"3619b2e9832d748d745e",
	"ac7b0972cbd915185ac929",
	"48b4f1f9042a2d5033b382b5",
	"16526c7186a8dfb54ecde4c858",
	"86af5184f23faae79c82a78fe667",
	"cb322ea749b92c9a46ca598e516025",
	"cf4ab791c62b8d2b2109c90275287816",
	"658fb5b767c736b82b1a7fa7050454344c",
	"1748a777d8414171b3a34700dd037d955af5",
	"d3507ded62949dab2635bbb5450f07cc0c9d57",
	"384264f676f39536840523f284921cdc68b6846b",
	"e920f37ed9cb44fb85672612872a8352243ced48a5",
	"5b1d5e1c408925febb4c8e70cea20e364983800fc2b5",
	"46f0561ce1651aee2ec1bb0c4783dd50ad0437ef52f804",
	"56a17e38cc371a46b12c32f18e0c61de2a84e9c2555b114e",
	"f27d52ad0e7900f44ff94185d3a023b3f95a202aca1c6c263a",
	"6783d4dd47bcf6c646f927a1b85c9e44ff99a54bc99bd55316e4",
	"16860687639dccdf803400fcc3b9893798d5e03e92545d3ae10665",
	"9bd237b02a29e43bdd6738afa5b53ff0eee178d6210b618e4511aec8",
	"1fd18c160fa8931c15e92124a76d6321702b154d58f8f7dc6fc06caa14",
	"d444e9710d074b9a54a430e9034b4ed30ecf5a5e6f9ace9c314b0434004b",
	"fad360cbce716b6d3ee8de0f04fc6f80ed0cb7cbe6a00e0fa8c42d29833262",
	"bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
	"f7bb660ec10c1b537a53ff432791f8a34c09e9ecfca84288bba1ee39afec290d63",
	"bd61a1a1fb798ad766d8d7a97d883e13478877821fe6b80c7c4708e19bd821dd4262",
	"b7007488d04613abb0a49c2f022f43b4c7ea5e46e2fc5abc22c532bbbe4c91803fed9a",
	"b2b77f50103450a6aaed6b3b080dbe5bacde149c9587a0096149418264d1fee0b98dac2b",
	"1853369da82574da2fd968f5939fc8d54c5123de65348bafe1826f68a410e8570fa882c450",
	"c7c1283a2959285ed25b373dc165767d076815bd2d6db309417e4cff910fc15b4712e933b2fb",
	"4d26dc0efa7f633564eddbc745db82be1e7af1536ee692d70832d43174d1cfb3d5da13a6a92612",
	"8ad6d6166cdc8c2ffd5f25c5e7f957513b4a0e6661e998c3744a101363ac6e352858b0d412d5c322",
	"0567bce71a9a21ac4b7dbcb8363c0e7029d548505d6404f3e49b5ee32f0aaec3a2c2cf00f3999a0e3c",
	"dc2cdbcad3c4615329cd6c48d95377e6a2b7fc78bdca901f0b84c6899daca722bc6094cc44097afb7a15",
	"641c504cbdc28e2bfcde2d4000dd422d755e6e2376c4d70d35c21ae297db382e806ca1184c80ca2a83d395",
	"db1ccc0bf65b615c7269cf24b45ba65c665cb228ef77057ce4f9bec0b2821af9f9ffdd5441bd260ea1158084",
	"bd03351499741598bc07d28db5f09b28a58aadbd5f0a2724e794a022fc69b9d428990097d90abd10a989f096f7",
	"4143454d57e459cefee6ff2e2c5f234a063dbfc5fd3394c3d8e43958795e2dc4ed1945d0306868755d2b8fb0ac8a",
	"b7a42517e5e55ee679b0ff72804bda7e37f550f493c90dc5312d0ee0fbbd5eea5ce90276decbb9a461e1b0e44047a9",
	"6f56a82c8e7ef526dfe182eb5212f7db9df1317e57815dbda46083fc30f54ee6c66ba83be64b302d7cba6ce15bb556f4",
	"c15c7d8798c75577fecc6cfd8b1329deb37af02056236edee1a87f545365ae6100e3097638655e8ce72f88042574a9fd3f",
	"618b43bfeb6d324d60690b8378e5974e55eb8edadf031cca3ef51a7d3b21708a19f0c87d034370e63daf3b775909ad498dc7",
	"466e347f27197be0cc7262d0f80a70fcbd69a9c32e232f1384ccb9829e5fd784c5a994b68a398c92be8d44c1cce036ac124ac3",
	"9a5803f1993120dfbf7af41936779ae2192dee216146b264e8080aae7dc602926e8d533565d775b43be548cb67c49aa7cde9e063",
	"3aa2d0f4141f74ddc87fa96df5b7e50ec799c78f5ed88e4c1b9c0f6aaa9470fba21b243850b32ee58442ee21dc96e8f35837548e4d",
	"13f01abb5162f15784187a881296bf0096c0c66c8c5d0de3f5f8f94d5e6989f721d9a4d36b8b3c42918709ebfbdc51f3fb2a9b53495b",
	"de6d9ff001c1b6c0b6ca83696d0f1b9cc8c92ba8c566473852a6eb47a92cb94061e474472c889c9beb93cb3a67ec369ec7371c5017008d",
	"13ee23af59cf24b95795d6417d2592f96d772eb6c4866e51698ecf6d4848539251ae2ee731a28758ecbcd5cb5f3f005c202f509cc32975b1",
	"4f97613b8caf504981a9452f14613d14fe4f6362e53cb03ab208427e913ac2584ada3d8a7e5dcc9e693a32658e9dcd918ee4356b5194c2e708",
	"5247592b8dee007bc283c64813c7670880966d7421d841c172e8fbc2c4b94c00fa98af10962a9e69f77824856886471d0129e7611b0981f76734",
	"30a9c24beb13a26d800bb0a185db4cbb8091e0e2d5a0a05be323e662313e12ec79ef5aafe98068c0cc8d63217e089ad8296fbf8dcfef0c68b53a8d",
	"bdc0b8b38bd714f166d1cf227148c8de5a5ed75da184589212d8a584cccd73a02422f43c4dd1a427b8fbad742d348eb81d8cb7492efe626fce490618",
	"d61a49561ec5370cd2c6766b009b740e6f28f32553d10fe0741a39b38e4924a0b33c483367c721fbf76da25a2359b2196c290ad93dad1ee828c6860fbc",
	"cb4b46dfd3b5ab2717bab4759783d6cf98e044fb1417e7c7ffc3763dc6641ac5bd64a4b1da56ea1e4d4038d675d18430ff08c739d738fd20a66553b3db9a",
	"eb5324bb0b0f9ca27381f22f5e49604d7c341b77371fe5bf61fb643c8ab481c7555ef17c9b9e7c92f0daafff6c0d748cab97d2b267bf53f8225c173ea26f3e",
	"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
}
local emptyDigests = {
	[1] = "2e",
	[16] = "cae66941d9efbd404e4d88758ea67670",
	[20] = "3345524abf6bbe1809449224b5972c41790b6cf2",
	[28] = "836cc68931c2e4e3e838602eca1902591d216837bafddfe6f0c8cb07",
	[32] = "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
	[48] = "b32811423377f52d7862286ee1a72ee540524380fda1724a6f25d7978c6fd3244a6caf0498812673c5e05ef583825100",
	[63] = "4ded8c5fc8b12f3273f877ca585a44ad6503249a2b345d6d9c0e67d85bcb700db4178c0303e93b8f4ad758b8e2c9fd8b3d0c28e585f1928334bb77d36782e8",
	[64] = "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
}

-- Message bytes 0 through 36, key bytes 0 through keyLength - 1, digest size 31.
local keyedDigests = {
	[1] = "2ccc12bf16b3d6835324180dcc35d9bdce63aec888d1cb746f33e0b8522bd7",
	[32] = "9cdcbd46bcffdd502da36a53e0694f11a22b2fcd97e023eee5ab772b9c6440",
	[64] = "5b3c77c31576330c36ecefce2ff206648b4d0e0c96093813c8ace87ca33e04",
}

local checks = 0
local function check(condition: boolean, label: string)
	assert(condition, label)
	checks += 1
end

local function hex(data: buffer): string
	local pieces = table.create(buffer.len(data))
	for i = 0, buffer.len(data) - 1 do
		pieces[i + 1] = string.format("%02x", buffer.readu8(data, i))
	end
	return table.concat(pieces)
end

local function sequence(length: number): buffer
	local data = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(data, i, i % 256)
	end
	return data
end

-- RFC 7693 Appendix A.
check(
	hex(Blake2b.hash(abc, 64, empty))
		== "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
	"RFC 7693 Appendix A"
)

check(#kat == 256, "official KAT count")
local katKey = sequence(64)
for entry, expected in kat do
	local size = entry - 1
	local data = sequence(size)
	check(hex(Blake2b.hash(data, 64, katKey)) == expected, `one-shot KAT at {size} bytes`)
	local stream = Blake2b.new(64, katKey)
	local split = math.min(size, 127)
	stream:update(buffer.readstring(data, 0, split))
	stream:update(buffer.readstring(data, split, size - split))
	check(hex(stream:digest()) == expected, `incremental KAT at {size} bytes`)
end

for length, expected in abcDigests do
	check(hex(Blake2b.hash(abc, length, empty)) == expected, `abc at digest length {length}`)
end
for length, expected in emptyDigests do
	check(hex(Blake2b.hash(empty, length, empty)) == expected, `empty message at digest length {length}`)
end
for keyLength, expected in keyedDigests do
	local key = sequence(keyLength)
	local data = sequence(37)
	check(hex(Blake2b.hash(data, 31, key)) == expected, `one-shot with key length {keyLength}`)
	local stream = Blake2b.new(31, key)
	local emptyDigest = hex(Blake2b.hash(empty, 31, key))
	buffer.fill(key, 0, 0)
	check(hex(stream:digest()) == emptyDigest, `copied key for empty message with key length {keyLength}`)
	stream:update(data)
	check(hex(stream:digest()) == expected, `copied key for nonempty message with key length {keyLength}`)
end

for _, key in { empty, katKey } do
	local keyLength = buffer.len(key)
	for _, size in { 0, 1, 127, 128, 129, 255, 256, 257, 300 } do
		local data = sequence(size)
		local bytes = buffer.tostring(data)
		local expected = buffer.tostring(Blake2b.hash(data, 47, key))
		for split = 0, size do
			local stream = Blake2b.new(47, key)
			local prefix = string.sub(bytes, 1, split)
			stream:update(prefix)
			local label = `size {size}, split {split}, key length {keyLength}`
			local prefixDigest = buffer.tostring(Blake2b.hash(buffer.fromstring(prefix), 47, key))
			check(buffer.tostring(stream:digest()) == prefixDigest, `prefix digest at {label}`)
			check(buffer.tostring(stream:digest()) == prefixDigest, `repeated digest at {label}`)
			stream:update(string.sub(bytes, split + 1))
			check(buffer.tostring(stream:digest()) == expected, `continued digest at {label}`)
		end

		local bytewise = Blake2b.new(47, key)
		for i = 1, size do
			bytewise:update(string.sub(bytes, i, i))
		end
		check(buffer.tostring(bytewise:digest()) == expected, `bytewise at size {size}, key length {keyLength}`)
	end
end

for _, length in { 17, 64 } do
	local hasher = Blake2b.new(length, katKey)
	hasher:update(abc)
	local expected = buffer.tostring(Blake2b.hash(abc, length, katKey))
	local saved = hasher:digest()
	local mutable = hasher:digest()
	buffer.writeu8(mutable, 0, bit32.bxor(buffer.readu8(mutable, 0), 255))
	check(buffer.tostring(hasher:digest()) == expected, `digest mutation at length {length}`)
	hasher:update("def")
	hasher:digest()
	Blake2b.hash(sequence(300), length, empty)
	check(buffer.tostring(saved) == expected, `saved digest at length {length}`)
end

local untyped = Blake2b.new(32, empty) :: any
local okUpdate, updateError = pcall(function()
	untyped.update("abc")
end)
check(
	not okUpdate and string.find(tostring(updateError), "Munire.Hasher:update: must be called", 1, true) ~= nil,
	"dot update"
)
local okDigest, digestError = pcall(function()
	untyped.digest()
end)
check(
	not okDigest and string.find(tostring(digestError), "Munire.Hasher:digest: must be called", 1, true) ~= nil,
	"dot digest"
)
local okData, dataError = pcall(function()
	untyped:update(false)
end)
check(
	not okData and string.find(tostring(dataError), "data must be a string or buffer", 1, true) ~= nil,
	"non-bytes update"
)

print(`BLAKE2b passed {checks} checks, including {#kat} official keyed KATs`)

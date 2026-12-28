--!strict

-- Verification with a split challenge (Split25519 and Edwards25519.checkSplit) against the
-- direct comparison S B - k A = R, which stays in Edwards25519 as the reference.

local Ed25519 = require("../../src/Ed25519")
local Edwards = require("../../src/Edwards25519")
local Encoding = require("../../src/Encoding")
local Sha512 = require("../../src/Sha512")
local Split = require("../../src/Split25519")

local ZERO = buffer.create(32)
local L = Edwards.ORDER

local function unhex(hex: string): buffer
	return assert(Encoding.unhex(hex))
end

local function bitLength(scalar: buffer): number
	for i = 255, 0, -1 do
		if buffer.readbits(scalar, i, 1) == 1 then
			return i + 1
		end
	end
	return 0
end

-- L - c, for 0 < c < L.
local function negate(c: buffer): buffer
	local out = buffer.create(32)
	local borrow = 0
	for i = 0, 31 do
		local byte = buffer.readu8(L, i) - buffer.readu8(c, i) - borrow
		borrow = if byte < 0 then 1 else 0
		buffer.writeu8(out, i, byte % 256)
	end
	return out
end

-- c = d k modulo L with d odd. Returns the larger bit length of c and d.
local function checkRatio(k: buffer): number
	local c, cNegative, d = Split.split(k)
	assert(buffer.readu8(d, 0) % 2 == 1, `d must be odd for k = {Encoding.hex(k)}`)
	local expected = if cNegative and bitLength(c) > 0 then negate(c) else c
	assert(
		Encoding.hex(Ed25519.multiplyAdd(d, k, ZERO)) == Encoding.hex(expected),
		`c ~= d k for k = {Encoding.hex(k)}`
	)
	return math.max(bitLength(c), bitLength(d))
end

-- Uniform challenges split into halves of about 127 bits.
local longest, over = 0, 0
for i = 1, 3000 do
	local seed = buffer.create(4)
	buffer.writeu32(seed, 0, i)
	local size = checkRatio(Ed25519.reduce(Sha512.hash(seed)))
	longest = math.max(longest, size)
	if size > 130 then
		over += 1
	end
end
assert(over < 30, `{over} of 3000 splits exceed 130 bits`)

-- Small values, values near L and the boundary of the stopping rule.
for _, value in { 0, 1, 2, 3, 4, 5, 6, 7, 8, 255, 65535, 2 ^ 31, 2 ^ 32 - 1 } do
	local k = buffer.create(32)
	buffer.writeu32(k, 0, value)
	checkRatio(k)
end
for delta = 1, 8 do
	local k = buffer.fromstring(buffer.tostring(L))
	buffer.writeu8(k, 0, buffer.readu8(L, 0) - delta)
	checkRatio(k)
end
for bit = 120, 252 do
	for _, below in { false, true } do
		local k = buffer.create(32)
		buffer.writebits(k, bit, 1, 1)
		if below then
			k = negate(k)
			-- L - 2^bit for bit 252 is below 2^125; both shapes are reduced.
		end
		checkRatio(k)
	end
end

-- Rows from tests/Spec/split.py: A, R = [s] B - [k] A + [j] T8, s, k, and whether j = 0.
-- An odd multiplier keeps every torsion component of R, so only j = 0 passes.
local VECTORS: { { any } } = {
	{
		"2a622a0db67b83dcbcb99268336ec9a1cbef68e07c4be47ba7a5fe7d2379a7d9",
		"5c87bf38b71c70be9f9c30872d3e26dab06c1c52b5176a9b2f28341835b3c4ad",
		"ab7f8f07c9f69e203bf9a197f4c2e036ca16ec3ccec6862a488ad655796ad700",
		"0000000000000000000000000000000000000000000000000000000000000000",
		true,
	},
	{
		"1cc895b17a6b6e47560d4d4f56b6066f3a61d3c834c6b5b4f6f1340d6f679d9f",
		"559b522ef44519cddbe554a0a8bd4a2a8d88312a9769d01de91b78885943fe54",
		"fc54b109873cd29d408f392190e0058e785d2c25d6f0b8c8d77b2718165cd306",
		"0100000000000000000000000000000000000000000000000000000000000000",
		false,
	},
	{
		"344a1ec0284015e4f8114622228a0d3ee939acf63774e92bcdecfe4822c70ed9",
		"f911666cc1f3f42148c86200d4f91b7c61b873d1ed4bb73ccc6eeb3a2734f62e",
		"331fd7ab08f28847f36512287fb671c1483ee6e8b13872bb7c9eebcc2ccfe100",
		"0200000000000000000000000000000000000000000000000000000000000000",
		false,
	},
	{
		"25be089a8d24b484a50a4fbde85892ed440233646feb2d33e2c01734b81702bf",
		"bff5c0b6e36555b4a372fde22b136776803d873db7a7631ae7835c2104cee64c",
		"dda0b4689877cce96c557187ab21e08a89a7c1e814fdb23fe8ffb0cefd3c2505",
		"0300000000000000000000000000000000000000000000000000000000000000",
		false,
	},
	{
		"6355da354956f672a49abf2934eec99f072b83545b1a12b74462aa88d4d8c0dc",
		"b9876a60af046fce26e18b692f79194a5da303c2b1f9ee124f35b75dd1e80f28",
		"aad28d3bd990ef0bd0424b6b0896f55780f081a83ce9a631af4e479c1aeed909",
		"ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
		false,
	},
	{
		"96dfe89988a2293babb0a8b2846417dc5c2ae28ce159045dba12e2d1cd2a3d44",
		"b7a7bdc7b68fce65b82ebe86c74720e92513f3bc4b759e486454a731b53bf055",
		"71bb2bf42b6dad5b08f3f926c3c3698a52c4cda3205c4050e12027d921d4b200",
		"ebd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
		false,
	},
	{
		"95b4074b1b670bf16f3eb0a4cad948f46cc82826672bc76342d278357cee08b9",
		"9d34dfdfa734f3062637af7409a116db0b21dd32295bd89bb3f6c663be8191e3",
		"e95a0c4ab877c8455428215cca2368ce3cd2b240b344972129a51aa8f69efc02",
		"0000000000000000000000000000004000000000000000000000000000000000",
		false,
	},
	{
		"84d1733814d2c820e80dc56f1c8973fe2235369e5200422f6fb6ffb7706d1cbe",
		"eca325d1bdb66fd4c12b33ee11d500d60a279cad4988970300308e9c3d5a2c4f",
		"244b4e51b3f2a4a331003e2f97b4dabe2cdcc7b0d1720dd140ea427bf42b5503",
		"ffffffffffffffffffffffffffffff3f00000000000000000000000000000000",
		false,
	},
	{
		"167bd380c9f74a9de4fbad214e6b514f793b0a0c3fd5c1b7ea46788487893358",
		"b65c53295460f2eb3eb4b184499dd67633f9524ddb2dd2fded276eb21b475716",
		"d8114ff411e5460d8ba33f1a9700e436162f0ecd02331274e62a61c1eab84e05",
		"0100000000000000000000000000008000000000000000000000000000000000",
		true,
	},
	{
		"4d25f30bef5395b2c993124430d8d26447c4377ca0e0f38f9ea01d54c39fb371",
		"1422d3e8add020bcac000091a913847ca15deca66ae2f7ae593e94eb160dd21f",
		"61131918d9973d66b423658605645efef98fe4c2a5efa946d7671974af255e0d",
		"f6e97a2e8d31092c6bce7b51ef7c6f0a00000000000000000000000000000008",
		false,
	},
	{
		"e4c0b1f7d079b1a5c81767fa9a5fe7ff9963fdde142ffb4d266118827a366845",
		"81d421d2aab637fbbb4f2decf832ef13cff7da6bcebaa8a867b83575cd253ccb",
		"b99e2c0156c3e2e8ce64b4c70f65374f0f7f21fd0e232d33499539e3c2c6e80f",
		"3930000000000000000000000000000000000000000000000001000000000000",
		false,
	},
	{
		"55e10f641a391308bbea52acd6487bb509a7dc38fb4808a08534f09cd01201d5",
		"31fe4c88ad193a0f423a1dfff406d6ee5c93c67c3fc34ff9bacc24144b3c920f",
		"33ab5ff15292aedd03c9cc6d2076ed9bccc6e8c56d21bc8aaab52462ab2bb708",
		"0000000000000000000000000000000000700000000000000000000000000000",
		false,
	},
	{
		"1da3eb3416610e8c6803ebdadc9cbf850c34d848189e3bc218aef6e57cfe1b01",
		"a9e67e1ed22c89505af7692dc14af5320bd4d8e6ccfea58e22fc50dd4f2ae559",
		"253d388cc73e06e11b027a5a6a6e762f71c3f5ff7690b1bc868aae183eb98402",
		"6e309565ac4d43dbb7629fd477573f4c83dcce0506cc395fc1a7f4979b77e309",
		false,
	},
	{
		"25fb6dc0e871ed53932b05d03ba8c5b1d7784e6d587d149ad6fa810468e297b5",
		"028e4c639d7cfdbc632f77e13d261dc4f07952649ffb664dcfe2a4556ad94e0e",
		"a991b126431e2dc2623f5f84c396e3780a13f789d357a71da09b306f8994d604",
		"6f309565ac4d43dbb7629fd477573f4c83dcce0506cc395fc1a7f4979b77e309",
		false,
	},
	{
		"608a8519db233f388ccb145c3a8ba93f0386f151abb126a0f20c1dcde2078a17",
		"b9a394eeb925610f84c673f5f386b41f30ba596e03cee504332c43f5b2efda55",
		"3c4e8be9093f7711f98876792f36785d8da1100134e5806bab13191310715906",
		"6d309565ac4d43dbb7629fd477573f4c83dcce0506cc395fc1a7f4979b77e309",
		false,
	},
	{
		"4e59736d1c134bb4161b99e4891c1fc1a131a310a8eeaef1583a922b251c5d1b",
		"1215024e7ac328213296bfaf7f363df8975f8c0e765c5828987f612a3963571e",
		"025edd588a7a0fb40ca79b0d045884c2d0896204a4e11dfd555cdd1272227e04",
		"a446a7c9082106c89c8952364a534a5c55555555555555555555555555555505",
		false,
	},
	{
		"80fac895c6b28b46e60b4f4f06f642d6e32f0f7bbdab45614b47d5872f6c05d3",
		"88e67efbe09ffe55ae755d3e69af0e4f80b600c55cda81a8c2c401ee7a50f6a6",
		"71469d593de88de80909c47bd4c97f1c9e07aee9a95ec8def03dd21ce98dd908",
		"2568b7f4f2f6e24eb4effe68a98adf29b013ac96efc3627ac41840c6554b9d0a",
		true,
	},
	{
		"ef40bc164530ff9fd1777bfdd49009845ddf5d814b49d9594e5168095568cc94",
		"e83bd04fd5aecf52884ec489af20331b7857ed3e987ae4cc339bea8351ab3ea9",
		"f78a934e7a911880a1cb20dd49b603c76b5f8f909804336c8d3aa3627e626f09",
		"6ae345da2e060d2bb53cfe5e49f907dcf682bb3aaa52f4fa351d1a8e8e095609",
		false,
	},
	{
		"855586cadae5e437368f45162098f85e71f5117c8993a847b917fe9d5ce738bf",
		"0a31a6054e2aeb0aa24e8c9c07fd798f1f6c88ca22acfc7d71bdfebb9fe674e9",
		"54aff32068ca79636243af0f5dd67da115f0cc62e92e3e1faf1a5d304a32b700",
		"cd03f72f3b884e54091311feb21826d042d681c7854dae03bf8e3b043d2d0003",
		false,
	},
	{
		"3d6697dac80581c5be784e84df2e9b5159028c6a8c094903b0c7adaeab8c7be2",
		"917a7ba13abb0bccac13a9530f0db80d92f2bc596625e7c7a5f944bb3b81349b",
		"c6d6f79a9cea9c573179d104e0913fc169b9ce0d82af19a5ad5e8222071a5603",
		"531c8e4f2ffb512959c258485d66fe9ccfde8d6bef94b9889ec956fc9a2a0300",
		false,
	},
	{
		"47bca2fc5ea6c37bcfbe479d4bff0f0e677f0fbc829c098e4cfbda65a81c604b",
		"34d1fb3cb7a96cc710e8b8cb57dea2bdbdccdf2e17646167c1649b5b1243d584",
		"ca50ba5c80daa93b4a1105feaa35a8182594bcce43def4616be8f55041e7be0d",
		"e22517149222e26ec359b22af03857e5c331088c8f0c22b01d2e1f4ef9db0b0a",
		false,
	},
	{
		"18cc8fcccb25349851f665d919d51e600f7eac9d41cec2e4101d6fc3ee1fa252",
		"c5ee4102a1bba230b58953e7faa2a007f4b23f9e6b438aa9ab4ec4620d0347b5",
		"ca49afa1b2ba3f3b724a57b878cb561434dee3ec832ff0b02fca425415096701",
		"13bc83b3ef77ba1e85660f6f6184b2cd3b8159fa1414d7efe9596a21b5e9cb0f",
		false,
	},
	{
		"125f52c6333e1566411f0f6b5a32e4a4d52eda5420eb4be5057cef691e05d927",
		"4f5131313b2a676e68f49d8436f4a43d9b1c76f25c96bb5620b7dbdf8b8cb86d",
		"a206917802ae61d31f8ae0e5d1a6151f2aba87c58de890ba3a6b8835087e9405",
		"98ec774c0685df382b1f106dd6b5302cc95623e6720a605738b4b7f4029d2e0d",
		false,
	},
	{
		"50f26a63d5f5f296b71eb76aaef87e27f362a3e3d79b90f3de7df71015e7c299",
		"0b9c44407508485161caaff677522649968a017f7af59f11f525185ece71edc9",
		"444ae8c77528e55170ac9a24882594c650a266b2f68c797e03e8c440a8e3d20d",
		"76a647158d56a43335d42f7462a629d8535b6786ffa194a52988139a8e21a10b",
		false,
	},
	{
		"8c9d894bb861825802a62c035d6123817912c6688d038cd4944af3f91cf995f5",
		"03ed08249e39dca8dd929eb6a690f2e1590e682d591dc02ac39c94a653fd4c05",
		"7224d1135abcb5dd05fae8f4c5c20706ee24d52d9ed70ca2b8cf67b6e6ec920a",
		"92cad549615f38bb79e43b4ff563dc1691b14da89ea5a522259f837f03b8df0c",
		true,
	},
	{
		"00d6dbc487dd7abbe31524614f6e3c7045776cdbc8cf3a8379c9d59ec62f4eea",
		"0b1a50a49bcf222efa7c2b4990f4bf310848188fd6bca247b62a39255b2dfb45",
		"a117e1d775f263e912c679240c036c2719195be65d432503e410a909a8e5d204",
		"9ca1093ca819d8a912a1ecddeb085811bd15d26e1b8b62388a1666136313550c",
		false,
	},
	{
		"c9e60f918f31a2086080d913bbfdfe3350161c0be3bc2bc1b9d05e3abc53e46d",
		"edf08ae156c98c07b7b512ac2d6b593786c40cf89123c48ca637fc0e2f9ed554",
		"a4e6020eb52a6103f23019f62ae5a06e24bed181afddec548291cd3f0e808d0a",
		"6b4e2bbc2a5a1006b32fef62e03d8b9eae2b45b88f98640eec965e7ebb1d500a",
		false,
	},
	{
		"b3d129a4e27d24a5abc29103b38b13611a796bd4be3d67379b3624dcb8ed3bf4",
		"24c509bb267855d6fd6cad1817f449f79bd4e1feb70412de6e37d71d0b4f04f3",
		"fbfaec4deab058f21a6312be21a2f2b46b4ef24d12b9fe86bf4c9ae7bd463a01",
		"e5a7326fed05f05af4f6d716d7eeaa69e7a616130ea5b94880ca07915875a702",
		false,
	},
	{
		"5f1703d4fce168314b019d9f08072ac43f66adbacee072d23c70f726e0fa0c81",
		"7a305bfaaf3748761d2f552a33bf82514376892bdc988c561abb030ba0c1242e",
		"764fadbc950c3e915cb078e023a8dc268ed976f4b0bce346200381fec3c8e707",
		"3c893ed5e9241be3004b8cc38fcddea89cb62df078f17b41bcf3a01fb9711902",
		false,
	},
	{
		"de7dd40b9150c8de1d36b38eb20f9d25c367b50f0d59ad061dc020a6910105e0",
		"cd4012abe3944cad794e9ced41f996a57cf34d476196f8b54797096e08ab5764",
		"e6f8eecc160230ff8441f33c0fe6f3abb0604af2b9cc5b2aebb8002cc7b20402",
		"e2a20de052ed2430bf41edd7ff2df354ce627a384f1921b38ff046bb9416370d",
		false,
	},
	{
		"66d57df8b115d47598d4c0e2a0f94a983fe2f54950f32f536a6d4873d6ddf472",
		"6df140e521cb7795965cd934cedf96385daaa56de1710fec181dad03a9db15af",
		"0d7cb4a6005ac6bcd1a0fe368f13414efba9865c6139f2528208aa42413cc30b",
		"a852a05ec6441d504dc1f5a9f54cbb31f8ad310e85f707fbe0f92467cb27ae0a",
		false,
	},
	{
		"634f69d484874a8ae35108ec3e551b3c8019d11fcf27dfc05a2f2813fdbd3de3",
		"6836786fd05d83ccc2a697787765c074721fc4c1eb8fbbb82d61fac61b05a53d",
		"4c2944a072bb146ad3aae34f66115b41dcc82d9a785274a15ddd33f3f1131b01",
		"588dcc541ad3aa49dd62de0ae66ed64a43349ff66463b7ab8b8e36c105b84309",
		false,
	},
	{
		"630776bb36d4c8d9c96163b2ceb810cdfacc9a35eba850f72babd29287ab56f5",
		"66ffa9aa6b2173db80326263cc1d9058b451d84c7f2f71690d15eb5e1557dba8",
		"0f56d58b4e28b17183eb1dcb72b5f8d54118e5c31a4605afa52dc74a4deafd0e",
		"77519051afb088cd9155e9ce632fda91ec5900d2e1d30229c733c041c8a4ef05",
		true,
	},
	{
		"8be5bc00dd1981decb3b64ea2a3eae1f9f162d3159dc1a39c45aa0a6a676011c",
		"af403efa5cc5a5611f671aee620a8a865567e0019a2a2a3929328b2ac0d29fed",
		"d63f86791f1a9211537cc310c8b89e847531edc8a0f4e3bc3c0a0165f73c2f0b",
		"c1e72a353ab989aa9e1b8a704b353c6b725fd3806544355cb7b10936c2685b07",
		false,
	},
	{
		"6e20a2f6350c0b9bad2b9b96210188b802e6a76f2e0abe932c8539fc461faad9",
		"77519b66b048c0f21ca76ee168cc3edd4b804a8add64f144d7078c84d3baca3a",
		"3b95cf97ca9ea5fae3ea773cbfa57824f350bc57a28068627ad0a655b2efc302",
		"a61385d9831e87b46b82d7afa1b4fc37ab24044f980200110e4e60aeae5c240c",
		false,
	},
	{
		"887d6714b84e849042daa1a1669b9ad76b81713a04cca962cc7faab0ab9ce4e5",
		"c6fa2f8fd6001f9e234a828562ec8ac9dec4e1ba173ca64a3473c4432ea36a18",
		"1c770cd706b3fb5bfc134a8b7f35f0e4a1607d625f972365007e3246cfd4530f",
		"970f5569163149b0d1120c0325e7ac76b3b60e397fb48565dda177160f9e4c0c",
		false,
	},
	{
		"3f435fdd9785664b89509cbfa35e7d302e9e660cbc151622f68049531fbe7a58",
		"6044bc3761f0e8559afaa50450e31c5a37bd5b1d3236061a65479bc7d9580da6",
		"7fea0d6c3636ff2b6c15006d735a0a0ed8db886bcb8bfee6f2184730e55b4703",
		"e486e9b27716f65a06d3cb1c73c521442e6cfb38105eb9c073b619775367220d",
		false,
	},
	{
		"cae4ce5723dc0e4fc20faa3ad62741d670719310c7934ed40fe367054bb209ae",
		"03b05f10c64a1f7259d81c18ee684238824ba1e875da7b9ad94a8d928ab9a2f4",
		"eacca825be34d61767cd55c919bc1ca8eb90a127e5887ade3465829897a4b203",
		"bdb0ef526602dc918e475ef2f7aaaba26bc3656a88a30e572fa11d2bc8b5720a",
		false,
	},
	{
		"15b2c22d4a975b97128d52fbca3e14dd562d8a48a820953acb179f6250850d0a",
		"234891e8edb1e5710257ea9de512e7ed2b8a2853ad528f563ba321dd682c5281",
		"9cce6e34b9a00e55e0e1a80299b37177b18fa936dc6cb85beb6451d5ea946f05",
		"b870adcf3ed40700e576fc4530f6cbd9161d6f54f94e24618c1ed2886989500e",
		false,
	},
	{
		"3abd1037898af9812a74e2c510b7e92898ce23dd0ed0f485addedcd2eedf4051",
		"0623fdb838c44fc62bcc4ab779b531951acf7420b2ffb2607dd75e0735a7bafd",
		"e8513cb8584bf480b6a5381d0eeb9f26849232d4cea846d94acf80dd61210c0f",
		"e8b90b3a31d6c030683c2b8a67c4f2ca8c03f90f96df1fcef875ac9de02dba08",
		false,
	},
	{
		"5135450b6c9f957390d34276465a53a3a8eb713f45495d9da7cd87e5031d8d27",
		"1450fdabbe964175b6398a59eb4dfd20f7e11ce1ea60b2e2c8d8259236d1cb60",
		"95b272902811123cfb47685c598db4653fa15258e18dd2babad39ecbf9926803",
		"e29a1f57a4179b09d4126dc2fc93a12286c8d35cb3849a4e0165f53e816cfc04",
		true,
	},
	{
		"661f93ac4ccd3d9f63b83c369ffdd14ee845c2e9b455fce2b5f48f96538e5d61",
		"aa5e53525fa47408fad5976015046e62e04dd15a6f259109aeb20985e8b2f48d",
		"29a0b3d2c64a24beb6ca2e207e19b19245405f7849fa1cb6a43d430ad8feb70a",
		"bd3860a3aede19435c08b46e742def6c82d9327f7130803a3c27e743949fe605",
		false,
	},
	{
		"136af66a743afea8b355e9dbd8ad87ed92a1b4a6e55cc212cb6d44146bc2dc7c",
		"b3ada26593c46a7742c636ade6adbbb403972337c7e849f6c47243ee487c1352",
		"d3f1872472cf04f2c07688d135f67ab0758b388c4baa3e5cdf21f9c8bec9a40a",
		"84cae62e0aeab8e116829bdeb2dae5366b1a7f7b644ff354ea1bb6c55c3d3d05",
		false,
	},
	{
		"bdbf2923030efd2e4c9d73ed7b3842113c3bff6938928d8b89b4a1abb3831a39",
		"d386ae8cd0c24f4d9d652b61e820b1f0a75feab70d192bf1e7735e9b35610dc2",
		"0274326356b85013c08d2975a1d362fa586f0be3a7469ceca19a2dc01f294c09",
		"bb7a210c82bf3b3fa271896c05acfa1b7a60a9ece6c216ec2e87d355eb59d40f",
		false,
	},
	{
		"3c455e2de350373b248ed0411c2a38db57bd5a3fb9c812ae4b3fe7d138c560b7",
		"d49ef376e481384c430bbafc0e3a0a24760e4fb5892c8c310abf414a1f49ea2d",
		"5b390405c73186ae0e44ff4692440924d63b8564593c4da9fbcbd249e4c96602",
		"132e8abb719d0f16c295379025138d250c91bd0c1e41ea094a922444ac918e09",
		false,
	},
	{
		"e7c1d70e8e52716283b7893ef9be033a9ce1822c94c11b2d40872eb6b217870f",
		"f7fc3ca2d8b66c140657004169ee0a95f024d1ddd34015c03c27c8e49b955a8e",
		"8689ef006e00156c3a54aab2f59f0e5a207024051fe41e53b905125bed6bbf0b",
		"51c56a8ddb23687634f0647bab49cbea840f48dfdb8dc7a713e0db64f6fcb206",
		false,
	},
	{
		"09193b002a310c3a55f66ce25755d2e26005c7088a2cf3572f0ca6112e603ec8",
		"5495051f9b8fb78e5219b3a3036164e59e848a196e9a61eec189fb9c224d9f49",
		"501ee092415f79c246fc1a30e6660171f2be26a8620c15f659a76eda17338803",
		"a6e0a55064fa3f5205893b7949ac164dc3933b61c7fa4ff76ff5c05347a6080e",
		false,
	},
	{
		"d93f4617ebe0fb7607827c0ee5f7085d7902bdd525e7bc1e631071ffd2e2532f",
		"44a3b68d5f1d9084e200f7e7a4daa63ed6f377a5f5913a0fef2717d849880bf8",
		"868c1406333a90ee88f677f414b24d271f36279fdc0ad57c66e745be7acd960f",
		"91055c4483183d27efb3040e141a866172f301b25e67397c0d061b7e749a2309",
		false,
	},
	{
		"0f08408c243e606f9ad370164aab1e3edab51a8066a539f2465063781a399ac7",
		"b8e33565febba034acd48e6f7f7adeb11036b4351cca4ec32a4ebb0d8548d44b",
		"c1dbf522c31edec03cbfd41b3ec54834126055ca88353b27dddf2b759d77ef0e",
		"44005c24bc9e3c641d5c29ae57b8b91f51015124d9658bbb2a52ed8d89b9fe0b",
		true,
	},
	{
		"7509387438ea54b17d74fc66badc4fdfa12d13fb0a1704286a0060636a16cb71",
		"5b7a8e2a15ff20509efd54cc6dcad95d68e2b5d0a98c34aecabc1d39b01547db",
		"625968f1df5637b5add2cad12157a0ff32bc42d6eda5b23d90a9d204f9dd580d",
		"724b76d4574a06833405550117bd268ee538d6766a001c7f5685cba98dfc4207",
		false,
	},
	{
		"bd46b48b7d5bfdfd080dff89583880f31b39eb10c6cbfb7d38b60c96a08974d6",
		"796f32f4f03b541858deed0e4047f59aa6d07b55cca2976760bfa51040d2a190",
		"013fb44055b273c1c116b977f52a3683b33cd9a22f53daef4a661f96e5dc4c0c",
		"ed1ca72661838172614b8d850a21a20bf2b383bca7463fed70381ef78bee680e",
		false,
	},
	{
		"cccf2b5cf5279f3b0d5514d5f3532ef9398062a86147abf05cef3b166c3949f1",
		"4d5acec2babda6bb7d93bbd1e05f3c60bda5da4c22fd6f3307a64e1460e5769a",
		"f953c09fbecf0258e001fbab7bf60d2ea115da0c322aad7670902d47abb6fb0b",
		"5e95336494775a1d35846927e9cdb1694896c6ebf58bd05ce7542f548d4f7e04",
		false,
	},
	{
		"2f4a986bacfcfc7918cade927e65f10d8216901321904915982f36c0d7845ede",
		"6875b4f99f16c8fb83bc4f6113eca239fd8bfb80336ffab140284584c6c24a47",
		"c93c53179370d1bbd6b02b3a7fc940d4c41874e6f492f215c33600bf4e32d30d",
		"a6b7e645193a3f63fe0ed8b8aa5b264fb648804cf0817baad0b39782a0c76406",
		false,
	},
	{
		"0c39ef8b3224a239849bd59816965686c594dbacb9962919089c3737f4370bd3",
		"f25310cb90ebb36843a737dd9c5a0440c67b90b689524b55970e5a167a0d955a",
		"8fe8574c8a80bb7da8044af93e7c5af0b58946cd6643c0c8e22af6deeeab7a0d",
		"786dcda61ba3c5a6cd0696fd7230730dd8a2453eab55fcbd0bffdacfd1510206",
		false,
	},
	{
		"cfb381e83b1f85c0e564845e456a88a0487e058f89caa14c433689ca68bd98bc",
		"f558715ff7e8e93d3c490878710bbea128e4d6e0221ce0576d7f1b0a83c60ab5",
		"220b8f7fc923dc0efec91e3eb2af1d0b3f1d0b29254e0732b557de1a34938b06",
		"5ccb17d1e700e9a3a99781166d89072fc243f9d61a79c872058ee33430394a04",
		false,
	},
	{
		"c6af1457ffe922cd8189c426c08eb51cec7c94ec8f18d6cc858ee919b085ea3e",
		"5ca99c49d481cf7a486bb246f3137841242805e332762611d0a76439482d08b4",
		"3823f5fb06a89806c8e8283d1daa3ecdbf2ecf7202dbb75290a1d81ea6e7ea0b",
		"49a775996bd2a448a64cf2e8c030dd80449ce0761aedcbd5620d2894bf56c402",
		false,
	},
	{
		"01e8fbe2b675006763c387c1044febbada28637d90ffad6eef612441fc11da1a",
		"4f507f699b04477a6a7ab7bb8449912a97fb1a1c93d2ac13c214b06c952946e0",
		"7c3b41db91e17d680ff559cc3cb955e4d6a2f4055d115b95fc7fbeb11f92870e",
		"185e2e5ae7c3aa5240c7687093a2240c4b7cd77cfe57eb41f693d4b0b0126600",
		true,
	},
	{
		"d86f7a6191a5f490d52e22cfd9e86c2efa17d992bb83c86c672a4eb5d8707059",
		"676d4bb6721eb3de5dd1a1cd261fd24093815cba63c9beb8d44e3a407c39e218",
		"4f16a6607a966bb0cfa238b765f05ab152e346566559492727046d9c84a57406",
		"3c7d24f44da0184e1c596034391910ca1a6e04d0515aa79405bb901324c69007",
		false,
	},
	{
		"33a20ce8367775d2259a3633848fc3409f70b73a6f39a6a2bc486110da32dc90",
		"85b50f9d586471a4abb654e2c80cc344b8a61b03f2f487d9d1ed5d8000b5c5fc",
		"ff75a2b9432445f8ec7d3417d4f9ff7322b79cf744dab979b6b01fb6b8f11b09",
		"c5be23f849c857e64086b73550e0b15d0c98036ec94539535d410f8a9d95d107",
		false,
	},
	{
		"a6333e54c8745cdf3b08fbb27ba5a781b4bdaf689ad72b4150bcee3e841068da",
		"ee2f3013d35842d29816f3f48fd12ea10f24151a45ddf2c4f290494651d0d717",
		"5de9bc548cbf5793a7954675fe348d26292623d700f884189b68e9376028da02",
		"9c9e9810d5f84a3d4170ccfded6ad9b45a400744f81dcb13e1fb3e2899c5b609",
		false,
	},
	{
		"dbac47d301e60516487657467efcc74fd5d0fec18f606c3337e4325b34890193",
		"e826cd6a674aad1a74c6b1a7ce69195c62662f7ff31bfa56e1f5040d16fb3b0c",
		"c4f7c6f2049d87ccc1eb0e42d1b637f7f97683d54194886ba16afdb09afd0103",
		"79688d0a85bae7376ae45bb099730b6aa93e383cf2c0e28d11a59a5d5250fa0c",
		false,
	},
	{
		"78103b0d31be1053141796a177716ff73493a5c82f0a4b0d44e173babcdab487",
		"ee66b1dee5ffd60809681fac67de8a6cdee86d42e3efbc4d35ac965c82ba135a",
		"9f6b61829d6a0b02f0061605d2acbb8982e10dd5d8cc58c85991e8c061432506",
		"cfc68f7f37607493cad4ee66b235fad3c2929f4a2c9a1b2720f891e3e5daf90b",
		false,
	},
	{
		"8d61e4ce01cf3a0f465635db885824319720fa392dee7b2098f8e69b2d863362",
		"5c368ed8c97163743a8a0edc94bee4348e1a835d2c9f98eeda4a8bc037365dc9",
		"47a3a6fe00e3b1c0d1a99843e495b1b99426399874879cb9bf1ebd84b5229f02",
		"90b78bdc13c1c9deb1ac6791eadc45ce6504178aa101f7735ece68a0d0f42a0c",
		false,
	},
	{
		"44723ef791f14f00604ed3a0906280c7168688c9d8ba9cfc250138dd0d1ff01a",
		"a0aa73d7ee9ef291557cff2c1ae3a26dd288618daf0b04115b4e38a543731ece",
		"8be9f4329bc06864647b96afbb5c3413ad871ee0bbafbc56506d648d063a9e08",
		"1aa2ccc3473981f418bd6cb4ec499b8a8b605531066ebd8996a91f0631424a08",
		false,
	},
}
local passed = 0
for index, row in VECTORS do
	local a, r = assert(Edwards.decode(unhex(row[1]))), assert(Edwards.decode(unhex(row[2])))
	local s, k = unhex(row[3]), unhex(row[4])
	assert(Edwards.inPrimeOrderSubgroup(a))
	checkRatio(k)
	local c, cNegative, d = Split.split(k)
	local accepted = Edwards.checkSplit(Ed25519.multiplyAdd(d, s, ZERO), c, cNegative, d, a, r)
	local direct = Edwards.encode(assert(Edwards.subtractMultiple(s, k, a)))
	assert(accepted == row[5], `vector {index}: expected {row[5]}`)
	assert(accepted == (Encoding.hex(direct) == row[2]), `vector {index}: differs from the direct check`)
	if accepted then
		passed += 1
	end
end
assert(passed == 8, `{passed} of 64 vectors passed`)

-- The direct check that verify replaced, as a reference: canonical prime-order A, S below
-- L, and S B - k A encoding as R, other than the identity.
local function directVerify(public: buffer, message: buffer, signature: buffer): boolean
	if buffer.len(public) ~= 32 or buffer.len(signature) ~= 64 then
		return false
	end
	local commitment, response = buffer.create(32), buffer.create(32)
	buffer.copy(commitment, 0, signature, 0, 32)
	buffer.copy(response, 0, signature, 32, 32)
	local reduced = Ed25519.reduce((function()
		local wide = buffer.create(64)
		buffer.copy(wide, 0, response)
		return wide
	end)())
	if Encoding.hex(reduced) ~= Encoding.hex(response) then
		return false
	end
	local point = Edwards.decode(public)
	if not point then
		return false
	end
	local prefix = buffer.create(64)
	buffer.copy(prefix, 0, commitment)
	buffer.copy(prefix, 32, public)
	local k = Ed25519.reduce(Sha512.hashPrefixed(prefix, message))
	local expected = Edwards.subtractMultiple(response, k, point)
	if not expected then
		return false
	end
	local bytes = Edwards.encode(expected)
	local identity = buffer.create(32)
	buffer.writeu8(identity, 0, 1)
	return Encoding.hex(bytes) == Encoding.hex(commitment) and Encoding.hex(bytes) ~= Encoding.hex(identity)
end

local state = 0x2545F491
local function nextWord(): number
	state = bit32.bxor(state, bit32.lshift(state, 13))
	state = bit32.bxor(state, bit32.rshift(state, 17))
	state = bit32.bxor(state, bit32.lshift(state, 5))
	return state
end

local SMALL_ORDER = {
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	-- Non-canonical encodings of y = 0 and y = 1.
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

local cases, accepted = 0, 0
for i = 1, 48 do
	local seed, message = buffer.create(32), buffer.create(i % 5 * 17)
	for offset = 0, 28, 4 do
		buffer.writeu32(seed, offset, nextWord())
	end
	for offset = 0, buffer.len(message) - 1 do
		buffer.writeu8(message, offset, nextWord() % 256)
	end
	local public = Ed25519.publicKey(seed)
	local signature = Ed25519.sign(seed, message)
	local candidates = { signature }
	for _ = 1, 4 do
		local changed = buffer.fromstring(buffer.tostring(signature))
		local bit = nextWord() % 512
		buffer.writebits(changed, bit, 1, 1 - buffer.readbits(changed, bit, 1))
		table.insert(candidates, changed)
	end
	-- S + L has the same residue but is not reduced.
	local unreduced = buffer.fromstring(buffer.tostring(signature))
	local carry = 0
	for offset = 0, 31 do
		local sum = buffer.readu8(signature, 32 + offset) + buffer.readu8(L, offset) + carry
		buffer.writeu8(unreduced, 32 + offset, sum % 256)
		carry = sum // 256
	end
	table.insert(candidates, unreduced)
	for _, hex in SMALL_ORDER do
		local changed = buffer.fromstring(buffer.tostring(signature))
		buffer.copy(changed, 0, unhex(hex))
		table.insert(candidates, changed)
	end
	for _, candidate in candidates do
		for _, key in { public, unhex(SMALL_ORDER[(i % #SMALL_ORDER) + 1]) } do
			local result = Ed25519.verify(key, message, candidate)
			assert(result == directVerify(key, message, candidate), `case {i}: verify differs from the direct check`)
			cases += 1
			if result then
				accepted += 1
			end
		end
	end
end
assert(accepted == 48, `{accepted} accepted`)

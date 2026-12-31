--!strict
-- Official FIPS 180-4 / NIST CSRC SHA-224 and SHA-384 example values and RFC 4231
-- HMAC-SHA-384 test cases 1-7, verified against Python 3.13 hashlib and hmac.
-- See tests/Spec/vectors/PROVENANCE.md for exact URLs and source hashes.
--
-- Note: `repeat` is a reserved Luau keyword, so repeated-message entries use
-- `["repeat"] = 1000000` (meaning `string.rep(entry.message, entry["repeat"])`).
-- For RFC 4231 HMAC-SHA-384, `key`, `data`, `tag`, and `truncatedTag` are lowercase hex.

export type HashVector = {
	label: string,
	message: string,
	["repeat"]: number?,
	digest: string,
}

export type HmacVector = {
	id: number,
	label: string,
	key: string,
	data: string,
	tag: string,
	truncatedTag: string?,
	truncated: boolean?,
}

local MSG_448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
local MSG_896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
	.. "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"

local sha224: { HashVector } = {
	{
		label = "SHA-224 empty",
		message = "",
		digest = "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
	},
	{
		label = "SHA-224 abc (FIPS 180-4 one-block)",
		message = "abc",
		digest = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
	},
	{
		label = "SHA-224 448-bit (FIPS 180-4 two-block)",
		message = MSG_448,
		digest = "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
	},
	{
		label = "SHA-224 896-bit",
		message = MSG_896,
		digest = "c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3",
	},
	{
		label = "SHA-224 one million 'a'",
		message = "a",
		["repeat"] = 1000000,
		digest = "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",
	},
}

local sha384: { HashVector } = {
	{
		label = "SHA-384 empty",
		message = "",
		digest = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da"
			.. "274edebfe76f65fbd51ad2f14898b95b",
	},
	{
		label = "SHA-384 abc (FIPS 180-4 one-block)",
		message = "abc",
		digest = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
			.. "8086072ba1e7cc2358baeca134c825a7",
	},
	{
		label = "SHA-384 448-bit",
		message = MSG_448,
		digest = "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6"
			.. "b0455a8520bc4e6f5fe95b1fe3c8452b",
	},
	{
		label = "SHA-384 896-bit (FIPS 180-4 two-block)",
		message = MSG_896,
		digest = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
			.. "fcc7c71a557e2db966c3e9fa91746039",
	},
	{
		label = "SHA-384 one million 'a'",
		message = "a",
		["repeat"] = 1000000,
		digest = "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b"
			.. "07b8b3dc38ecc4ebae97ddd87f3d8985",
	},
}

-- RFC 4231 Section 4.2-4.8 HMAC-SHA-384 test cases 1-7.
-- Test Case 5 specifies truncation of the output to 128 bits (16 bytes / 32 hex chars);
-- `truncatedTag` carries the official RFC 4231 128-bit prefix and `tag` carries the full
-- 384-bit digest verified with Python hmac.
local hmacSha384: { HmacVector } = {
	{
		id = 1,
		label = "RFC 4231 case 1",
		key = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
		data = "4869205468657265",
		tag = "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c" .. "faea9ea9076ede7f4af152e8b2fa9cb6",
	},
	{
		id = 2,
		label = "RFC 4231 case 2",
		key = "4a656665",
		data = "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
		tag = "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e" .. "8e2240ca5e69e2c78b3239ecfab21649",
	},
	{
		id = 3,
		label = "RFC 4231 case 3",
		key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		data = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
			.. "dddddddddddddddddddddddddddddddddddd",
		tag = "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b" .. "2a5ab39dc13814b94e3ab6e101a34f27",
	},
	{
		id = 4,
		label = "RFC 4231 case 4",
		key = "0102030405060708090a0b0c0d0e0f10111213141516171819",
		data = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
			.. "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
		tag = "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e" .. "6801dd23c4a7d679ccf8a386c674cffb",
	},
	{
		id = 5,
		label = "RFC 4231 case 5 (128-bit truncation)",
		key = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
		data = "546573742057697468205472756e636174696f6e",
		tag = "3abf34c3503b2a23a46efc619baef897f4c8e42c934ce55ccbae9740fcbc1af4" .. "ca62269e2a37cd88ba926341efe4aeea",
		truncatedTag = "3abf34c3503b2a23a46efc619baef897",
		truncated = true,
	},
	{
		id = 6,
		label = "RFC 4231 case 6 (key > 128-byte block)",
		key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaa",
		data = "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a"
			.. "65204b6579202d2048617368204b6579204669727374",
		tag = "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6" .. "0c2ef6ab4030fe8296248df163f44952",
	},
	{
		id = 7,
		label = "RFC 4231 case 7 (key & data > 128-byte block)",
		key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			.. "aaaaaa",
		data = "5468697320697320612074657374207573696e672061206c6172676572207468"
			.. "616e20626c6f636b2d73697a65206b657920616e642061206c61726765722074"
			.. "68616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565"
			.. "647320746f20626520686173686564206265666f7265206265696e6720757365"
			.. "642062792074686520484d414320616c676f726974686d2e",
		tag = "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5" .. "a678cc31e799176d3860e6110c46523e",
	},
}

return {
	sha224 = sha224,
	sha384 = sha384,
	hmacSha384 = hmacSha384,
}

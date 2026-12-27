--!strict
local M = require("../src")
require("./blake3")()
require("./aead")()
require("./standards")()
local hex = M.encoding.hex
local bytes = buffer.fromstring
require("./encoding")(M.encoding)

local function sha(input: string, expected: string)
	assert(hex(M.sha256(input)) == expected)
	assert(hex(M.sha256(bytes(input))) == expected)
end

sha("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
sha("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
sha(
	"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
	"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
)
sha(string.rep("a", 1000000), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")

assert(
	hex(M.sha512("abc"))
		== "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
)
assert(hex(M.blake2s("abc")) == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")

-- RFC 5869 Appendix A, cases 1 and 3.
local ikm = string.rep("\x0b", 22)
local salt = M.encoding.unhex("000102030405060708090a0b0c")
local info = M.encoding.unhex("f0f1f2f3f4f5f6f7f8f9")
assert(
	hex(M.hkdfSha256(ikm, salt, info, 42))
		== "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)
assert(
	hex(M.hkdfSha256(ikm, "", "", 42))
		== "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
)
assert(buffer.len(M.hkdfSha256(ikm, salt, info, 8160)) == 8160)
for _, length in { -1, 1.5, 8161, math.huge, 0 / 0 } do
	assert(not pcall(M.hkdfSha256, ikm, salt, info, length))
end

local stream = M.newSha256()
local chunk = bytes("ab")
stream:update(chunk)
buffer.fill(chunk, 0, 0)
local snapshot = stream:digest()
assert(hex(snapshot) == hex(M.sha256("ab")))
buffer.fill(snapshot, 0, 0)
assert(hex(stream:digest()) == hex(M.sha256("ab")))
stream:update(bytes("c"))
assert(hex(stream:digest()) == hex(M.sha256("abc")))

-- RFC 4231 cases 1, 2 and 6.
local function mac(key: string, message: string, expected: string)
	local tag = M.hmacSha256(key, message)
	assert(hex(tag) == expected)
	assert(M.verifyHmacSha256(bytes(key), bytes(message), tag))
	assert(not M.verifyHmacSha256(key, message .. "!", tag))
	assert(not M.verifyHmacSha256(key .. "!", message, tag))
	for i = 0, 31 do
		local original = buffer.readu8(tag, i)
		buffer.writeu8(tag, i, bit32.bxor(original, 1))
		assert(not M.verifyHmacSha256(key, message, tag))
		buffer.writeu8(tag, i, original)
	end
	for _, size in { 0, 1, 31, 33, 64 } do
		assert(not M.verifyHmacSha256(key, message, buffer.create(size)))
	end
end

mac(string.rep("\x0b", 20), "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
mac("Jefe", "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
mac(
	string.rep("\xaa", 131),
	"Test Using Larger Than Block-Size Key - Hash Key First",
	"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
)

local tag512 = M.hmacSha512(string.rep("\x0b", 20), "Hi There")
assert(
	hex(tag512)
		== "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
)
assert(M.verifyHmacSha512(string.rep("\x0b", 20), "Hi There", tag512))
assert(not M.verifyHmacSha512("key", "message", buffer.create(32)))
buffer.writeu8(tag512, 63, 0)
assert(not M.verifyHmacSha512(string.rep("\x0b", 20), "Hi There", tag512))
assert(M.checksum.crc32(bytes("123456789")) == 0xcbf43926)
assert(M.checksum.adler32(bytes("Wikipedia")) == 0x11e60398)
print("Munire known answers, streaming, tag verification and codec tests passed")

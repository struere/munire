--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex
local unhex = Munire.encoding.unhex

local function seq(length: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, i % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

-- Official Chaskey-12 test vectors (8-byte truncated prefixes of the 16-byte tag),
-- for key 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff and messages 00 01 ... (len - 1)
-- for lengths 0 to 63.
-- Source: https://mouha.be/wp-content/uploads/chaskey12.c
-- SHA-256: a5833a78d08b4c035e4c567a2e8124b8585df7508df893b4ec02c935d8e25f00
local KEY = unhex("00112233445566778899aabbccddeeff")
local VECTORS_12: { string } = {
	"dd3e1849d6824555",
	"ed1da89ec93179ca",
	"98fe20a343cd666f",
	"f6f418acdd7d9fa1",
	"4cf04960099949f3",
	"75c83252653d3b57",
	"964b0461fbe92273",
	"141fa08bbf399636",
	"412d98ed936d4ab2",
	"fb0d98bc70e305f9",
	"36f88e1fda86c8ab",
	"4d1a1815868a5aa8",
	"7a7912c1999eae81",
	"9ca11137b4a34601",
	"7905142f3be77e67",
	"6a3ee3d35c043397",
	"d13970d7be9b2350",
	"32acd914bfda3bc8",
	"8a58d816cb7a1483",
	"03f4d66638efad8d",
	"f9932237ff05e831",
	"f5fedb134862b471",
	"8bb55486f38d57ea",
	"8a3acb94b5ad591c",
	"7ce3708723f7495f",
	"f42f3d2f405710c2",
	"b3933a167e5636ac",
	"899a7945423a5e1b",
	"65e12df5a695fac8",
	"b82449d8c8a06ae9",
	"a850dfbadefa4229",
	"fd42c39d08ab71a0",
	"b465c2412610bf84",
	"89c4a9ddb53e6991",
	"5a9af91eb095d331",
	"8e54914c151e46b0",
	"fab8ab0b5beaaec6",
	"60ad906acd06c823",
	"6b1e6bc2426dad17",
	"90328fd259889a8f",
	"f0f7815ee6f3d516",
	"97e7e2cebea826b8",
	"b0fa1845f72a76d6",
	"a468bdfcdf0aa9c7",
	"da84e11338387da7",
	"b30d5ead8e39f2bc",
	"178a43d2a008503e",
	"6dfaa705a8a06c70",
	"aa047f07c5ae8db4",
	"305bbb420c5d5ecc",
	"0832803159750f49",
	"9080254fb79bab1a",
	"61c285ca245774a4",
	"2aae035cfb61f97a",
	"f5289075c9ab39e5",
	"e65c423732dae795",
	"4b22cf0d9da8de3d",
	"2626ea2fa1f9abcf",
	"d1e17e6ec4a88da6",
	"1657442827ff640a",
	"fd155a40df15f630",
	"ffeb596f299f58b2",
	"be4ee4ed3975df87",
	"fc7f9df7991b87bc",
}

local prepared = Munire.chaskey12.prepare(KEY)
assert(table.isfrozen(prepared), "prepared Mac table is frozen")

-- Official vectors 0..63, plus lengths 64, 127, 128, 129 and 1000
for index, prefix in VECTORS_12 do
	local len = index - 1
	local msg = seq(len)
	local tag = Munire.chaskey12.mac(KEY, msg)
	assert(buffer.len(tag) == 16, `chaskey12 tag length for len={len}`)
	assert(string.sub(hex(tag), 1, 16) == prefix, `chaskey12 official vector len={len}`)
	assert(Munire.chaskey12.verify(KEY, msg, tag), `chaskey12 verify valid len={len}`)

	local preparedTag = prepared.mac(msg)
	assert(Munire.equal(tag, preparedTag), `chaskey12 prepared == one-shot len={len}`)
	assert(prepared.verify(msg, tag), `chaskey12 prepared.verify valid len={len}`)

	-- String and buffer inputs agree
	local strKey, strMsg = buffer.tostring(KEY), buffer.tostring(msg)
	assert(Munire.equal(Munire.chaskey12.mac(strKey, strMsg), tag), `chaskey12 string == buffer len={len}`)
	assert(Munire.equal(prepared.mac(strMsg), tag), `chaskey12 prepared string == buffer len={len}`)
	assert(Munire.chaskey12.verify(strKey, strMsg, buffer.tostring(tag)), `chaskey12 verify string len={len}`)
	assert(prepared.verify(strMsg, buffer.tostring(tag)), `chaskey12 prepared.verify string len={len}`)
end

-- Additional lengths around 64, 128 and larger multi-block messages
for _, len in { 64, 127, 128, 129, 1000 } do
	local msg = seq(len)
	local tag = Munire.chaskey12.mac(KEY, msg)
	assert(buffer.len(tag) == 16, `chaskey12 tag length for len={len}`)
	assert(Munire.equal(prepared.mac(msg), tag), `chaskey12 prepared == one-shot len={len}`)
	assert(Munire.chaskey12.verify(KEY, msg, tag), `chaskey12 verify valid len={len}`)
	assert(prepared.verify(msg, tag), `chaskey12 prepared.verify valid len={len}`)
	assert(
		Munire.equal(Munire.chaskey12.mac(buffer.tostring(KEY), buffer.tostring(msg)), tag),
		`chaskey12 string len={len}`
	)
end

-- Verify rejects a flip in every single bit of the 128-bit tag, wrong lengths, and modified message
do
	local msg = seq(37)
	local tag = Munire.chaskey12.mac(KEY, msg)
	for byteIndex = 0, 15 do
		for bitIndex = 0, 7 do
			local bad = clone(tag)
			buffer.writeu8(bad, byteIndex, bit32.bxor(buffer.readu8(bad, byteIndex), bit32.lshift(1, bitIndex)))
			assert(not Munire.chaskey12.verify(KEY, msg, bad), `verify rejected flip at {byteIndex}:{bitIndex}`)
			assert(not prepared.verify(msg, bad), `prepared.verify rejected flip at {byteIndex}:{bitIndex}`)
		end
	end
	for _, badLen in { 0, 15, 17, 32 } do
		local badTag = buffer.create(badLen)
		buffer.copy(badTag, 0, tag, 0, math.min(badLen, 16))
		assert(not Munire.chaskey12.verify(KEY, msg, badTag), `verify rejected len={badLen}`)
		assert(not prepared.verify(msg, badTag), `prepared.verify rejected len={badLen}`)
	end
	local modified = clone(msg)
	buffer.writeu8(modified, 0, bit32.bxor(buffer.readu8(modified, 0), 1))
	assert(not Munire.chaskey12.verify(KEY, modified, tag), "verify rejected modified message")
	assert(not prepared.verify(modified, tag), "prepared.verify rejected modified message")
end

-- Key-buffer mutation after prepare must not change results
do
	local mutableKey = clone(KEY)
	local mac = Munire.chaskey12.prepare(mutableKey)
	local msg = "mutation-check"
	local before = mac.mac(msg)
	buffer.fill(mutableKey, 0, 0xaa)
	assert(Munire.equal(mac.mac(msg), before), "prepared.mac unaffected by key mutation")
	assert(mac.verify(msg, before), "prepared.verify unaffected by key mutation")
	assert(not Munire.equal(Munire.chaskey12.mac(mutableKey, msg), before), "one-shot sees mutated key")
end

-- Interleaved prepared objects with different keys must not interfere
do
	local keyA = unhex("0102030405060708090a0b0c0d0e0f10")
	local keyB = unhex("f0e0d0c0b0a090807060504030201000")
	local macA = Munire.chaskey12.prepare(keyA)
	local macB = Munire.chaskey12.prepare(keyB)
	local msgShort = "hi"
	local msgEmpty = ""
	local msgFull = seq(16)
	local msgLong = seq(73)
	local msgs: { Munire.Bytes } = { msgShort, msgEmpty, msgFull, msgLong }
	for _, msg in msgs do
		local expA = Munire.chaskey12.mac(keyA, msg)
		local expB = Munire.chaskey12.mac(keyB, msg)
		assert(not Munire.equal(expA, expB), "distinct keys give distinct tags")
		assert(Munire.equal(macA.mac(msg), expA), "interleaved macA")
		assert(Munire.equal(macB.mac(msg), expB), "interleaved macB")
		assert(macA.verify(msg, expA) and not macA.verify(msg, expB), "interleaved verifyA")
		assert(macB.verify(msg, expB) and not macB.verify(msg, expA), "interleaved verifyB")
	end
end

-- Argument errors for wrong key sizes (exact message format)
for _, badSize in { 0, 1, 15, 17, 32 } do
	local badKey = buffer.create(badSize)
	local entries: { { name: string, fn: () -> any } } = {
		{
			name = "chaskey12.prepare",
			fn = function()
				return Munire.chaskey12.prepare(badKey)
			end,
		},
		{
			name = "chaskey12.mac",
			fn = function()
				return Munire.chaskey12.mac(badKey, "")
			end,
		},
		{
			name = "chaskey12.verify",
			fn = function()
				return Munire.chaskey12.verify(badKey, "", buffer.create(16))
			end,
		},
	}
	for _, entry in entries do
		local ok, err = pcall(entry.fn)
		assert(not ok, `{entry.name} rejects {badSize}-byte key`)
		local wanted = `Munire.{entry.name}: key must be 16 bytes, got {badSize}`
		assert(string.find(tostring(err), wanted, 1, true) ~= nil, `expected "{wanted}", got "{err}"`)
	end
end

-- Verify error handling for wrong argument types on wrong-length tag
do
	local ok = pcall(Munire.chaskey12.verify :: any, KEY, 123, buffer.create(3))
	assert(not ok, "verify raises on non-bytes message even with wrong-length tag")
	local ok2 = pcall(prepared.verify :: any, 123, buffer.create(3))
	assert(not ok2, "prepared.verify raises on non-bytes message even with wrong-length tag")
end

-- Scratch hygiene: empty message followed by partial message after a full message does not leak bytes
do
	local full = buffer.create(15)
	buffer.fill(full, 0, 0xff)
	local tagFull = Munire.chaskey12.mac(KEY, full)
	local tagEmpty = Munire.chaskey12.mac(KEY, "")
	assert(string.sub(hex(tagEmpty), 1, 16) == VECTORS_12[1], "no scratch leakage into empty message")
	assert(Munire.equal(Munire.chaskey12.mac(KEY, full), tagFull), "partial message reproducible")
end

print("chaskey spec passed")

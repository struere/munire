--!strict

local Munire = require("../../src")

local hex = Munire.encoding.hex

local function pattern(length: number, seed: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (seed + i * 73) % 256)
	end
	return buf
end

local function clone(buf: buffer): buffer
	local copy = buffer.create(buffer.len(buf))
	buffer.copy(copy, 0, buf)
	return copy
end

-- Overhead and version header contract: version (1) + nonce (24) + tag (16) = 41 bytes, first byte is 1.
local key = pattern(32, 17)
local wrongKey = pattern(32, 18)

-- Round trips over lengths 0, 1, 63, 64, 65, 1000
for _, length in { 0, 1, 63, 64, 65, 1000 } do
	local pt = pattern(length, 5)
	local aad = pattern(length % 19, 9)

	local sealed = Munire.encrypt(key, pt, aad)
	assert(buffer.len(sealed) == length + 41, `envelope len={length} overhead is 41`)
	assert(buffer.readu8(sealed, 0) == 1, `envelope len={length} version byte is 1`)

	local opened = Munire.decrypt(key, sealed, aad)
	assert(opened ~= nil and hex(opened) == hex(pt), `envelope len={length} round trip with aad`)

	local sealedNoAad = Munire.encrypt(key, pt)
	assert(buffer.len(sealedNoAad) == length + 41, `envelope len={length} overhead without aad is 41`)
	assert(buffer.readu8(sealedNoAad, 0) == 1, `envelope len={length} version byte without aad is 1`)
	local openedNoAad = Munire.decrypt(key, sealedNoAad)
	assert(openedNoAad ~= nil and hex(openedNoAad) == hex(pt), `envelope len={length} round trip nil aad`)
	local openedEmptyAad = Munire.decrypt(key, sealedNoAad, "")
	assert(openedEmptyAad ~= nil and hex(openedEmptyAad) == hex(pt), `envelope len={length} nil aad == empty aad`)
end

-- Repeated encryption of one message gives different output
do
	local pt = "identical plaintext"
	local aad = "same aad"
	local c1 = Munire.encrypt(key, pt, aad)
	local c2 = Munire.encrypt(key, pt, aad)
	assert(hex(c1) ~= hex(c2), "repeated encryption produces distinct sealed outputs")
	local p1 = Munire.decrypt(key, c1, aad)
	local p2 = Munire.decrypt(key, c2, aad)
	assert(p1 ~= nil and buffer.tostring(p1) == pt, "decrypt first repeated ciphertext")
	assert(p2 ~= nil and buffer.tostring(p2) == pt, "decrypt second repeated ciphertext")
end

-- Tampering with every byte fails
do
	local pt = "envelope tamper check payload"
	local aad = "envelope-aad"
	local sealed = Munire.encrypt(key, pt, aad)
	for i = 0, buffer.len(sealed) - 1 do
		local tampered = clone(sealed)
		buffer.writeu8(tampered, i, bit32.bxor(buffer.readu8(tampered, i), 1))
		assert(Munire.decrypt(key, tampered, aad) == nil, `envelope tamper byte {i} fails`)
	end

	-- Truncation at every length fails
	for len = 0, buffer.len(sealed) - 1 do
		local trunc = buffer.create(len)
		buffer.copy(trunc, 0, sealed, 0, len)
		assert(Munire.decrypt(key, trunc, aad) == nil, `envelope truncation len={len} fails`)
	end

	-- Extension fails
	local extended = buffer.create(buffer.len(sealed) + 1)
	buffer.copy(extended, 0, sealed)
	assert(Munire.decrypt(key, extended, aad) == nil, "envelope extension fails")

	-- Wrong key, wrong aad, missing aad fail
	assert(Munire.decrypt(wrongKey, sealed, aad) == nil, "envelope wrong key fails")
	assert(Munire.decrypt(key, sealed, "wrong-aad") == nil, "envelope wrong aad fails")
	assert(Munire.decrypt(key, sealed) == nil, "envelope missing aad fails")
	assert(Munire.decrypt(key, sealed, "") == nil, "envelope empty aad when encrypted with aad fails")
end

-- aad / plaintext boundary shifts fail
do
	local sealed = Munire.encrypt(key, "cd", "ab")
	assert(Munire.decrypt(key, sealed, "a") == nil, "envelope boundary shift aad shorter")
	assert(Munire.decrypt(key, sealed, "abc") == nil, "envelope boundary shift aad longer")
	assert(Munire.decrypt(key, sealed, "cd") == nil, "envelope boundary swapped aad/pt")
end

-- Binary-safe strings with NUL bytes and high bytes
do
	local binaryPt = "\0\1\2\0\255\128\0middle\0end\0"
	local binaryAad = "\0aad\0\255\0"
	local sealed = Munire.encrypt(key, binaryPt, binaryAad)
	local opened = Munire.decrypt(key, sealed, binaryAad)
	assert(opened ~= nil and buffer.tostring(opened) == binaryPt, "envelope binary-safe NUL string round trip")
	assert(Munire.decrypt(key, sealed, "\0aad\0\254\0") == nil, "envelope binary-safe aad mismatch")
	assert(Munire.decrypt(key, sealed, "\0aad\0") == nil, "envelope binary-safe truncated aad after NUL")
end

print("envelope spec passed")

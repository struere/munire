--!strict
local M = require("../src")
local A = M.chacha20poly1305
local decode = M.encoding.unhex
return function()
	-- RFC 8439 section 2.8.2
	local key = decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	local nonce = decode("070000004041424344454647")
	local aad = decode("50515253c0c1c2c3c4c5c6c7")
	local text = buffer.fromstring(
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
	)
	local sealed = A.seal(key, nonce, text, aad)
	assert(
		M.encoding.hex(sealed)
			== "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
	)
	assert(buffer.tostring(assert(A.open(key, nonce, sealed, aad))) == buffer.tostring(text))
	for _, field in { key, nonce, sealed, aad } do
		for i = 0, buffer.len(field) - 1 do
			local original = buffer.readu8(field, i)
			buffer.writeu8(field, i, bit32.bxor(original, 1))
			assert(A.open(key, nonce, sealed, aad) == nil)
			buffer.writeu8(field, i, original)
		end
	end
	for i = 0, 15 do
		assert(A.open(key, nonce, buffer.create(i), aad) == nil)
	end
	for _, size in { 31, 33 } do
		assert(not pcall(A.seal, buffer.create(size), nonce, text, aad))
	end
	for _, size in { 11, 13 } do
		assert(not pcall(A.open, key, buffer.create(size), sealed, aad))
	end
end

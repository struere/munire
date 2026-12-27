--!strict
local M = require("../src")

local function pattern(n: number, seed: number)
	local b = buffer.create(n)
	for i = 0, n - 1 do
		buffer.writeu8(b, i, (seed + 173 * i) % 256)
	end
	return b
end
local function check(n: number)
	local nonce, data, aad = pattern(12, 2), pattern(n, 13), pattern(n % 67, 45)
	buffer.writeu32(nonce, 0, n)
	for _, size in { 0, 16, 24, 32 } do
		local A: typeof(M.chacha20poly1305) = if size == 0 then M.chacha20poly1305 else M.aesgcm
		local key = pattern(if size == 0 then 32 else size, 27)
		local sealed = A.seal(key, nonce, data, aad)
		assert(buffer.tostring(assert(A.open(key, nonce, sealed, aad))) == buffer.tostring(data))
		print(M.encoding.hex(sealed))
	end
end
for n = 0, 256 do
	check(n)
end
for _, n in { 1023, 1024, 1025, 65537 } do
	check(n)
end

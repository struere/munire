--!strict
local M = require("../src")
local A = M.chacha20poly1305
local function pattern(n: number, seed: number)
	local b = buffer.create(n)
	for i = 0, n - 1 do
		buffer.writeu8(b, i, (seed + 173 * i) % 256)
	end
	return b
end
local function check(n: number)
	local key, nonce, data, aad = pattern(32, 27), pattern(12, 2), pattern(n, 13), pattern(n % 67, 45)
	buffer.writeu32(nonce, 0, n)
	local sealed = A.seal(key, nonce, data, aad)
	assert(buffer.tostring(assert(A.open(key, nonce, sealed, aad))) == buffer.tostring(data))
	print(M.encoding.hex(sealed))
end
for n = 0, 256 do
	check(n)
end
for _, n in { 1023, 1024, 1025, 65537 } do
	check(n)
end

--!strict
local M = require("../src")
local E, X, hex = M.ed25519, M.x25519, M.encoding.hex
local function pattern(n: number, seed: number)
	local b = buffer.create(n)
	for i = 0, n - 1 do
		buffer.writeu8(b, i, (seed + 173 * i) % 256)
	end
	return b
end
for i, n in { 0, 1, 31, 32, 63, 64, 111, 112, 127, 128, 129, 255, 1024, 4097 } do
	local seed, msg = pattern(32, i), pattern(n, 45)
	local pk = E.publicKey(seed)
	local signature = E.sign(seed, msg)
	assert(E.verify(pk, msg, signature))
	local a, b = pattern(32, i + 40), pattern(32, i + 80)
	local ap, bp = X.publicKey(a), X.publicKey(b)
	local secret = assert(X.sharedSecret(a, bp))
	assert(hex(secret) == hex(assert(X.sharedSecret(b, ap))))
	print(table.concat({ tostring(n), hex(pk), hex(signature), hex(ap), hex(bp), hex(secret) }, "|"))
end

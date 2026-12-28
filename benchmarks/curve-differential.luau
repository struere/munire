--!strict
-- Deterministic, changing-key comparison with a local pre-edit snapshot.
-- Run after benchmarks/prepare.py. Pass -a rw-start for the local pre-edit snapshot.
local Current = require("../src")
local load = require
local snapshot = ...
local Before = load("../build/" .. (snapshot or "original"))
local Ed = load("../build/compat/Verification/Ed25519")
local X = load("../build/compat/Verification/X25519")
local seed = 19037
local function pattern(n: number): buffer
	local b = buffer.create(n)
	for i = 0, n - 1 do
		seed = (1664525 * seed + 1013904223) % 4294967296
		buffer.writeu8(b, i, bit32.rshift(seed, 24))
	end
	return b
end
local function same(a: buffer, b: buffer): boolean
	return buffer.tostring(a) == buffer.tostring(b)
end
for i = 1, 128 do
	local key, message = pattern(32), pattern((i * 73) % 513)
	local k, m = buffer.tostring(key), buffer.tostring(message)
	local public, signature = Current.ed25519.publicKey(key), Current.ed25519.sign(key, message)
	local x = Current.x25519.publicKey(key)
	assert(same(public, Before.ed25519.publicKey(key)) and same(public, Ed.PublicKey(key)))
	assert(same(signature, Before.ed25519.sign(key, message)) and same(signature, Ed.NewSigner(key).Sign(message)))
	assert(same(x, Before.x25519.publicKey(key)) and same(x, X.PublicKey(key)))
	assert(Current.ed25519.verify(public, message, signature))
	assert(Before.ed25519.verify(public, message, signature))
	local verify = assert(Current.ed25519.prepare(public))
	assert(verify(message, signature))
	local damaged = buffer.fromstring(buffer.tostring(signature))
	local at = i % 64
	buffer.writeu8(damaged, at, bit32.bxor(buffer.readu8(damaged, at), 2 ^ (i % 8)))
	assert(not verify(message, damaged) and not Before.ed25519.verify(public, message, damaged))
	assert(verify(message, signature))
	assert(Ed.NewVerifier(public).Verify(message, signature))
	assert(k == buffer.tostring(key) and m == buffer.tostring(message))
	assert(same(signature, Current.ed25519.sign(k, m)))
end
print("128 changing-key cases matched the baseline and reference")

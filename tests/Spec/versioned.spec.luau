--!strict
local M = require("../../src")
local v1 = M.v1
assert(table.isfrozen(M) and table.isfrozen(v1))
assert((v1 :: any).v1 == nil and (M :: any).v2 == nil)
for name, member in M :: any do
	if name ~= "v1" then
		assert((v1 :: any)[name] == member, name)
	end
end
for name, member in v1 :: any do
	assert((M :: any)[name] == member, name)
end
local pk, sk = v1.mldsa65.keyPairFromSeed(string.rep("s", 32))
local sig = M.mldsa65.sign(sk, "payload", "app/v1")
assert(v1.mldsa65.verify(pk, "payload", sig, "app/v1"))
assert(not v1.mldsa65.verify(pk, "payload", sig, "app/v2"))
local ek, dk = v1.mlkem768.generateKeyPair()
local ct, secret = M.mlkem768.encapsulate(ek)
assert(ct and secret and v1.equal(secret, assert(v1.mlkem768.decapsulate(dk, ct))))
print("versioned API spec passed")

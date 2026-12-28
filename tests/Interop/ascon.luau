--!strict
-- Differential interop driver for tests/Interop/ascon_interop.py.
-- Uses a fixed xorshift32 PRNG so Python and Luau run the exact same 1,000+ cases per function.

local Munire = require("../../src")

local hex = Munire.encoding.hex

local state = 0x9e3779b9
local function nextU32(): number
	state = bit32.bxor(state, bit32.lshift(state, 13))
	state = bit32.bxor(state, bit32.rshift(state, 17))
	state = bit32.bxor(state, bit32.lshift(state, 5))
	return state
end

local function randInt(lo: number, hi: number): number
	return lo + (nextU32() % (hi - lo + 1))
end

local function randBytes(len: number): buffer
	local buf = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(buf, i, nextU32() % 256)
	end
	return buf
end

local CASES = 1000
local out = table.create(CASES * 4)
local idx = 0

-- 1. Ascon-AEAD128: PT 0..300, AD 0..64
for _ = 1, CASES do
	local key = randBytes(16)
	local nonce = randBytes(16)
	local ad = randBytes(randInt(0, 64))
	local pt = randBytes(randInt(0, 300))
	local sealed = Munire.asconAead128.seal(key, nonce, pt, ad)
	local opened = Munire.asconAead128.open(key, nonce, sealed, ad)
	assert(opened ~= nil and buffer.tostring(opened) == buffer.tostring(pt))
	idx += 1
	out[idx] = `A|{hex(key)}|{hex(nonce)}|{hex(ad)}|{hex(pt)}|{hex(sealed)}`
end

-- 2. Ascon-Hash256: Msg 0..300
for _ = 1, CASES do
	local msg = randBytes(randInt(0, 300))
	local md = Munire.asconHash256(msg)
	idx += 1
	out[idx] = `H|{hex(msg)}|{hex(md)}`
end

-- 3. Ascon-XOF128: Msg 0..300, output 0..200
for _ = 1, CASES do
	local msg = randBytes(randInt(0, 300))
	local outLen = randInt(0, 200)
	local md = Munire.asconXof128(msg, outLen)
	idx += 1
	out[idx] = `X|{hex(msg)}|{outLen}|{hex(md)}`
end

-- 4. Ascon-CXOF128: Msg 0..300, Z 0..256, output 0..200
for _ = 1, CASES do
	local msg = randBytes(randInt(0, 300))
	local z = randBytes(randInt(0, 256))
	local outLen = randInt(0, 200)
	local md = Munire.asconCxof128(msg, outLen, z)
	idx += 1
	out[idx] = `C|{hex(msg)}|{hex(z)}|{outLen}|{hex(md)}`
end

print(table.concat(out, "\n"))

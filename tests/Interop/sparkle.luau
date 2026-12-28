--!strict
local Encoding = require("../../src/Encoding")
local Sparkle = require("../../src/Sparkle")

local state = 0x53504B4C
local function nextU32(): number
	local x = state
	x = bit32.bxor(x, bit32.lshift(x, 13))
	x = bit32.bxor(x, bit32.rshift(x, 17))
	x = bit32.bxor(x, bit32.lshift(x, 5))
	state = x
	return x
end

local function nextBytes(n: number): buffer
	local out = buffer.create(n)
	local i = 0
	while i < n do
		local w = nextU32()
		buffer.writeu8(out, i, bit32.band(w, 0xFF))
		i += 1
		if i < n then
			buffer.writeu8(out, i, bit32.band(bit32.rshift(w, 8), 0xFF))
			i += 1
		end
		if i < n then
			buffer.writeu8(out, i, bit32.band(bit32.rshift(w, 16), 0xFF))
			i += 1
		end
		if i < n then
			buffer.writeu8(out, i, bit32.band(bit32.rshift(w, 24), 0xFF))
			i += 1
		end
	end
	return out
end

for i = 0, 599 do
	local msgLen = nextU32() % 301
	local aadLen = nextU32() % 65
	local key = nextBytes(16)
	local nonce = nextBytes(32)
	local msg = nextBytes(msgLen)
	local aad = nextBytes(aadLen)
	local digest = Sparkle.esch256(msg)
	local sealed = Sparkle.schwaemmSeal(key, nonce, msg, aad)
	local opened = Sparkle.schwaemmOpen(key, nonce, sealed, aad)
	local status = if opened ~= nil and buffer.tostring(opened) == buffer.tostring(msg) then "ok" else "fail"
	print(`{i}|{Encoding.hex(digest)}|{Encoding.hex(sealed)}|{status}`)
end

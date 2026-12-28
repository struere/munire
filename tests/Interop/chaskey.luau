--!strict
-- Interop test driver for tests/Interop/chaskey.py.
-- Uses a deterministic xorshift32 stream to generate 1,200 test keys and messages (same
-- pattern as hashes.luau / hashes.py, runnable in both Lune and standalone Luau).

local Munire = require("../../src")
local hex = Munire.encoding.hex

local state = 0x9e3779b9
local function nextU32(): number
	state = bit32.bxor(state, bit32.lshift(state, 13))
	state = bit32.bxor(state, bit32.rshift(state, 17))
	state = bit32.bxor(state, bit32.lshift(state, 5))
	return state
end

local function randomBytes(length: number): buffer
	local buf = buffer.create(length)
	local i = 0
	while i + 4 <= length do
		buffer.writeu32(buf, i, nextU32())
		i += 4
	end
	if i < length then
		local word = nextU32()
		while i < length do
			buffer.writeu8(buf, i, bit32.band(word, 0xff))
			word = bit32.rshift(word, 8)
			i += 1
		end
	end
	return buf
end

local CASES = 1200
for case = 1, CASES do
	local key = randomBytes(16)
	-- Cover every length 0..300 deterministically, then random lengths in 0..300.
	local length = if case <= 301 then case - 1 else nextU32() % 301
	local message = randomBytes(length)
	local tag = Munire.chaskey12.mac(key, message)
	local prepared = Munire.chaskey12.prepare(key)
	local preparedTag = prepared.mac(message)
	assert(Munire.equal(tag, preparedTag), `prepared != one-shot on case {case}`)
	assert(Munire.chaskey12.verify(key, message, tag), `verify failed on case {case}`)
	assert(prepared.verify(message, tag), `prepared.verify failed on case {case}`)
	print(`{hex(key)}|{hex(message)}|{hex(tag)}`)
end

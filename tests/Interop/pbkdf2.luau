--!strict
-- Shared standalone PBKDF2 interop harness (no @lune imports).
-- Exercises Munire.pbkdf2Sha256 and Munire.pbkdf2Sha512 across HMAC block-size
-- boundaries (0, 1, 63/64/65, 127/128/129), non-ASCII raw bytes, iterations
-- (1, 2, 3, 1000), and output lengths (1, 31, 32, 33, 64, 65, 100).
-- Verified by tests/Interop/pbkdf2.py (Python hashlib) and tests/Interop/pbkdf2.mjs (Node crypto).

local Munire = require("../../src")
local M: any = Munire

local hex = Munire.encoding.hex

local function pattern(len: number, seed: number): buffer
	local b = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(b, i, (i * 173 + seed) % 256)
	end
	return b
end

local function nonAscii(len: number, step: number): buffer
	local b = buffer.create(len)
	for i = 0, len - 1 do
		buffer.writeu8(b, i, (0x80 + i * step) % 256)
	end
	return b
end

local function asBytes(b: buffer, useBuffer: boolean): Munire.Bytes
	if useBuffer then
		return b
	end
	return buffer.tostring(b)
end

local INPUTS: { { name: string, data: buffer } } = {
	{ name = "empty", data = buffer.create(0) },
	{ name = "len1", data = pattern(1, 7) },
	{ name = "len63", data = pattern(63, 11) },
	{ name = "len64", data = pattern(64, 13) },
	{ name = "len65", data = pattern(65, 17) },
	{ name = "len127", data = pattern(127, 19) },
	{ name = "len128", data = pattern(128, 23) },
	{ name = "len129", data = pattern(129, 29) },
	{ name = "na_short", data = nonAscii(12, 11) },
	{ name = "na_long", data = nonAscii(140, 17) },
}

type Case = { pw: buffer, salt: buffer, iterations: number, length: number }
local cases: { Case } = {}

-- 1. All 10x10 password x salt combinations at iterations=1, length=33.
for _, pw in INPUTS do
	for _, salt in INPUTS do
		table.insert(cases, { pw = pw.data, salt = salt.data, iterations = 1, length = 33 })
	end
end

-- 2. All lengths (1, 31, 32, 33, 64, 65, 100) x iterations (1, 2, 3) on representative pairs.
local pairs: { { number } } = {
	{ 1, 1 }, -- empty, empty
	{ 4, 4 }, -- len64, len64
	{ 5, 7 }, -- len65, len128
	{ 8, 8 }, -- len129, len129
	{ 9, 10 }, -- na_short, na_long
}
for _, pair in pairs do
	local pw = INPUTS[pair[1]].data
	local salt = INPUTS[pair[2]].data
	for _, iterations in { 1, 2, 3 } do
		for _, length in { 1, 31, 32, 33, 64, 65, 100 } do
			table.insert(cases, { pw = pw, salt = salt, iterations = iterations, length = length })
		end
	end
end

-- 3. High iteration count (1000) across every password class plus multi-block outputs.
for i, pw in INPUTS do
	local saltIdx = ((i + 3) % #INPUTS) + 1
	table.insert(cases, { pw = pw.data, salt = INPUTS[saltIdx].data, iterations = 1000, length = 32 })
end
table.insert(cases, { pw = INPUTS[5].data, salt = INPUTS[4].data, iterations = 1000, length = 65 })
table.insert(cases, { pw = INPUTS[10].data, salt = INPUTS[8].data, iterations = 1000, length = 100 })

for i, case in cases do
	local idx = i - 1
	local useBuf = (i % 2 == 1)
	local pw = asBytes(case.pw, useBuf)
	local salt = asBytes(case.salt, not useBuf)
	local d256 = M.pbkdf2Sha256(pw, salt, case.iterations, case.length)
	local d512 = M.pbkdf2Sha512(pw, salt, case.iterations, case.length)
	print(`sha256|{idx}|{hex(d256)}`)
	print(`sha512|{idx}|{hex(d512)}`)
end

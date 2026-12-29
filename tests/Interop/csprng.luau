--!strict
-- Standalone CSPRNG interop harness (no @lune imports).
-- Executes the scripts from csprng_kat_vectors.luau and prints one line per op:
--   <scriptIndex>|<opIndex>|<value>
-- Verified by tests/Interop/csprng.py against tests/Interop/csprng_kat_vectors.json.

local Munire = require("../../src")
local scripts = require("./csprng_kat_vectors")

local Encoding = Munire.encoding
local SCALE_53 = 9007199254740992 -- 2^53

local function decodeBytes(hex: string, asBuffer: boolean): Munire.Bytes
	local buf = Encoding.unhex(hex)
	if asBuffer then
		return buf
	end
	return buffer.tostring(buf)
end

local function fmtInt(value: number): string
	if value == 0 then
		return "0"
	end
	return string.format("%.0f", value)
end

for si, script in scripts do
	local scriptIndex = si - 1
	-- Alternate buffer and string inputs across scripts to cover both accepted types.
	local g = Munire.csprng.fromSeed(decodeBytes(script.seed, scriptIndex % 2 == 0))
	for oi, op in script.ops do
		local opIndex = oi - 1
		local kind = op.op
		local out: string
		if kind == "bytes" then
			local n = op.n :: number
			out = Encoding.hex(g.nextBytes(n))
		elseif kind == "number" then
			local x = g.nextNumber()
			out = fmtInt(x * SCALE_53)
		elseif kind == "integer" then
			local min = op.min :: number
			local max = op.max :: number
			out = fmtInt(g.nextInteger(min, max))
		elseif kind == "shuffle" then
			local n = op.n :: number
			local arr = table.create(n)
			for i = 1, n do
				arr[i] = i
			end
			g.shuffle(arr)
			local parts = table.create(n)
			for i = 1, n do
				parts[i] = tostring(arr[i])
			end
			out = table.concat(parts, ",")
		elseif kind == "reseed" then
			local entropy = op.entropy :: string
			g.reseed(decodeBytes(entropy, (scriptIndex + opIndex) % 2 == 0))
			out = "ok"
		else
			error(`unknown op: {kind}`)
		end
		print(`{scriptIndex}|{opIndex}|{out}`)
	end
end

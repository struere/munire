--!strict
-- Binds tests/Spec/mlkem-arith.spec.luau to the module it tests. In src/MlKem.luau, outside
-- comments and strings:
--   * nothing divides, takes a remainder or floors except the six constant definitions;
--   * every use of QINV is the reduction `x -= (x * QINV + ROUND - ROUND) * Q`;
--   * every use of a COMPRESS constant is `band(x * COMPRESSd + ROUND - ROUND, mask)`, or the
--     message bit `band(x * COMPRESS1 + ROUND - ROUND, 1)`;
--   * the constants are defined exactly as the arithmetic spec defines them.
-- The arithmetic spec runs those exact expressions over the proven ranges.

local fs = require("@lune/fs")

local PATH = "src/MlKem.luau"
local lines = string.split((string.gsub(fs.readFile(PATH), "\r\n", "\n")), "\n")

local CONSTANTS = {
	["local QINV = 1 / Q"] = true,
	["local COMPRESS1 = 2 / Q"] = true,
	["local COMPRESS4 = 16 / Q"] = true,
	["local COMPRESS5 = 32 / Q"] = true,
	["local COMPRESS10 = 1024 / Q"] = true,
	["local COMPRESS11 = 2048 / Q"] = true,
	["local Q = 3329"] = true,
	["local ROUND = 6755399441055744 -- 1.5 * 2^52"] = true,
}

local found: { [string]: boolean } = {}
local reductions, compressions = 0, 0
for index, line in lines do
	local trimmed = string.match(line, "^%s*(.-)%s*$") :: string
	if CONSTANTS[trimmed] then
		found[trimmed] = true
		continue
	end
	-- Drop comments and the contents of strings and interpolations.
	local code = string.gsub(line, "%-%-.*$", "")
	code = string.gsub(code, '"[^"]*"', '""')
	code = string.gsub(code, "`[^`]*`", "``")
	local where = `{PATH}:{index}: {trimmed}`
	assert(not string.find(code, "//", 1, true), `floor division in {where}`)
	assert(not string.find(code, "%", 1, true), `remainder in {where}`)
	assert(not string.find(code, "[^%-]/"), `division in {where}`)
	assert(not string.find(code, "math%.floor") and not string.find(code, "math%.round"), `rounding call in {where}`)
	assert(not string.find(code, "math%.fmod") and not string.find(code, "math%.modf"), `remainder call in {where}`)
	if string.find(code, "QINV", 1, true) then
		local name = string.match(code, "^%s*([%w_]+) %-= %(%1 %* QINV %+ ROUND %- ROUND%) %* Q%s*$")
		assert(name, `QINV outside the reduction form in {where}`)
		reductions += 1
	end
	for constant, d in string.gmatch(code, "(COMPRESS(%d+))") do
		local mask = 2 ^ tonumber(d) :: number - 1
		local pattern = `band%(.- %* {constant} %+ ROUND %- ROUND, {mask}%)`
		assert(string.find(code, pattern), `{constant} outside the compression form in {where}`)
		compressions += 1
	end
end
for line in CONSTANTS do
	assert(found[line], `{PATH} no longer has the line "{line}"`)
end
assert(reductions >= 90 and compressions >= 33, `found only {reductions} reductions and {compressions} compressions`)
print(`mlkem source spec passed ({reductions} reductions, {compressions} compressions, no division of a variable)`)

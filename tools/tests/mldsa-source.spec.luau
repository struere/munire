--!strict
-- Binds tests/Spec/mldsa-arith.spec.luau to the module it tests. In src/MlDsa.luau, outside
-- comments and strings:
--   * nothing divides, takes a remainder or floors except QINV and the load-time parameter
--     table definitions;
--   * every use of QINV is the reduction `x -= (x * QINV + ROUND - ROUND) * Q`;
--   * the Decompose, Power2Round and eta = 2 bounded-noise expressions, and the challenge
--     word masks, appear verbatim as the arithmetic spec tests them.

local fs = require("@lune/fs")

local PATH = "src/MlDsa.luau"
local lines = string.split((string.gsub(fs.readFile(PATH), "\r\n", "\n")), "\n")

local ALLOWED_DIVISIONS = {
	["local Q = 8380417"] = true,
	["local QINV = 1 / Q"] = true,
	["local ROUND = 6755399441055744 -- 1.5 * 2^52"] = true,
	["local w1Bits = if gamma2 == (Q - 1) / 88 then 6 else 4"] = true,
	["challengeSize = lambda // 4,"] = true,
	["m = (Q - 1) // (2 * gamma2),"] = true,
	["signatureSize = lambda // 4 + 32 * l * zBits + omega + k,"] = true,
	['local ML_DSA_44 = parameters("mldsa44", 4, 4, 2, 39, 2 ^ 17, (Q - 1) / 88, 80, 128)'] = true,
	['local ML_DSA_65 = parameters("mldsa65", 6, 5, 4, 49, 2 ^ 19, (Q - 1) / 32, 55, 192)'] = true,
	['local ML_DSA_87 = parameters("mldsa87", 8, 7, 2, 60, 2 ^ 19, (Q - 1) / 32, 75, 256)'] = true,
}

local REQUIRED_EXACT = {
	["local hint = bor(rshift(gamma2 - plus, 31), rshift(plus + gamma2 - nonzero, 31))"] = false,
	["local nonzero = rshift(-readf64(work, w1 + r * POLY + o), 31)"] = false,
	["if low > 0 and low <= 4190208 then"] = false,
	["writef64(g, to + o, band(rshift(rshift(r + 127, 7) * 1025 + 2097152, 22), 15))"] = false,
	["local r1 = rshift(rshift(r + 127, 7) * 11275 + 8388608, 24)"] = false,
	["writef64(g, to + o, bxor(r1, band(arshift(43 - r1, 31), r1)))"] = false,
	["local r0 = r - band(rshift(rshift(r + 127, 7) * 1025 + 2097152, 22), 15) * 523776"] = false,
	["local r0 = r - bxor(r1, band(arshift(43 - r1, 31), r1)) * 190464"] = false,
	["writef64(g, to + o, r0 - band(arshift(4190208 - r0, 31), Q))"] = false,
	["local t1 = rshift(t + 4095, 13)"] = false,
	["even -= band(rshift(even * 13, 6), 0x03030303) * 5"] = false,
	["odd -= band(rshift(odd * 13, 6), 0x03030303) * 5"] = false,
	["m = band(arshift(lshift(sel, 16), 31), fieldMask)"] = false,
	["m = band(arshift(lshift(sel, 31), 31), fieldMask)"] = false,
}

local foundAllowed: { [string]: boolean } = {}
local reductions = 0
for index, line in lines do
	local trimmed = string.match(line, "^%s*(.-)%s*$") :: string
	if REQUIRED_EXACT[trimmed] ~= nil then
		REQUIRED_EXACT[trimmed] = true
	end
	if ALLOWED_DIVISIONS[trimmed] then
		foundAllowed[trimmed] = true
		continue
	end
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
end
for line in ALLOWED_DIVISIONS do
	assert(foundAllowed[line], `{PATH} no longer has the line "{line}"`)
end
for line, seen in REQUIRED_EXACT do
	assert(seen, `{PATH} no longer has the exact expression "{line}"`)
end
assert(reductions >= 170, `found only {reductions} reductions`)
print(`mldsa source spec passed ({reductions} reductions, exact decompose/round forms, no division of a variable)`)

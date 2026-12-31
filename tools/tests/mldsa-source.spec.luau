--!strict
-- Binds tests/Spec/mldsa-arith.spec.luau to the module it tests. In src/MlDsa.luau, outside
-- comments and strings:
--   * nothing divides, takes a remainder or floors except QINV, INV88, INV32 and the load-time
--     parameter table definitions;
--   * every use of QINV is the reduction `x -= (x * QINV + ROUND - ROUND) * Q`;
--   * the Decompose, Power2Round, product splitting, norm, hint, key range and eta = 2 bounded-noise
--     expressions, and the challenge word masks, appear verbatim as the arithmetic spec tests them.

local fs = require("@lune/fs")

local PATH = "src/MlDsa.luau"
local lines = string.split((string.gsub(fs.readFile(PATH), "\r\n", "\n")), "\n")

local ALLOWED_DIVISIONS = {
	["local Q = 8380417"] = true,
	["local QINV = 1 / Q"] = true,
	["local ROUND = 6755399441055744 -- 1.5 * 2^52"] = true,
	["local INV88 = (1 - 2 ^ -30) / 190464"] = true,
	["local INV32 = (1 - 2 ^ -30) / 523776"] = true,
	["local w1Bits = if gamma2 == (Q - 1) / 88 then 6 else 4"] = true,
	["challengeSize = lambda // 4,"] = true,
	["m = (Q - 1) // (2 * gamma2),"] = true,
	["signatureSize = lambda // 4 + 32 * l * zBits + omega + k,"] = true,
	['local ML_DSA_44 = parameters("mldsa44", 4, 4, 2, 39, 2 ^ 17, (Q - 1) / 88, 80, 128)'] = true,
	['local ML_DSA_65 = parameters("mldsa65", 6, 5, 4, 49, 2 ^ 19, (Q - 1) / 32, 55, 192)'] = true,
	['local ML_DSA_87 = parameters("mldsa87", 8, 7, 2, 60, 2 ^ 19, (Q - 1) / 32, 75, 256)'] = true,
}

local REQUIRED_EXACT = {
	["local n0 = bor(k0, 0)"] = false,
	["local n7 = bor(k7, 0)"] = false,
	["local k0 = x0 * INV88 + ROUND - ROUND"] = false,
	["local k7 = x7 * INV88 + ROUND - ROUND"] = false,
	["local k0 = x0 * INV32 + ROUND - ROUND"] = false,
	["local k7 = x7 * INV32 + ROUND - ROUND"] = false,
	["local h0 = bor(n0 + band(arshift(n0, 31), 44), 0)"] = false,
	["local h7 = bor(n7 + band(arshift(n7, 31), 44), 0)"] = false,
	["local h0 = band(n0, 15)"] = false,
	["local h7 = band(n7, 15)"] = false,
	["writef64(f, j, x0 * 4 - k0 * 761856 + band(rshift(n0, 29), 4) - rshift(bor(n0, -k0), 31))"] = false,
	["writef64(f, j + 56, x7 * 4 - k7 * 761856 + band(rshift(n7, 29), 4) - rshift(bor(n7, -k7), 31))"] = false,
	["writef64(f, j, x0 * 4 - k0 * 2095104 + band(rshift(n0, 29), 4) - rshift(bor(n0, -k0), 31))"] = false,
	["writef64(f, j + 56, x7 * 4 - k7 * 2095104 + band(rshift(n7, 29), 4) - rshift(bor(n7, -k7), 31))"] = false,
	["local r0 = bor(t0 + band(arshift(t0, 31), Q), 0)"] = false,
	["local r7 = bor(t7 + band(arshift(t7, 31), Q), 0)"] = false,
	["local h0 = rshift(r0 + 4095, 13)"] = false,
	["local h7 = rshift(r7 + 4095, 13)"] = false,
	["local l0 = bor(4096 + lshift(h0, 13) - r0, 0)"] = false,
	["local l7 = bor(4096 + lshift(h7, 13) - r7, 0)"] = false,
	["local high = v * 0.00390625 + ROUND4 - ROUND4"] = false,
	["flag = bor(flag, zTop - math.abs(first), wTop - math.abs(second))"] = false,
	["flag = bor(flag, wTop - math.abs(second))"] = false,
	["local flag, top, limit = 0, gamma2 - 1, 4 * gamma2"] = false,
	["local h0 = rshift(limit - math.abs(readf64(f, e) + 4 * t0), 31)"] = false,
	["local h7 = rshift(limit - math.abs(readf64(f, e + 56) + 4 * t7), 31)"] = false,
	["local zTop = gamma1 - beta - 1"] = false,
	["local wTop = 4 * (gamma2 - beta) - 2"] = false,
	["if readf64(work, acc + j * 8) > 0 then"] = false,
	["bad = bor(bad, band(rshift(x, 2), bor(x, rshift(x, 1)), 0x249249))"] = false,
	["bad = bor(bad, band(rshift(x, 3), bor(x, rshift(x, 1), rshift(x, 2)), 0x11111111))"] = false,
	["even -= band(rshift(even * 13, 6), 0x03030303) * 5"] = false,
	["odd -= band(rshift(odd * 13, 6), 0x03030303) * 5"] = false,
	["m = band(arshift(lshift(sel, 31), 31), spot)"] = false,
	["m = band(arshift(lshift(sel, 24), 31), spot)"] = false,
	["s0 = bxor(s0, band(bxor(s0, negative), m))"] = false,
	["s7 = bxor(s7, band(bxor(s7, negative), m))"] = false,
	["local negative = arshift(lshift(signs, 31), 31)"] = false,
	["held = lshift(rshift(held, band(j, 31)), slot)"] = false,
	["minus = lshift(rshift(minus, band(j, 31)), slot)"] = false,
	["if i < 224 then"] = false,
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

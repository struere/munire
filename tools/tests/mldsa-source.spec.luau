--!strict
-- Binds tests/Spec/mldsa-arith.spec.luau to the module it tests. In src/MlDsa.luau, outside
-- comments and strings:
--   * nothing divides, takes a remainder or floors except QINV, INV88, INV32 and the load-time
--     parameter table definitions;
--   * every use of QINV is the reduction `x -= (x * QINV + ROUND - ROUND) * Q`;
--   * the constants of those forms are defined once, as the arithmetic spec defines them;
--   * the Decompose, Power2Round, product splitting, norm, hint, key range and eta = 2 bounded-noise
--     expressions, the challenge word masks, and the selections of the private samplers appear
--     verbatim as the arithmetic spec tests them, in the kernel they belong to and in all eight lanes.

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

-- Lines that must each appear at least once.
local REQUIRED_EXACT = {
	["local zTop = gamma1 - beta - 1"] = false,
	["local wTop = 4 * (gamma2 - beta) - 2"] = false,
	["if readf64(work, acc + j * 8) > 0 then"] = false,
	["return limit > 256"] = false,
	["bad = bor(bad, band(rshift(x, 2), bor(x, rshift(x, 1)), 0x249249))"] = false,
	["bad = bor(bad, band(rshift(x, 3), bor(x, rshift(x, 1), rshift(x, 2)), 0x11111111))"] = false,
}

-- The kernels take eight coefficients, words or planes a pass, so each expression is written out
-- eight times. For each kernel, the lines it must hold for every lane. {i} is the lane, 0 to 7,
-- {+i}, {+4i} and {+8i} its offset (nothing for lane 0), and {31-i} the shift that takes its bit to
-- the top. A line without a lane in it must be there eight times, once a lane.
type Lanes = { [string]: { string } }
local LANES: Lanes = {
	decompose88 = {
		"local x{i} = readf64(f, j{+8i})",
		"local k{i} = x{i} * INV88 + ROUND - ROUND",
		"local n{i} = bor(k{i}, 0)",
		"local h{i} = bor(n{i} + band(arshift(n{i}, 31), 44), 0)",
		"writef64(f, j{+8i}, x{i} * 4 - k{i} * 761856 + band(rshift(n{i}, 29), 4) - rshift(bor(n{i}, -k{i}), 31))",
	},
	decompose32 = {
		"local x{i} = readf64(f, j{+8i})",
		"local k{i} = x{i} * INV32 + ROUND - ROUND",
		"local n{i} = bor(k{i}, 0)",
		"local h{i} = band(n{i}, 15)",
		"writef64(f, j{+8i}, x{i} * 4 - k{i} * 2095104 + band(rshift(n{i}, 29), 4) - rshift(bor(n{i}, -k{i}), 31))",
	},
	power2Round = {
		"local t{i} = readf64(f, x{+8i}) + readf64(f, y{+8i})",
		"local r{i} = bor(t{i} + band(arshift(t{i}, 31), Q), 0)",
		"local h{i} = rshift(r{i} + 4095, 13)",
		"local l{i} = bor(4096 + lshift(h{i}, 13) - r{i}, 0)",
	},
	exceeds = { "top - math.abs(readf64(f, o{+8i})){,}" },
	gatherPositions = {
		"local j = readu8(bytes, from{+i})",
		"local live = arshift(j - limit, 31)",
		"limit = bor(limit - live, 0)",
		"x = bor(x, lshift(band(j, live), fill))",
		"fill = bor(fill + band(live, 8), 0)",
	},
	settle128 = {
		"local here = readu32(f, to{+4i})",
		"local take = arshift(lshift(d, {31-i}), 31)",
	},
	settle64 = {
		"local here = readu32(f, to{+4i})",
		"local take = arshift(lshift(d, {31-i}), 31)",
	},
	place = {
		"m = band(arshift(lshift(sel, {31-i}), 31), spot)",
		"held = bor(held, band(n{i}, m))",
		"minus = bor(minus, band(s{i}, m))",
		"n{i} = bor(n{i}, m)",
		"s{i} = bxor(s{i}, band(bxor(s{i}, negative), m))",
	},
}
-- Lines a kernel must hold exactly once (or a fixed lane count).
local ONCE: Lanes = {
	inttSecondHint = { "local flag, htop, hlimit = 0, gamma2 - 1, 4 * gamma2" },
	gatherPositions = { "local limit = 257 - tau" },
	spreadEta2 = {
		"even -= band(rshift(even * 13, 6), 0x03030303) * 5",
		"odd -= band(rshift(odd * 13, 6), 0x03030303) * 5",
	},
	place = {
		"signs = high",
		"n6, s6 = bor(n6, held), bor(s6, minus)",
	},
}
-- Module constants, each defined once and nowhere assigned again.
local CONSTANTS = {
	Q = "8380417",
	QINV = "1 / Q",
	ROUND = "6755399441055744",
	ROUND4 = "4 * ROUND",
	INV88 = "(1 - 2 ^ -30) / 190464",
	INV32 = "(1 - 2 ^ -30) / 523776",
}

-- How often each line stands in each top-level function, without comments and indentation.
local bodies: { [string]: { [string]: number } } = {}
local definitions: { [string]: { string } } = {}
do
	local inside: { [string]: number }? = nil
	for _, line in lines do
		local text = string.match(string.gsub(line, "%-%-.*$", ""), "^%s*(.-)%s*$") :: string
		local name = string.match(line, "^local function ([%w_]+)%(")
		if name then
			assert(bodies[name] == nil, `{PATH} defines {name} twice`)
			inside = {}
			bodies[name] = inside :: any
		elseif line == "end" then
			inside = nil
		elseif inside then
			inside[text] = (inside[text] or 0) + 1
		end
		for constant in CONSTANTS do
			local value = string.match(text, `^local {constant} = (.+)$`)
				or string.match(text, `^{constant} %p?= (.+)$`)
			if value then
				definitions[constant] = definitions[constant] or {}
				table.insert(definitions[constant], value)
			end
		end
	end
end
for constant, value in CONSTANTS do
	local found = definitions[constant] or {}
	assert(#found == 1 and found[1] == value, `{PATH} must define {constant} once, as {value}`)
end

local pinned = 0
local function count(kernel: string, line: string, times: number)
	local body = assert(bodies[kernel], `{PATH} no longer has the function {kernel}`)
	local found = body[line] or 0
	assert(found == times, `{kernel} in {PATH} has the line "{line}" {found} times, not {times}`)
	pinned += times
end
for kernel, templates in LANES do
	local repeats = if kernel == "place" then 3 elseif kernel == "settle128" or kernel == "settle64" then 2 else 1
	for _, template in templates do
		local expected: { [string]: number } = {}
		for i = 0, 7 do
			local function offset(size: number): string
				return if i == 0 then "" else ` + {i * size}`
			end
			local line = template
			for token, value in
				{
					["{i}"] = tostring(i),
					["{+i}"] = offset(1),
					["{+4i}"] = offset(4),
					["{+8i}"] = offset(8),
					["{31-i}"] = tostring(31 - i),
					-- Lanes that are arguments on lines of their own: a comma after all but the last.
					["{,}"] = if i == 7 then "" else ",",
				}
			do
				line = string.gsub(line, (string.gsub(token, "%p", "%%%0")), value)
			end
			expected[line] = (expected[line] or 0)
				+ (if kernel == "settle64" and line == "local here = readu32(f, to)" then 3 else repeats)
		end
		for line, times in expected do
			count(kernel, line, times)
		end
	end
end
for kernel, required in ONCE do
	for _, line in required do
		count(kernel, line, 1)
	end
end
count("place", "local negative = arshift(lshift(signs, 31), 31)", 3)
count("place", "held = lshift(rshift(held, band(j, 31)), slot)", 3)
count("place", "minus = lshift(rshift(minus, band(j, 31)), slot)", 3)
count("place", "n7, s7 = bor(n7, held), bor(s7, minus)", 2)
-- Pin all 16 output lanes of the fused inverse-NTT signing rows.
for idx = 0, 15 do
	local off = if idx == 0 then "" else ` + {128 * idx}`
	local ovar = `o{idx // 4}`
	local word = idx // 2
	local shift = if idx % 2 == 0 then "pos" else "pos + 16"
	count("inttSecondSplit", `local h{idx} = {ovar} * 0.00390625 + ROUND4 - ROUND4`, 1)
	count("inttSecondSplit", `local f{idx} = readf64(f, y + j{off}) + ({ovar} - h{idx} * 256)`, 1)
	count("inttSecondSplit", `local r{idx} = readf64(f, w + j{off}) - h{idx}`, 1)
	count("inttSecondSplit", `writef64(f, z + j{off}, f{idx})`, 1)
	count("inttSecondSplit", `writef64(f, w + j{off}, r{idx})`, 1)
	count("inttSecondSplit", `flag = bor(flag, zTop - f{idx}, zTop + f{idx}, wTop - r{idx}, wTop + r{idx})`, 1)
	count("inttSecondSubtract", `local r{idx} = readf64(f, w + j{off}) - 4 * {ovar}`, 1)
	count("inttSecondSubtract", `writef64(f, w + j{off}, r{idx})`, 1)
	count("inttSecondSubtract", `flag = bor(flag, wTop - r{idx}, wTop + r{idx})`, 1)
	count(
		"inttSecondHint",
		`h{word} = bor(h{word}, lshift(rshift(hlimit - math.abs(readf64(f, w + j{off}) + 4 * {ovar}), 31), {shift}))`,
		1
	)
end
count("inttSecondHint", "flag = bor(flag, htop - math.abs(o0))", 4)
count("inttSecondHint", "flag = bor(flag, htop - math.abs(o1))", 4)
count("inttSecondHint", "flag = bor(flag, htop - math.abs(o2))", 4)
count("inttSecondHint", "flag = bor(flag, htop - math.abs(o3))", 4)
for _, fn in { "settle128", "settle64" } do
	for i = 0, 7 do
		local s1 = if i < 7 then `w{i + 1}` else "c1_0"
		local s2 = if i < 6 then `w{i + 2}` else `c2_{i - 6}`
		local s4 = if i < 4 then `w{i + 4}` else `c4_{i - 4}`
		count(fn, `w{i} = bxor(w{i}, band(bxor(w{i}, {s1}), arshift(lshift(b1, {31 - i}), 31)))`, 1)
		count(fn, `w{i} = bxor(w{i}, band(bxor(w{i}, {s2}), arshift(lshift(b2, {31 - i}), 31)))`, 1)
		count(fn, `w{i} = bxor(w{i}, band(bxor(w{i}, {s4}), arshift(lshift(b4, {31 - i}), 31)))`, 1)
	end
end
count("settle128", "a0 = bxor(a0, band(bxor(a0, a1), arshift(lshift(d32_0, 31 - i), 31)))", 1)
count("settle128", "a2 = bxor(a2, band(bxor(a2, a3), arshift(lshift(d32_2, 31 - i), 31)))", 1)
count("settle128", "writeu32(f, to, bxor(a0, band(bxor(a0, a2), arshift(lshift(d64_0, 31 - i), 31))))", 1)
count("settle64", "writeu32(f, to, bxor(here, band(bxor(here, readu32(f, to + 128)), take)))", 1)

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
print(
	`mldsa source spec passed ({reductions} reductions, {pinned} kernel lines pinned in every lane, no division of a variable)`
)

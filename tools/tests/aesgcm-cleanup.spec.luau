--!strict
-- Shows that tests/Spec/aesgcm-cleanup.spec.luau would catch a missing wipe. Each cleanup
-- statement in src/AesGcm.luau is removed in turn from a disposable copy held in memory, and
-- the cleanup check must then fail. It also pins the GHASH thresholds the check tests around,
-- and requires that every `buffer.fill` call in the module, outside comments, is a listed cleanup.

local fs = require("@lune/fs")

local AesScratch = require("../../tests/Harness/AesScratch")
local Munire = require("../../src")

local PATH = "src/AesGcm.luau"
local source = string.gsub(fs.readFile(PATH), "\r\n", "\n")
local lines = string.split(source, "\n")

for name, value in { WIDE_THRESHOLD = AesScratch.WIDE_THRESHOLD, BYTE_THRESHOLD = AesScratch.BYTE_THRESHOLD } do
	local found = string.match(source, `\nlocal {name} = (%d+)\n`)
	assert(found, `{PATH} no longer defines {name}`)
	assert(
		tonumber(found) == value,
		`{PATH} sets {name} to {found}, but the cleanup cases test around {value}; update AesScratch`
	)
end

-- Cleanup statements: the function they are in, their text, and which occurrence in that
-- function. Earlier occurrences of the same text clear scratch before use.
local SITES = {
	{ "xorBlocks128", "buffer.fill(state, 0, 0)", 1 },
	{ "xorBlocks192", "buffer.fill(state, 0, 0)", 1 },
	{ "xorBlocks256", "buffer.fill(state, 0, 0)", 1 },
	{ "xorStream", "writef64(scratch, 0, 0)", 2 },
	{ "xorStream", "writef64(scratch, 8, 0)", 2 },
	{ "authenticateInto", "buffer.fill(products, 0, 0)", 1 },
	{ "authenticateInto", "buffer.fill(SHORT_PRODUCT0, 0, 0)", 1 },
	{ "authenticateInto", "buffer.fill(SHORT_PRODUCT1, 0, 0)", 1 },
	{ "authenticateInto", "buffer.fill(SHORT_PRODUCT2, 0, 0)", 1 },
	{ "authenticateInto", "buffer.fill(SHORT_PRODUCT3, 0, 0)", 1 },
	{ "authenticateInto", "buffer.fill(BYTE_SCRATCH, 0, 0)", 1 },
	{ "authenticateInto", "writef64(scratch, 0, 0)", 2 },
	{ "authenticateInto", "writef64(scratch, 8, 0)", 2 },
	{ "seal", "buffer.fill(rk, 0, 0, last + 16)", 1 },
	{ "open", "writef64(tag, 0, 0)", 1 },
	{ "open", "writef64(tag, 8, 0)", 1 },
	{ "open", "buffer.fill(rk, 0, 0, last + 16)", 1 },
}

-- The line range of a top-level local function.
local function bounds(name: string): (number, number)
	local first
	for index, line in lines do
		if first == nil then
			if string.match(line, `^local function {name}%(`) then
				first = index
			end
		elseif string.match(line, "^local function ") or string.match(line, "^return ") then
			return first, index - 1
		end
	end
	assert(first, `{PATH} has no top-level function {name}`)
	return first, #lines
end

local function locate(name: string, text: string, occurrence: number): number
	local first, last = bounds(name)
	local seen = 0
	for index = first, last do
		if string.match(lines[index], "^%s*(.-)%s*$") == text then
			seen += 1
			if seen == occurrence then
				return index
			end
		end
	end
	error(`{PATH}: {name} has {seen} line(s) "{text}", expected at least {occurrence}`)
end

-- Every `buffer.fill` in the module must be one of the sites, so a new wipe gets its own check.
local listed = {}
for _, site in SITES do
	listed[locate(site[1], site[2], site[3])] = true
end
for index, line in lines do
	local code = string.gsub(line, "%-%-.*$", "")
	if string.find(code, "buffer.fill(", 1, true) then
		assert(listed[index], `{PATH}:{index} "{string.match(line, "^%s*(.-)%s*$")}" is not a listed cleanup site`)
	end
end

local original = AesScratch.load(source, PATH)
local clean = AesScratch.run(original, Munire.aesgcm)
assert(#clean == 0, `the unmodified module fails its own cleanup check:\n  {table.concat(clean, "\n  ")}`)

for _, site in SITES do
	local name, text, occurrence = site[1], site[2], site[3]
	local index = locate(name, text, occurrence)
	local mutant = table.clone(lines)
	-- Blank the line rather than remove it, so line numbers in errors stay the same.
	mutant[index] = ""
	local failures =
		AesScratch.run(AesScratch.load(table.concat(mutant, "\n"), `{PATH} without line {index}`), Munire.aesgcm, true)
	assert(#failures > 0, `removing "{text}" from {name} ({PATH}:{index}) went unnoticed`)
end

print(`aesgcm cleanup mutants passed ({#SITES} omitted wipes caught)`)

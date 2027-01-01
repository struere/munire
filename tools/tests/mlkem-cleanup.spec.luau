--!strict
-- Shows that tests/Spec/mlkem-cleanup.spec.luau would catch a missing wipe. Every line of
-- src/MlKem.luau that calls `buffer.fill` or `xofWipe`, and every line of `xofWipe` in
-- src/Sha3.luau, is blanked in turn in a disposable copy held in memory, and the cleanup
-- check must then fail. These run with SHA-3's buffer kernel, the only one that uses the
-- first 240 bytes of RC as scratch. The wipe of the probe in Sha3's `choose` runs with the
-- kernel picked on first use, as it is only reached then. The fills that clear an
-- accumulator before use are included: without them the results are wrong, which the check
-- also reports.

local fs = require("@lune/fs")

local MlKem = require("../../src/MlKem")
local MlKemScratch = require("../../tests/Harness/MlKemScratch")

local function split(path: string): { string }
	return string.split((string.gsub(fs.readFile(path), "\r\n", "\n")), "\n")
end

local sources = { MlKem = split("src/MlKem.luau"), Sha3 = split("src/Sha3.luau") }

local function texts(override: string?, lines: { string }?): { [string]: string }
	local out = {}
	for name, list in sources do
		out[name] = table.concat(if name == override then lines :: { string } else list, "\n")
	end
	return out
end

-- The sites: every wipe in ML-KEM, the body of Sha3's xofWipe and the wipe in its pick.
type Site = { module: string, index: number, kernel: string? }
local list: { Site } = {}
for index, line in sources.MlKem do
	local code = string.gsub(line, "%-%-.*$", "")
	if string.find(code, "buffer.fill(", 1, true) or string.find(code, "xofWipe(", 1, true) then
		table.insert(list, { module = "MlKem", index = index, kernel = "buffer" })
	end
end
local inside = false
for index, line in sources.Sha3 do
	if string.match(line, "^local function xofWipe%(") then
		inside = true
	elseif inside and line == "end" then
		inside = false
	elseif inside then
		assert(string.find(line, "buffer.fill(", 1, true), `src/Sha3.luau:{index} in xofWipe is not a wipe`)
		table.insert(list, { module = "Sha3", index = index, kernel = "buffer" })
	end
end
local picking = false
for index, line in sources.Sha3 do
	if string.match(line, "^local function choose%(") then
		picking = true
	elseif picking and line == "end" then
		picking = false
	elseif picking and string.find(line, "buffer.fill(", 1, true) then
		table.insert(list, { module = "Sha3", index = index })
	end
end
assert(#list >= 30, `found only {#list} cleanup sites; has the module changed shape?`)

for _, kernel in { "buffer", "pick" } do
	local clean = MlKemScratch.run(MlKemScratch.load("src", texts(), if kernel == "pick" then nil else kernel), MlKem)
	assert(#clean == 0, `the unmodified module fails its own cleanup check:\n  {table.concat(clean, "\n  ")}`)
end

for _, site in list do
	local lines = table.clone(sources[site.module])
	local text = string.match(lines[site.index], "^%s*(.-)%s*$")
	-- Blank the line rather than remove it, so line numbers in errors stay the same.
	lines[site.index] = ""
	local ok, failures = pcall(function()
		return MlKemScratch.run(MlKemScratch.load("src", texts(site.module, lines), site.kernel), MlKem, true)
	end)
	assert(not ok or #failures > 0, `removing "{text}" (src/{site.module}.luau:{site.index}) went unnoticed`)
end

print(`mlkem cleanup mutants passed ({#list} omitted wipes caught)`)

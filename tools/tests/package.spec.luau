-- Run from the repository root: lune run tools/tests/package.spec.luau
-- The published packages hold the library and its top-level documents, never the
-- benchmarks (megabytes of CSVs), tests or tooling.
local fs = require("@lune/fs")

local Release = require("../lib/release")

-- Matches a manifest glob against a slash path: `**` crosses folders, `*` does not.
local function matches(glob: string, path: string): boolean
	local pattern = string.gsub(glob, "[%^%$%(%)%%%.%[%]%+%-%?]", "%%%0")
	pattern = string.gsub(pattern, "%*%*/", "\0")
	pattern = string.gsub(pattern, "%*%*", "\1")
	pattern = string.gsub(pattern, "%*", "[^/]*")
	pattern = string.gsub(pattern, "%z", ".-")
	pattern = string.gsub(pattern, "\1", ".*")
	return string.match(path, `^{pattern}$`) ~= nil
end

assert(matches("src/**/*.luau", "src/init.luau"), "** may match no folder")
assert(matches("src/**/*.luau", "src/a/b.luau"), "** crosses folders")
assert(not matches("src/*.luau", "src/a/b.luau"), "* does not cross folders")
assert(matches("src", "src") and not matches("src", "srcs"), "a plain name matches itself only")

local function list(text: string, key: string): { string }
	local body = string.match(text, `\n{key}%s*=%s*(%b[])`)
	assert(body, `no {key} list`)
	local entries = {}
	for entry in string.gmatch(body, '"([^"]+)"') do
		table.insert(entries, entry)
	end
	return entries
end

-- Every file Git would hand to a packager, minus build output.
local candidates: { string } = {}
for _, top in fs.readDir(".") do
	if top == ".git" or top == "build" then
		continue
	end
	if fs.isDir(top) then
		for _, file in Release.files(top) do
			table.insert(candidates, `{top}/{file}`)
		end
	else
		table.insert(candidates, top)
	end
end

local function any(globs: { string }, path: string): boolean
	for _, glob in globs do
		-- A folder name stands for everything below it.
		if matches(glob, path) or string.sub(path, 1, #glob + 1) == glob .. "/" then
			return true
		end
	end
	return false
end

-- With `exclude`, a file is packaged unless excluded, and `include` overrides that (Wally).
-- Without it, only included files are packaged (pesde).
local function packaged(include: { string }, exclude: { string }?): { [string]: boolean }
	local chosen = {}
	for _, path in candidates do
		if any(include, path) or (exclude ~= nil and not any(exclude, path)) then
			chosen[path] = true
		end
	end
	return chosen
end

local ALLOWED_TOP = {
	["README.md"] = true,
	["CHANGELOG.md"] = true,
	["LICENSE"] = true,
	["pesde.toml"] = true,
	["wally.toml"] = true,
	["default.project.json"] = true,
}

local function check(manifest: string, chosen: { [string]: boolean })
	assert(chosen["src/Lite.luau"], `{manifest} must publish the Lite entry`)
	for path in chosen do
		local top = string.match(path, "^[^/]+")
		assert(top == "src" or ALLOWED_TOP[path], `{manifest} would publish {path}`)
	end
	for _, file in Release.files("src") do
		assert(chosen[`src/{file}`], `{manifest} would leave out src/{file}`)
	end
	for _, document in { "README.md", "CHANGELOG.md", "LICENSE" } do
		assert(chosen[document], `{manifest} would leave out {document}`)
	end
end

local pesde = fs.readFile("pesde.toml")
check("pesde.toml", packaged(list(pesde, "includes")))

local wally = fs.readFile("wally.toml")
check("wally.toml", packaged(list(wally, "include"), list(wally, "exclude")))

print("package spec passed")

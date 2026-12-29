-- Run from the repository root: lune run tools/tests/version.spec.luau
-- Every place that states Munire's version must agree.
local fs = require("@lune/fs")

local function find(path: string, pattern: string): string
	local version = string.match(fs.readFile(path), pattern)
	assert(version, `{path} states no version`)
	return version
end

local version = find("src/Lite.luau", '\nlocal VERSION = "([^"]+)"')
assert(string.match(version, "^%d+%.%d+%.%d+$"), `{version} is not a release version`)
for path, pattern in
	{
		["wally.toml"] = '\nversion = "([^"]+)"',
		["pesde.toml"] = '\nversion = "([^"]+)"',
		["CHANGELOG.md"] = "\n## (%d+%.%d+%.%d+) ",
	}
do
	local found = find(path, pattern)
	assert(found == version, `{path} says {found}, src/Lite.luau says {version}`)
end

print("version spec passed")

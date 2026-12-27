-- Run from the repository root: lune run tools/tests/native.spec.luau
local fs = require("@lune/fs")

local Native = require("../lib/native")
local Toolchain = require("../lib/toolchain")

local times = Native.parse("sha256=0.001000000\r\ned25519-sign=0.02\n")
assert(times.sha256 == 0.001 and times["ed25519-sign"] == 0.02, "times are parsed")

local lines = Native.compare({ a = 1, b = 1 }, { a = 0.1, b = 0.05 })
assert(table.concat(lines, "|") == "a is 10x faster as native code|b is 20x faster as native code", lines[1])
assert(not pcall(Native.compare, { a = 1 }, { a = 0.9 }), "a function left interpreted is refused")
assert(not pcall(Native.compare, { a = 1 }, {}), "a missing time is refused")
assert(not pcall(Native.compare, {}, {}), "an empty run is refused")

local DIR = Toolchain.scratch("build/tool-tests/native")
fs.writeFile(`{DIR}/Good.luau`, "--!strict\r\n--!native\r\n--!optimize 2\r\nreturn 1\r\n")
fs.writeFile(`{DIR}/Bad.luau`, "--!strict\n--!optimize 2\nreturn 1\n")
fs.writeFile(`{DIR}/init.luau`, "--!strict\nreturn 1\n")
assert(table.concat(Native.unmarked(DIR), " ") == "Bad", "a hot module without --!native is named")
fs.removeDir(DIR)

print("native spec passed")

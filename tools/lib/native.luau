--!strict
-- Checks that native code generation really compiles the hot functions. One that outgrows
-- the compiler's limits is left interpreted without any warning, and still gives correct
-- results.

local fs = require("@lune/fs")

local Toolchain = require("./toolchain")

-- The real ratios are 10 and up, so this leaves plenty of room for a noisy machine.
local MINIMUM_SPEEDUP = 4

-- Modules with no loops worth compiling, plus the interpreter-only kernels, which
-- are written for the interpreter and only used where they beat native code. Every other one must
-- ask for native code.
local INTERPRETED = {
	init = true,
	AesGcmInterpreted = true,
	Curve25519Interpreted = true,
	EncodingInterpreted = true,
	Envelope = true,
	Input = true,
	KeccakInterpreted = true,
	Lite = true,
	Native = true,
	NativeSha256 = true,
}

local Native = {}

-- `luau --codegen` compiles every function, but Roblox only those in modules marked for it, so
-- timing alone would not notice a missing directive. Returns the names of offending modules.
function Native.unmarked(dir: string): { string }
	local names: { string } = {}
	for _, file in fs.readDir(dir) do
		local name = string.gsub(file, "%.luau$", "")
		local source = string.gsub(fs.readFile(`{dir}/{file}`), "\r\n", "\n")
		if not INTERPRETED[name] and not string.find(source, "^%-%-!strict\n%-%-!native\n%-%-!optimize 2\n") then
			table.insert(names, name)
		end
	end
	table.sort(names)
	return names
end

function Native.parse(output: string): { [string]: number }
	local times: { [string]: number } = {}
	for name, seconds in string.gmatch(output, "([%w%-]+)=([%d%.e%-]+)") do
		times[name :: string] = tonumber(seconds) :: number
	end
	return times
end

-- Compares the two sets of times. Returns one line per operation, or an error.
function Native.compare(interpreted: { [string]: number }, native: { [string]: number }): { string }
	local lines: { string } = {}
	for name, before in interpreted do
		local after = native[name]
		assert(after, `no native time for {name}`)
		local speedup = before / after
		assert(
			speedup >= MINIMUM_SPEEDUP,
			string.format("%s is only %.1fx faster as native code; is a function too large to compile?", name, speedup)
		)
		table.insert(lines, string.format("%s is %.0fx faster as native code", name, speedup))
	end
	assert(#lines > 0, "no operations were timed")
	table.sort(lines)
	return lines
end

function Native.check(): { string }
	local unmarked = Native.unmarked("src")
	assert(#unmarked == 0, `not marked --!strict, --!native, --!optimize 2: {table.concat(unmarked, ", ")}`)
	local script = "tools/lib/native_times.luau"
	return Native.compare(
		Native.parse(Toolchain.check("luau", { "-O2", script }).stdout),
		Native.parse(Toolchain.check("luau", { "--codegen", "-O2", script }).stdout)
	)
end

return Native

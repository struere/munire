--!strict
-- A call stopped partway through padding, as by a script timeout, must not change later
-- digests. Fills TAIL with a long message, stops right after the 0x80 marker, then hashes
-- shorter messages of every padding length and compares them with a fresh module.
local fs = require("@lune/fs")
local luau = require("@lune/luau")

local function load(name: string, buffers: any?): any
	local modules: { [string]: any } = {}
	local function get(module: string): any
		if not modules[module] then
			local path = `src/{module}.luau`
			modules[module] = luau.load(fs.readFile(path), {
				debugName = path,
				environment = {
					buffer = buffers or buffer,
					require = function(p: string)
						return get(assert(string.match(p, "^%./(%w+)$")) :: string)
					end,
				},
			})()
		end
		return modules[module]
	end
	return get(name)
end

local checked = 0
for _, case in { { module = "Sha256", block = 64 }, { module = "Sha512", block = 128 } } do
	local reference = load(case.module)
	local armed = false
	local buffers = table.clone(buffer)
	buffers.writeu8 = function(b: buffer, offset: number, value: number)
		buffer.writeu8(b, offset, value)
		if armed and value == 0x80 and buffer.len(b) == 2 * case.block then
			armed = false
			error("stopped", 0)
		end
	end
	local interrupted = load(case.module, buffers)
	local hashes = { "hash" }
	if case.module == "Sha256" then
		table.insert(hashes, "hash224")
	else
		table.insert(hashes, "hash384")
	end
	for _, name in hashes do
		for length = 0, 2 * case.block do
			-- The long message leaves its bytes in both tail blocks.
			armed = true
			local ok, err = pcall(interrupted[name], buffer.fromstring(string.rep("\255", 2 * case.block - 1)))
			assert(not ok and err == "stopped", `{case.module}.{name} was not stopped`)
			local message = buffer.fromstring(string.rep("a", length))
			assert(
				buffer.tostring(interrupted[name](message)) == buffer.tostring(reference[name](message)),
				`{case.module}.{name} of {length} bytes changed after an interrupted call`
			)
			checked += 1
		end
	end
end
print(`sha2 interruption spec passed ({checked} digests)`)

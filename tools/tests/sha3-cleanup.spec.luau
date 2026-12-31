--!strict
-- SHA-3's own scratch is zero after every one-shot hash, KMAC, streaming update and digest, and
-- after `xofWipe`, under each Keccak kernel. The ML-KEM and ML-DSA cleanup specs see this module
-- only through their own calls, where a later hash may clear what an earlier one left. Then
-- every wipe in src/Sha3.luau is blanked in turn in a copy held in memory: the lines of
-- the wipe functions, the calls to them, and the fills that
-- clear a message or probe. Each must be noticed. With the locals kernel, only the timing that
-- picks it writes to OTHER and the scratch in RC, so those are tried with the pick as well, and
-- with `ready`, which picks before anything else runs.

local fs = require("@lune/fs")
local luau = require("@lune/luau")

local FOLDER = "src"
local names = { "Input", "KeccakInterpreted", "Sha3" }
local sources: { [string]: { string } } = {}
for _, name in names do
	sources[name] = string.split((string.gsub(fs.readFile(`{FOLDER}/{name}.luau`), "\r\n", "\n")), "\n")
end

local function zero(data: buffer): boolean
	return buffer.tostring(data) == string.rep("\0", buffer.len(data))
end

local function pattern(length: number, start: number): buffer
	local data = buffer.create(length)
	for offset = 0, length - 1 do
		buffer.writeu8(data, offset, (start + offset * 7) % 255 + 1)
	end
	return data
end

-- How the kernel is chosen: forced, or by the first permutation, in a hash or in a stream.
-- "ready" makes the choice through `ready`, alone, as ML-KEM and ML-DSA do before a secret.
local MODES = { "buffer", "locals", "pick", "stream", "ready" }

-- Runs every entry point with Sha3's lines `lines`. Returns what was left behind.
local function problems(lines: { string }, mode: string): { string }
	local found: { string } = {}
	local made: { buffer } = {}
	local proxy = table.clone(buffer)
	proxy.create = function(size: number): buffer
		local out = buffer.create(size)
		table.insert(made, out)
		return out
	end
	local cache: { [string]: any } = {}
	local function load(name: string): any
		if cache[name] == nil then
			local text = table.concat(if name == "Sha3" then lines else sources[name], "\n")
			local environment: { [string]: any } = { buffer = proxy }
			environment.require = function(target: string): any
				return load(string.match(target, "^%./(%w+)$") :: string)
			end
			cache[name] = luau.load(text, { debugName = name, environment = environment })()
		end
		return cache[name]
	end
	local sha3 = load("Sha3")
	if mode == "buffer" or mode == "locals" then
		sha3.useKernel(mode)
	end
	local loaded = table.clone(made)
	local before = {}
	for index, data in loaded do
		before[index] = buffer.tostring(data)
	end
	local function check(label: string, call: () -> ...buffer)
		table.clear(made)
		local results = { call() }
		for index, data in loaded do
			if buffer.tostring(data) ~= before[index] then
				table.insert(found, `{label}: module buffer {index} of {buffer.len(data)} bytes changed`)
			end
		end
		for index, data in made do
			if not table.find(results, data) and not zero(data) then
				table.insert(found, `{label}: buffer {index} made during the call is not zero`)
			end
		end
	end
	local hasher = sha3.new256()
	if mode == "ready" then
		check("ready", function()
			sha3.ready()
		end)
	end
	if mode == "stream" then
		check("first update", function()
			hasher:update(pattern(200, 1))
		end)
	end
	for _, rate in { 72, 104, 136, 144, 168 } do
		for _, size in { 0, 5, rate - 1, rate, 2 * rate + 9 } do
			check(`sponge {size} at rate {rate}`, function()
				return sha3.sponge(pattern(size, 1), rate, 0x1f, 2 * rate + 3)
			end)
		end
	end
	check("spongeInto", function()
		local data = pattern(300, 1)
		sha3.spongeInto(data, 0, 200, data, 50, 250, 136, 0x06)
		return data
	end)
	check("kmac", function()
		return sha3.kmac(136, pattern(32, 1), pattern(200, 2), 64, pattern(9, 3))
	end)
	for _, size in { 100, 36, 300, 1 } do
		check(`update {size}`, function()
			hasher:update(pattern(size, size))
		end)
	end
	check("digest", function()
		return hasher:digest()
	end)
	check("incremental", function()
		local state, seeded = proxy.create(200), buffer.create(200)
		sha3.xofSeed(seeded, pattern(64, 1), 0, 64, 136)
		sha3.xofFork(state, seeded, 64, 0x1f0001)
		local out = buffer.create(500)
		sha3.xofInto(state, out, 0, 500, 136)
		sha3.xofWipe(state)
	end)
	return found
end

for _, mode in MODES do
	local clean = problems(sources.Sha3, mode)
	assert(#clean == 0, `scratch left behind, {mode}:\n  {table.concat(clean, "\n  ")}`)
end

local list: { number } = {}
local inside = ""
for index, line in sources.Sha3 do
	local name = string.match(line, "^local function (%w+)%(") or string.match(line, "^function Hasher%.(%w+)%(")
	if name then
		inside = name
	end
	local code = string.gsub(line, "%-%-.*$", "")
	local wipes = string.find(code, "buffer.fill(", 1, true)
		or (string.find(inside, "^wipe") and string.find(code, "buffer.writef64(", 1, true))
		or (not name and string.find(code, "^%s*wipe%w+%(%)"))
	if wipes then
		table.insert(list, index)
	end
end
assert(#list >= 63, `found only {#list} wipes; has the module changed shape?`)
for _, index in list do
	local lines = table.clone(sources.Sha3)
	local text = string.match(lines[index], "^%s*(.-)%s*$")
	lines[index] = ""
	local noticed = false
	for _, mode in MODES do
		if not noticed then
			local ok, found = pcall(problems, lines, mode)
			noticed = not ok or #found > 0
		end
	end
	assert(noticed, `removing "{text}" (src/Sha3.luau:{index}) went unnoticed`)
end
print(`sha3 cleanup passed ({#list} omitted wipes caught)`)

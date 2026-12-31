--!strict
-- Record CSPRNG allocations in both the source and minified builds.
local fs = require("@lune/fs")
local luau = require("@lune/luau")
local Csprng = require("../../src/Csprng")
local modules: { [string]: any } = {
	["./Blake3"] = require("../../src/Blake3"),
	["./Input"] = require("../../src/Input"),
	["./Native"] = require("../../src/Native"),
}

local buffers: { buffer } = {}
local recorded = table.clone(buffer)
recorded.create = function(size: number): buffer
	local made = buffer.create(size)
	table.insert(buffers, made)
	return made
end

local instrumented: typeof(Csprng) = luau.load(fs.readFile("src/Csprng.luau"), {
	environment = {
		buffer = recorded,
		require = function(path: string)
			return assert(modules[path], path)
		end,
	},
})()

local system = instrumented.system
local key, pool = instrumented.inspect(system)
local scratch: buffer? = nil
for _, made in buffers do
	if made ~= key and made ~= pool then
		assert(scratch == nil, "new CSPRNG scratch buffer is unaccounted for")
		scratch = made
	end
end
local first = assert(scratch, "missing CSPRNG block scratch")
assert(buffer.len(first) == 64, "scratch must hold only the key-bearing block")
local zero = string.rep("\0", 64)
local function clean(label: string)
	assert(buffer.tostring(first) == zero, `CSPRNG scratch after {label}`)
end

local generator = system.fromSeed("cleanup")
local beforeProbe = #buffers
local firstDraw = generator.nextBytes(1)
assert(
	#buffers == beforeProbe + 3 and buffers[beforeProbe + 1] == firstDraw,
	"first draw allocates its result and probe"
)
for i = beforeProbe + 2, #buffers do
	local made = buffers[i]
	assert(buffer.tostring(made) == string.rep("\0", buffer.len(made)), "probe buffers remain public and zeroed")
end
clean("first draw")

for _, size in { 0, 992, 993, 1984, 26, 65, 65536 } do
	local before = #buffers
	local out = generator.nextBytes(size)
	assert(
		buffer.len(out) == size and #buffers == before + 1 and buffers[#buffers] == out,
		"draw allocates only its result"
	)
	clean(`nextBytes({size})`)
end
generator.reseed("number")
generator.nextBytes(988)
generator.nextNumber()
clean("nextNumber after discarding a short tail")
generator.reseed("integer")
generator.nextInteger(1, 100)
clean("32-bit nextInteger")
generator.reseed("wide integer")
generator.nextInteger(1, 2 ^ 40)
clean("64-bit nextInteger")

local traversals = 0
system.addEntropyProvider(function()
	clean("entering the entropy provider")
	local entropy = generator.nextBytes(992)
	clean("seeded draw inside the entropy provider")
	traversals += 1
	return entropy
end)
system.nextBytes(992 * 4096 + 1)
assert(traversals == 2, "expected both initial seeding and interval reseeding")
clean("system draw across the reseed interval")
generator.wipe()
system.wipe()
clean("wipe")

print("CSPRNG cleanup spec passed")

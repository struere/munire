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

local source = fs.readFile("src/Csprng.luau")
local POOL = 992
local ZERO_POOL = string.rep("\0", POOL)
local ZERO_BLOCK = string.rep("\0", 64)

local function check(mode: string)
	local buffers: { buffer } = {}
	local recorded = table.clone(buffer)
	local stopAtKey: buffer? = nil
	recorded.copy = function(dst: buffer, offset: number, src: buffer, start: number?, count: number?)
		buffer.copy(dst, offset, src, start, count)
		if dst == stopAtKey then
			error("stopped after rekey", 0)
		end
	end
	recorded.create = function(size: number): buffer
		local made = buffer.create(size)
		table.insert(buffers, made)
		return made
	end

	local instrumented: typeof(Csprng) = luau.load(source, {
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
	local forced = if mode == "pick" then nil else mode
	instrumented.useKernel(forced)
	assert(instrumented.kernel() == forced, `{mode}: kernel before the first draw`)

	local generator = system.fromSeed("cleanup")
	local other = system.fromSeed("interleaved cleanup")
	local generators: { Csprng.Random | Csprng.SystemRandom } = { generator, other, system }
	local function clean(label: string)
		assert(buffer.tostring(first) == ZERO_BLOCK, `{mode}: CSPRNG scratch after {label}`)
		for i, current in generators do
			local _, currentPool, position = instrumented.inspect(current)
			assert(position >= 0 and position <= POOL, `{mode}: pool {i} position after {label}`)
			assert(
				buffer.readstring(currentPool, 0, position) == string.sub(ZERO_POOL, 1, position),
				`{mode}: consumed bytes remain in pool {i} after {label}`
			)
		end
	end

	local beforeProbe = #buffers
	local firstDraw = generator.nextBytes(1)
	local expectedAllocations = if forced then 1 else 3
	assert(
		#buffers == beforeProbe + expectedAllocations and buffers[beforeProbe + 1] == firstDraw,
		`{mode}: first draw allocation count`
	)
	for i = beforeProbe + 2, #buffers do
		local made = buffers[i]
		assert(buffer.tostring(made) == string.rep("\0", buffer.len(made)), "probe buffers remain public and zeroed")
	end
	local picked = instrumented.kernel()
	assert(if forced then picked == forced else picked == "native" or picked == "interpreted", `{mode}: selection`)
	clean("first draw")

	for _, size in { 0, 992, 993, 1984, 26, 65, 65536 } do
		local before = #buffers
		local out = generator.nextBytes(size)
		assert(
			buffer.len(out) == size and #buffers == before + 1 and buffers[#buffers] == out,
			`{mode}: draw allocates only its result`
		)
		clean(`nextBytes({size})`)
		other.nextBytes(size + 1)
		clean(`interleaved nextBytes({size + 1})`)
	end
	generator.reseed("number")
	generator.nextBytes(988)
	generator.nextNumber()
	clean("nextNumber after discarding a short tail")
	other.nextNumber()
	clean("interleaved nextNumber")
	generator.reseed("integer")
	generator.nextInteger(1, 100)
	clean("32-bit nextInteger")
	other.reseed("wide integer")
	other.nextInteger(1, 2 ^ 40)
	clean("interleaved 64-bit nextInteger")

	local errored, yielded, traversals = 0, 0, 0
	local resumed = false
	system.addEntropyProvider(function()
		clean("entering the erroring provider")
		errored += 1
		error("test provider error")
	end)
	system.addEntropyProvider(function()
		clean("entering the yielding provider")
		yielded += 1
		coroutine.yield()
		resumed = true
		return "unexpected continuation"
	end)
	system.addEntropyProvider(function()
		clean("entering the next provider after the error and yield")
		local entropy = generator.nextBytes(POOL)
		clean("seeded draw inside the entropy provider")
		traversals += 1
		return entropy
	end)
	local straddling = system.nextBytes(POOL * 4096 + 1)
	-- The draw started as zeros, so a batch split by the reseed that skipped a block would show.
	for at = 0, buffer.len(straddling) - 33, 32 do
		assert(
			buffer.readstring(straddling, at, 32) ~= string.sub(ZERO_BLOCK, 1, 32),
			`{mode}: unwritten output at {at}`
		)
	end
	assert(errored == 2 and yielded == 2 and traversals == 2, `{mode}: expected initial and interval seeding`)
	assert(not resumed, `{mode}: yielded provider resumed`)
	clean("system draw across the reseed interval")
	-- A stop immediately after the atomic key switch leaves a second copy in FIRST.
	stopAtKey = instrumented.inspect(generator)
	local ok, err = pcall(generator.nextBytes, POOL * 2)
	stopAtKey = nil
	assert(not ok and err == "stopped after rekey", "missed rekey interruption")
	local activeKey = instrumented.inspect(generator)
	assert(buffer.readstring(first, 0, 32) == buffer.tostring(activeKey), "missing staged key")
	generator.wipe()
	assert(buffer.tostring(first) == ZERO_BLOCK, `{mode}: wipe left a copy of the retired key in FIRST`)
	for _, current in generators do
		current.wipe()
		clean("wipe")
	end
end

for _, mode in { "pick", "native", "interpreted" } do
	check(mode)
end

print("CSPRNG cleanup spec passed (picked and both forced kernels)")

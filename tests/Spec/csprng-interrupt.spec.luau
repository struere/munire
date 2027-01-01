--!strict
-- A draw, reseed or wipe of the CSPRNG that stops partway, as by a script timeout, must leave
-- a generator that neither repeats output, nor returns erased bytes, nor refuses to work.
local Interrupt = require("../Harness/Interrupt")
local process = require("@lune/process")

local SEED = "fixed generator seed"
local KERNELS = { "native", "interpreted" }

local function fixture(mode: Interrupt.Mode?, kernel: string?): (any, any, any)
	local interrupts = Interrupt.new(mode)
	local module = interrupts.load("Csprng")
	module.useKernel(kernel)
	local generator = module.system.fromSeed(SEED)
	generator.nextBytes(5)
	return interrupts, module.system, generator
end

-- Stops `run` at call `at` of `controls`.
local function stop(controls, at: number, after: boolean, run: () -> ...any): string
	controls.begin(at, after)
	local ok, err = pcall(run)
	local _, name = controls.finish()
	assert(not ok and err == Interrupt.STOP, `call {at} was not stopped: {err}`)
	return name
end

local function length(controls, run: () -> ...any): number
	controls.begin(0)
	run()
	return (controls.finish())
end

local checked = 0
local cases = {}

-- After a draw stopped anywhere, the next bytes come from later in the same stream, past all that
-- earlier draws returned. They include no erased byte, as the stream would not match.
function cases.draws()
	local _, _, clean = fixture("clean")
	local stream = buffer.tostring(clean.nextBytes(12000))
	local draws: { [string]: (any) -> () } = {
		["nextBytes in one pool"] = function(gen)
			gen.nextBytes(40)
		end,
		["nextBytes to the end of a pool"] = function(gen)
			gen.nextBytes(987)
		end,
		["nextBytes over four pools"] = function(gen)
			gen.nextBytes(3100)
		end,
		nextNumber = function(gen)
			gen.nextNumber()
		end,
		nextInteger = function(gen)
			gen.nextInteger(1, 6)
		end,
		shuffle = function(gen)
			gen.shuffle({ 1, 2, 3, 4, 5 })
		end,
	}
	for name, draw in draws do
		for _, kernel in KERNELS do
			-- At the start of a pool, and with too little left for the next number.
			for _, before in { 0, 980 } do
				local function start(): (any, any)
					local probe, _, gen = fixture(nil, kernel)
					gen.nextBytes(before)
					return probe, gen
				end
				local counter, counted = start()
				local total = length(counter, function()
					draw(counted)
				end)
				for _, k in Interrupt.points(total, 120) do
					for _, after in { false, true } do
						local probe, gen = start()
						stop(probe, k, after, function()
							draw(gen)
						end)
						local found = string.find(stream, buffer.tostring(gen.nextBytes(32)), 1, true)
						assert(
							found and found > before,
							`{name} ({kernel} kernel, {before} bytes drawn) stopped at call {k} of {total}: `
								.. (if found then "repeated earlier output" else "returned bytes outside the stream")
						)
						checked += 1
					end
				end
			end
		end
	end
end

-- Only the refill that started counts, even when the request spans an entire interval.
function cases.batch()
	for _, kernel in KERNELS do
		local probe, system = fixture(nil, kernel)
		local runs = 0
		system.addEntropyProvider(function()
			runs += 1
			return "contribution"
		end)
		system.reseed()
		-- Allocate the output, then stop on the first key read.
		assert(stop(probe, 2, false, function()
			system.nextBytes(4096 * 992)
		end) == "readu32")
		system.nextBytes(4095 * 992)
		assert(runs == 1, `{kernel}: stopped batch counted refills that never started`)
		system.nextNumber()
		assert(runs == 2, `{kernel}: stopped refill did not count toward reseeding`)
		checked += 1
	end
end

-- The cursor may have advanced past bytes that a stopped draw didn't finish clearing.
function cases.wipeAfterStop()
	for _, kernel in KERNELS do
		local counter, _, sample = fixture(nil, kernel)
		local total = length(counter, function()
			sample.nextBytes(39)
		end)
		local probe, _, gen = fixture(nil, kernel)
		local module = probe.load("Csprng")
		local key, pool = module.inspect(gen)
		stop(probe, total, false, function()
			gen.nextBytes(39)
		end)
		gen.wipe()
		assert(buffer.tostring(pool) == string.rep("\0", 992), `{kernel}: wipe skipped retired pool bytes`)
		assert(buffer.tostring(key) == string.rep("\0", 32), `{kernel}: wipe left key bytes`)
		checked += 1
	end
end

-- The bytes a stopped draw had already taken are gone, and not replaced by zeros.
function cases.word()
	for at = 1, 3 do
		local probe, _, gen = fixture()
		local _, _, clean = fixture("clean")
		assert(stop(probe, at, true, gen.nextNumber) == (if at < 3 then "readu32" else "writef64"))
		if at == 3 then
			clean.nextNumber()
		end
		assert(gen.nextNumber() == clean.nextNumber(), `a number draw stopped at call {at} left a partly erased word`)
		checked += 1
	end
end

function cases.bytes()
	local probe, _, gen = fixture()
	local _, _, clean = fixture("clean")
	local name = stop(probe, 3, true, function()
		return gen.nextBytes(5)
	end)
	assert(name == "fill")
	clean.nextBytes(5)
	assert(
		buffer.tostring(gen.nextBytes(20)) == buffer.tostring(clean.nextBytes(20)),
		"a byte draw stopped after erasing its bytes returned them as zeros"
	)
	checked += 1
end

-- However little of a wipe ran, a seeded generator refuses every later call, and the system
-- generator reseeds before it returns anything.
function cases.wipe()
	for at = 1, 3 do
		for _, after in { false, true } do
			local probe, system, gen = fixture()
			stop(probe, at, after, gen.wipe)
			local ok, err = pcall(gen.nextBytes, 5)
			assert(
				not ok and string.find(tostring(err), "generator has been wiped", 1, true),
				"a stopped wipe left a seeded generator usable"
			)

			local runs = 0
			system.addEntropyProvider(function()
				runs += 1
				return "contribution"
			end)
			system.nextBytes(5)
			local seededRuns = runs
			stop(probe, at, after, system.wipe)
			assert(buffer.len(system.nextBytes(5)) == 5 and runs == seededRuns + 1, "a stopped wipe skipped the reseed")
			checked += 2
		end
	end
end

-- A reseed stopped at any buffer call, with a provider registered, leaves the system generator
-- working and its provider in use.
function cases.reseed()
	local probe, system = fixture()
	local runs = 0
	system.addEntropyProvider(function()
		runs += 1
		return buffer.fromstring("provider contribution")
	end)
	local total = length(probe, system.reseed)
	for _, k in Interrupt.points(total, 300) do
		for _, after in { false, true } do
			stop(probe, k, after, system.reseed)
			local ok, err = pcall(system.nextBytes, 5)
			assert(ok, `a reseed stopped at call {k} of {total} left the system generator refusing: {err}`)
			checked += 1
		end
	end
	local before = runs
	system.reseed()
	assert(runs == before + 1, "a stopped reseed lost the provider")
end

-- A stop around the provider itself: before it starts, after it returns, and after it yields.
function cases.provider()
	local resume = coroutine.resume
	for _, case in { "before", "returned", "raised", "yielded" } do
		local probe, system = fixture()
		local armed = false
		probe.coroutine.resume = function(thread: thread, ...)
			if armed and case == "before" then
				error(Interrupt.STOP, 0)
			end
			local result = table.pack(resume(thread, ...))
			if armed then
				error(Interrupt.STOP, 0)
			end
			return table.unpack(result, 1, result.n)
		end
		local refused = 0
		system.addEntropyProvider(function()
			-- The guard still holds for the provider and for what it calls.
			for _, run in { system.nextNumber, coroutine.wrap(system.nextNumber) } do
				local ok, err = pcall(run)
				if not ok and string.find(tostring(err), "cannot call the system generator", 1, true) then
					refused += 1
				end
			end
			if case == "raised" then
				error("provider failure")
			elseif case == "yielded" then
				coroutine.yield()
			end
			return "contribution"
		end)
		for name, run in
			{
				nextBytes = function()
					system.nextBytes(5)
				end,
				nextNumber = system.nextNumber,
				nextInteger = function()
					system.nextInteger(1, 6)
				end,
				shuffle = function()
					system.shuffle({ 1, 2, 3 })
				end,
				reseed = system.reseed,
				wipe = system.wipe,
			}
		do
			armed = true
			local ok, err = pcall(system.reseed)
			armed = false
			assert(not ok and err == Interrupt.STOP, `{case}: the reseed was not stopped`)
			local works, problem = pcall(run)
			assert(works, `{name} refused after a reseed stopped with its provider "{case}": {problem}`)
			refused = 0
			system.reseed()
			assert(refused == 2, `{case}: the provider could call the system generator`)
			checked += 1
		end
	end
end

local names = {}
for name in cases do
	table.insert(names, name)
end
table.sort(names)
for _, name in names do
	if not process.args[1] or process.args[1] == name then
		cases[name]()
	end
end
assert(checked > 0, "no such case")
print(`CSPRNG interruption spec passed ({checked} interruptions)`)

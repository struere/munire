--!strict
-- luau [--codegen] -O2 benchmarks/csprng-differential.luau [-a bench [rounds] [ms] [snapshot]]
-- Prepare build/pass15/base with the v0.3.0 source before running.
local candidate = require("../src/Csprng")
local mode, rounds, ms, snapshot = ...
local load = require
local baseline: typeof(candidate) = load("../build/pass15/" .. (snapshot or "base") .. "/Csprng")

local POOL = 992
local byteSizes = {
	0,
	1,
	3,
	4,
	7,
	8,
	31,
	32,
	33,
	63,
	64,
	65,
	991,
	992,
	993,
	1023,
	1024,
	1025,
	1983,
	1984,
	1985,
	2048,
	2976,
	4096,
	65536,
}
local ranges = {
	{ 0, 0 },
	{ 1, 100 },
	{ -2 ^ 20, 2 ^ 20 - 1 },
	{ -2 ^ 20, 2 ^ 20 },
	{ -11, 2 ^ 31 - 11 },
	{ 1, 2 ^ 32 },
	{ 0, 2 ^ 32 },
	{ 1, 2 ^ 40 },
	{ -2 ^ 52, 2 ^ 52 - 1 },
}

local function check()
	-- A deterministic 32-bit LCG only selects operations and inputs for the comparison.
	local state = 0x48089011
	local function pick(count: number): number
		state = (state * 1664525 + 1013904223) % 2 ^ 32
		return bit32.rshift(state, 8) % count + 1
	end
	local function sameBytes(a: buffer, b: buffer, label: string)
		assert(buffer.tostring(a) == buffer.tostring(b), label)
	end
	local function sameState(a: candidate.Random, b: candidate.Random, label: string)
		local aKey, aPool, aPos = baseline.inspect(a)
		local bKey, bPool, bPos = candidate.inspect(b)
		assert(aPos == bPos, `{label}, pool cursor`)
		sameBytes(aKey, bKey, `{label}, key`)
		sameBytes(aPool, bPool, `{label}, pool`)
	end
	for case = 1, 8 do
		local seed = string.rep(string.char(case), case * 11)
		local a, b = baseline.system.fromSeed(seed), candidate.system.fromSeed(seed)
		for step = 1, 600 do
			local label = `seed {case}, step {step}`
			local operation = pick(12)
			if step <= #byteSizes or operation <= 5 then
				local n = byteSizes[if step <= #byteSizes then step else pick(#byteSizes)]
				sameBytes(a.nextBytes(n), b.nextBytes(n), `{label}, nextBytes({n})`)
			elseif operation <= 7 then
				assert(a.nextNumber() == b.nextNumber(), `{label}, nextNumber`)
			elseif operation <= 10 then
				local bounds = ranges[pick(#ranges)]
				assert(
					a.nextInteger(bounds[1], bounds[2]) == b.nextInteger(bounds[1], bounds[2]),
					`{label}, nextInteger`
				)
			elseif operation == 11 then
				local x, y = {}, {}
				for i = 1, pick(98) - 1 do
					x[i], y[i] = i, i
				end
				a.shuffle(x)
				b.shuffle(y)
				for i, item in x do
					assert(item == y[i], `{label}, shuffle`)
				end
			else
				local entropy = buffer.fromstring(string.rep(string.char(pick(256) - 1), pick(129) - 1))
				a.reseed(entropy)
				b.reseed(entropy)
			end
			sameState(a, b, label)
		end
		a.wipe()
		b.wipe()
	end
	local a, b = baseline.system.fromSeed("alignment sweep"), candidate.system.fromSeed("alignment sweep")
	for consumed = 1, POOL - 1 do
		local rem = POOL - consumed
		for _, n in { rem + POOL, rem + POOL + 1 } do
			a.reseed("")
			b.reseed("")
			local label = `unaligned refill after {consumed} bytes, nextBytes({n})`
			sameBytes(a.nextBytes(consumed), b.nextBytes(consumed), `{label}, prefix`)
			sameState(a, b, `{label}, before refill`)
			sameBytes(a.nextBytes(n), b.nextBytes(n), label)
			sameState(a, b, label)
		end
	end
	a.wipe()
	b.wipe()
end

type Draw = () -> any
local function benchmark(rounds: number, seconds: number)
	local a, b = baseline.system.fromSeed("csprng benchmark"), candidate.system.fromSeed("csprng benchmark")
	local function measure(draw: Draw, batch: number): number
		local start = os.clock()
		local elapsed = 0
		local count = 0
		repeat
			for _ = 1, batch do
				draw()
			end
			count += batch
			elapsed = os.clock() - start
		until elapsed >= seconds
		return 1e9 * elapsed / count
	end
	local function median(values: { number }): number
		table.sort(values)
		return (values[math.floor((#values + 1) / 2)] + values[math.ceil((#values + 1) / 2)]) / 2
	end
	local function compare(label: string, drawA: Draw, drawB: Draw, batch: number)
		measure(drawA, batch)
		measure(drawB, batch)
		local from, to, ratios = {}, {}, {}
		for i = 1, rounds do
			if i % 2 == 1 then
				from[i] = measure(drawA, batch)
				to[i] = measure(drawB, batch)
			else
				to[i] = measure(drawB, batch)
				from[i] = measure(drawA, batch)
			end
			ratios[i] = from[i] / to[i]
		end
		local aMedian, bMedian, ratio = median(from), median(to), median(ratios)
		print(string.format("%s,%.1f,%.1f,%.4f,%.4f,%.4f", label, aMedian, bMedian, ratio, ratios[1], ratios[#ratios]))
	end
	print("operation,baseline_ns,candidate_ns,median_ratio,min_ratio,max_ratio")
	for _, size in { 32, 64, 1024, 65536 } do
		compare(`nextBytes {size}`, function()
			return a.nextBytes(size)
		end, function()
			return b.nextBytes(size)
		end, if size < 1024 then 128 else 8)
	end
	compare("nextNumber", a.nextNumber, b.nextNumber, 128)
	for _, max in { 100, 2 ^ 40 } do
		compare(`nextInteger 1..{max}`, function()
			return a.nextInteger(1, max)
		end, function()
			return b.nextInteger(1, max)
		end, 128)
	end
end

check()
print("CSPRNG differential passed (4,800 mixed operations and 1,982 unaligned refill cases)")
if mode == "bench" then
	benchmark(tonumber(rounds) or 11, (tonumber(ms) or 35) / 1000)
end

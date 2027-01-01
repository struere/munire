--!strict
-- Loads modules with a `buffer` library that can stop a call at a chosen buffer operation, as
-- a script timeout could, or fill every module's scratch with junk. Lune only.
--
-- Modes of `new`:
--   nil           every buffer function counts, and `begin(k)` makes the k-th one raise
--   "allocation"  the same for buffer.create alone, which leaves the rest at native speed
--   "poison"      records which bytes of the buffers a module keeps are written by later calls,
--                 so that `poison` can overwrite exactly those
--   "clean"       the real library
local fs = require("@lune/fs")
local luau = require("@lune/luau")

type Chunk = (any, (string) -> any, typeof(os), typeof(coroutine)) -> any
export type Mode = "clean" | "allocation" | "poison"

local chunks: { [string]: Chunk } = {}
local STOP = "injected buffer interruption"

local WRITE_SIZES = {
	writei8 = 1,
	writeu8 = 1,
	writei16 = 2,
	writeu16 = 2,
	writei32 = 4,
	writeu32 = 4,
	writef32 = 4,
	writef64 = 8,
}

-- How many bytes a call to `name` writes at offset `at` of its first argument.
local function written(name: string, b: buffer, at: number, c: any, d: any, e: any): (number, number)
	if WRITE_SIZES[name] then
		return at, WRITE_SIZES[name]
	elseif name == "fill" then
		return at, d or buffer.len(b) - at
	elseif name == "copy" then
		return at, e or buffer.len(c) - (d or 0)
	elseif name == "writestring" then
		return at, d or #c
	elseif name == "writebits" then
		return at // 8, (at + c - 1) // 8 - at // 8 + 1
	end
	return 0, 0
end

local function new(mode: Mode?)
	local count, failAt, active, failAfter = 0, 0, false, false
	local lastCall = ""
	local sites: { [string]: { first: number, last: number } }? = nil
	-- Poison mode: every buffer made before `track`, then a byte mask for each one written after.
	local owned: { [buffer]: boolean } = {}
	local masks: { [buffer]: buffer } = {}
	local tracking = false
	local ranges: { { buffer: buffer, at: number, size: number } }? = nil

	local function step(name: string, fn: (...any) -> any, a: any, b: any, c: any, d: any, e: any)
		count += 1
		if sites then
			local source, line = debug.info(3, "sl")
			local key = source .. ":" .. line .. name
			local site = sites[key]
			if site then
				site.last = count
			else
				sites[key] = { first = count, last = count }
			end
		end
		if count == failAt then
			lastCall = name
			if failAfter then
				fn(a, b, c, d, e)
			end
			error(STOP, 0)
		end
	end

	local buffers: any = buffer
	if mode ~= "clean" then
		buffers = table.clone(buffer :: any)
		for key, fn in buffer :: any do
			local name = key :: string
			if mode == "allocation" and name ~= "create" then
				continue
			elseif mode == "poison" then
				if name == "create" or name == "fromstring" then
					buffers[name] = function(a)
						local made = fn(a)
						if not tracking then
							owned[made] = true
						end
						return made
					end
				elseif string.match(name, "^write") or name == "fill" or name == "copy" then
					buffers[name] = function(a, b, c, d, e)
						if tracking and not ranges and owned[a] then
							local mask = masks[a]
							if not mask then
								mask = buffer.create(buffer.len(a))
								masks[a] = mask
							end
							local at, size = written(name, a, b, c, d, e)
							buffer.fill(mask, at, 1, size)
						end
						return fn(a, b, c, d, e)
					end
				end
				continue
			end
			-- No buffer function takes more than five arguments, and all take nil for absent.
			buffers[name] = function(a, b, c, d, e)
				if active then
					step(name, fn, a, b, c, d, e)
				end
				return fn(a, b, c, d, e)
			end
		end
	end

	-- Equal elapsed times give the first-use probes reproducible call counts.
	local clock = 0
	local testOs = table.clone(os)
	testOs.clock = function(): number
		clock += 1
		return clock
	end
	testOs.time = function(): number
		return 1
	end

	-- A spec can replace these functions to stop a call that runs a coroutine.
	local testCoroutine = table.clone(coroutine)

	local modules: { [string]: any } = {}
	local function load(name: string): any
		if not modules[name] then
			local path = "src/" .. name .. ".luau"
			local cacheKey = (if mode == "allocation" or mode == "clean" then mode else "all") .. "/" .. path
			local chunk = chunks[cacheKey]
			if not chunk then
				local source = fs.readFile(path)
				local at = 1
				while string.sub(source, at, at + 2) == "--!" do
					at = assert(string.find(source, "\n", at, true)) + 1
				end
				-- Bind before module initialization, preserving the compiler directives.
				-- A custom environment disables codegen in Lune.
				local body = string.sub(source, at)
				local binding = "local buffer, require, os, coroutine = ... "
				if mode == "allocation" then
					-- Keep ordinary buffer reads and writes eligible for native fastcalls.
					body = string.gsub(body, "%f[%w_]buffer%.create%f[^%w_]", "interruptCreate")
					binding = "local interruptCreate, require, os, coroutine = ... "
				elseif mode == "clean" then
					binding = "local _, require, os, coroutine = ... "
				end
				chunk = luau.load(
					luau.compile(string.sub(source, 1, at - 1) .. binding .. body, { optimizationLevel = 2 }),
					{ debugName = path, codegenEnabled = true }
				) :: Chunk
				chunks[cacheKey] = chunk
			end
			modules[name] = chunk(if mode == "allocation" then buffers.create else buffers, function(p: string)
				return load(assert(string.match(p, "^%./(%w+)$") or string.match(p, "^@self/(%w+)$")))
			end, testOs, testCoroutine)
		end
		return modules[name]
	end

	-- Stops at call `at`, before it runs or, with `after`, once it has. `at` 0 only counts, and
	-- then `record` also notes the first and last call from every line of source.
	local function begin(at: number, after: boolean?, record: boolean?)
		count, failAt, active = 0, at, true
		lastCall = ""
		failAfter = after == true
		sites = if record then {} else nil
	end

	local function finish(): (number, string)
		active = false
		return count, lastCall
	end

	local function visited(): { number }
		local result = {}
		for _, site in assert(sites) do
			table.insert(result, site.first)
			if site.last ~= site.first then
				table.insert(result, site.last)
			end
		end
		table.sort(result)
		return result
	end

	-- Poison mode. Buffers made from here on belong to calls, not to the module.
	local function track()
		tracking = true
	end

	-- Overwrites every byte that calls since `track` wrote in a buffer the module still had from
	-- before it. Bytes never written are constants or padding. Returns how many bytes that is.
	-- The first call settles which bytes those are.
	local function poison(value: number): number
		local list = ranges
		if not list then
			list = {}
			for b, mask in masks do
				local i, size = 0, buffer.len(b)
				while i < size do
					local from = i
					while i < size and buffer.readu8(mask, i) == 1 do
						i += 1
					end
					if i > from then
						table.insert(list, { buffer = b, at = from, size = i - from })
					end
					i += 1
				end
			end
			ranges = list
		end
		local total = 0
		for _, range in list do
			buffer.fill(range.buffer, range.at, value, range.size)
			total += range.size
		end
		return total
	end

	return {
		load = load,
		begin = begin,
		finish = finish,
		visited = visited,
		track = track,
		poison = poison,
		coroutine = testCoroutine,
	}
end

-- At most `cap` of the calls 1 to `total`, or all of them if they are that few. A tenth each are
-- the first and last calls, half are the first and last call from lines of source, spread
-- evenly over `sites`, and the rest are spread evenly by call index.
local function points(total: number, cap: number, sites: { number }?): { number }
	local chosen: { [number]: boolean } = {}
	if total <= cap then
		for k = 1, total do
			chosen[k] = true
		end
	else
		local edge = math.ceil(cap / 10)
		for k = 1, edge do
			chosen[k] = true
			chosen[total - k + 1] = true
		end
		if sites and #sites > 0 then
			local wanted = math.min(cap // 2, #sites)
			for i = 1, wanted do
				chosen[sites[(i * #sites) // wanted]] = true
			end
		end
		local used = 0
		for _ in chosen do
			used += 1
		end
		local rest = math.max(cap - used, 0)
		for i = 1, rest do
			chosen[(i * total) // (rest + 1) + 1] = true
		end
	end
	local result = {}
	for k in chosen do
		table.insert(result, k)
	end
	table.sort(result)
	return result
end

return { new = new, points = points, STOP = STOP }

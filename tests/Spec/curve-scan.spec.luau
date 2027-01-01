--!strict
-- Observe the reads, including those multiplied by zero. The same instrumentation
-- runs on minified modules, without relying on the names of local variables.
local fs = require("@lune/fs")
local luau = require("@lune/luau")

local function checkKernel(name: string)
	local vectors = name == "interpreted"
	local width = if vectors then 192 else 288
	local tables = 0
	local initial: buffer? = nil
	local packed: { [buffer]: number } = {}
	local reads: { number } = {}
	local scratch: { buffer } = {}
	local recording = false
	local buffers = table.clone(buffer)
	buffers.create = function(size: number): buffer
		local result = buffer.create(size)
		if recording then
			table.insert(scratch, result)
		elseif size == 1536 then
			initial = result
		elseif size == 2304 then
			tables += 1
			packed[result] = tables
		end
		return result
	end
	buffers.readf64 = function(b: buffer, offset: number): number
		if recording then
			if b == initial then
				table.insert(reads, 1 + offset / 8)
			elseif packed[b] then
				table.insert(reads, 193 + (packed[b] - 1) * width + offset / 8)
			end
		end
		return buffer.readf64(b, offset)
	end
	local arrays: any = table.clone(table)
	arrays.create = function(size: number, value: any): any
		local data = table.create(size, value)
		if size ~= 192 then
			return data
		end
		tables += 1
		local base = 192 + (tables - 1) * width
		return setmetatable({}, {
			__newindex = data,
			__index = function(_, index: number)
				if recording then
					table.insert(reads, base + index)
				end
				return data[index]
			end,
		})
	end

	local modules: { [string]: any } = {}
	local function load(module: string): any
		if not modules[module] then
			local env: { [string]: any } = { buffer = buffers }
			if module == "Edwards25519" then
				env.table = arrays
			end
			env.require = function(path: string)
				return load(assert(string.match(path, "^%./(%w+)$")) :: string)
			end
			local path = `src/{module}.luau`
			modules[module] = luau.load(fs.readFile(path), { debugName = path, environment = env })()
		end
		return modules[module]
	end
	local Edwards = load("Edwards25519")
	local Field = load("Field25519")
	load("Invert25519").forceKernel(name)
	local scalar = buffer.create(32)
	Edwards.wipePoint(Edwards.multiplyBase(scalar))
	Edwards.wipe()
	assert(initial and tables == 25, `{name} table layout`)
	local expected: { number }? = nil
	for _, fill in { 0, 1, 85, 170, 254, 255 } do
		buffer.fill(scalar, 0, fill)
		local inverse = Field.element()
		reads, scratch = {}, {}
		recording = true
		local point = Edwards.multiplyBase(scalar)
		Field.invert(inverse, point.z)
		Edwards.wipePoint(point)
		Edwards.wipe()
		recording = false
		-- Each of the four initial points once, then all 25 tables twice.
		assert(#reads == 192 + 2 * 25 * width, `{name} scan length`)
		local counts: { number } = table.create(192 + 25 * width, 0)
		for i, index in reads do
			counts[index] += 1
			assert(not expected or expected[i] == index, `{name} changed read {i}`)
		end
		for i, count in counts do
			assert(count == (if i <= 192 then 1 else 2), `{name} read count at {i}`)
		end
		expected = reads
		assert(#scratch >= 6, `{name} missing scratch observations`)
		for _, b in scratch do
			assert(
				buffer.tostring(b) == string.rep("\0", buffer.len(b)),
				`{name} dirty scratch of {buffer.len(b)} bytes`
			)
		end
	end
end

checkKernel("native")
checkKernel("interpreted")
print("curve scans and scratch passed")

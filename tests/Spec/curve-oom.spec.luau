--!strict
-- Fail each allocation of Ed25519 signing and key generation and of X25519 in turn, under
-- both curve kernels. However far a call got, every buffer the curve modules made at load
-- must be as it was before the call, and later calls must still give the same results.
local fs = require("@lune/fs")
local luau = require("@lune/luau")

local function hex(b: buffer): string
	return (string.gsub(buffer.tostring(b), ".", function(c)
		return string.format("%02x", string.byte(c))
	end))
end

local function checkKernel(kernel: string): number
	local owned: { { name: string, buf: buffer } } = {}
	local loading = ""
	local counting, count, failAt = false, 0, 0
	local buffers = table.clone(buffer)
	buffers.create = function(size: number): buffer
		if counting then
			count += 1
			if count == failAt then
				error("injected allocation failure")
			end
		end
		local b = buffer.create(size)
		if loading ~= "" then
			table.insert(owned, { name = loading, buf = b })
		end
		return b
	end
	local modules: { [string]: any } = {}
	local function load(name: string): any
		if not modules[name] then
			local previous = loading
			loading = name
			local path = `src/{name}.luau`
			modules[name] = luau.load(fs.readFile(path), {
				debugName = path,
				environment = {
					buffer = buffers,
					require = function(p: string)
						return load(assert(string.match(p, "^%./(%w+)$")) :: string)
					end,
				},
			})()
			loading = previous
		end
		return modules[name]
	end
	local Ed = load("Ed25519")
	local X = load("X25519")
	local Encoding = load("Encoding")
	load("Invert25519").forceKernel(kernel)
	local seed = assert(Encoding.unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
	local peer = assert(Encoding.unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
	local message = buffer.fromstring("message")
	local ops: { { name: string, run: () -> buffer } } = {
		{
			name = "Ed25519.sign",
			run = function()
				return Ed.sign(seed, message)
			end,
		},
		{
			name = "Ed25519.publicKey",
			run = function()
				return Ed.publicKey(seed)
			end,
		},
		{
			name = "X25519.publicKey",
			run = function()
				return X.publicKey(seed)
			end,
		},
		{
			name = "X25519.sharedSecret",
			run = function()
				return X.sharedSecret(seed, peer)
			end,
		},
	}
	-- Build the lazy tables first, so each later allocation belongs to the call itself.
	local expected: { string } = {}
	for i, op in ops do
		expected[i] = hex(op.run())
	end
	local snapshot: { string } = {}
	for i, entry in owned do
		snapshot[i] = buffer.tostring(entry.buf)
	end
	local checked = 0
	for i, op in ops do
		counting, count, failAt = true, 0, 0
		op.run()
		counting = false
		local total = count
		assert(total > 0, `{op.name} allocates nothing`)
		for k = 1, total do
			counting, count, failAt = true, 0, k
			local ok, err = pcall(op.run)
			counting, failAt = false, 0
			assert(not ok and string.find(tostring(err), "injected allocation failure", 1, true), `{op.name} #{k}`)
			for j, entry in owned do
				if buffer.tostring(entry.buf) ~= snapshot[j] then
					error(`{kernel}: {op.name} failing at allocation {k} of {total} left {entry.name} scratch dirty`)
				end
			end
			checked += 1
		end
		assert(hex(op.run()) == expected[i], `{kernel}: {op.name} changed after failures`)
	end
	return checked
end

local checked = checkKernel("native") + checkKernel("interpreted")
print(`curve allocation failures passed ({checked} failures)`)

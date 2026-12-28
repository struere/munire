--!strict
-- Build with darklua process src build/rw-min -c .darklua.json5 before running.
local source = require("../src")
local load = require
local compact: typeof(source) = load("../build/rw-min")
local key = buffer.create(32)
buffer.fill(key, 0, 7)
local pk = source.ed25519.publicKey(key)
local peer = source.x25519.publicKey(string.rep("p", 32))

type Run = () -> any
local function sample(run: Run): number
	local start, n = os.clock(), 0
	repeat
		run()
		n += 1
	until os.clock() - start >= 0.1
	return (os.clock() - start) * 1e9 / n
end

local function compare(name: string, bytes: number, make: (typeof(source)) -> Run)
	local a, b = make(source), make(compact)
	local left, right = a(), b()
	if type(left) == "buffer" then
		assert(buffer.tostring(left) == buffer.tostring(right))
	else
		assert(left == true and right == true)
	end
	sample(a)
	sample(b)
	local x, y = {}, {}
	for i = 1, 15 do
		if i % 2 == 0 then
			x[i], y[i] = sample(a), sample(b)
		else
			y[i], x[i] = sample(b), sample(a)
		end
	end
	local results: { [string]: { number } } = { source = x, minified = y }
	for library, values in results do
		table.sort(values)
		print(
			string.format(
				"%s,%d,%s,15,%.1f,%.1f,%.1f,%.1f,%.1f",
				name,
				bytes,
				library,
				values[1],
				(values[4] + values[5]) / 2,
				values[8],
				(values[11] + values[12]) / 2,
				values[15]
			)
		)
	end
end
print("operation,bytes,library,rounds,min_ns,q1_ns,median_ns,q3_ns,max_ns")
compare("Ed25519 public key", 0, function(m)
	return function()
		return m.ed25519.publicKey(key)
	end
end)
compare("X25519 public key", 0, function(m)
	return function()
		return m.x25519.publicKey(key)
	end
end)
compare("X25519 shared secret", 0, function(m)
	return function()
		return assert(m.x25519.sharedSecret(key, peer))
	end
end)
for _, size in { 0, 64, 1024, 65536 } do
	local message = buffer.create(size)
	local signature = source.ed25519.sign(key, message)
	compare("Ed25519 sign", size, function(m)
		return function()
			return m.ed25519.sign(key, message)
		end
	end)
	compare("Ed25519 verify", size, function(m)
		return function()
			return m.ed25519.verify(pk, message, signature)
		end
	end)
	compare("Warmed verify", size, function(m)
		local verify = assert(m.ed25519.prepare(pk))
		return function()
			return verify(message, signature)
		end
	end)
end

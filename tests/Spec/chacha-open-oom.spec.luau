--!strict
-- A valid tag is followed by an allocation. If it fails, neither the Poly1305
-- work buffer nor the shared XChaCha subkey should retain a secret.
local Loader = require("../Harness/Loader")
local buffers = table.clone(buffer)
local failSize: number? = nil
local loading = true
local shared: { buffer } = {}
buffers.create = function(size: number): buffer
	if size == failSize then
		error("injected output allocation failure", 0)
	end
	local b = buffer.create(size)
	if loading and size ~= 12 then -- SUBNONCE is public
		table.insert(shared, b)
	end
	return b
end
local import = Loader.new({ buffer = buffers })
local cipher = import("ChaCha20Poly1305")
loading = false
assert(#shared == 3)
local envelope = import("Envelope")
local key = buffer.fromstring(string.rep("k", 32))
local aad = buffer.fromstring("associated data")
local failures = {}

local function fail(label: string, size: number, run: () -> buffer?)
	failSize = size
	local ok, err = pcall(run)
	failSize = nil
	assert(not ok and err == "injected output allocation failure", label)
	for _, b in shared do
		if buffer.tostring(b) ~= string.rep("\0", buffer.len(b)) then
			table.insert(failures, `{label} left {buffer.len(b)} bytes of shared scratch dirty`)
		end
	end
end

for _, size in { 256, 257 } do
	local message = buffer.fromstring(string.rep("m", size))
	local function check(label: string, sealed: buffer, open: (buffer) -> buffer?)
		if label == "xopen" then
			fail("private subkey", 32, function()
				return open(sealed)
			end)
		end
		fail(label, size, function()
			return open(sealed)
		end)
		assert(buffer.tostring(assert(open(sealed))) == buffer.tostring(message), label)
		local last = buffer.len(sealed) - 1
		buffer.writeu8(sealed, last, bit32.bxor(buffer.readu8(sealed, last), 1))
		failSize = size
		assert(open(sealed) == nil, label)
		failSize = nil
	end
	for _, pair in { { "seal", "open" }, { "seal8", "open8" }, { "seal12", "open12" }, { "xseal", "xopen" } } do
		local nonce = buffer.create(if pair[1] == "xseal" then 24 else 12)
		check(pair[2], cipher[pair[1]](key, nonce, message, aad), function(sealed)
			return cipher[pair[2]](key, nonce, sealed, aad)
		end)
	end
	check("envelope", envelope.seal(key, message, aad, buffer.create(24)), function(sealed)
		return envelope.open(key, sealed, aad)
	end)
end
fail("poly1305", 16, function()
	return cipher.poly1305(key, buffer.create(32))
end)
assert(#failures == 0, table.concat(failures, "\n"))
print("ChaCha and Envelope allocation failures passed")

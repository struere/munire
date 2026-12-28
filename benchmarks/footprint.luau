--!strict
-- Prints what loading one library costs, then what its calls allocate, as CSV. Loading can only
-- be measured once per process, so run it once for each library:
--   luau [--codegen] -O2 benchmarks/footprint.luau -a <munire|original|previous> [cold]
local arguments: { string? } = { ... }
local library = arguments[1] or "munire"
local load = require

collectgarbage("collect")
local before = gcinfo()
local start = os.clock()
local Munire: any = load(if library == "munire" then "../src" else "../build/" .. library)
local loaded = os.clock() - start
print("library,measure,value")
print(string.format("%s,load ms,%.3f", library, loaded * 1000))
collectgarbage("collect")
print(`{library},retained KiB after load,{gcinfo() - before}`)

local key, nonce, data = buffer.create(32), buffer.create(12), buffer.create(1024)
buffer.fill(key, 0, 7)
local public, signature = nil, nil
local first: { { any } } = {
	{
		"ed25519.publicKey",
		function()
			public = Munire.ed25519.publicKey(key)
		end,
	},
	{
		"ed25519.sign",
		function()
			signature = Munire.ed25519.sign(key, data)
		end,
	},
	{
		"ed25519.verify",
		function()
			Munire.ed25519.verify(public, data, signature)
		end,
	},
	{
		"x25519.sharedSecret",
		function()
			Munire.x25519.sharedSecret(key, public)
		end,
	},
	{
		"sha256",
		function()
			Munire.sha256(data)
		end,
	},
	{
		"sha512",
		function()
			Munire.sha512(data)
		end,
	},
	{
		"blake3",
		function()
			Munire.blake3(data)
		end,
	},
	{
		"hmacSha256",
		function()
			Munire.hmacSha256(key, data)
		end,
	},
	{
		"hkdfSha256",
		function()
			Munire.hkdfSha256(key, nil, nil, 64)
		end,
	},
	{
		"chacha20poly1305.seal",
		function()
			Munire.chacha20poly1305.seal(key, nonce, data)
		end,
	},
	{
		"aesgcm.seal",
		function()
			Munire.aesgcm.seal(key, nonce, data)
		end,
	},
	{
		"crc32",
		function()
			Munire.checksum.crc32(data)
		end,
	},
	{
		"unbase64",
		function()
			Munire.encoding.unbase64("TXVuaXJl")
		end,
	},
}
for _, entry in first do
	local at = os.clock()
	entry[2]()
	print(string.format("%s,first %s us,%.1f", library, entry[1], (os.clock() - at) * 1e6))
end
collectgarbage("collect")
print(`{library},retained KiB after first calls,{gcinfo() - before}`)

if Munire.ed25519.prepare then
	local heap = gcinfo()
	local startPrepare = os.clock()
	local verify = assert(Munire.ed25519.prepare(public))
	local prepared = os.clock()
	local afterPrepare = gcinfo()
	assert(verify(data, signature))
	local verified = os.clock()
	local afterVerify = gcinfo()
	print(string.format("%s,first prepare us,%.1f", library, (prepared - startPrepare) * 1e6))
	print(string.format("%s,first prepared verify us,%.1f", library, (verified - prepared) * 1e6))
	print(`{library},sampled heap growth KiB during setup,{math.max(afterPrepare, afterVerify) - heap}`)
	collectgarbage("collect")
	print(`{library},retained KiB with verifier and base table,{gcinfo() - heap}`)
	first[#first + 1] = {
		"prepared verify",
		function()
			assert(verify(data, signature))
		end,
	}
end

-- Repeated process launches can skip the unrelated allocation workload.
if arguments[2] == "cold" then
	return
end

-- The collector may run in the middle, which makes the count drop, so keep the largest growth.
for _, entry in first do
	local most = 0
	for _ = 1, 20 do
		collectgarbage("collect")
		local from = gcinfo()
		for _ = 1, 64 do
			entry[2]()
		end
		most = math.max(most, gcinfo() - from)
	end
	print(string.format("%s,allocated bytes per %s,%.0f", library, entry[1], most * 1024 / 64))
end

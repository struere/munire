--!strict
-- Public GCM always starts at 2 and cannot reach counter wrap with Luau buffers.
-- Exercise inc32 on the private kernels without changing their shipped API.
local fs = require("@lune/fs")
local luau = require("@lune/luau")

local function source(name: string): string
	local text = fs.readFile("src/" .. name .. ".luau")
	-- A backwards page step could otherwise run billions of blocks in a regression.
	local checked, count =
		string.gsub(text, "block = pageEnd", "assert(pageEnd > block, 'CTR page went backwards') block = pageEnd")
	assert(count == 1)
	return checked
end

local companion = luau.load(source("AesGcmInterpreted"))()
local code, count = string.gsub(
	source("AesGcm"),
	"return table.freeze%(%{",
	[[
return table.freeze({
	ctr = function(key, nonce, start, data)
		local last = expandKey(key)
		local out = buffer.create(buffer.len(data))
		xorBlocks(W_SCRATCH, last, nonce, start, data, out, buffer.len(data) // 16)
		for at = 0, buffer.len(data) - 16, 16 do
			local words = { aesEncryptBlock(W_SCRATCH, last, readu32(nonce, 0), readu32(nonce, 4),
				readu32(nonce, 8), byteswap((start + at // 16) %% 0x100000000)) }
			for i, word in words do
				local off = at + (i - 1) * 4
				assert(readu32(out, off) == bxor(word, readu32(data, off)), "CTR block mismatch")
			end
		end
		buffer.fill(W_SCRATCH, 0, 0)
	end,
]]
)
assert(count == 1)
local aes = luau.load(code, {
	environment = {
		require = function(path: string)
			assert(path == "./AesGcmInterpreted")
			return companion
		end,
	},
})()

local nonce = buffer.fromstring("counter-test")
local data = buffer.create(16 * 515)
for i = 0, buffer.len(data) - 1 do
	buffer.writeu8(data, i, i * 17 + 91)
end
local blocks = 0
for _, kernel in { "native", "interpreted" } do
	aes.useKernel(kernel)
	for _, size in { 16, 24, 32 } do
		local key = buffer.fromstring(string.rep("a", size))
		for _, start in { 2, 255, 0xffff, 0xffffff, 0xfffffeff, 0xfffffffe, 0xffffffff } do
			aes.ctr(key, nonce, start, data)
			blocks += buffer.len(data) // 16
		end
	end
end
print(`aesgcm counter spec passed ({blocks} blocks)`)

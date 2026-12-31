--!strict
-- Checks both Base64 / Base64url kernels in src/Encoding.luau: the native buffer kernel
-- and the interpreter-shaped string.byte + array-table kernel. Both must match RFC 4648,
-- agree on every output, error message and rejection rule, and round-trip across every
-- batch boundary (12, 48 for encode; 16, 64 for decode). With no kernel forced,
-- the first call through any entry point must pick one.

local Encoding = require("../../src/Encoding")
local Munire = require("../../src")

local KERNELS = { "native", "interpreted" }

local function makeData(length: number, mode: number): buffer
	local data = buffer.create(length)
	if mode == 1 then
		for i = 0, length - 1 do
			buffer.writeu8(data, i, (i * 37 + 13) % 256)
		end
	elseif mode == 2 then
		buffer.fill(data, 0, 0xff)
	elseif mode == 3 then
		for i = 0, length - 1 do
			buffer.writeu8(data, i, 32 + i % 95)
		end
	end
	return data
end

local function mutateAt(text: string, pos: number, byteVal: number): string
	return string.sub(text, 1, pos - 1) .. string.char(byteVal) .. string.sub(text, pos + 1)
end

local function callResult(fn: (string) -> (buffer?, string?), text: string): (boolean, string)
	local out, problem = fn(text)
	if out then
		return true, buffer.tostring(out)
	end
	return false, problem or ""
end

local function assertAgreeDecode(name: string, getFn: () -> (string) -> (buffer?, string?), text: string)
	Encoding.useKernel("native")
	local okN, resN = callResult(getFn(), text)
	Encoding.useKernel("interpreted")
	local okI, resI = callResult(getFn(), text)
	assert(okN == okI, `{name} kernel disagreement (ok={okN} vs {okI}) on len={#text}`)
	assert(resN == resI, `{name} kernel disagreement on len={#text}: {resN} vs {resI}`)
end

local function getStd(): (string) -> (buffer?, string?)
	return Encoding.unbase64
end

local function getUrl(): (string) -> (buffer?, string?)
	return Encoding.unbase64url
end

-- 1. RFC 4648 vectors through the public entry under each kernel.
for _, name in KERNELS do
	Encoding.useKernel(name)
	assert(Encoding.kernel() == name, `useKernel did not select {name}`)
	assert(Munire.encoding.base64("") == "", `{name}: base64("")`)
	assert(Munire.encoding.base64("f") == "Zg==", `{name}: base64("f")`)
	assert(Munire.encoding.base64("fo") == "Zm8=", `{name}: base64("fo")`)
	assert(Munire.encoding.base64("foobar") == "Zm9vYmFy", `{name}: base64("foobar")`)
	assert(buffer.tostring(Munire.encoding.unbase64("Zg==")) == "f", `{name}: unbase64("Zg==")`)
	assert(Munire.encoding.base64url("f") == "Zg", `{name}: base64url("f")`)
	assert(Munire.encoding.base64url("fo") == "Zm8", `{name}: base64url("fo")`)
	assert(buffer.tostring(Munire.encoding.unbase64url("Zg")) == "f", `{name}: unbase64url("Zg")`)
end

-- 2. Encode/decode agreement and round-trips across all batch and remainder boundaries.
local lengths: { number } = {}
for len = 0, 200 do
	table.insert(lengths, len)
end
for _, len in { 255, 256, 257, 384, 512, 1024, 1025, 4096, 4097 } do
	table.insert(lengths, len)
end

for _, len in lengths do
	for mode = 0, if len <= 200 then 3 else 1 do
		local data = makeData(len, mode)
		local raw = buffer.tostring(data)

		Encoding.useKernel("native")
		local b64N = Encoding.base64(data)
		local b64uN = Encoding.base64url(data)
		local decN, errN = Encoding.unbase64(b64N)
		local decuN, erruN = Encoding.unbase64url(b64uN)
		assert(decN and buffer.tostring(decN) == raw, `native unbase64 round-trip len={len}: {errN}`)
		assert(decuN and buffer.tostring(decuN) == raw, `native unbase64url round-trip len={len}: {erruN}`)

		Encoding.useKernel("interpreted")
		local b64I = Encoding.base64(data)
		local b64uI = Encoding.base64url(data)
		assert(b64N == b64I, `base64 mismatch len={len} mode={mode}`)
		assert(b64uN == b64uI, `base64url mismatch len={len} mode={mode}`)
		local decI, errI = Encoding.unbase64(b64I)
		local decuI, erruI = Encoding.unbase64url(b64uI)
		assert(decI and buffer.tostring(decI) == raw, `interpreted unbase64 round-trip len={len}: {errI}`)
		assert(decuI and buffer.tostring(decuI) == raw, `interpreted unbase64url round-trip len={len}: {erruI}`)
	end
end

-- 3. Strict rejection and exact error-position agreement across 16/64/128 boundaries.
local PROBE_BYTES = { 0, 1, 9, 10, 13, 32, 33, 43, 45, 47, 61, 95, 122, 123, 127, 128, 255 }
for _, len in { 2, 3, 4, 6, 7, 8, 12, 15, 16, 18, 19, 20, 64, 66, 67, 68, 128, 130, 131, 132, 196 } do
	local base = string.rep("A", len)
	local stdCases: { string } = {}
	if len % 4 == 0 then
		table.insert(stdCases, base)
		table.insert(stdCases, string.sub(base, 1, len - 1) .. "=")
		table.insert(stdCases, string.sub(base, 1, len - 2) .. "==")
	end
	local positions: { number } = { 1, 2, 3, 4, 15, 16, 17, 63, 64, 65, 127, 128, 129, len - 2, len - 1, len }
	local seen: { [number]: boolean } = {}
	for _, pos in positions do
		if pos >= 1 and pos <= len and not seen[pos] then
			seen[pos] = true
			for _, byteVal in PROBE_BYTES do
				for _, sample in stdCases do
					assertAgreeDecode("unbase64", getStd, mutateAt(sample, pos, byteVal))
				end
				assertAgreeDecode("unbase64url", getUrl, mutateAt(base, pos, byteVal))
			end
		end
	end
end

-- Full 0..255 sweep at every position of 4-char, 16-char, and 132-char block boundaries.
for _, pos in { 1, 2, 3, 4, 16, 17, 64, 65, 128, 129, 132 } do
	local stdSample = string.rep("A", 132)
	local urlSample = string.rep("A", 132)
	for byteVal = 0, 255 do
		assertAgreeDecode("unbase64", getStd, mutateAt(stdSample, pos, byteVal))
		assertAgreeDecode("unbase64url", getUrl, mutateAt(urlSample, pos, byteVal))
	end
end

-- 4. Precedence: bad char in 1..122 vs out-of-range (0, 123..255) vs noncanonical trailing bits.
local precedenceCases = {
	-- Bad char in 1..122 in block 1, out-of-range in block 2 (must report block 1).
	string.rep("A", 10) .. "!" .. string.rep("A", 130) .. "\255" .. string.rep("A", 50) .. "B",
	-- Out-of-range in block 1, bad char in 1..122 in block 2 (must report block 1).
	string.rep("A", 10) .. "\255" .. string.rep("A", 130) .. "!" .. string.rep("A", 50) .. "B",
	-- NUL byte at position 1, followed by bad char and bad trailing bits.
	"\0" .. string.rep("A", 130) .. "!B==",
	-- Bad char at end of 128-char block vs start of next block.
	string.rep("A", 127) .. "!" .. "\255" .. string.rep("A", 67),
	string.rep("A", 127) .. "\123" .. "!" .. string.rep("A", 67),
	-- Invalid byte in 1..122 vs noncanonical trailing bits (must report bad character).
	string.rep("A", 128) .. "!" .. string.rep("A", 17) .. "B==",
	string.rep("A", 128) .. "\200" .. string.rep("A", 17) .. "B==",
	string.rep("A", 128) .. "B==",
	string.rep("A", 128) .. "AAB=",
	string.rep("A", 128) .. "B",
	string.rep("A", 128) .. "AAB",
	string.rep("A", 16) .. "A===",
	string.rep("A", 16) .. "====",
	string.rep("A", 128) .. "====",
	string.rep("A", 128) .. "A===",
	"=AAA" .. string.rep("A", 128),
	"AA==" .. string.rep("A", 128),
	"AAA=" .. string.rep("A", 128),
	"Z",
	"Zg",
	"Zg=",
	"Zm8",
	"Zm9v=",
	"AA===",
	"AA====",
	"AAA==",
}
for _, text in precedenceCases do
	assertAgreeDecode("unbase64", getStd, text)
	assertAgreeDecode("unbase64url", getUrl, text)
end

-- 5. Unforced pick through each entry point.
local triggers: { { name: string, run: () -> () } } = {
	{
		name = "base64",
		run = function()
			assert(Encoding.base64(buffer.fromstring("foobar")) == "Zm9vYmFy")
		end,
	},
	{
		name = "base64url",
		run = function()
			assert(Encoding.base64url(buffer.fromstring("f")) == "Zg")
		end,
	},
	{
		name = "unbase64",
		run = function()
			local out = Encoding.unbase64("Zg==")
			assert(out and buffer.tostring(out) == "f")
		end,
	},
	{
		name = "unbase64url",
		run = function()
			local out = Encoding.unbase64url("Zg")
			assert(out and buffer.tostring(out) == "f")
		end,
	},
}
local picked = ""
for _, trigger in triggers do
	Encoding.useKernel(nil)
	assert(Encoding.kernel() == nil, "useKernel(nil) did not reset the pick")
	trigger.run()
	local choice = Encoding.kernel()
	assert(choice == "native" or choice == "interpreted", `{trigger.name} did not pick a kernel`)
	picked = choice :: string
end
assert(not pcall(Encoding.useKernel, "other"), "an unknown kernel is refused")

print(`base64-kernels spec passed (both kernels agree; this run picked {picked})`)

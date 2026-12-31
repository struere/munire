--!strict
-- Regression tests for EncodingInterpreted's pcall error handling:
-- unrelated errors raised inside decodeBody must propagate unchanged even when the input
-- contains invalid bytes in 1..122 or out-of-range bytes past decodeBody's read range,
-- while bytes 0 and 123..255 inside decodeBody must still match the native decoder's
-- exact nil and error message at every batch offset.

local Loader = require("../Harness/Loader")

local fault: any = nil
local wrappedBuffer = table.clone(buffer)
wrappedBuffer.writeu32 = function(target: buffer, offset: number, value: number)
	if fault ~= nil then
		error(fault, 0)
	end
	buffer.writeu32(target, offset, value)
end

local load = Loader.new({ buffer = wrappedBuffer })
local Encoding = load("Encoding")
Encoding.useKernel("interpreted")

local function expectPropagated(label: string, decode: (string) -> (buffer?, string?), text: string, sentinel: any)
	fault = sentinel
	local ok, err = pcall(decode, text)
	fault = nil
	assert(not ok, `{label}: injected error was swallowed`)
	assert(err == sentinel, `{label}: expected injected error unchanged, got {tostring(err)}`)
end

local function mutateAt(text: string, pos: number, byteVal: number): string
	return string.sub(text, 1, pos - 1) .. string.char(byteVal) .. string.sub(text, pos + 1)
end

local stringFault = "injected decodeBody failure"
local tableFault = { kind = "injected" }

-- Valid inputs (including length 16, where decodeBody is skipped, and 20/68/132).
for _, len in { 16, 20, 68, 132 } do
	local valid = string.rep("A", len)
	expectPropagated(`unbase64 valid len={len} (string)`, Encoding.unbase64, valid, stringFault)
	expectPropagated(`unbase64 valid len={len} (table)`, Encoding.unbase64, valid, tableFault)
	expectPropagated(`unbase64url valid len={len}`, Encoding.unbase64url, valid, stringFault)
end

-- Invalid bytes in 1..122 (both inside and outside decodeBody's range) must not swallow errors.
local inRangeBad = {
	"AAAAAAAAAAAAAAAAAA!A",
	"!AAAAAAAAAAAAAAAAAAA",
	string.rep("A", 16) .. "A!AA",
	string.rep("A", 64) .. "!AAA",
	"!" .. string.rep("A", 67),
	string.rep("A", 66) .. "!" .. "A",
	string.rep("A", 127) .. "!" .. "AAAA",
	string.rep("A", 128) .. "!" .. "AAA",
}
for _, text in inRangeBad do
	expectPropagated(`unbase64 in-1..122 len={#text}`, Encoding.unbase64, text, stringFault)
	expectPropagated(`unbase64 in-1..122 len={#text} (table)`, Encoding.unbase64, text, tableFault)
	expectPropagated(`unbase64url in-1..122 len={#text}`, Encoding.unbase64url, text, stringFault)
end

-- Out-of-range bytes strictly past decodeBody's read range ((length - 1) // 16 * 16).
for _, byteVal in { 0, 123, 127, 128, 255 } do
	for _, len in { 18, 20, 66, 68, 132 } do
		local bodyEnd = (len - 1) // 16 * 16
		local text = mutateAt(string.rep("A", len), bodyEnd + 1, byteVal)
		if len % 4 == 0 then
			expectPropagated(`unbase64 tail byte={byteVal} len={len}`, Encoding.unbase64, text, stringFault)
		end
		expectPropagated(`unbase64url tail byte={byteVal} len={len}`, Encoding.unbase64url, text, stringFault)
	end
end

-- With no fault armed (and also for byte 0 / >= 0x80 at quartet position 0 before writeu32),
-- out-of-range bytes at every batch boundary must match the native kernel's exact nil + message.
local OUT_OF_RANGE = { 0, 123, 127, 128, 255 }
for _, len in { 16, 18, 20, 64, 66, 68, 80, 84, 128, 132 } do
	local base = string.rep("A", len)
	local candidates: { number } = { 1, 2, 3, 4, 15, 16, 17, 63, 64, 65, 79, 80, 81, 127, 128, 129, len - 1, len }
	local seen: { [number]: boolean } = {}
	for _, pos in candidates do
		if pos >= 1 and pos <= len and not seen[pos] then
			seen[pos] = true
			for _, byteVal in OUT_OF_RANGE do
				local text = mutateAt(base, pos, byteVal)
				if len % 4 == 0 then
					Encoding.useKernel("native")
					local outN, errN = Encoding.unbase64(text)
					Encoding.useKernel("interpreted")
					local outI, errI = Encoding.unbase64(text)
					assert(outN == nil and outI == nil, `unbase64 accepted byte={byteVal} pos={pos} len={len}`)
					assert(errN == errI, `unbase64 mismatch byte={byteVal} pos={pos} len={len}: {errN} vs {errI}`)
				end
				Encoding.useKernel("native")
				local outN, errN = Encoding.unbase64url(text)
				Encoding.useKernel("interpreted")
				local outI, errI = Encoding.unbase64url(text)
				assert(outN == nil and outI == nil, `unbase64url accepted byte={byteVal} pos={pos} len={len}`)
				assert(errN == errI, `unbase64url mismatch byte={byteVal} pos={pos} len={len}: {errN} vs {errI}`)
			end
		end
	end
end

-- Out-of-range byte in quartet slot 0 inside decodeBody fails before writeu32, so even with fault
-- armed it returns the exact bad-character error.
fault = stringFault
local outBeforeWrite, errBeforeWrite = Encoding.unbase64("\0AAAAAAAAAAAAAAAAAAA")
fault = nil
assert(outBeforeWrite == nil and errBeforeWrite == "bad character at position 1")

fault = stringFault
local outHighBeforeWrite, errHighBeforeWrite = Encoding.unbase64url("\255AAAAAAAAAAAAAAAAAAA")
fault = nil
assert(outHighBeforeWrite == nil and errHighBeforeWrite == "bad character at position 1")

-- Length 16 must bypass decodeBody entirely (only valid/invalid tail executes).
assert(buffer.tostring(assert(Encoding.unbase64(string.rep("A", 16)))) == string.rep("\0", 12))

print("base64-errors spec passed")

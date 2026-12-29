--!strict
-- Test-only instrumentation for AES-GCM cleanup. Nothing here ships with Munire.
--
-- Loads `src/AesGcm.luau` under Lune with a `buffer.create` that records every buffer the
-- module makes while it loads: its tables and its single-call scratch (key schedule, round
-- state, block and tag scratch, short and wide GHASH tables and the 32 KiB byte table). After
-- every seal or open, each of them must be back to its state after load. Tables are unchanged,
-- and scratch is all zero again. Buffers are found by when they were made, not by name, so
-- the same check runs on the minified source, whose locals Darklua renames.
--
-- Custom environments turn off native code, so never time anything here.

local fs = require("@lune/fs")
local luau = require("@lune/luau")

local AesScratch = {}

-- GHASH switches kernels at these combined AAD and payload lengths. The cases below sit on
-- both sides of each. tools/tests/aesgcm-cleanup.spec.luau checks them against the source.
AesScratch.WIDE_THRESHOLD = 128
AesScratch.BYTE_THRESHOLD = 4096

-- The module's buffers in the order it makes them, for readable failures. A change in count or
-- size fails loudly, so a new scratch buffer cannot go unchecked.
AesScratch.LAYOUT = {
	{ "SBOX", 256 },
	{ "T0", 1024 },
	{ "T1", 1024 },
	{ "T2", 1024 },
	{ "T3", 1024 },
	{ "ZERO12", 12 },
	{ "BAR_ZERO", 4 },
	{ "STATE_SCRATCH", 36 },
	{ "RK_SCRATCH", 240 },
	{ "BLOCK_SCRATCH", 16 },
	{ "TAG_SCRATCH", 16 },
	{ "SHORT_PRODUCT0", 128 },
	{ "SHORT_PRODUCT1", 128 },
	{ "SHORT_PRODUCT2", 128 },
	{ "SHORT_PRODUCT3", 128 },
	{ "PRODUCTS_SCRATCH", 32 * 256 },
	{ "BYTE_SCRATCH", 8 * 256 * 16 },
	{ "REDUCE", 64 },
}

type Seal = (key: buffer, nonce: buffer, plaintext: buffer, aad: buffer) -> buffer
type Open = (key: buffer, nonce: buffer, sealed: buffer, aad: buffer) -> buffer?

export type Instrumented = {
	seal: Seal,
	open: Open,
	buffers: { buffer },
	snapshot: { string },
}

-- Loads AES-GCM from `source` and records the buffers it makes while loading.
function AesScratch.load(source: string, debugName: string): Instrumented
	local loading = true
	local created: { buffer } = {}
	local proxy = table.clone(buffer)
	proxy.create = function(size: number): buffer
		local made = buffer.create(size)
		if loading then
			table.insert(created, made)
		end
		return made
	end
	local module = luau.load(source, { debugName = debugName, environment = { buffer = proxy } })()
	loading = false

	assert(
		#created == #AesScratch.LAYOUT,
		`{debugName} made {#created} buffers while loading, expected {#AesScratch.LAYOUT}; update AesScratch.LAYOUT`
	)
	local snapshot = {}
	for index, made in created do
		local name, size = AesScratch.LAYOUT[index][1], AesScratch.LAYOUT[index][2]
		assert(buffer.len(made) == size, `{debugName}: buffer {index} ({name}) is {buffer.len(made)} bytes, not {size}`)
		snapshot[index] = buffer.tostring(made)
	end
	return { seal = module.seal, open = module.open, buffers = created, snapshot = snapshot }
end

-- Loads the module from a file.
function AesScratch.loadFile(path: string): Instrumented
	return AesScratch.load(fs.readFile(path), path)
end

-- Every module buffer that differs from its state after load, as messages.
local function dirty(instrumented: Instrumented, label: string): { string }
	local problems = {}
	for index, current in instrumented.buffers do
		local now, before = buffer.tostring(current), instrumented.snapshot[index]
		if now ~= before then
			local at = 1
			while string.byte(now, at) == string.byte(before, at) do
				at += 1
			end
			local name = AesScratch.LAYOUT[index][1]
			table.insert(problems, `{label}: {name} differs from its state after load from byte {at - 1}`)
		end
	end
	return problems
end

-- Public test bytes: `length` bytes counting up from `start`.
local function pattern(length: number, start: number): buffer
	local data = buffer.create(length)
	for offset = 0, length - 1 do
		buffer.writeu8(data, offset, (start + offset * 7) % 256)
	end
	return data
end

local function copy(data: buffer): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data)
	return out
end

local function flip(data: buffer, offset: number): buffer
	local out = copy(data)
	buffer.writeu8(out, offset, bit32.bxor(buffer.readu8(out, offset), 1))
	return out
end

export type Case = { key: buffer, nonce: buffer, plaintext: buffer, aad: buffer, label: string }

-- Every key size, with combined AAD and payload lengths on both sides of each threshold, split
-- between AAD and payload in several ways, including unaligned and partial final blocks.
function AesScratch.cases(): { Case }
	local wide, byte = AesScratch.WIDE_THRESHOLD, AesScratch.BYTE_THRESHOLD
	local totals = { 0, 1, 15, 16, 17, 31, wide - 1, wide, wide + 1, byte - 1, byte, byte + 1 }
	local cases: { Case } = {}
	for _, keySize in { 16, 24, 32 } do
		for _, total in totals do
			local splits = { 0, total, total // 2 }
			if total >= 13 then
				table.insert(splits, 13)
			end
			local seen = {}
			for _, aadLength in splits do
				if not seen[aadLength] then
					seen[aadLength] = true
					table.insert(cases, {
						key = pattern(keySize, keySize),
						nonce = pattern(12, total),
						plaintext = pattern(total - aadLength, 101),
						aad = pattern(aadLength, 211),
						label = `AES-{keySize * 8} aad {aadLength} + payload {total - aadLength}`,
					})
				end
			end
		end
	end
	return cases
end

type Step = { label: string, run: () -> string? }

-- Seals every case, opens it, and rejects an altered tag, an altered ciphertext and altered
-- AAD. The steps of all cases are interleaved, so successive calls mix key sizes and GHASH
-- kernels. After every step the module's buffers must match their state after load, and every
-- result must match `reference`, the public `Munire.aesgcm`. Returns the failures, stopping at
-- the first when `firstOnly` is set.
function AesScratch.run(instrumented: Instrumented, reference: any, firstOnly: boolean?): { string }
	local failures: { string } = {}
	local steps: { Step } = {}
	for _, case in AesScratch.cases() do
		local key, nonce, plaintext, aad = case.key, case.nonce, case.plaintext, case.aad
		local inputs = { key = copy(key), nonce = copy(nonce), plaintext = copy(plaintext), aad = copy(aad) }
		local expected = reference.seal(key, nonce, plaintext, aad)
		table.insert(steps, {
			label = `{case.label}: seal`,
			run = function(): string?
				local sealed = instrumented.seal(key, nonce, plaintext, aad)
				if buffer.tostring(sealed) ~= buffer.tostring(expected) then
					return "sealed output differs from Munire.aesgcm.seal"
				end
				for name, original in inputs do
					if buffer.tostring((case :: any)[name]) ~= buffer.tostring(original) then
						return `{name} was modified`
					end
				end
				return nil
			end,
		})
		table.insert(steps, {
			label = `{case.label}: open`,
			run = function(): string?
				local opened = instrumented.open(key, nonce, expected, aad)
				if opened == nil or buffer.tostring(opened) ~= buffer.tostring(plaintext) then
					return "authentic message did not open to its plaintext"
				end
				return nil
			end,
		})
		local length = buffer.len(expected)
		local rejects = { { "altered tag", flip(expected, length - 1), aad } }
		if length > 16 then
			table.insert(rejects, { "altered ciphertext", flip(expected, 0), aad })
		end
		if buffer.len(aad) > 0 then
			table.insert(rejects, { "altered AAD", expected, flip(aad, buffer.len(aad) - 1) })
		end
		for _, reject in rejects do
			local name, sealedInput, aadInput = reject[1], reject[2], reject[3]
			table.insert(steps, {
				label = `{case.label}: open with {name}`,
				run = function(): string?
					if instrumented.open(key, nonce, sealedInput, aadInput) ~= nil then
						return `{name} was accepted`
					end
					return nil
				end,
			})
		end
	end
	-- Too short to hold a tag: rejected before any key schedule is built.
	table.insert(steps, {
		label = "open of 15 bytes",
		run = function(): string?
			return if instrumented.open(pattern(32, 1), pattern(12, 2), pattern(15, 3), buffer.create(0)) == nil
				then nil
				else "a 15-byte input was accepted"
		end,
	})

	-- A fixed interleaving: stride through the steps so that neighbours come from different
	-- cases, key sizes and kernels. Opens read `expected`, which the reference made above, so
	-- they need not follow their seal.
	local order = {}
	local stride = 7
	for start = 1, stride do
		for index = start, #steps, stride do
			table.insert(order, index)
		end
	end
	assert(#order == #steps, "every step runs once")

	for _, index in order do
		local step = steps[index]
		local ok, problem = pcall(step.run)
		if not ok then
			table.insert(failures, `{step.label}: raised {problem}`)
		elseif problem then
			table.insert(failures, `{step.label}: {problem}`)
		end
		for _, message in dirty(instrumented, step.label) do
			table.insert(failures, message)
		end
		if firstOnly and #failures > 0 then
			return failures
		end
	end
	return failures
end

-- How many seal and open steps `run` performs, for reports.
function AesScratch.count(): number
	local count = 1
	for _, case in AesScratch.cases() do
		local total = buffer.len(case.plaintext) + 16
		count += 3 + (if total > 16 then 1 else 0) + (if buffer.len(case.aad) > 0 then 1 else 0)
	end
	return count
end

return AesScratch

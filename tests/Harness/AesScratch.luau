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
	{ "W_SCRATCH", 296 },
	{ "BLOCK_SCRATCH", 16 },
	{ "TAG_SCRATCH", 16 },
	{ "GHASH_ST", 16 },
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
	useKernel: (string?) -> (),
	buffers: { buffer },
	snapshot: { string },
	-- How many buffers the module has made since load, so that a scratch buffer made lazily
	-- during a call cannot escape the check.
	allocations: () -> number,
}

-- Loads AES-GCM from `source` (and its companion interpreter module from `interpSource` or
-- `src/AesGcmInterpreted.luau`) and records every buffer made while loading.
function AesScratch.load(source: string, debugName: string, interpSource: string?): Instrumented
	local loading = true
	local created: { buffer } = {}
	local later = 0
	local proxy = table.clone(buffer)
	proxy.create = function(size: number): buffer
		local made = buffer.create(size)
		if loading then
			table.insert(created, made)
		else
			later += 1
		end
		return made
	end
	local function loadRelative(target: string): any
		assert(target == "./AesGcmInterpreted", `AesScratch: unexpected require {target}`)
		local text = if interpSource ~= nil then interpSource else fs.readFile("src/AesGcmInterpreted.luau")
		return luau.load(text, { debugName = "src/AesGcmInterpreted.luau", environment = { buffer = proxy } })()
	end
	local module = luau.load(source, {
		debugName = debugName,
		environment = { buffer = proxy, require = loadRelative },
	})()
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
	return {
		seal = module.seal,
		open = module.open,
		useKernel = module.useKernel,
		buffers = created,
		snapshot = snapshot,
		allocations = function(): number
			return later
		end,
	}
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

-- Each step makes exactly `allocates` buffers: the sealed output or the plaintext, or none.
type Step = { label: string, run: () -> string?, allocates: number }

local function fromHex(text: string): buffer
	local out = buffer.create(#text // 2)
	for index = 0, buffer.len(out) - 1 do
		buffer.writeu8(out, index, tonumber(string.sub(text, index * 2 + 1, index * 2 + 2), 16) :: number)
	end
	return out
end

-- Known answers from Node's OpenSSL, so that the check does not rest on Munire alone. Nonce
-- cafebabefacedbaddecaf888 and keys counting up from 00, all public test values.
local KNOWN = {
	{
		key = "000102030405060708090a0b0c0d0e0f",
		plaintext = "4d756e697265206b6e6f776e2d616e737765722074657374",
		aad = "",
		sealed = "c40ca9dff792a16ac47fbee6709bce94f16e4a042f8ec3d17d629f7ce3f5c5cb9329c97d56f450bf",
	},
	{
		key = "000102030405060708090a0b0c0d0e0f1011121314151617",
		plaintext = "",
		aad = "",
		sealed = "eddf5e41fa9ee2454001a59c774a3de8",
	},
	{
		key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		plaintext = "00112233445566778899aabbccddeeff",
		aad = "6164646974696f6e616c2064617461",
		sealed = "8ab28215ee2f296cce92f766b7c067c06ea929f2385e5dc7f7e6f46bcb4cb3d7",
	},
}

-- Seals every case, opens it, and rejects an altered tag, an altered ciphertext and altered
-- AAD. The steps of all cases are interleaved, so successive calls mix key sizes and GHASH
-- kernels. After every step the module's buffers must match their state after load, and every
-- result must match `reference`, the public `Munire.aesgcm`. Returns the failures, stopping at
-- the first when `firstOnly` is set.
function AesScratch.run(
	instrumented: Instrumented,
	reference: any,
	firstOnly: boolean?,
	kernelName: string?
): { string }
	if kernelName ~= nil then
		instrumented.useKernel(kernelName)
	end
	local failures: { string } = {}
	local steps: { Step } = {}
	local knownNonce = fromHex("cafebabefacedbaddecaf888")
	for _, known in KNOWN do
		local key, plaintext, aad = fromHex(known.key), fromHex(known.plaintext), fromHex(known.aad)
		local label = `AES-{buffer.len(key) * 8} known answer`
		table.insert(steps, {
			label = `{label}: seal`,
			allocates = 1,
			run = function(): string?
				local sealed = instrumented.seal(key, knownNonce, plaintext, aad)
				return if buffer.tostring(sealed) == buffer.tostring(fromHex(known.sealed))
					then nil
					else "sealed output differs from OpenSSL"
			end,
		})
		table.insert(steps, {
			label = `{label}: open`,
			allocates = 1,
			run = function(): string?
				local opened = instrumented.open(key, knownNonce, fromHex(known.sealed), aad)
				return if opened and buffer.tostring(opened) == buffer.tostring(plaintext)
					then nil
					else "OpenSSL output did not open to its plaintext"
			end,
		})
	end
	for _, case in AesScratch.cases() do
		local key, nonce, plaintext, aad = case.key, case.nonce, case.plaintext, case.aad
		local inputs = { key = copy(key), nonce = copy(nonce), plaintext = copy(plaintext), aad = copy(aad) }
		local expected = reference.seal(key, nonce, plaintext, aad)
		table.insert(steps, {
			label = `{case.label}: seal`,
			allocates = 1,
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
		local sealedCopy = copy(expected)
		table.insert(steps, {
			label = `{case.label}: open`,
			allocates = 1,
			run = function(): string?
				local opened = instrumented.open(key, nonce, expected, aad)
				if opened == nil or buffer.tostring(opened) ~= buffer.tostring(plaintext) then
					return "authentic message did not open to its plaintext"
				end
				if buffer.tostring(expected) ~= buffer.tostring(sealedCopy) then
					return "open modified its sealed input"
				end
				for name, original in inputs do
					if name ~= "plaintext" and buffer.tostring((case :: any)[name]) ~= buffer.tostring(original) then
						return `open modified {name}`
					end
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
				allocates = 0,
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
		allocates = 0,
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
		local before = instrumented.allocations()
		local ok, problem = pcall(step.run)
		local made = instrumented.allocations() - before
		if not ok then
			table.insert(failures, `{step.label}: raised {problem}`)
		elseif problem then
			table.insert(failures, `{step.label}: {problem}`)
		elseif made ~= step.allocates then
			table.insert(failures, `{step.label}: made {made} buffers, expected {step.allocates}`)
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
	local count = 1 + 2 * #KNOWN
	for _, case in AesScratch.cases() do
		local total = buffer.len(case.plaintext) + 16
		count += 3 + (if total > 16 then 1 else 0) + (if buffer.len(case.aad) > 0 then 1 else 0)
	end
	return count
end

return AesScratch

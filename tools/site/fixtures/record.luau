--!strict
-- Records prerecorded Munire fixtures for the documentation homepage interactive
-- example. Uses obviously public test keys only ("public test key, never use").
--
--   lune run tools/site/fixtures/record.luau          # write envelope.json
--   lune run tools/site/fixtures/record.luau --check  # verify without rewriting

local fs = require("@lune/fs")
local process = require("@lune/process")
local serde = require("@lune/serde")

local Munire = require("../../../src")

local FIXTURE_PATH = "tools/site/fixtures/envelope.json"
local PUBLIC_TEST_KEY_LABEL = "public test key, never use"

local function sequentialKey(startByte: number, step: number): buffer
	local buf = buffer.create(32)
	for i = 0, 31 do
		buffer.writeu8(buf, i, (startByte + i * step) % 256)
	end
	return buf
end

local function sequentialBytes(length: number, startByte: number): buffer
	local buf = buffer.create(length)
	for i = 0, length - 1 do
		buffer.writeu8(buf, i, (startByte + i) % 256)
	end
	return buf
end

local function hex(data: buffer | string): string
	return Munire.encoding.hex(data)
end

local function slice(data: buffer, offset: number, length: number): buffer
	local out = buffer.create(length)
	buffer.copy(out, 0, data, offset, length)
	return out
end

local function flipBit(data: buffer, offset: number): buffer
	local copy = buffer.create(buffer.len(data))
	buffer.copy(copy, 0, data)
	buffer.writeu8(copy, offset, bit32.bxor(buffer.readu8(copy, offset), 1))
	return copy
end

local function jsonString(value: string): string
	return serde.encode("json", value)
end

local function jsonStringOrNull(value: string?): string
	if value == nil then
		return "null"
	end
	return jsonString(value)
end

local function jsonNumberOrNull(value: number?): string
	if value == nil then
		return "null"
	end
	return tostring(value)
end

type EnvelopeCase = {
	id: string,
	label: string,
	description: string,
	aad: string,
	aadHex: string,
	keyName: string,
	keyHex: string,
	sealedHex: string,
	alteredOffset: number?,
	alteredByteBefore: string?,
	alteredByteAfter: string?,
	outcome: string,
	plaintext: string?,
	note: string,
}

type AeadCase = {
	id: string,
	label: string,
	keyHex: string,
	nonceHex: string,
	aad: string,
	aadHex: string,
	plaintext: string,
	plaintextHex: string,
	sealedHex: string,
	ciphertextHex: string,
	tagHex: string,
	openWithRightAad: string,
}

local function encodeEnvelopeCase(c: EnvelopeCase): string
	return table.concat({
		"      {",
		`        "id": {jsonString(c.id)},`,
		`        "label": {jsonString(c.label)},`,
		`        "description": {jsonString(c.description)},`,
		`        "aad": {jsonString(c.aad)},`,
		`        "aadHex": {jsonString(c.aadHex)},`,
		`        "keyName": {jsonString(c.keyName)},`,
		`        "keyHex": {jsonString(c.keyHex)},`,
		`        "sealedHex": {jsonString(c.sealedHex)},`,
		`        "alteredOffset": {jsonNumberOrNull(c.alteredOffset)},`,
		`        "alteredByteBefore": {jsonStringOrNull(c.alteredByteBefore)},`,
		`        "alteredByteAfter": {jsonStringOrNull(c.alteredByteAfter)},`,
		`        "outcome": {jsonString(c.outcome)},`,
		`        "plaintext": {jsonStringOrNull(c.plaintext)},`,
		`        "note": {jsonString(c.note)}`,
		"      }",
	}, "\n")
end

local function encodeAeadCase(c: AeadCase): string
	return table.concat({
		"    {",
		`      "id": {jsonString(c.id)},`,
		`      "label": {jsonString(c.label)},`,
		`      "keyHex": {jsonString(c.keyHex)},`,
		`      "nonceHex": {jsonString(c.nonceHex)},`,
		`      "aad": {jsonString(c.aad)},`,
		`      "aadHex": {jsonString(c.aadHex)},`,
		`      "plaintext": {jsonString(c.plaintext)},`,
		`      "plaintextHex": {jsonString(c.plaintextHex)},`,
		`      "sealedHex": {jsonString(c.sealedHex)},`,
		`      "ciphertextHex": {jsonString(c.ciphertextHex)},`,
		`      "tagHex": {jsonString(c.tagHex)},`,
		`      "openWithRightAad": {jsonString(c.openWithRightAad)},`,
		`      "openWithWrongAad": null,`,
		`      "openWithFlippedBit": null,`,
		`      "openWithWrongKey": null`,
		"    }",
	}, "\n")
end

local function computeDeterministicAead(): { AeadCase }
	local specs = {
		{
			id = "chacha20poly1305-basic",
			label = "ChaCha20-Poly1305 (fixed public test nonce 00..0b)",
			key = sequentialKey(0x00, 1),
			nonce = sequentialBytes(12, 0x00),
			plaintext = "500 coins",
			aad = "player/1234",
		},
		{
			id = "chacha20poly1305-empty-aad",
			label = "ChaCha20-Poly1305 (empty associated data)",
			key = sequentialKey(0x00, 1),
			nonce = sequentialBytes(12, 0x10),
			plaintext = "fortify",
			aad = "",
		},
	}

	local cases: { AeadCase } = {}
	for _, spec in specs do
		local sealed = Munire.chacha20poly1305.seal(spec.key, spec.nonce, spec.plaintext, spec.aad)
		local ctLen = #spec.plaintext
		local ciphertext = slice(sealed, 0, ctLen)
		local tag = slice(sealed, ctLen, 16)
		local opened = Munire.chacha20poly1305.open(spec.key, spec.nonce, sealed, spec.aad)
		assert(opened ~= nil and buffer.tostring(opened) == spec.plaintext, `deterministic seal/open failed: {spec.id}`)

		table.insert(cases, {
			id = spec.id,
			label = spec.label,
			keyHex = hex(spec.key),
			nonceHex = hex(spec.nonce),
			aad = spec.aad,
			aadHex = hex(spec.aad),
			plaintext = spec.plaintext,
			plaintextHex = hex(spec.plaintext),
			sealedHex = hex(sealed),
			ciphertextHex = hex(ciphertext),
			tagHex = hex(tag),
			openWithRightAad = buffer.tostring(opened),
		})
	end
	return cases
end

local function record()
	local key = sequentialKey(0x00, 1)
	local wrongKey = sequentialKey(0xff, 255)
	local plaintext = "500 coins"
	local aad = "player/1234"
	local wrongAad = "player/5678"

	local sealed = Munire.encrypt(key, plaintext, aad)
	local versionByte = buffer.readu8(sealed, 0)
	local nonce = slice(sealed, 1, 24)
	local ctLen = buffer.len(sealed) - 1 - 24 - 16
	local ciphertext = slice(sealed, 25, ctLen)
	local tag = slice(sealed, 25 + ctLen, 16)

	local flippedOffset = 25
	local flipped = flipBit(sealed, flippedOffset)
	local beforeByte = string.format("%02x", buffer.readu8(sealed, flippedOffset))
	local afterByte = string.format("%02x", buffer.readu8(flipped, flippedOffset))

	local okOpen = Munire.decrypt(key, sealed, aad)
	assert(okOpen ~= nil and buffer.tostring(okOpen) == plaintext, "encrypt/decrypt round-trip failed")
	assert(Munire.decrypt(key, sealed, wrongAad) == nil, "altered AAD must fail")
	assert(Munire.decrypt(key, flipped, aad) == nil, "flipped ciphertext bit must fail")
	assert(Munire.decrypt(wrongKey, sealed, aad) == nil, "wrong key must fail")

	local cases: { EnvelopeCase } = {
		{
			id = "valid",
			label = "Right key and AAD",
			description = "The envelope authenticates both the ciphertext and the associated data.",
			aad = aad,
			aadHex = hex(aad),
			keyName = "Public test key (00..1f)",
			keyHex = hex(key),
			sealedHex = hex(sealed),
			alteredOffset = nil,
			alteredByteBefore = nil,
			alteredByteAfter = nil,
			outcome = "ok",
			plaintext = buffer.tostring(okOpen),
			note = "Tag matches; decrypt returns the plaintext buffer.",
		},
		{
			id = "altered-aad",
			label = "Altered AAD",
			description = "The envelope bytes are unchanged, but the caller passes a different associated-data string.",
			aad = wrongAad,
			aadHex = hex(wrongAad),
			keyName = "Public test key (00..1f)",
			keyHex = hex(key),
			sealedHex = hex(sealed),
			alteredOffset = nil,
			alteredByteBefore = nil,
			alteredByteAfter = nil,
			outcome = "nil",
			plaintext = nil,
			note = "Poly1305 verification rejects the envelope before releasing any bytes, so decrypt returns nil.",
		},
		{
			id = "flipped-bit",
			label = "One bit flipped",
			description = "Bit 0 of the first ciphertext byte (offset 25) is flipped from 0x"
				.. beforeByte
				.. " to 0x"
				.. afterByte
				.. ".",
			aad = aad,
			aadHex = hex(aad),
			keyName = "Public test key (00..1f)",
			keyHex = hex(key),
			sealedHex = hex(flipped),
			alteredOffset = flippedOffset,
			alteredByteBefore = beforeByte,
			alteredByteAfter = afterByte,
			outcome = "nil",
			plaintext = nil,
			note = "Even a single-bit change in version, nonce, ciphertext, or tag causes decrypt to return nil.",
		},
		{
			id = "wrong-key",
			label = "Wrong key",
			description = "The envelope and associated data are intact, but decrypt is called with key ff..e0.",
			aad = aad,
			aadHex = hex(aad),
			keyName = "Wrong test key (ff..e0)",
			keyHex = hex(wrongKey),
			sealedHex = hex(sealed),
			alteredOffset = nil,
			alteredByteBefore = nil,
			alteredByteAfter = nil,
			outcome = "nil",
			plaintext = nil,
			note = "Subkey derivation produces a different cipher and nonce key, so authentication fails and decrypt returns nil.",
		},
	}

	local aeadCases = computeDeterministicAead()
	local note =
		`Recorded with Munire {Munire.VERSION} from public test keys. Real calls give a different nonce every time.`

	local encodedCases: { string } = {}
	for _, c in cases do
		table.insert(encodedCases, encodeEnvelopeCase(c))
	end
	local encodedAead: { string } = {}
	for _, c in aeadCases do
		table.insert(encodedAead, encodeAeadCase(c))
	end

	local json = table.concat({
		"{",
		`  "schema": 1,`,
		`  "recordedWith": {jsonString(Munire.VERSION)},`,
		`  "note": {jsonString(note)},`,
		`  "publicTestKeyLabel": {jsonString(PUBLIC_TEST_KEY_LABEL)},`,
		`  "publicTestKeyHex": {jsonString(hex(key))},`,
		`  "wrongKeyHex": {jsonString(hex(wrongKey))},`,
		'  "envelope": {',
		`    "plaintext": {jsonString(plaintext)},`,
		`    "plaintextHex": {jsonString(hex(plaintext))},`,
		`    "aad": {jsonString(aad)},`,
		`    "aadHex": {jsonString(hex(aad))},`,
		`    "versionByte": {versionByte},`,
		`    "versionHex": {jsonString(string.format("%02x", versionByte))},`,
		`    "nonceHex": {jsonString(hex(nonce))},`,
		`    "ciphertextHex": {jsonString(hex(ciphertext))},`,
		`    "tagHex": {jsonString(hex(tag))},`,
		`    "sealedHex": {jsonString(hex(sealed))},`,
		`    "totalBytes": {buffer.len(sealed)},`,
		'    "cases": [',
		table.concat(encodedCases, ",\n"),
		"    ]",
		"  },",
		'  "deterministicAead": [',
		table.concat(encodedAead, ",\n"),
		"  ]",
		"}",
		"",
	}, "\n")

	fs.writeFile(FIXTURE_PATH, json)
	print(
		`recorded {FIXTURE_PATH} (Munire {Munire.VERSION}, {#cases} envelope cases, {#aeadCases} deterministic AEAD cases)`
	)
end

local function check()
	assert(fs.isFile(FIXTURE_PATH), `missing fixture file: {FIXTURE_PATH}`)
	local data = serde.decode("json", fs.readFile(FIXTURE_PATH))

	assert(data.recordedWith == Munire.VERSION, `fixture recordedWith={data.recordedWith}, expected {Munire.VERSION}`)
	assert(data.publicTestKeyLabel == PUBLIC_TEST_KEY_LABEL, "missing public test key label")

	local env = data.envelope
	local key = Munire.encoding.unhex(data.publicTestKeyHex)
	local wrongKey = Munire.encoding.unhex(data.wrongKeyHex)
	local sealed = Munire.encoding.unhex(env.sealedHex)

	assert(key ~= nil and wrongKey ~= nil and sealed ~= nil, "invalid hex in fixture envelope")
	assert(
		env.sealedHex == env.versionHex .. env.nonceHex .. env.ciphertextHex .. env.tagHex,
		"envelope layout mismatch: sealedHex ~= version || nonce || ciphertext || tag"
	)
	assert(buffer.len(sealed) == env.totalBytes, "envelope totalBytes mismatch")
	assert(buffer.readu8(sealed, 0) == env.versionByte, "envelope versionByte mismatch")
	assert(#env.nonceHex == 48, "envelope nonce must be 24 bytes (48 hex chars)")
	assert(#env.tagHex == 32, "envelope tag must be 16 bytes (32 hex chars)")

	local checkedEnvelope = 0
	for _, c in env.cases do
		local caseKey = Munire.encoding.unhex(c.keyHex)
		local caseSealed = Munire.encoding.unhex(c.sealedHex)
		assert(caseKey ~= nil and caseSealed ~= nil, `invalid hex in case {c.id}`)
		-- Each case is the recorded envelope, changed only as its label says.
		if c.alteredOffset == nil then
			assert(c.sealedHex == env.sealedHex, `case {c.id}: envelope differs from the recorded one`)
		else
			local offset = c.alteredOffset
			assert(buffer.len(caseSealed) == buffer.len(sealed), `case {c.id}: length differs`)
			for index = 0, buffer.len(sealed) - 1 do
				local before, after = buffer.readu8(sealed, index), buffer.readu8(caseSealed, index)
				if index == offset then
					assert(bit32.bxor(before, after) == 1, `case {c.id}: offset {offset} is not one flipped bit`)
					assert(c.alteredByteBefore == string.format("%02x", before), `case {c.id}: wrong byte before`)
					assert(c.alteredByteAfter == string.format("%02x", after), `case {c.id}: wrong byte after`)
				else
					assert(before == after, `case {c.id}: byte {index} differs from the recorded envelope`)
				end
			end
		end
		if c.id ~= "wrong-key" then
			assert(c.keyHex == data.publicTestKeyHex, `case {c.id}: not the public test key`)
		end
		local result = Munire.decrypt(caseKey, caseSealed, c.aad)
		if c.outcome == "ok" then
			assert(
				result ~= nil and buffer.tostring(result) == c.plaintext,
				`case {c.id}: expected plaintext "{c.plaintext}"`
			)
		elseif c.outcome == "nil" then
			assert(result == nil, `case {c.id}: expected nil, got plaintext`)
		else
			error(`case {c.id}: unknown outcome "{c.outcome}"`)
		end
		checkedEnvelope += 1
	end

	-- Recompute and verify every deterministic AEAD vector and negative checks.
	local expectedAead = computeDeterministicAead()
	assert(#data.deterministicAead == #expectedAead, "deterministicAead case count mismatch")
	for i, actual in data.deterministicAead do
		local want = expectedAead[i]
		assert(actual.id == want.id, `deterministicAead[{i}].id mismatch`)
		assert(actual.keyHex == want.keyHex, `{actual.id}: keyHex mismatch`)
		assert(actual.nonceHex == want.nonceHex, `{actual.id}: nonceHex mismatch`)
		assert(actual.sealedHex == want.sealedHex, `{actual.id}: sealedHex mismatch`)
		assert(actual.ciphertextHex == want.ciphertextHex, `{actual.id}: ciphertextHex mismatch`)
		assert(actual.tagHex == want.tagHex, `{actual.id}: tagHex mismatch`)
		assert(actual.openWithRightAad == want.openWithRightAad, `{actual.id}: openWithRightAad mismatch`)

		local aKey = Munire.encoding.unhex(actual.keyHex)
		local aNonce = Munire.encoding.unhex(actual.nonceHex)
		local aSealed = Munire.encoding.unhex(actual.sealedHex)
		assert(aKey ~= nil and aNonce ~= nil and aSealed ~= nil, `{actual.id}: invalid hex`)
		local flipped = flipBit(aSealed, 0)
		assert(
			Munire.chacha20poly1305.open(aKey, aNonce, aSealed, actual.aad .. "!") == nil,
			`{actual.id}: altered AAD must fail`
		)
		assert(
			Munire.chacha20poly1305.open(aKey, aNonce, flipped, actual.aad) == nil,
			`{actual.id}: flipped bit must fail`
		)
		assert(
			Munire.chacha20poly1305.open(wrongKey, aNonce, aSealed, actual.aad) == nil,
			`{actual.id}: wrong key must fail`
		)
	end

	print(`fixture check passed ({checkedEnvelope} envelope cases, {#expectedAead} deterministic AEAD cases)`)
end

if #process.args == 0 then
	record()
elseif #process.args == 1 and process.args[1] == "--check" then
	check()
else
	error("usage: lune run tools/site/fixtures/record.luau [--check]", 0)
end

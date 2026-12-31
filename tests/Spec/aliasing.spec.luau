--!strict
-- Aliasing, buffer-ownership, input-immutability, and cross-primitive interleaving tests.
-- Standalone (no Lune imports) so it runs in Lune, interpreted Luau, and native Luau.

local Munire = require("../../src")

local hex = Munire.encoding.hex

local function pattern(size: number, seed: number): buffer
	local b = buffer.create(size)
	for i = 0, size - 1 do
		buffer.writeu8(b, i, (i * 173 + seed) % 256)
	end
	return b
end

local function clone(b: buffer): buffer
	local copy = buffer.create(buffer.len(b))
	buffer.copy(copy, 0, b, 0, buffer.len(b))
	return copy
end

local function assertBufEq(a: buffer, b: buffer, label: string)
	assert(buffer.len(a) == buffer.len(b), `{label}: length mismatch ({buffer.len(a)} vs {buffer.len(b)})`)
	assert(buffer.tostring(a) == buffer.tostring(b), `{label}: content mismatch`)
end

local function assertUnchanged(inputs: { { buf: buffer, snap: buffer, name: string } }, label: string)
	for _, entry in inputs do
		assertBufEq(entry.buf, entry.snap, `{label}: input "{entry.name}" was modified`)
	end
end

-- Checks (a) distinct buffer objects on consecutive calls, (b) overwriting a returned buffer
-- does not affect an earlier or later result, and (c) input buffers are never modified.
local function checkBufferOp(label: string, inputs: { { buf: buffer, name: string } }, call: () -> buffer)
	local snaps: { { buf: buffer, snap: buffer, name: string } } = {}
	for _, inp in inputs do
		table.insert(snaps, { buf = inp.buf, snap = clone(inp.buf), name = inp.name })
	end

	local r1 = call()
	local expected = buffer.tostring(r1)
	assertUnchanged(snaps, `{label} (after call 1)`)

	local r2 = call()
	assert(r1 ~= r2, `{label}: two consecutive calls returned the same buffer object`)
	assert(buffer.tostring(r2) == expected, `{label}: call 2 differed from call 1`)
	assertUnchanged(snaps, `{label} (after call 2)`)

	-- Overwrite r1 completely; r2 must remain intact, and a fresh call must still match.
	local len1 = buffer.len(r1)
	if len1 > 0 then
		buffer.fill(r1, 0, 0xA5)
		assert(buffer.tostring(r2) == expected, `{label}: overwriting r1 altered r2`)
	end

	local r3 = call()
	assert(r3 ~= r1 and r3 ~= r2, `{label}: call 3 aliased an earlier returned buffer`)
	assert(buffer.tostring(r3) == expected, `{label}: overwriting r1 altered call 3`)
	assertUnchanged(snaps, `{label} (after call 3)`)

	-- Overwrite r2 as well and call once more.
	if buffer.len(r2) > 0 then
		buffer.fill(r2, 0, 0x5A)
		assert(buffer.tostring(r3) == expected, `{label}: overwriting r2 altered r3`)
	end
	local r4 = call()
	assert(r4 ~= r3, `{label}: call 4 aliased r3`)
	assert(buffer.tostring(r4) == expected, `{label}: overwriting r2 altered call 4`)
	assertUnchanged(snaps, `{label} (after call 4)`)
end

local msg0 = buffer.create(0)
local msg37 = pattern(37, 11)
local msg130 = pattern(130, 29)
local key16 = pattern(16, 3)
local key24 = pattern(24, 5)
local key32 = pattern(32, 7)
local key80 = pattern(80, 17)
local nonce12 = pattern(12, 19)
local nonce16 = pattern(16, 23)
local nonce24 = pattern(24, 31)
local nonce32 = pattern(32, 37)
local aad = pattern(21, 41)
local salt = pattern(19, 43)
local info = pattern(27, 47)
local custom = pattern(15, 53)
local seed32 = pattern(32, 59)
local privA = pattern(32, 61)
local privB = pattern(32, 67)
local pubB = Munire.x25519.publicKey(privB)

-- 1. One-shot hashes ------------------------------------------------------------------------
local hashFns: { { name: string, fn: (Munire.Bytes) -> buffer } } = {
	{ name = "sha224", fn = Munire.sha224 },
	{ name = "sha256", fn = Munire.sha256 },
	{ name = "sha384", fn = Munire.sha384 },
	{ name = "sha512", fn = Munire.sha512 },
	{ name = "blake2b", fn = Munire.blake2b },
	{ name = "blake2s", fn = Munire.blake2s },
	{ name = "blake3", fn = Munire.blake3 },
	{ name = "asconHash256", fn = Munire.asconHash256 },
	{ name = "xoodyakHash", fn = Munire.xoodyakHash },
	{ name = "esch256", fn = Munire.esch256 },
}
for _, entry in hashFns do
	checkBufferOp(`{entry.name}(37)`, { { buf = msg37, name = "message" } }, function()
		return entry.fn(msg37)
	end)
	checkBufferOp(`{entry.name}(130)`, { { buf = msg130, name = "message" } }, function()
		return entry.fn(msg130)
	end)
end

-- 2. Streaming Hasher digest ----------------------------------------------------------------
local hasherCtors: { { name: string, ctor: () -> Munire.Hasher, ref: (Munire.Bytes) -> buffer } } = {
	{ name = "newSha256", ctor = Munire.newSha256, ref = Munire.sha256 },
	{ name = "newSha384", ctor = Munire.newSha384, ref = Munire.sha384 },
	{ name = "newSha512", ctor = Munire.newSha512, ref = Munire.sha512 },
	{
		name = "newBlake2b",
		ctor = Munire.newBlake2b :: () -> Munire.Hasher,
		ref = Munire.blake2b :: (Munire.Bytes) -> buffer,
	},
	{ name = "newBlake2s", ctor = Munire.newBlake2s, ref = Munire.blake2s },
	{ name = "newBlake3", ctor = Munire.newBlake3, ref = Munire.blake3 },
	{ name = "newAsconHash256", ctor = Munire.newAsconHash256, ref = Munire.asconHash256 },
	{ name = "newXoodyakHash", ctor = Munire.newXoodyakHash, ref = Munire.xoodyakHash },
	{ name = "newEsch256", ctor = Munire.newEsch256, ref = Munire.esch256 },
}
for _, entry in hasherCtors do
	local h = entry.ctor()
	local part1 = clone(msg37)
	local part2 = clone(msg130)
	h:update(msg37)
	assertBufEq(msg37, part1, `{entry.name}:update mutated input 1`)

	checkBufferOp(`{entry.name}:digest (prefix)`, { { buf = msg37, name = "part1" } }, function()
		return h:digest()
	end)
	local prefix = h:digest()
	assertBufEq(prefix, entry.ref(msg37), `{entry.name}:digest mismatch after overwrite`)

	-- Continue updating after overwriting the returned prefix digest.
	buffer.fill(prefix, 0, 0xFF)
	h:update(msg130)
	assertBufEq(msg130, part2, `{entry.name}:update mutated input 2`)

	local combined = buffer.create(buffer.len(msg37) + buffer.len(msg130))
	buffer.copy(combined, 0, msg37)
	buffer.copy(combined, buffer.len(msg37), msg130)
	local fullRef = entry.ref(combined)
	checkBufferOp(`{entry.name}:digest (full)`, {}, function()
		return h:digest()
	end)
	assertBufEq(h:digest(), fullRef, `{entry.name}:digest mismatch after continued update`)
end

-- 3. Ascon XOF/CXOF -------------------------------------------------------------------------
for _, len in { 0, 1, 32, 65 } do
	checkBufferOp(`asconXof128(len={len})`, { { buf = msg37, name = "message" } }, function()
		return Munire.asconXof128(msg37, len)
	end)
	checkBufferOp(
		`asconCxof128(len={len})`,
		{ { buf = msg37, name = "message" }, { buf = custom, name = "customization" } },
		function()
			return Munire.asconCxof128(msg37, len, custom)
		end
	)
end

-- 4. HMACs & HKDF ---------------------------------------------------------------------------
checkBufferOp("hmacSha256(32, 130)", { { buf = key32, name = "key" }, { buf = msg130, name = "message" } }, function()
	return Munire.hmacSha256(key32, msg130)
end)
checkBufferOp(
	"hmacSha256(80, 37) long key",
	{ { buf = key80, name = "key" }, { buf = msg37, name = "message" } },
	function()
		return Munire.hmacSha256(key80, msg37)
	end
)
checkBufferOp("hmacSha512(32, 130)", { { buf = key32, name = "key" }, { buf = msg130, name = "message" } }, function()
	return Munire.hmacSha512(key32, msg130)
end)
checkBufferOp(
	"hmacSha512(80, 37) long key",
	{ { buf = key80, name = "key" }, { buf = msg37, name = "message" } },
	function()
		return Munire.hmacSha512(key80, msg37)
	end
)
for _, len in { 0, 1, 32, 33, 64 } do
	checkBufferOp(
		`hkdfSha256(len={len})`,
		{ { buf = key32, name = "ikm" }, { buf = salt, name = "salt" }, { buf = info, name = "info" } },
		function()
			return Munire.hkdfSha256(key32, salt, info, len)
		end
	)
end
checkBufferOp(
	"hmacSha384(80, 130) long key",
	{ { buf = key80, name = "key" }, { buf = msg130, name = "message" } },
	function()
		return Munire.hmacSha384(key80, msg130)
	end
)
for _, len in { 0, 1, 64, 65, 129 } do
	checkBufferOp(
		`hkdfSha512(len={len})`,
		{ { buf = key32, name = "ikm" }, { buf = salt, name = "salt" }, { buf = info, name = "info" } },
		function()
			return Munire.hkdfSha512(key32, salt, info, len)
		end
	)
end
checkBufferOp("blake2bKeyed(32, 130)", { { buf = key32, name = "key" }, { buf = msg130, name = "message" } }, function()
	return Munire.blake2bKeyed(key32, msg130, 32)
end)
for _, entry in
	{
		{ name = "kmac128", fn = Munire.kmac128 },
		{ name = "kmac256", fn = Munire.kmac256 },
	}
do
	checkBufferOp(
		`{entry.name}(32, 130)`,
		{ { buf = key32, name = "key" }, { buf = msg130, name = "message" }, { buf = info, name = "customization" } },
		function()
			return entry.fn(key32, msg130, 40, info)
		end
	)
end
checkBufferOp("hkdfSha512 self-alias", { { buf = key32, name = "shared" } }, function()
	return Munire.hkdfSha512(key32, key32, key32, 100)
end)
-- Self-aliasing: same buffer passed for key/message and ikm/salt/info.
checkBufferOp("hmacSha256 self-alias", { { buf = key32, name = "shared" } }, function()
	return Munire.hmacSha256(key32, key32)
end)
checkBufferOp("hkdfSha256 self-alias", { { buf = key32, name = "shared" } }, function()
	return Munire.hkdfSha256(key32, key32, key32, 64)
end)

-- 5. Chaskey-12 (one-shot and prepared) -----------------------------------------------------
checkBufferOp("chaskey12.mac", { { buf = key16, name = "key" }, { buf = msg37, name = "message" } }, function()
	return Munire.chaskey12.mac(key16, msg37)
end)
do
	local keyCopy = clone(key16)
	local prep = Munire.chaskey12.prepare(keyCopy)
	local refTag = Munire.chaskey12.mac(key16, msg37)
	buffer.fill(keyCopy, 0, 0xCC)
	checkBufferOp("chaskey12 prepared mac", { { buf = msg37, name = "message" } }, function()
		return prep.mac(msg37)
	end)
	assertBufEq(prep.mac(msg37), refTag, "chaskey12 prepared mac unaffected by mutating key buffer")
	-- Self-alias on one-shot chaskey12.
	checkBufferOp("chaskey12.mac self-alias", { { buf = key16, name = "shared" } }, function()
		return Munire.chaskey12.mac(key16, key16)
	end)
end

-- 6. Every AEAD seal & open -----------------------------------------------------------------
local aeadCases: { { name: string, cipher: Munire.Aead, key: buffer, nonce: buffer } } = {
	{ name = "chacha8poly1305", cipher = Munire.chacha8poly1305, key = key32, nonce = nonce12 },
	{ name = "chacha12poly1305", cipher = Munire.chacha12poly1305, key = key32, nonce = nonce12 },
	{ name = "chacha20poly1305", cipher = Munire.chacha20poly1305, key = key32, nonce = nonce12 },
	{ name = "xchacha20poly1305", cipher = Munire.xchacha20poly1305, key = key32, nonce = nonce24 },
	{ name = "aes128gcm", cipher = Munire.aesgcm, key = key16, nonce = nonce12 },
	{ name = "aes192gcm", cipher = Munire.aesgcm, key = key24, nonce = nonce12 },
	{ name = "aes256gcm", cipher = Munire.aesgcm, key = key32, nonce = nonce12 },
	{ name = "asconAead128", cipher = Munire.asconAead128, key = key16, nonce = nonce16 },
	{ name = "xoodyak", cipher = Munire.xoodyak, key = key16, nonce = nonce16 },
	{ name = "schwaemm256128", cipher = Munire.schwaemm256128, key = key16, nonce = nonce32 },
}
for _, tc in aeadCases do
	checkBufferOp(`{tc.name}.seal`, {
		{ buf = tc.key, name = "key" },
		{ buf = tc.nonce, name = "nonce" },
		{ buf = msg130, name = "plaintext" },
		{ buf = aad, name = "aad" },
	}, function()
		return tc.cipher.seal(tc.key, tc.nonce, msg130, aad)
	end)
	local sealed = tc.cipher.seal(tc.key, tc.nonce, msg130, aad)
	checkBufferOp(`{tc.name}.open`, {
		{ buf = tc.key, name = "key" },
		{ buf = tc.nonce, name = "nonce" },
		{ buf = sealed, name = "sealed" },
		{ buf = aad, name = "aad" },
	}, function()
		return assert(tc.cipher.open(tc.key, tc.nonce, sealed, aad))
	end)
	-- Empty plaintext round trip returns distinct 0-length buffers.
	local sealedEmpty = tc.cipher.seal(tc.key, tc.nonce, msg0, aad)
	checkBufferOp(`{tc.name}.open(empty)`, {
		{ buf = tc.key, name = "key" },
		{ buf = tc.nonce, name = "nonce" },
		{ buf = sealedEmpty, name = "sealed" },
		{ buf = aad, name = "aad" },
	}, function()
		return assert(tc.cipher.open(tc.key, tc.nonce, sealedEmpty, aad))
	end)
	-- Self-aliasing: same buffer passed for plaintext and aad.
	checkBufferOp(`{tc.name}.seal self-alias`, {
		{ buf = tc.key, name = "key" },
		{ buf = tc.nonce, name = "nonce" },
	}, function()
		return tc.cipher.seal(tc.key, tc.nonce, tc.key, tc.key)
	end)
end

-- 7. encrypt / decrypt envelope -------------------------------------------------------------
do
	local keySnap, ptSnap, aadSnap = clone(key32), clone(msg130), clone(aad)
	local c1 = Munire.encrypt(key32, msg130, aad)
	local c2 = Munire.encrypt(key32, msg130, aad)
	assert(c1 ~= c2, "encrypt: consecutive calls returned same buffer")
	assertBufEq(key32, keySnap, "encrypt mutated key")
	assertBufEq(msg130, ptSnap, "encrypt mutated plaintext")
	assertBufEq(aad, aadSnap, "encrypt mutated aad")

	-- Save copy of c1 before overwriting c2.
	local c1Copy = clone(c1)
	local c2Copy = clone(c2)
	buffer.fill(c2, 0, 0xEE)
	assertBufEq(c1, c1Copy, "encrypt: overwriting c2 altered c1")
	assertBufEq(assert(Munire.decrypt(key32, c1, aad)), msg130, "decrypt(c1) after overwriting c2")
	assertBufEq(assert(Munire.decrypt(key32, c2Copy, aad)), msg130, "decrypt(c2Copy)")

	checkBufferOp("decrypt", {
		{ buf = key32, name = "key" },
		{ buf = c1, name = "sealed" },
		{ buf = aad, name = "aad" },
	}, function()
		return assert(Munire.decrypt(key32, c1, aad))
	end)

	local cEmpty = Munire.encrypt(key32, msg0, aad)
	checkBufferOp("decrypt(empty)", {
		{ buf = key32, name = "key" },
		{ buf = cEmpty, name = "sealed" },
		{ buf = aad, name = "aad" },
	}, function()
		return assert(Munire.decrypt(key32, cEmpty, aad))
	end)
end

-- 8. Stream ciphers -------------------------------------------------------------------------
local streamCases: { { name: string, cipher: Munire.StreamCipher } } = {
	{ name = "chacha8", cipher = Munire.chacha8 },
	{ name = "chacha12", cipher = Munire.chacha12 },
	{ name = "chacha20", cipher = Munire.chacha20 },
}
for _, sc in streamCases do
	checkBufferOp(`{sc.name}.xor`, {
		{ buf = key32, name = "key" },
		{ buf = nonce12, name = "nonce" },
		{ buf = msg130, name = "data" },
	}, function()
		return sc.cipher.xor(key32, nonce12, msg130, 5)
	end)
	checkBufferOp(`{sc.name}.xor self-alias`, {
		{ buf = key32, name = "key" },
		{ buf = nonce12, name = "nonce" },
	}, function()
		return sc.cipher.xor(key32, nonce12, key32, 0)
	end)
end

-- 9. Ed25519 & X25519 -----------------------------------------------------------------------
checkBufferOp("ed25519.publicKey", { { buf = seed32, name = "seed" } }, function()
	return Munire.ed25519.publicKey(seed32)
end)
checkBufferOp("ed25519.sign", { { buf = seed32, name = "seed" }, { buf = msg130, name = "message" } }, function()
	return Munire.ed25519.sign(seed32, msg130)
end)
checkBufferOp("ed25519.sign self-alias", { { buf = seed32, name = "shared" } }, function()
	return Munire.ed25519.sign(seed32, seed32)
end)
checkBufferOp("x25519.publicKey", { { buf = privA, name = "privateKey" } }, function()
	return Munire.x25519.publicKey(privA)
end)
checkBufferOp(
	"x25519.sharedSecret",
	{ { buf = privA, name = "privateKey" }, { buf = pubB, name = "peerPublicKey" } },
	function()
		return assert(Munire.x25519.sharedSecret(privA, pubB))
	end
)
checkBufferOp("x25519.sharedSecret self-alias", { { buf = pubB, name = "shared" } }, function()
	return assert(Munire.x25519.sharedSecret(pubB, pubB))
end)

-- 9b. ML-KEM & ML-DSA -----------------------------------------------------------------------
local seed64 = pattern(64, 71)
for _, entry in
	{
		{ name = "mlkem512", kem = Munire.mlkem512 },
		{ name = "mlkem768", kem = Munire.mlkem768 },
		{ name = "mlkem1024", kem = Munire.mlkem1024 },
	}
do
	local kemPk, kemSk = entry.kem.keyPairFromSeed(seed64)
	checkBufferOp(`{entry.name}.keyPairFromSeed pk`, { { buf = seed64, name = "seed" } }, function()
		local pk = entry.kem.keyPairFromSeed(seed64)
		return pk
	end)
	checkBufferOp(`{entry.name}.keyPairFromSeed sk`, { { buf = seed64, name = "seed" } }, function()
		local _, sk = entry.kem.keyPairFromSeed(seed64)
		return sk
	end)
	local ct, expectedSecret = entry.kem.encapsulate(kemPk)
	assert(ct and expectedSecret)
	checkBufferOp(
		`{entry.name}.decapsulate`,
		{ { buf = kemSk, name = "secretKey" }, { buf = ct, name = "ciphertext" } },
		function()
			local recovered = assert(entry.kem.decapsulate(kemSk, ct))
			assertBufEq(recovered, expectedSecret, `{entry.name}.decapsulate`)
			return recovered
		end
	)
end

for _, entry in
	{
		{ name = "mldsa44", dsa = Munire.mldsa44 },
		{ name = "mldsa65", dsa = Munire.mldsa65 },
		{ name = "mldsa87", dsa = Munire.mldsa87 },
	}
do
	local dsaPk, dsaSk = entry.dsa.keyPairFromSeed(seed32)
	checkBufferOp(`{entry.name}.keyPairFromSeed pk`, { { buf = seed32, name = "seed" } }, function()
		local pk = entry.dsa.keyPairFromSeed(seed32)
		return pk
	end)
	checkBufferOp(`{entry.name}.keyPairFromSeed sk`, { { buf = seed32, name = "seed" } }, function()
		local _, sk = entry.dsa.keyPairFromSeed(seed32)
		return sk
	end)
	local skSnap, msgSnap, ctxSnap = clone(dsaSk), clone(msg130), clone(custom)
	local sig1 = entry.dsa.sign(dsaSk, msg130, custom)
	local sig2 = entry.dsa.sign(dsaSk, msg130, custom)
	assert(sig1 ~= sig2 and buffer.tostring(sig1) ~= buffer.tostring(sig2), `{entry.name}.sign hedged`)
	assertBufEq(dsaSk, skSnap, `{entry.name}.sign mutated secretKey`)
	assertBufEq(msg130, msgSnap, `{entry.name}.sign mutated message`)
	assertBufEq(custom, ctxSnap, `{entry.name}.sign mutated context`)
	local sig2Copy = clone(sig2)
	buffer.fill(sig1, 0, 0xCC)
	assertBufEq(sig2, sig2Copy, `{entry.name}.sign overwriting sig1 altered sig2`)
	assert(entry.dsa.verify(dsaPk, msg130, sig2, custom))
	-- Self-alias: same buffer passed for message and context.
	local selfSig = entry.dsa.sign(dsaSk, custom, custom)
	assert(entry.dsa.verify(dsaPk, custom, selfSig, custom))
	assertBufEq(custom, ctxSnap, `{entry.name}.sign self-alias mutated shared buffer`)
end

-- 10. Encoding functions --------------------------------------------------------------------
local E = Munire.encoding
do
	local msgSnap = clone(msg37)
	local h1 = E.hex(msg37)
	local h2 = E.hex(msg37)
	assert(h1 == h2)
	assertBufEq(msg37, msgSnap, "encoding.hex mutated input")
	checkBufferOp("encoding.unhex", {}, function()
		return E.unhex(h1)
	end)

	local b1 = E.base64(msg37)
	local b2 = E.base64(msg37)
	assert(b1 == b2)
	assertBufEq(msg37, msgSnap, "encoding.base64 mutated input")
	checkBufferOp("encoding.unbase64", {}, function()
		return E.unbase64(b1)
	end)

	local u1 = E.base64url(msg37)
	local u2 = E.base64url(msg37)
	assert(u1 == u2)
	assertBufEq(msg37, msgSnap, "encoding.base64url mutated input")
	checkBufferOp("encoding.unbase64url", {}, function()
		return E.unbase64url(u1)
	end)

	-- Empty decoders also return distinct buffer objects.
	checkBufferOp("encoding.unhex(empty)", {}, function()
		return E.unhex("")
	end)
	checkBufferOp("encoding.unbase64(empty)", {}, function()
		return E.unbase64("")
	end)
	checkBufferOp("encoding.unbase64url(empty)", {}, function()
		return E.unbase64url("")
	end)
end

-- 11. Interleaving different primitives (catches shared module scratch escaping) ------------
do
	local refHmac256 = hex(Munire.hmacSha256(key32, msg130))
	local refHmac512 = hex(Munire.hmacSha512(key32, msg130))
	local refHkdf = hex(Munire.hkdfSha256(key32, salt, info, 96))
	local refSha256 = hex(Munire.sha256(msg130))
	local refSha512 = hex(Munire.sha512(msg130))
	local refBlake2s = hex(Munire.blake2s(msg130))
	local refBlake3 = hex(Munire.blake3(msg130))
	local refAsconHash = hex(Munire.asconHash256(msg130))
	local refAsconXof = hex(Munire.asconXof128(msg130, 48))
	local refAsconCxof = hex(Munire.asconCxof128(msg130, 48, custom))
	local refXoodyakHash = hex(Munire.xoodyakHash(msg130))
	local refEsch256 = hex(Munire.esch256(msg130))
	local refChachaSeal = hex(Munire.chacha20poly1305.seal(key32, nonce12, msg130, aad))
	local refXchachaSeal = hex(Munire.xchacha20poly1305.seal(key32, nonce24, msg130, aad))
	local refAesSeal = hex(Munire.aesgcm.seal(key32, nonce12, msg130, aad))
	local refAsconSeal = hex(Munire.asconAead128.seal(key16, nonce16, msg130, aad))
	local refXoodyakSeal = hex(Munire.xoodyak.seal(key16, nonce16, msg130, aad))
	local refSchwaemmSeal = hex(Munire.schwaemm256128.seal(key16, nonce32, msg130, aad))
	local refChaskey = hex(Munire.chaskey12.mac(key16, msg37))
	local refEdPub = hex(Munire.ed25519.publicKey(seed32))
	local refEdSig = hex(Munire.ed25519.sign(seed32, msg130))
	local refXPub = hex(Munire.x25519.publicKey(privA))
	local refXSecret = hex(assert(Munire.x25519.sharedSecret(privA, pubB)))
	local refSha3_256 = hex(Munire.sha3_256(msg130))
	local refSha3_512 = hex(Munire.sha3_512(msg130))
	local refKmac256 = hex(Munire.kmac256(key32, msg130, 32, custom))
	local kemPk, kemSk = Munire.mlkem768.keyPairFromSeed(seed64)
	local kemCt, kemShared = Munire.mlkem768.encapsulate(kemPk)
	assert(kemCt and kemShared)
	local refKemShared = hex(kemShared)
	local dsaPk, dsaSk = Munire.mldsa65.keyPairFromSeed(seed32)
	local refDsaPk = hex(dsaPk)

	-- Interleave HKDF between two HMACs and stream hashers (including SHA-3).
	local s256 = Munire.newSha256()
	local s512 = Munire.newSha512()
	local s3_256 = Munire.newSha3_256()
	local s3_512 = Munire.newSha3_512()
	local sb2 = Munire.newBlake2s()
	local sb3 = Munire.newBlake3()
	local sa = Munire.newAsconHash256()
	local sx = Munire.newXoodyakHash()
	local se = Munire.newEsch256()

	local p1, p2 = buffer.create(45), buffer.create(85)
	buffer.copy(p1, 0, msg130, 0, 45)
	buffer.copy(p2, 0, msg130, 45, 85)

	s256:update(p1)
	s512:update(p1)
	s3_256:update(p1)
	s3_512:update(p1)
	sb2:update(p1)
	sb3:update(p1)
	sa:update(p1)
	sx:update(p1)
	se:update(p1)

	local h1 = Munire.hmacSha256(key32, msg130)
	local k1 = Munire.hkdfSha256(key32, salt, info, 96)
	local h2 = Munire.hmacSha512(key32, msg130)
	local env1 = Munire.encrypt(key32, msg130, aad)
	local d1 = Munire.sha256(msg130)
	local sc1 = Munire.chacha20poly1305.seal(key32, nonce12, msg130, aad)
	local sc2 = Munire.xchacha20poly1305.seal(key32, nonce24, msg130, aad)
	local sa1 = Munire.aesgcm.seal(key32, nonce12, msg130, aad)
	local as1 = Munire.asconAead128.seal(key16, nonce16, msg130, aad)
	local xo1 = Munire.xoodyak.seal(key16, nonce16, msg130, aad)
	local sw1 = Munire.schwaemm256128.seal(key16, nonce32, msg130, aad)
	local ck1 = Munire.chaskey12.mac(key16, msg37)
	local xof1 = Munire.asconXof128(msg130, 48)
	local cxof1 = Munire.asconCxof128(msg130, 48, custom)
	local edp = Munire.ed25519.publicKey(seed32)
	local eds = Munire.ed25519.sign(seed32, msg130)
	local xp = Munire.x25519.publicKey(privA)
	local xs = assert(Munire.x25519.sharedSecret(privA, pubB))
	local h3 = Munire.hmacSha256(key32, msg130)
	local d2 = Munire.sha512(msg130)
	local d3 = Munire.blake2s(msg130)
	local d4 = Munire.blake3(msg130)
	local d5 = Munire.asconHash256(msg130)
	local d6 = Munire.xoodyakHash(msg130)
	local d7 = Munire.esch256(msg130)

	-- Trigger failed opens/verifies mid-stream to ensure error paths also wipe scratch cleanly.
	local badSealed = clone(sc1)
	buffer.writeu8(badSealed, 0, bit32.bxor(buffer.readu8(badSealed, 0), 1))
	assert(Munire.chacha20poly1305.open(key32, nonce12, badSealed, aad) == nil)
	assert(Munire.aesgcm.open(key32, nonce12, badSealed, aad) == nil)
	assert(Munire.asconAead128.open(key16, nonce16, badSealed, aad) == nil)
	assert(Munire.xoodyak.open(key16, nonce16, badSealed, aad) == nil)
	assert(Munire.schwaemm256128.open(key16, nonce32, badSealed, aad) == nil)
	assert(Munire.decrypt(key32, badSealed, aad) == nil)
	assert(not Munire.ed25519.verify(edp, msg130, buffer.create(64)))
	local ikemDec = assert(Munire.mlkem768.decapsulate(kemSk, kemCt))
	local idsaPk = Munire.mldsa65.keyPairFromSeed(seed32)
	local idsaSig = Munire.mldsa65.sign(dsaSk, msg130, custom)
	local ikmac = Munire.kmac256(key32, msg130, 32, custom)
	assert(not Munire.mldsa65.verify(dsaPk, msg130, buffer.create(3309), custom))

	s256:update(p2)
	s512:update(p2)
	s3_256:update(p2)
	s3_512:update(p2)
	sb2:update(p2)
	sb3:update(p2)
	sa:update(p2)
	sx:update(p2)
	se:update(p2)

	-- Verify every single earlier result still matches its isolated reference.
	assert(hex(h1) == refHmac256, "interleaved hmacSha256 #1")
	assert(hex(h3) == refHmac256, "interleaved hmacSha256 #2")
	assert(hex(h2) == refHmac512, "interleaved hmacSha512")
	assert(hex(k1) == refHkdf, "interleaved hkdfSha256")
	assert(hex(d1) == refSha256, "interleaved sha256")
	assert(hex(d2) == refSha512, "interleaved sha512")
	assert(hex(d3) == refBlake2s, "interleaved blake2s")
	assert(hex(d4) == refBlake3, "interleaved blake3")
	assert(hex(d5) == refAsconHash, "interleaved asconHash256")
	assert(hex(d6) == refXoodyakHash, "interleaved xoodyakHash")
	assert(hex(d7) == refEsch256, "interleaved esch256")
	assert(hex(sc1) == refChachaSeal, "interleaved chacha20poly1305.seal")
	assert(hex(sc2) == refXchachaSeal, "interleaved xchacha20poly1305.seal")
	assert(hex(sa1) == refAesSeal, "interleaved aesgcm.seal")
	assert(hex(as1) == refAsconSeal, "interleaved asconAead128.seal")
	assert(hex(xo1) == refXoodyakSeal, "interleaved xoodyak.seal")
	assert(hex(sw1) == refSchwaemmSeal, "interleaved schwaemm256128.seal")
	assert(hex(ck1) == refChaskey, "interleaved chaskey12.mac")
	assert(hex(xof1) == refAsconXof, "interleaved asconXof128")
	assert(hex(cxof1) == refAsconCxof, "interleaved asconCxof128")
	assert(hex(edp) == refEdPub, "interleaved ed25519.publicKey")
	assert(hex(eds) == refEdSig, "interleaved ed25519.sign")
	assert(hex(xp) == refXPub, "interleaved x25519.publicKey")
	assert(hex(xs) == refXSecret, "interleaved x25519.sharedSecret")
	assertBufEq(assert(Munire.decrypt(key32, env1, aad)), msg130, "interleaved decrypt(env1)")

	-- Verify all streaming hashers match their one-shot digests.
	assert(hex(s256:digest()) == refSha256, "interleaved newSha256")
	assert(hex(s512:digest()) == refSha512, "interleaved newSha512")
	assert(hex(sb2:digest()) == refBlake2s, "interleaved newBlake2s")
	assert(hex(sb3:digest()) == refBlake3, "interleaved newBlake3")
	assert(hex(sa:digest()) == refAsconHash, "interleaved newAsconHash256")
	assert(hex(sx:digest()) == refXoodyakHash, "interleaved newXoodyakHash")
	assert(hex(se:digest()) == refEsch256, "interleaved newEsch256")
	assert(hex(s3_256:digest()) == refSha3_256, "interleaved newSha3_256")
	assert(hex(s3_512:digest()) == refSha3_512, "interleaved newSha3_512")
	assert(hex(ikemDec) == refKemShared, "interleaved mlkem768.decapsulate")
	assert(hex(idsaPk) == refDsaPk, "interleaved mldsa65.keyPairFromSeed")
	assert(Munire.mldsa65.verify(dsaPk, msg130, idsaSig, custom), "interleaved mldsa65.sign/verify")
	assert(hex(ikmac) == refKmac256, "interleaved kmac256")
end

print("aliasing spec passed")

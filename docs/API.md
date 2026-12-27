# Munire developer API

Munire provides hashing, MACs, key derivation, authenticated encryption, signatures, key agreement, binary encoding and checksums for Roblox and standalone Luau.

**Experimental and unaudited.** It gives no constant-time or secure-erasure guarantees. Use audited platform cryptography for production secrets where it is available.

- [Setup](#setup)
- [Conventions](#conventions)
- [Hashes](#hashes)
- [HMAC](#hmac)
- [HKDF](#hkdf)
- [Authenticated encryption](#authenticated-encryption)
- [Keys and nonces](#keys-and-nonces)
- [Ed25519](#ed25519)
- [X25519](#x25519)
- [Encoding](#encoding)
- [Checksums](#checksums)
- [Errors](#errors)
- [Limitations](#limitations)
- [Verification](#verification)
- [References](#references)

## Setup

### Standalone Luau

Require the `src` directory. The path is relative to the file that calls `require`.

```luau
local Munire = require("./src")
print(Munire.encoding.hex(Munire.sha256("abc")))
-- ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

The repository pins Luau 0.748.0 and Lune 0.10.4 in `rokit.toml`. All algorithms run in portable Luau.

### Roblox

Import the `Munire.rbxm` model from the [CI artifact](https://github.com/struere/munire/actions/workflows/ci.yml), or build it (see [Verification](#verification)). Keep the child modules under the root `ModuleScript`. If the code handles secrets, require it from a server `Script` and place it where clients cannot read it.

```luau
local ServerStorage = game:GetService("ServerStorage")
local Munire = require(ServerStorage.Munire)
```

When Munire loads in Roblox, it uses `EncodingService` for these calls if they are available:

| Call | Roblox | Standalone |
| --- | --- | --- |
| `sha256` | `EncodingService` | portable |
| `blake3` | `EncodingService`, if `Enum.HashAlgorithm.Blake3` exists | portable |
| `encoding.base64` | `EncodingService` | portable |
| everything else | portable | portable |

Streaming hashers, HMAC, HKDF and Base64 decoding are always portable. The choice is made once, at load. If a selected engine call later raises an error, Munire does not fall back.

The examples below assume `Munire` has been required as shown above.

## Conventions

- `Bytes` means `string | buffer`. Strings are raw bytes, with no text normalization.
- Hashes, HMAC and HKDF accept `Bytes`. **Hasher updates, AEAD, Ed25519, X25519, tags, checksums and encoders require buffers.** Decoders take strings.
- Outputs are buffers, except that encoders return strings, verifiers return booleans and checksums return numbers. Use `buffer.tostring` for raw bytes or `encoding.hex` for text.
- The public module tables are frozen.
- Exported types are `Bytes`, `Hasher` (SHA-256), `Sha512Hasher`, `Blake2sHasher` and `Blake3Hasher`.

```luau
local data: Munire.Bytes = buffer.fromstring("payload")
local hasher: Munire.Hasher = Munire.newSha256()
```

## Hashes

| One-shot | Streaming constructor | Digest bytes | Algorithm |
| --- | --- | --- | --- |
| `sha256(message)` | `newSha256()` | 32 | SHA-256 |
| `sha512(message)` | `newSha512()` | 64 | SHA-512 |
| `blake2s(message)` | `newBlake2s()` | 32 | unkeyed BLAKE2s-256 |
| `blake3(message)` | `newBlake3()` | 32 | unkeyed BLAKE3, default hash mode |

A hasher has two methods:

- `hasher:update(chunk: buffer)` adds bytes. It does not keep or modify `chunk`.
- `hasher:digest(): buffer` returns a fresh digest of everything added so far. It does not finalize the hasher, so you can keep updating it.

There is no reset or clone. Create a new hasher for each new message.

```luau
local hex = Munire.encoding.hex

local hasher = Munire.newSha256()
hasher:update(buffer.fromstring("a"))
local prefix = hasher:digest() -- hash of "a"
hasher:update(buffer.fromstring("bc"))

assert(hex(prefix) == hex(Munire.sha256("a")))
assert(hex(hasher:digest()) == hex(Munire.sha256("abc")))
```

A plain hash does not authenticate anything, because anyone can compute it. Do not build a MAC as `sha256(key .. message)`; use HMAC. Do not use these hashes to store passwords.

## HMAC

| Function | Returns |
| --- | --- |
| `hmacSha256(key: Bytes, message: Bytes)` | 32-byte tag |
| `hmacSha512(key: Bytes, message: Bytes)` | 64-byte tag |
| `verifyHmacSha256(key: Bytes, message: Bytes, tag: buffer)` | boolean |
| `verifyHmacSha512(key: Bytes, message: Bytes, tag: buffer)` | boolean |

The verifiers accept only full-length tags. Any other tag length returns `false`. Compare tags with the verifiers, not with `==` or an encoded string comparison. The verifiers read every word of a full-length tag, but Luau gives no timing guarantee.

HMAC accepts keys of any length, including empty ones, and does not check their strength. Use a random secret key of at least the digest size.

```luau
local function authenticate(key: buffer, body: string): buffer
	return Munire.hmacSha256(key, body)
end

local function accept(key: buffer, body: string, encodedTag: string): boolean
	if #encodedTag ~= 43 then -- 32 bytes in unpadded Base64URL
		return false
	end
	local ok, tag = pcall(Munire.encoding.unbase64url, encodedTag)
	return ok and Munire.verifyHmacSha256(key, body, tag)
end
```

A valid tag does not show that a message is new. Include a timestamp, sequence number or request ID in the authenticated bytes and check it to prevent replay.

## HKDF

```text
Munire.hkdfSha256(ikm: Bytes, salt: Bytes, info: Bytes, length: number): buffer
```

This performs [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) extract and expand with SHA-256.

- `ikm`: high-entropy input key material.
- `salt`: optional randomness, which need not be secret. Pass `""` if you have none.
- `info`: context that separates uses. Give every purpose, direction and protocol version its own value.
- `length`: an integer from 0 to 8160 bytes. Anything else raises `HKDF length must be an integer from 0 to 8160`.

```luau
local function deriveKeys(master: buffer)
	return Munire.hkdfSha256(master, "", "game/v1 server-to-client", 32),
		Munire.hkdfSha256(master, "", "game/v1 client-to-server", 32)
end
```

The same inputs always give the same output, and a shorter output is a prefix of a longer one. HKDF does not strengthen passwords or other guessable input.

## Authenticated encryption

Both ciphers have the same interface.

| Cipher | Key bytes | Nonce bytes | Tag bytes |
| --- | --- | --- | --- |
| `chacha20poly1305` | 32 | 12 | 16 |
| `aesgcm` | 16, 24 or 32 | 12 | 16 |

```text
cipher.seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
cipher.open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
```

- `seal` returns ciphertext followed by the tag, `buffer.len(plaintext) + 16` bytes in total. The nonce is **not** included.
- `open` checks the tag before decrypting. It returns the plaintext, or `nil` if the key, nonce, data or `aad` does not match, or if `sealed` is shorter than 16 bytes.
- Both raise an error for a wrong key or nonce size.
- `aad` is authenticated but not encrypted or included in the output. Both sides must supply the same bytes. Use `buffer.create(0)` for none; `nil` is an error.

ChaCha20-Poly1305 is the better default here. The AES implementation uses table lookups that depend on secret data.

```luau
local cipher = Munire.chacha20poly1305
local HEADER = buffer.fromstring("profile/v1")

-- The caller supplies a nonce that has never been used with this key.
local function encrypt(key: buffer, nonce: buffer, text: string): buffer
	local sealed = cipher.seal(key, nonce, buffer.fromstring(text), HEADER)
	local packet = buffer.create(12 + buffer.len(sealed))
	buffer.copy(packet, 0, nonce)
	buffer.copy(packet, 12, sealed)
	return packet
end

local function decrypt(key: buffer, packet: buffer): string?
	if buffer.len(packet) < 28 then
		return nil
	end
	local nonce = buffer.create(12)
	local sealed = buffer.create(buffer.len(packet) - 12)
	buffer.copy(nonce, 0, packet, 0, 12)
	buffer.copy(sealed, 0, packet, 12)
	local plaintext = cipher.open(key, nonce, sealed, HEADER)
	return if plaintext then buffer.tostring(plaintext) else nil
end
```

Always check for `nil`, including an empty plaintext: success returns a zero-length buffer, which is different from failure.

## Keys and nonces

**Munire does not generate, store or rotate keys or nonces.** The application is responsible for all of this.

### Keys

- Generate secret keys and seeds with a cryptographically secure random generator. Do not derive them from `math.random`, `Random`, timestamps, user IDs, `JobId` or passwords.
- Munire has no random source for either runtime. If your runtime has no suitable one, generate keys outside it and deliver them securely to the server.
- Keep secret keys on trusted servers. A client can read any key sent to or embedded in it.
- Use separate keys for HMAC, encryption, signing and key agreement, or derive separate subkeys with distinct HKDF `info` values.
- Plan a key identifier and rotation in your data format.

### Nonces

**Never use the same nonce twice with the same key**, for different or identical messages, with either cipher. Reuse can expose plaintext relationships and allow forgeries. The risk includes server restarts, several servers, data rollbacks and two directions of one session sharing a key.

A nonce need not be secret. Give each writer a unique identifier and a counter
that never repeats. Durably reserve counter values before using them, so a
crash skips values instead of reusing them.

```luau
-- writerId must be unique among all writers that share the key.
-- counter must have been durably reserved and never issued before.
local function makeNonce(writerId: number, counter: number): buffer
	assert(writerId >= 0 and writerId < 2 ^ 32 and writerId % 1 == 0, "bad writer ID")
	assert(counter >= 0 and counter < 2 ^ 53 and counter % 1 == 0, "bad counter")
	local nonce = buffer.create(12)
	buffer.writeu32(nonce, 0, writerId)
	buffer.writeu32(nonce, 4, counter % 2 ^ 32)
	buffer.writeu32(nonce, 8, counter // 2 ^ 32)
	return nonce
end
```

This function only formats a nonce. It does not make your writer IDs or counters unique.

## Ed25519

| Function | Result |
| --- | --- |
| `ed25519.publicKey(seed: buffer)` | 32-byte public key |
| `ed25519.sign(seed: buffer, message: buffer)` | 64-byte signature |
| `ed25519.verify(publicKey: buffer, message: buffer, signature: buffer)` | boolean |

The secret key is a 32-byte random seed. `publicKey` and `sign` raise `Ed25519 seed must be 32 bytes` for other sizes. Signing is deterministic and needs no nonce.

```luau
local function signMessage(seed: buffer, text: string): buffer
	return Munire.ed25519.sign(seed, buffer.fromstring(text))
end

local function checkMessage(publicKey: buffer, text: string, signature: buffer): boolean
	return Munire.ed25519.verify(publicKey, buffer.fromstring(text), signature)
end
```

`verify` returns `false` for a wrong key or signature length and for any invalid signature. It still expects buffers.

This is pure Ed25519, without the prehash (`Ed25519ph`) or context (`Ed25519ctx`) variants. Verification is stricter than some libraries: the public key and `R` must be canonical, non-identity points of prime order, `S` must be reduced, and the check is cofactorless.

Verification only shows that the holder of the matching seed signed those bytes. Your application must decide whether to trust that public key, and must handle replay.

## X25519

| Function | Result |
| --- | --- |
| `x25519.publicKey(privateKey: buffer)` | 32-byte public key |
| `x25519.sharedSecret(privateKey: buffer, peerPublicKey: buffer)` | 32-byte secret, or `nil` |

Private keys are 32 random bytes; Munire applies the RFC 7748 clamping internally. Wrong sizes raise `X25519 private key must be 32 bytes` or `X25519 public key must be 32 bytes`. `sharedSecret` returns `nil` when the result is all zero. Abort the exchange in that case.

X25519 does **not** authenticate the peer. Without authentication, for example signatures or pinned keys within a reviewed protocol, an attacker can sit between the two sides. Never use the raw shared secret as a cipher key. Run it through a KDF that binds both public keys.

```luau
local function sessionKey(myPrivate: buffer, clientPublic: buffer, serverPublic: buffer, peerPublic: buffer): buffer?
	local secret = Munire.x25519.sharedSecret(myPrivate, peerPublic)
	if not secret then
		return nil
	end
	local info = "game/v1 session" .. buffer.tostring(clientPublic) .. buffer.tostring(serverPublic)
	return Munire.hkdfSha256(secret, "", info, 32)
end
```

Both sides must pass the public keys in the same role order. This shows key derivation only; it is not a complete handshake. If both key pairs are long-lived, every session derives the same key, so nonces must stay unique across sessions. Use separate keys for each direction.

## Encoding

| Encoder (`buffer` to `string`) | Decoder (`string` to `buffer`) | Format |
| --- | --- | --- |
| `encoding.hex` | `encoding.unhex` | hex; encodes lowercase, decodes either case |
| `encoding.base64` | `encoding.unbase64` | RFC 4648 Base64, padding required |
| `encoding.base64url` | `encoding.unbase64url` | RFC 4648 URL-safe Base64, no padding |

Decoders are strict. They reject whitespace, the other variant's alphabet, wrong padding, impossible lengths and non-zero trailing bits. Errors are:

- `invalid hex: odd length` or `invalid hex: bad character`
- `invalid base64: …` or `invalid base64url: …`, followed by `bad length`, `bad character at position N` or `noncanonical trailing bits`

Limit the size of untrusted text before decoding it, and catch errors with `pcall`.

```luau
local function decodeField(text: unknown): buffer?
	if type(text) ~= "string" or #text > 4096 then
		return nil
	end
	local ok, result = pcall(Munire.encoding.unbase64, text)
	return if ok then result else nil
end
```

Encoding is not encryption.

## Checksums

| Function | Result | Empty input |
| --- | --- | --- |
| `checksum.crc32(data: buffer)` | unsigned 32-bit number, zlib compatible | `0` |
| `checksum.adler32(data: buffer)` | unsigned 32-bit number, zlib compatible | `1` |

```luau
assert(Munire.checksum.crc32(buffer.fromstring("123456789")) == 0xcbf43926)
assert(Munire.checksum.adler32(buffer.fromstring("Wikipedia")) == 0x11e60398)
```

Both are one-shot only. They detect accidental corruption and **give no protection against deliberate changes**.

## Errors

| Situation | Behavior |
| --- | --- |
| Failed AEAD authentication, or sealed data under 16 bytes | `open` returns `nil` |
| Wrong AEAD key or nonce size | error |
| Invalid signature, or wrong public key or signature length | `verify` returns `false` |
| Wrong Ed25519 seed size in `publicKey` or `sign` | error |
| Wrong X25519 key size | error |
| All-zero X25519 result | `sharedSecret` returns `nil` |
| Wrong HMAC tag length or value | verifier returns `false` |
| Invalid HKDF length | error |
| Malformed encoded text | decoder raises an error |
| Wrong Luau argument type | usually an error; validate types first |

At trust boundaries, such as `RemoteEvent` handlers, check types and sizes with `typeof` before calling Munire. A `false` or `nil` result is an expected rejection, so check it; `pcall` succeeding does not mean verification succeeded.

## Limitations

- **Unaudited.** Known-answer and interoperability tests do not replace a security review.
- **Timing.** No operation is guaranteed constant time. AES-GCM has secret-dependent table lookups.
- **Memory.** Keys and plaintext cannot be securely erased, and internal copies may remain.
- **Synchronous.** Calls do not yield. Large inputs and public-key operations can stall a frame or hit script time limits. Bound the size and rate of untrusted work.
- **Size.** AEAD, checksums, HMAC, HKDF and codecs have no streaming interface. Inputs and outputs are limited by Luau buffer and string limits and available memory.
- **Not included.** Random generation, password hashing (PBKDF2, scrypt, Argon2), key storage or serialization (PEM, DER, JWK), certificates, keyed or extendable-output BLAKE modes, and secure-channel protocols.

## Verification

With [Rokit](https://github.com/rojo-rbx/rokit), Python 3.10+ and Node.js 22+, run from the repository root:

```sh
rokit install
luau-lsp analyze --platform=standard src tests benchmarks
luau tests/run.luau
lune run tests/run.luau
python tests/interop.py
node tests/aead.mjs
node tests/curves.mjs
mkdir -p build
argon build default.project.json -o build/Munire.rbxm
lune run tools/model.luau
```

| Check | Covers |
| --- | --- |
| `tests/run.luau` | known answers, including published RFC vectors; official BLAKE3 vectors; altered tags and signatures; strict decoding; streaming behavior |
| `tests/interop.py` | hashes, HMAC, checksums and encodings against Python's standard library |
| `tests/aead.mjs` | ChaCha20-Poly1305 and AES-GCM against Node `crypto` |
| `tests/curves.mjs` | Ed25519 and X25519 against Node `crypto` |
| `tools/model.luau` | packaged model sources match `src` |

These checks run outside Roblox, so they do not exercise the `EncodingService` paths. To check those, run known answers in Studio or a live server:

```luau
assert(
	Munire.encoding.hex(Munire.sha256("abc"))
		== "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
)
assert(
	Munire.encoding.hex(Munire.blake3(""))
		== "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
)
assert(Munire.encoding.base64(buffer.fromstring("foobar")) == "Zm9vYmFy")
```

## References

| Topic | Standard |
| --- | --- |
| SHA-256, SHA-512 | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| BLAKE2s | [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) |
| BLAKE3 | [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs) |
| HMAC and test vectors | [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) |
| HKDF | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) |
| ChaCha20-Poly1305 | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) |
| AES, GCM | [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| Ed25519 | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) |
| X25519 | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) |
| Base16, Base64 | [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) |
| Adler-32, CRC-32 | [RFC 1950](https://www.rfc-editor.org/rfc/rfc1950), [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952) |
| Roblox engine calls | [EncodingService](https://create.roblox.com/docs/reference/engine/classes/EncodingService) |

# Munire API

Munire provides hashing, MACs, key derivation, authenticated encryption, signatures, key agreement, random numbers, binary encoding and checksums for Roblox and standalone Luau.

**Experimental and unaudited.** It gives no constant-time or secure-erasure guarantees. Use audited platform cryptography for production secrets where it is available. Read [Safe usage and limitations](SAFE_USAGE.md) before you rely on it.

- [Setup](#setup)
- [Conventions](#conventions)
- [Encrypting data](#encrypting-data)
- [Hashes](#hashes)
- [HMAC](#hmac)
- [Chaskey-12](#chaskey-12)
- [HKDF](#hkdf)
- [Password-based key derivation](#password-based-key-derivation)
- [Ciphers with your own nonces](#ciphers-with-your-own-nonces)
- [Stream ciphers (unauthenticated)](#stream-ciphers-unauthenticated)
- [Xoodyak and SPARKLE](#xoodyak-and-sparkle)
- [Random numbers](#random-numbers)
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

Import `Munire.rbxm` (minified, with `--!native` hints and types kept) or `Munire-source.rbxm` (readable source) from the [CI artifact](https://github.com/struere/munire/actions/workflows/ci.yml?query=branch%3Amain), or build them (see [Verification](#verification)). Keep the child modules under the root `ModuleScript`, and require the root or the [`Lite`](#smaller-import) child. If the code handles secrets, require it from a server `Script` and place it where clients cannot read it, such as `ServerStorage`.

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

Streaming hashers, HMAC, HKDF and Base64 decoding are always portable. At load, Munire checks each engine call against a portable result and uses it only if they agree. If a call later raises an error or returns something of the wrong type or length, that input goes through the portable code instead. Beyond that, Munire trusts the engine.

The examples below assume `Munire` has been required as shown above.

### Smaller import

`Munire.Lite` is a second public module with a subset of the API. It loads 11 of Munire's 28 modules and leaves out the curves, AES-GCM, SHA-3, BLAKE2s and BLAKE3, the CSPRNG and the lightweight ciphers.

In Roblox, with Rojo or Argon:

```luau
local ServerStorage = game:GetService("ServerStorage")
local Lite = require(ServerStorage.Munire.Lite)
```

In standalone Luau or Lune:

```luau
local Lite = require("./src/Lite")
```

Models from CI runs before Lite was added have no `Lite` child. Use a model from a later run of `main`, or build one.

| Exports | Types |
| --- | --- |
| `VERSION`, `encrypt`, `decrypt`, `equal`, `sha256`, `sha512`, `newSha256`, `newSha512`, `hmacSha256`, `hmacSha512`, `verifyHmacSha256`, `verifyHmacSha512`, `hkdfSha256`, `encoding` (all six functions), `checksum` (`crc32`, `adler32`) | `Bytes`, `Hasher`, `Encoding`, `Checksum` |

- The full import re-exports the very same functions and frozen tables, so `Lite.sha256 == Munire.sha256` and `Lite.encoding == Munire.encoding`. Results, argument checks, error messages and the Roblox engine paths are identical, and `decrypt` from either opens `encrypt` output from the other.
- `Lite` is a child `ModuleScript` of `Munire`, not a field of the table that `require(Munire)` returns. With a package manager's thunk, require the `Lite` child of the installed Munire module.
- Use the full import for anything else. Loading both costs nothing extra beyond the full import.

See [startup measurements](../benchmarks/README.md#startup) for load time and retained memory.

## Conventions

- `Bytes` means `string | buffer`. Strings are raw bytes, with no text normalization. **Every byte input accepts either**, including keys, nonces and tags. Decoders take only strings.
- Byte outputs are buffers. Encoders return strings, verifiers return booleans and checksums return numbers. Use `buffer.tostring` for raw bytes or `encoding.hex` for text.
- Munire never keeps or modifies a buffer you pass in.
- Every function checks its arguments. Mistakes in the calling code raise an error that starts with `Munire.`, names the argument and points at your line. Data that is merely not authentic gives `nil` or `false`. See [Errors](#errors).
- The public module tables are frozen. `Munire.VERSION` is the last release version. On `main` it stays `0.1.0` until the next release, though the code includes the [unreleased changes](../CHANGELOG.md#unreleased).
- Exported types are `Bytes`, `Random`, `SystemRandom`, `Hasher`, `Aead`, `StreamCipher`, `Mac`, `Chaskey`, `Verifier`, `Ed25519`, `X25519`, `Encoding` and `Checksum`.

```luau
local data: Munire.Bytes = buffer.fromstring("payload")
local hasher: Munire.Hasher = Munire.newSha256()
```

## Encrypting data

```text
Munire.encrypt(key: Bytes, plaintext: Bytes, aad: Bytes?): buffer
Munire.decrypt(key: Bytes, sealed: Bytes, aad: Bytes?): buffer?
```

Start here. `encrypt` needs a 32-byte secret key and nothing else: there is no nonce to manage.

- `encrypt` returns one buffer, 41 bytes longer than the plaintext, that holds everything `decrypt` needs apart from the key and `aad`.
- `decrypt` returns the plaintext, or `nil` if the key, data or `aad` does not match. It never returns unauthenticated data. Always check for `nil`: an empty plaintext is a zero-length buffer, not a failure.
- `aad` is authenticated but not encrypted or included in the output. Bind the context in it, such as the player and the purpose, so that data cannot be moved from one place to another.

```luau
local function save(key: buffer, userId: number, json: string): string
	return Munire.encoding.base64(Munire.encrypt(key, json, `inventory/v1/{userId}`))
end

local function load(key: buffer, userId: number, saved: string): string?
	local ok, sealed = pcall(Munire.encoding.unbase64, saved)
	local json = ok and Munire.decrypt(key, sealed, `inventory/v1/{userId}`)
	return if json then buffer.tostring(json) else nil
end
```

The nonce is derived from the key, the message, the `aad` and a salt that Munire makes different for every call. Different messages, or the same one with different `aad`, get different nonces even if the salt repeats, so Munire does not need secure randomness here. If a salt ever did repeat, the only thing revealed would be that the same message was encrypted twice with the same `aad`. That is less unlikely outside Roblox, where the salt is only the time and a counter. [The design notes](DESIGN.md#encrypt) give the exact format.

`decrypt` does not detect old data. If replacing a value with an earlier one matters, put a version number in `aad` and keep track of it.

## Hashes

| One-shot | Streaming constructor | Digest bytes | Algorithm |
| --- | --- | --- | --- |
| `sha256(message)` | `newSha256()` | 32 | SHA-256 |
| `sha512(message)` | `newSha512()` | 64 | SHA-512 |
| `sha3_224(message)` | — | 28 | SHA3-224 |
| `sha3_256(message)` | `newSha3_256()` | 32 | SHA3-256 |
| `sha3_384(message)` | — | 48 | SHA3-384 |
| `sha3_512(message)` | `newSha3_512()` | 64 | SHA3-512 |
| `blake2s(message)` | `newBlake2s()` | 32 | unkeyed BLAKE2s-256 |
| `blake3(message)` | `newBlake3()` | 32 | unkeyed BLAKE3, default hash mode |
| `blake3Keyed(key, message, length?)` | `newBlake3Keyed(key)` | 32 by default | BLAKE3 keyed hash (MAC) |
| `blake3DeriveKey(context, material, length?)` | `newBlake3DeriveKey(context)` | 32 by default | BLAKE3 key derivation |
| `asconHash256(message)` | `newAsconHash256()` | 32 | Ascon-Hash256 (NIST SP 800-232) |

Prefer SHA-256 or BLAKE3 for general Luau workloads. Ascon-Hash256 is the hash from NIST's lightweight-cryptography standard ([SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final)) and is suited to interoperating with constrained devices.

Use SHA-3 when a protocol specifies a FIPS 202 digest. Check the algorithm name as well as the digest size. SHA3-256, SHA-256 and legacy Keccak-256 all produce 32 bytes and give different results.

Each streaming constructor returns a `Hasher` with two methods.

- `hasher:update(data: Bytes)` adds bytes.
- `hasher:digest(): buffer` returns a fresh digest of everything added so far. It does not finalize the hasher, so you can keep updating it.

There is no reset or clone. Create a new hasher for each new message.

```luau
local hex = Munire.encoding.hex

local hasher = Munire.newSha256()
hasher:update("a")
local prefix = hasher:digest() -- hash of "a"
hasher:update("bc")

assert(hex(prefix) == hex(Munire.sha256("a")))
assert(hex(hasher:digest()) == hex(Munire.sha256("abc")))
```

A plain hash does not authenticate anything, because anyone can compute it. Do not build a MAC as `sha256(key .. message)`; use HMAC. Do not use these hashes to store passwords.

### Keyed BLAKE3 and key derivation

`blake3Keyed` is a MAC. Use a secret 32-byte key. `verifyBlake3Keyed(key: Bytes, message: Bytes, tag: Bytes): boolean` checks the tag at its supplied length, comparing every byte. It returns `false` for tags shorter than 16 or longer than 64 bytes. If your protocol fixes a tag length, check that length too. `newBlake3Keyed` copies the key.

For `blake3DeriveKey`, use a hard-coded, globally unique context string for each purpose, such as `"example.com 2026-12-28 file encryption key v1"`. The material should be a high-entropy secret. `newBlake3DeriveKey(context)` takes the material through `update`. Both BLAKE3 streaming modes always return 32 bytes from `digest()`.

### Extendable-output functions

```text
Munire.blake3Xof(message: Bytes, length: number): buffer
Munire.blake3Keyed(key: Bytes, message: Bytes, length: number?): buffer
Munire.blake3DeriveKey(context: Bytes, material: Bytes, length: number?): buffer
Munire.shake128(message: Bytes, length: number): buffer
Munire.shake256(message: Bytes, length: number): buffer
Munire.asconXof128(message: Bytes, length: number): buffer
Munire.asconCxof128(message: Bytes, length: number, customization: Bytes?): buffer
```

`blake3Xof(message, 32)` gives the same bytes as `blake3(message)`. The keyed and key derivation calls default to 32 bytes when `length` is omitted.

Use `shake128` or `shake256` for variable-length output from SHAKE128 or SHAKE256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)). Both take the output length in bytes. For example, `Munire.shake256(message, 32)` returns the first 32 bytes of the SHAKE256 output.

The Ascon functions implement Ascon-XOF128 and Ascon-CXOF128 from [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) (final, August 2025).

- `length`: an integer from `0` to `1073741824` (2^30, Luau's buffer limit). Anything else raises an error. A shorter output is always a prefix of a longer output for the same inputs.
- `customization` (`asconCxof128` only): optional domain-separation bytes, up to `256` bytes (2048 bits). Leaving it out is the same as passing `""`. Longer values raise an error. Ascon-CXOF128 with empty customization is distinct from Ascon-XOF128.

## HMAC

| Function | Returns |
| --- | --- |
| `hmacSha256(key: Bytes, message: Bytes)` | 32-byte tag |
| `hmacSha512(key: Bytes, message: Bytes)` | 64-byte tag |
| `verifyHmacSha256(key: Bytes, message: Bytes, tag: Bytes)` | boolean |
| `verifyHmacSha512(key: Bytes, message: Bytes, tag: Bytes)` | boolean |

The verifiers accept only full-length tags. Any other tag length returns `false`. Compare tags with the verifiers, not with `==` or an encoded string comparison. For other secret values, `Munire.equal(a: Bytes, b: Bytes)` compares contents the same way. Values of different lengths are unequal at once. When the lengths match, both read every byte before answering, but Luau gives no timing guarantee.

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

## Chaskey-12

Chaskey-12 is a fast message authentication code for short messages between parties that
share a 128-bit (16-byte) secret key. It is standardized in ISO/IEC 29192-6:2019. Its
security target is lower than HMAC-SHA256's: about 2^80 offline work, and only while each
key stays within the data limit below. Use HMAC-SHA256 by default, and when
interoperability matters. Choose Chaskey-12 only when the speed of authenticating many
short messages matters more.

| Function | Returns |
| --- | --- |
| `chaskey12.mac(key: Bytes, message: Bytes)` | 16-byte tag |
| `chaskey12.verify(key: Bytes, message: Bytes, tag: Bytes)` | boolean |
| `chaskey12.prepare(key: Bytes)` | frozen `Mac` object |

Keys must be exactly 16 bytes; any other length raises an error. Tags are always the full
16 bytes with no truncation option. `verify` returns `false` for any tag of a different
length and compares all words without an early exit, though Luau gives no timing guarantee.

For repeated messages under one key, call `prepare` once to copy the key and derive the
subkeys `K1` and `K2`. Its methods are called with a dot, not a colon:

```luau
local mac = Munire.chaskey12.prepare(key)
local tag = mac.mac(body)
assert(mac.verify(body, tag))
```

Changing your key buffer after calling `prepare` does not change the prepared object's
output. The prepared `mac` path performs no subkey derivation and allocates only the
returned 16-byte tag; `verify` allocates nothing.

The designers restrict the total number of blocks authenticated under a single key to at
most 2^48 (4 petabytes, at 16 bytes per block) before rekeying. Chaskey is an
Even–Mansour construction, so an attacker's offline work times the data seen under one key
is bounded by about 2^128. The limit keeps the required work near 2^80 (Mouha et al.,
SAC 2014, [ePrint 2014/386](https://eprint.iacr.org/2014/386)). The 12-round variant gives
a larger security margin against cryptanalysis of the permutation than the original
8-round design (Mouha, [ePrint 2015/1182](https://eprint.iacr.org/2015/1182)).

## HKDF

```text
Munire.hkdfSha256(ikm: Bytes, salt: Bytes?, info: Bytes?, length: number): buffer
```

This performs [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) extract and expand with SHA-256.

- `ikm`: high-entropy input key material.
- `salt`: optional randomness, which need not be secret. Pass `nil` or `""` if you have none.
- `info`: context that separates uses. Give every purpose, direction and protocol version its own value.
- `length`: an integer from 0 to 8160 bytes. Anything else raises an error.

```luau
local function deriveKeys(master: buffer)
	return Munire.hkdfSha256(master, "", "game/v1 server-to-client", 32),
		Munire.hkdfSha256(master, "", "game/v1 client-to-server", 32)
end
```

The same inputs always give the same output, and a shorter output is a prefix of a longer one. HKDF does not strengthen passwords or other guessable input.

## Password-based key derivation

```text
Munire.pbkdf2Sha256(password: Bytes, salt: Bytes, iterations: number, length: number): buffer
Munire.pbkdf2Sha512(password: Bytes, salt: Bytes, iterations: number, length: number): buffer
```

These implement PBKDF2 ([RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) section 5.2) with HMAC-SHA-256 and HMAC-SHA-512. Use PBKDF2 to derive a key from a password or passphrase with a unique random salt (at least 16 bytes), or to interoperate with protocols that require it. For high-entropy keys, use [`hkdfSha256`](#hkdf) instead.

- `password` and `salt`: byte strings of any length, including empty.
- `iterations`: an integer from `1` to `2^31 - 1` (`2147483647`). Anything else raises an error.
- `length`: an integer from `1` to `2^30` (`1073741824`). Zero raises an error. Each block beyond the hash digest size (`32` bytes for SHA-256, `64` bytes for SHA-512) multiplies the work by the number of blocks, so derive a single block and expand further subkeys with `hkdfSha256`.

```luau
local salt = Munire.csprng.nextBytes(16)
local master = Munire.pbkdf2Sha256(passphrase, salt, 10000, 32)
```

**Synchronous and CPU-bound.** Both functions run synchronously and never yield. With 1,000 iterations and a 32-byte output, one call took 0.32 ms (`pbkdf2Sha256`) and 1.67 ms (`pbkdf2Sha512`) as native code on a Windows x64 desktop, and 17.4 ms and 67.2 ms interpreted. The cost grows linearly with the iteration count, so OWASP's password-storage baselines (600,000 and 210,000 iterations) take hundreds of milliseconds natively and seconds interpreted, far beyond one 60 Hz frame (about 16.6 ms). Measure on your target before you choose a count, or hash passwords on a backend outside Roblox. See [Safe usage](SAFE_USAGE.md#password-based-key-derivation-is-synchronous) for both test machines. Munire still does not include memory-hard password hashing (scrypt, Argon2); PBKDF2 slows down brute-force attacks only with CPU work, not memory.

## Ciphers with your own nonces

Prefer [`encrypt`](#encrypting-data). Use these when a protocol dictates the cipher or nonce, or when a message is too small to spare 41 bytes.

| Cipher | Key bytes | Nonce bytes | Tag bytes |
| --- | --- | --- | --- |
| `chacha20poly1305` | 32 | 12 | 16 |
| `chacha12poly1305` | 32 | 12 | 16 |
| `chacha8poly1305` | 32 | 12 | 16 |
| `xchacha20poly1305` | 32 | 24 | 16 |
| `aesgcm` | 16, 24 or 32 | 12 | 16 |
| `asconAead128` | 16 | 16 | 16 |

```text
cipher.seal(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): buffer
cipher.open(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes?): buffer?
```

- `seal` returns ciphertext followed by the tag, 16 bytes longer than the plaintext. The nonce is **not** included.
- `open` checks the tag before decrypting. It returns the plaintext, or `nil` if the key, nonce, data or `aad` does not match, or if `sealed` is shorter than 16 bytes.
- Both raise an error for a wrong key or nonce size.
- Leaving out `aad` is the same as passing an empty one.

`encrypt` and `chacha20poly1305` remain the recommended defaults. `chacha20poly1305` is faster than AES here, and the AES implementation uses table lookups that depend on secret data. The 24-byte nonce of XChaCha20-Poly1305 is long enough to pick at random, if you have a secure random source.

`chacha12poly1305` and `chacha8poly1305` use the RFC 8439 section 2.8 construction with the 20-round block function replaced by 12 or 8 rounds everywhere, including the Poly1305 one-time key derived from block 0. There are no extended-nonce variants. ChaCha12 keeps a smaller security margin than ChaCha20. For ChaCha8, the best published cryptanalysis reaches 7 of its 8 rounds (beginning with [Aumasson et al., FSE 2008 / ePrint 2007/472](https://eprint.iacr.org/2007/472) and later differential-linear improvements), so use it only where speed matters more than margin. See also [Aumasson, *Too Much Crypto* (ePrint 2019/1492)](https://eprint.iacr.org/2019/1492) for the rationale behind reduced-round ChaCha.

`asconAead128` implements the final [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) lightweight-cryptography standard, suited to interoperating with constrained devices. Nonces must never repeat under the same key, and tags are always the full 16 bytes with no truncation. Keep `encrypt` or `chacha20poly1305` as the default for general Luau workloads.

```luau
local cipher = Munire.chacha20poly1305

-- The caller supplies a nonce that has never been used with this key.
local function seal(key: buffer, nonce: buffer, text: string): buffer
	return cipher.seal(key, nonce, text, "profile/v1")
end

local function open(key: buffer, nonce: buffer, sealed: buffer): string?
	local plaintext = cipher.open(key, nonce, sealed, "profile/v1")
	return if plaintext then buffer.tostring(plaintext) else nil
end
```

## Stream ciphers (unauthenticated)

```text
cipher.xor(key: Bytes, nonce: Bytes, data: Bytes, counter: number?): buffer
```

| Cipher | Rounds | Key bytes | Nonce bytes |
| --- | --- | --- | --- |
| `chacha20` | 20 | 32 | 12 |
| `chacha12` | 12 | 32 | 12 |
| `chacha8` | 8 | 32 | 12 |

Each uses the RFC 8439 sections 2.3 and 2.4 state layout: a 32-bit block counter in word 12 and a 96-bit nonce in words 13 to 15. `counter` defaults to `0` and must be an integer from `0` to `2^32 - 1`. Calling `xor` raises an error if the data would need a block counter above `2^32 - 1`; the counter never wraps. It returns a new buffer and never modifies the input.

**Raw stream ciphers provide no authentication.** Anyone who can modify ciphertext can flip plaintext bits undetected. Prefer `encrypt` or `chacha20poly1305` unless you are implementing a protocol that adds its own authentication. **Never reuse a `(key, nonce)` pair** for overlapping counter ranges: XORing two ciphertexts encrypted with the same keystream reveals the XOR of their plaintexts.

The same round-count margins apply: `chacha20` is the recommended default, `chacha12` keeps a smaller security margin than `chacha20`, and for `chacha8` the best published cryptanalysis reaches 7 of its 8 rounds ([ePrint 2007/472](https://eprint.iacr.org/2007/472)).

```luau
-- Encryption and decryption are the same operation.
local ciphertext = Munire.chacha20.xor(key, nonce, "hello", 0)
local plaintext = Munire.chacha20.xor(key, nonce, ciphertext, 0)
```

## Xoodyak and SPARKLE

Xoodyak and SPARKLE (Schwaemm256-128 and Esch256) were finalists in the NIST Lightweight Cryptography standardization process. NIST selected Ascon (SP 800-232) as the standard. Keep `encrypt` and `chacha20poly1305` as the default AEAD choices, and SHA-256 or BLAKE3 as the default hashes, unless a protocol specifically requires Xoodyak or SPARKLE.

| AEAD | Key bytes | Nonce bytes | Tag bytes |
| --- | --- | --- | --- |
| `xoodyak` | 16 | 16 | 16 |
| `schwaemm256128` | 16 | 32 | 16 |

| One-shot | Streaming constructor | Digest bytes | Algorithm |
| --- | --- | --- | --- |
| `xoodyakHash(message)` | `newXoodyakHash()` | 32 | Xoodyak hash mode |
| `esch256(message)` | `newEsch256()` | 32 | Esch256 |

- `xoodyak` and `schwaemm256128` implement `Aead`: `seal` returns ciphertext followed by the full 16-byte tag, and `open` returns `nil` on any failure without releasing unauthenticated plaintext.
- Nonces must never repeat under the same key. Tags are always the full 16 bytes.
- Leaving out `aad` is the same as passing an empty one. Wrong key or nonce sizes raise an error naming the argument, for example `Munire.schwaemm256128.seal: nonce must be 32 bytes, got 12`.
- `newXoodyakHash()` and `newEsch256()` return `Hasher`. `digest` does not finalize the hasher, so it can be called repeatedly and followed by more `update` calls.

## Random numbers

`Munire.csprng` is a shared `SystemRandom`. It uses ChaCha20 with fast key erasure and BLAKE3 to mix in entropy. **Its output is only as unpredictable as its seed.** Roblox makes no randomness guarantee for `HttpService:GenerateGUID`. The default mix of GUIDs, clocks, job ID and timing jitter is best effort.

For long-term keys, register a provider of secret random bytes before the first draw. For example, fetch bytes from your own backend in advance on the server. Providers must return synchronously and cannot draw from the system generator. Outside Roblox the defaults are weak. Always supply a provider or use `fromSeed` with a real secret seed, such as 32 bytes from an operating system CSPRNG.

```text
Munire.csprng.addEntropyProvider(fn: () -> Bytes)
Munire.csprng.reseed(extra: Bytes?)
Munire.csprng.fromSeed(seed: Bytes): Random
```

The system generator seeds itself on the first draw and reseeds after every 4,096 pools (about 4 MiB). It gathers fresh defaults, then calls providers in registration order, then mixes in any `extra`. Adding a provider to a seeded generator reseeds it immediately. A provider that errors, yields or returns anything other than a string or buffer is skipped. A successful draw does not tell you whether a provider succeeded.

`fromSeed` returns a separate, frozen generator. The same seed and sequence of calls give the same results. It never gathers entropy on its own. Its `reseed(entropy: Bytes)` requires an argument. An empty seed is accepted. Use it only for tests.

Both generators use dot calls. Here `r` is either generator.

```text
r.nextBytes(n: number): buffer
r.nextInteger(min: number, max: number): number
r.nextNumber(): number
r.shuffle(array: {T})
r.wipe()
```

- `nextBytes` returns a fresh buffer. The integer length must be in `0..2^30`.
- `nextInteger` is uniform on the inclusive interval. Both bounds must be integers with `-2^53 <= min <= max <= 2^53` and `max - min < 2^53`.
- `nextNumber` returns a uniform multiple of 2^-53 in `[0, 1)`.
- `shuffle` permutes an array in place. It rejects frozen tables.
- `wipe` clears the key and pool. A seeded generator then raises an error on draws and reseeds. The system generator keeps its providers and seeds itself again on the next draw.

Invalid arguments raise errors. A zero-byte request, equal integer bounds and arrays of length zero or one consume no randomness. Each refill overwrites the key and leaves 992 bytes for draws. Munire clears those bytes as it hands them out. See the [construction](DESIGN.md#random-numbers), the [entropy rules](SAFE_USAGE.md#entropy) and the [memory limits](SAFE_USAGE.md#side-channels-and-memory).

## Keys and nonces

Your application is responsible for generating, storing and rotating keys, and for the nonces of every cipher other than `encrypt`. [Safe usage](SAFE_USAGE.md) gives the rules: keep secret keys on the server, generate them from [real entropy](SAFE_USAGE.md#entropy), and [never reuse a nonce](SAFE_USAGE.md#nonces) with the same key.

A nonce need not be secret. One way to make them unique is to give each writer a unique identifier and a counter that never repeats, reserved durably before use:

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
| `ed25519.publicKey(seed: Bytes)` | 32-byte public key |
| `ed25519.sign(seed: Bytes, message: Bytes)` | 64-byte signature |
| `ed25519.verify(publicKey: Bytes, message: Bytes, signature: Bytes)` | boolean |
| `ed25519.prepare(publicKey: Bytes)` | `Verifier` function or `nil` for an invalid key |

The secret key is a 32-byte random seed. `publicKey` and `sign` raise an error for other sizes. Signing is deterministic and needs no nonce.

```luau
local function signMessage(seed: buffer, text: string): buffer
	return Munire.ed25519.sign(seed, text)
end

local function checkMessage(publicKey: buffer, text: string, signature: buffer): boolean
	return Munire.ed25519.verify(publicKey, text, signature)
end
```

`verify` returns `false` for a wrong key or signature length and for any invalid signature.

For many messages from the same key, call `prepare` once. It checks the key and copies it.
The returned function has type `(message: Bytes, signature: Bytes) -> boolean`. It checks
each signature with the same rules as `verify`, even after a previous call returned false.

```luau
local function checkPair(key: buffer, first: string, sig1: buffer, second: string, sig2: buffer): boolean
    local verify = Munire.ed25519.prepare(key)
    if not verify then
        return false
    end
    return verify(first, sig1) and verify(second, sig2)
end
```

Preparation is expensive. Each live verifier retains a 72 KiB table and 32 bytes of public
key data plus runtime overhead. The first prepared verification builds another 72 KiB
table shared by the module. Release the function to let the collector reclaim its key
and table. Bound any collection of verifiers yourself. For occasional messages, use
`verify`. See the [measurements](../benchmarks/PASS9.md#prepared-keys) for setup and reuse costs.

This is pure Ed25519, without the prehash (`Ed25519ph`) or context (`Ed25519ctx`) variants. Verification is stricter than some libraries: the public key and `R` must be canonical, non-identity points of prime order, `S` must be reduced, and the check is cofactorless.

Verification only shows that the holder of the matching seed signed those bytes. Your application must decide whether to trust that public key, and must handle replay.

## X25519

| Function | Result |
| --- | --- |
| `x25519.publicKey(privateKey: Bytes)` | 32-byte public key |
| `x25519.sharedSecret(privateKey: Bytes, peerPublicKey: Bytes)` | 32-byte secret, or `nil` |

Private keys are 32 random bytes; Munire applies the RFC 7748 clamping internally. Wrong sizes raise an error, so check the length of a key you received before using it. `sharedSecret` returns `nil` when the result is all zero. Abort the exchange in that case.

X25519 does **not** authenticate the peer. Without authentication, for example signatures or pinned keys within a reviewed protocol, an attacker can sit between the two sides. Never use the raw shared secret as a cipher key. Run it through a KDF that binds both public keys.

```luau
local function sessionKey(myPrivate: buffer, clientPublic: buffer, serverPublic: buffer, peerPublic: buffer): buffer?
	local secret = Munire.x25519.sharedSecret(myPrivate, peerPublic)
	if not secret then
		return nil
	end
	local info = "game/v1 session" .. buffer.tostring(clientPublic) .. buffer.tostring(serverPublic)
	return Munire.hkdfSha256(secret, nil, info, 32)
end
```

Both sides must pass the public keys in the same role order. This shows key derivation only; it is not a complete handshake. If both key pairs are long-lived, every session derives the same key. Use separate keys for each direction.

## Encoding

| Encoder (`Bytes` to `string`) | Decoder (`string` to `buffer`) | Format |
| --- | --- | --- |
| `encoding.hex` | `encoding.unhex` | hex; encodes lowercase, decodes either case |
| `encoding.base64` | `encoding.unbase64` | RFC 4648 Base64, padding required |
| `encoding.base64url` | `encoding.unbase64url` | RFC 4648 URL-safe Base64, no padding |

Decoders are strict. They reject whitespace, the other variant's alphabet, wrong padding, impossible lengths and non-zero trailing bits. The error is the function's name, such as `Munire.encoding.unbase64:`, followed by `odd length` (hex), `bad length`, `bad character at position N` or `noncanonical trailing bits`.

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
| `checksum.crc32(data: Bytes)` | unsigned 32-bit number, zlib compatible | `0` |
| `checksum.adler32(data: Bytes)` | unsigned 32-bit number, zlib compatible | `1` |

```luau
assert(Munire.checksum.crc32("123456789") == 0xcbf43926)
assert(Munire.checksum.adler32("Wikipedia") == 0x11e60398)
```

Both are one-shot only. They detect accidental corruption and **give no protection against deliberate changes**.

## Errors

| Situation | Behavior |
| --- | --- |
| Data that `decrypt` or `open` cannot authenticate, of any length | returns `nil` |
| Invalid signature, or a public key or signature of the wrong length | `verify` returns `false`; `prepare` returns `nil` for an invalid public key |
| Wrong HMAC or Chaskey-12 tag length or value | verifier returns `false` |
| All-zero X25519 result | `sharedSecret` returns `nil` |
| Wrong secret key, seed or nonce size (Ed25519 public keys excepted, above) | error |
| Invalid HKDF, PBKDF2, XOF or CXOF length, PBKDF2 iterations, or CXOF customization over 256 bytes | error |
| Malformed encoded text | decoder raises an error |
| A byte argument that is not a string or buffer | error, always, even if the result was already decided |

Errors look like `Munire.encrypt: key must be 32 bytes, got 16` and point at the line that made the call.

At trust boundaries, such as `RemoteEvent` handlers, check types and sizes with `typeof` before calling Munire. A `false` or `nil` result is an expected rejection, so check it; `pcall` succeeding does not mean verification succeeded.

## Limitations

[Safe usage and limitations](SAFE_USAGE.md) covers these in full.

- **Unaudited.** Known-answer, interoperability and regression tests do not replace an independent security review.
- **Timing.** No operation is guaranteed constant time. AES-GCM has secret-dependent table lookups. See [side channels](SAFE_USAGE.md#side-channels-and-memory).
- **Memory.** Erasure is best effort. Prepared `chaskey12` objects, keyed and key-derivation BLAKE3 hashers, prepared Ed25519 verifiers and random generators keep their state until they are dropped or wiped.
- **Key commitment.** Do not use a successful `decrypt` to work out which of several keys a stranger holds. See [key commitment](SAFE_USAGE.md#key-commitment).
- **Synchronous.** Calls do not yield, including [PBKDF2](SAFE_USAGE.md#password-based-key-derivation-is-synchronous). Bound the size and rate of untrusted work.
- **Size.** AEAD, checksums, HMAC, HKDF and codecs have no streaming interface. The complete reseed message, including length prefixes, must fit in one buffer.
- **Not included.** Memory-hard password hashing (scrypt, Argon2), key storage or serialization (PEM, DER, JWK), certificates, keyed BLAKE2s, and secure-channel protocols.

## Verification

With [Rokit](https://github.com/rojo-rbx/rokit), Python 3.10+ and Node.js 22+, run from the repository root:

```sh
rokit install
lune run tools/verify.luau
```

This is the check CI runs. It writes both models to `build/` only when everything passes.

| Step | Covers |
| --- | --- |
| Generated code | `tools/gen_*.py` reproduce the unrolled code in `src`, and the curve arithmetic is proven exact |
| Source specs | published vectors, malformed input, tampering, streaming and argument checks in Lune and in standalone Luau, interpreted and as native code |
| Other implementations | the same inputs through Python's standard library and Node's OpenSSL |
| Native code | the hot functions really compile, which fails silently when one grows too large |
| Cleanup | AES-GCM's key schedule, state and GHASH tables are zero after every call, and a mutation check shows the test catches each omitted wipe |
| Types | [fixtures](../tests/Types) that must pass and must fail |
| Minified specs | every spec again on the minified source |

These run outside Roblox, so they test the `EncodingService` paths only against fakes. To check the real ones, run [tools/studio/verify_studio.luau](../tools/studio/verify_studio.luau) in Studio.

## References

| Topic | Standard |
| --- | --- |
| SHA-256, SHA-512 | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| SHA-3, SHAKE | [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| BLAKE2s | [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) |
| BLAKE3 | [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs) |
| HMAC and test vectors | [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) |
| Chaskey-12 | [ISO/IEC 29192-6:2019](https://www.iso.org/standard/71116.html), Mouha et al. [SAC 2014](https://eprint.iacr.org/2014/386) and [2015 update](https://eprint.iacr.org/2015/1182) |
| HKDF | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) |
| PBKDF2 | [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) |
| ChaCha20-Poly1305 | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) |
| ChaCha8/12/20 test vectors | [draft-strombergson-chacha-test-vectors-01](https://datatracker.ietf.org/doc/draft-strombergson-chacha-test-vectors/) |
| ChaCha reduced-round analysis | [Aumasson et al., ePrint 2007/472](https://eprint.iacr.org/2007/472), [Aumasson, *Too Much Crypto*, ePrint 2019/1492](https://eprint.iacr.org/2019/1492) |
| AES, GCM | [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| XChaCha20-Poly1305 | [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) |
| Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128 | [NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) |
| Ed25519 | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) |
| X25519 | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) |
| Base16, Base64 | [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) |
| Adler-32, CRC-32 | [RFC 1950](https://www.rfc-editor.org/rfc/rfc1950), [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952) |
| Xoodyak | [Xoodyak final-round submission](https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/xoodyak-spec-final.pdf) |
| SPARKLE (Schwaemm256-128, Esch256) | [SPARKLE final-round submission](https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/sparkle-spec-final.pdf) |
| Roblox engine calls | [EncodingService](https://create.roblox.com/docs/reference/engine/classes/EncodingService) |

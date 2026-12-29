# Munire

*Munire*, Latin "to fortify". Authenticated encryption, signatures, key agreement, hashing
and encoding for Roblox and standalone Luau. Strictly typed, with no dependencies.

Part of [Struere](https://github.com/struere).

[API guide](docs/API.md) · [Design](docs/DESIGN.md) · [Benchmarks](benchmarks/README.md) · [Changelog](CHANGELOG.md)

> **Unaudited.** Munire is tested against published vectors and other implementations, but
> no independent expert has reviewed it. Luau cannot guarantee constant-time execution or
> erase memory for certain. Use audited platform cryptography for high-value secrets where
> you have it, and keep secret keys on the server.

## Quick start

### Encrypt data

```luau
local ServerStorage = game:GetService("ServerStorage")
local Munire = require(ServerStorage.Munire)

-- `key` is 32 secret random bytes. The last argument is authenticated, not encrypted.
local sealed = Munire.encrypt(key, "500 coins", "player/1234")

local plaintext = Munire.decrypt(key, sealed, "player/1234")
if plaintext then
	print(buffer.tostring(plaintext)) --> 500 coins
end
print(Munire.decrypt(key, sealed, "player/5678")) --> nil
```

There is no nonce to manage, so there is none to get wrong. See
[Encrypting data](docs/API.md#encrypting-data).

### Verify a message from your backend

```luau
if Munire.verifyHmacSha256(key, body, tag) then
	-- `body` came from someone who holds `key`
end

-- Or with a public key, so that the server holds no secret
if Munire.ed25519.verify(publicKey, body, signature) then
	-- `body` was signed by the holder of the private key
end
```

### Hash

```luau
print(Munire.encoding.hex(Munire.sha256("abc")))
--> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

local hasher = Munire.newSha256()
hasher:update("a")
hasher:update("bc")
print(Munire.equal(hasher:digest(), Munire.sha256("abc"))) --> true
```

## What is included

Every byte input takes a string or a buffer.

| Purpose | Functions |
| --- | --- |
| **Encryption, the safe default** | `encrypt`, `decrypt` |
| Message authentication | `hmacSha256`, `hmacSha512` and their `verify…` versions, `chaskey12`, `equal` |
| [Random numbers](docs/API.md#random-numbers) | `csprng.nextBytes`, `.nextInteger`, `.nextNumber`, `.shuffle`, `.fromSeed` |
| Key derivation | `hkdfSha256`; `pbkdf2Sha256` and `pbkdf2Sha512` for passwords |
| Signatures | `ed25519.publicKey`, `.sign`, `.verify` |
| Key agreement | `x25519.publicKey`, `.sharedSecret` |
| Hashing | `sha256`, `sha512`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`, `blake2s`, `blake3`, `asconHash256`, and [streaming constructors](docs/API.md#hashes) |
| BLAKE3 modes | `blake3Keyed` (MAC) and `verifyBlake3Keyed`, `blake3DeriveKey`, `blake3Xof`, with streaming keyed and key-derivation hashers |
| Extendable-output hashing | `shake128`, `shake256`, `asconXof128`, `asconCxof128` |
| Encoding | `encoding.hex`, `.base64`, `.base64url` and their strict decoders |
| Ciphers that need your own nonce | `chacha20poly1305`, `chacha12poly1305`, `chacha8poly1305`, `xchacha20poly1305`, `aesgcm`, `asconAead128` |
| Stream ciphers, unauthenticated | `chacha20`, `chacha12`, `chacha8` |
| Xoodyak and SPARKLE (NIST LWC finalists) | `xoodyak`, `xoodyakHash`, `newXoodyakHash`, `schwaemm256128`, `esch256`, `newEsch256` |
| Checksums, for accidents only | `checksum.crc32`, `.adler32` |

For secret keys, [supply a secret seed or entropy provider](docs/API.md#random-numbers).
Roblox gives no randomness guarantee for GUIDs. Password hashing is not included.

## Install

- **Roblox Studio:** import `Munire.rbxm` (minified, with `--!native` hints and types kept)
  or `Munire-source.rbxm` (readable source) from the
  [latest build](https://github.com/struere/munire/actions/workflows/ci.yml).
- **Rojo or Argon:** point `$path` at `src`.
- **Standalone Luau and Lune:** `require` the `src` directory.

`wally.toml` and `pesde.toml` are ready, but Munire is not published to either registry yet.

## Performance

For repeated signatures from one public key, [`ed25519.prepare`](docs/API.md#ed25519)
validates the key once and returns a verifier. See [setup and repeated-call costs](benchmarks/PASS9.md#prepared-keys).

See the [Pass 12 measurements](benchmarks/PASS12.md) for every primitive in the
unreleased code on x64, [Pass 13](benchmarks/PASS13.md) for Apple Silicon and the
CSPRNG, and [Pass 14](benchmarks/PASS14.md) for SHA-3, keyed BLAKE3 and PBKDF2. The table below describes 0.1.0.

Medians on 64 KiB inputs, or for one call, in standalone Luau 0.748.0 with native code on a
Core i7-12700F. [All results](benchmarks/README.md) include small inputs and the interpreter.

| Operation | Before 0.1.0 | Munire 0.1.0 | [rbx-cryptography](https://github.com/daily3014/rbx-cryptography) 6.1.0 |
| --- | ---: | ---: | ---: |
| SHA-256 | 139 MiB/s | **343 MiB/s** | 378 MiB/s |
| BLAKE3 | 193 MiB/s | **603 MiB/s** | 954 MiB/s |
| ChaCha20-Poly1305 | 142 MiB/s | **341 MiB/s** | 374 MiB/s |
| AES-256-GCM | 34.4 MiB/s | **82.5 MiB/s** | 156 MiB/s |
| Ed25519 sign | 0.68 ms | **0.17 ms** | 0.03 ms |
| Ed25519 verify | 0.96 ms | **0.26 ms** | 0.08 ms |
| X25519 shared secret | 0.35 ms | **0.13 ms** | 0.08 ms |

`rbx-cryptography` is the faster library in native code, above all on curves. There, part of the
difference is that Munire does not look up tables by secret values; see
[side channels](docs/DESIGN.md#side-channels).

## Contributing

With [Rokit](https://github.com/rojo-rbx/rokit), Python 3.10+ and Node.js 22+:

```sh
rokit install
lune run tools/verify.luau
```

The unrolled code in `src` between `BEGIN GENERATED` and `END GENERATED`, and all of
`Sha256.luau`, comes from `tools/gen_*.py`. Edit the generator, run it, then run
`stylua src`.

[MIT license](LICENSE)

# Munire

*Munire*, Latin "to fortify". Authenticated encryption, signatures, key agreement,
post-quantum key encapsulation, hashing, key derivation, random numbers and encoding for
Roblox and standalone Luau. Strictly typed
portable Luau, with no dependencies.

For new, sensitive applications, use `Munire.v1.mldsa65` for signatures and
`Munire.v1.mlkem768` for key encapsulation with authenticated peers. Ed25519 and
X25519 are legacy choices for these applications. Existing calls remain supported.
See [migration guidance](docs/SAFE_USAGE.md#algorithm-migration).

Part of [Struere](https://github.com/struere).

> **Experimental and unaudited.** Munire is tested against published vectors and other
> implementations, but no independent expert has reviewed it. Luau cannot guarantee
> constant-time execution or erase memory for certain. Use audited platform cryptography for
> high-value secrets where you have it, and keep secret keys on the server.

[Documentation](https://struere.github.io/munire/) · [API guide](docs/API.md) ·
[Safe usage](docs/SAFE_USAGE.md) · [Design](docs/DESIGN.md) · [Benchmarks](benchmarks/README.md) ·
[Changelog](CHANGELOG.md) ·
[Release v0.5.0](https://github.com/struere/munire/releases/tag/v0.5.0)

## Install

The latest release is [v0.5.0](https://github.com/struere/munire/releases/tag/v0.5.0). Munire is not
in a package registry yet.

### Roblox Studio

Download one of the two models attached to the
[release](https://github.com/struere/munire/releases/tag/v0.5.0). They hold the same code:

- `Munire.rbxm`: minified, with `--!native` hints and types kept.
- `Munire-source.rbxm`: readable source.

Insert either into `ServerStorage` and require it from server scripts. Keep the child
modules where they are.

```luau
local ServerStorage = game:GetService("ServerStorage")
local Munire = require(ServerStorage.Munire)
```

### Rojo or Argon

Put the repository in your project, for example as a Git submodule, and point a `$path` at
its `src` folder:

```json
{
	"name": "Game",
	"tree": {
		"$className": "DataModel",
		"ServerStorage": {
			"Munire": { "$path": "vendor/munire/src" }
		}
	}
}
```

### Standalone Luau and Lune

`require` the `src` folder. The path is relative to the file that calls `require`. The
repository pins Luau 0.751.0 and Lune 0.11.2 in `rokit.toml`.

```luau
local Munire = require("./vendor/munire/src")
print(Munire.encoding.hex(Munire.sha256("abc")))
--> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

### Smaller import

If you need only `encrypt` and `decrypt`, `equal`, SHA-256 and SHA-512 with their streaming
constructors, HMAC and its verifiers, HKDF-SHA256, encoding and checksums, require the `Lite`
child instead of the root. It loads 12 of the 35 modules, and it shares the same
functions, checks and error messages as the full import.

In Roblox, with Rojo or Argon, or with a model built from `main` after Lite was added:

```luau
local ServerStorage = game:GetService("ServerStorage")
local Lite = require(ServerStorage.Munire.Lite)
```

In standalone Luau or Lune:

```luau
local Lite = require("./vendor/munire/src/Lite")
```

`Lite` is a child module of `Munire`, not a field of the table that `require(Munire)`
returns. Loading both is fine: they share one copy of everything `Lite` has. See
[Smaller import](docs/API.md#smaller-import) and its [startup measurements](benchmarks/README.md#startup).

### Package managers

`wally.toml` and `pesde.toml` are ready, but Munire is not published to either registry yet.

## Quick start

### Encrypt data

```luau
-- `key` is 32 secret random bytes, kept on the server.
-- The last argument is authenticated, not encrypted.
local sealed = Munire.encrypt(key, "500 coins", "player/1234")

local plaintext = Munire.decrypt(key, sealed, "player/1234")
if plaintext then
	print(buffer.tostring(plaintext)) --> 500 coins
end
print(Munire.decrypt(key, sealed, "player/5678")) --> nil
```

There is no nonce to manage, so there is none to get wrong. `decrypt` returns `nil` for
anything that is not authentic, and never returns unauthenticated data. It does not detect
replayed or old data. See [Encrypting data](docs/API.md#encrypting-data).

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

Neither shows that a message is new. Put a timestamp or request ID in the signed bytes and
check it; see [replay](docs/SAFE_USAGE.md#associated-data-replay-and-freshness).

### Hash

```luau
print(Munire.encoding.hex(Munire.sha256("abc")))
--> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

local hasher = Munire.newSha256()
hasher:update("a")
hasher:update("bc")
print(Munire.equal(hasher:digest(), Munire.sha256("abc"))) --> true
```

### Make a key

```luau
-- Seed the generator with secret bytes from your own backend first; see Safe usage.
Munire.csprng.addEntropyProvider(function()
	return fetchedSecretBytes
end)
local key = Munire.csprng.nextBytes(32)
```

The default seed in Roblox is best effort, and outside Roblox it is weak. For keys that
matter, supply [real entropy](docs/SAFE_USAGE.md#entropy).

## What is included

Every byte input takes a string or a buffer.

| Purpose | Functions |
| --- | --- |
| **Encryption, the safe default** | `encrypt`, `decrypt` |
| Message authentication | `hmacSha256`, `hmacSha384`, `hmacSha512`, `kmac128`, `kmac256`, `blake2bKeyed` and their `verify…` versions, `chaskey12`, `equal` |
| [Random numbers](docs/API.md#random-numbers) | `csprng.nextBytes`, `.nextInteger`, `.nextNumber`, `.shuffle`, `.fromSeed` |
| Key derivation | `hkdfSha256`, `hkdfSha512`; `pbkdf2Sha256` and `pbkdf2Sha512` for passwords |
| Signatures | `ed25519.publicKey`, `.sign`, `.verify`, `.prepare` |
| Key agreement | `x25519.publicKey`, `.sharedSecret` |
| [Post-quantum signatures](docs/API.md#ml-dsa) | `mldsa44`, `mldsa65`, `mldsa87`, each with `.generateKeyPair`, `.keyPairFromSeed`, `.sign`, `.verify`, `.prepare` |
| [Post-quantum key encapsulation](docs/API.md#ml-kem) | `mlkem512`, `mlkem768`, `mlkem1024`, each with `.generateKeyPair`, `.keyPairFromSeed`, `.encapsulate`, `.decapsulate`, `.prepare` |
| Hashing | `sha224`, `sha256`, `sha384`, `sha512`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`, `blake2b`, `blake2s`, `blake3`, `asconHash256`, and [streaming constructors](docs/API.md#hashes) |
| BLAKE3 modes | `blake3Keyed` (MAC) and `verifyBlake3Keyed`, `blake3DeriveKey`, `blake3Xof`, with streaming keyed and key-derivation hashers |
| Extendable-output hashing | `shake128`, `shake256`, `asconXof128`, `asconCxof128` |
| Encoding | `encoding.hex`, `.base64`, `.base64url` and their strict decoders |
| Ciphers that need your own nonce | `chacha20poly1305`, `chacha12poly1305`, `chacha8poly1305`, `xchacha20poly1305`, `aesgcm`, `asconAead128` |
| Stream ciphers, unauthenticated | `chacha20`, `chacha12`, `chacha8` |
| Xoodyak and SPARKLE (NIST LWC finalists) | `xoodyak`, `xoodyakHash`, `newXoodyakHash`, `schwaemm256128`, `esch256`, `newEsch256` |
| Checksums, for accidents only | `checksum.crc32`, `.adler32` |

Memory-hard password hashing, key storage formats, certificates, HPKE, hybrid key exchange and
secure-channel protocols are not included. [Safe usage](docs/SAFE_USAGE.md) lists what your application must
handle: keys on the server, entropy, nonces, replay, prepared verifiers and synchronous
PBKDF2.

## Performance

These are the [Pass 16](benchmarks/PASS16.md) results for v0.5.0. Medians in standalone
Luau 0.751.0 at `-O2` on Windows x64 (Core i7-12700F, pinned to its
performance cores), against [rbx-cryptography](https://github.com/daily3014/rbx-cryptography)
6.1.0. *Lead* is the reference's time over Munire's, so above 1 favours Munire. 64 KiB
inputs, or one call. Nothing here measures Roblox itself. The
[benchmarks page](https://struere.github.io/munire/benchmarks/) charts every row.

| Operation | Munire, native | Reference, native | Lead, native | Lead, interpreted |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 454 MiB/s | 381 MiB/s | 1.19× | 1.40× |
| SHA-512 | 164 MiB/s | 146 MiB/s | 1.12× | 1.47× |
| SHA3-256 | 237 MiB/s | 228 MiB/s | 1.04× | 1.72× |
| BLAKE3 | 930 MiB/s | 978 MiB/s | 0.95× | 1.41× |
| HMAC-SHA256 | 451 MiB/s | 380 MiB/s | 1.19× | 1.40× |
| ChaCha20-Poly1305 | 490 MiB/s | 465 MiB/s | 1.05× | 1.20× |
| AES-256-GCM | 154 MiB/s | 179 MiB/s | 0.87× | 1.64× |
| Base64 decoding | 1,115 MiB/s | 2,140 MiB/s | 0.52× | 2.26× |
| Ed25519 sign | 42.4 µs | 28.7 µs | 0.68× | 1.23× |
| Ed25519 verify | 90.9 µs | 78.5 µs | 0.86× | 1.04× |
| X25519 shared secret | 68.0 µs | 74.3 µs | 1.09× | 1.06× |
| ML-KEM-768 exchange | 130 µs | 143 µs | 1.11× | 1.74× |
| ML-DSA-65 verification | 146 µs | 164 µs | 1.13× | 1.76× |

Across the 57 rows both libraries have, Munire wins 30, ties 10 and loses 17 in native code,
and wins 56, ties 1 and loses none interpreted. The reference is faster natively on most curve
operations, Base64, its CSPRNG from 64 bytes, AES-GCM and BLAKE3 at 64 KiB, and ML-DSA key
generation and signing. Part of the curve gap is that Munire never looks up a table by a secret
value and checks that public keys have prime order; see
[side channels](docs/DESIGN.md#side-channels). Munire's ML-DSA key generation uses fixed scans
with a [rare retry](docs/DESIGN.md#sampling-and-cleanup). Apple Silicon, measured on Luau 0.748.0
before the latest changes, gives different results. The Pass 16 report also compares every row
against v0.4.0.

An ML-KEM exchange is key generation, encapsulation and decapsulation, timed against the
reference rebuilding its key objects each time.

The [smaller import](#smaller-import) loads in 80 ms against 436 ms for the full
native import and retains 599 KiB against 2,573 KiB. See [combined import cost](benchmarks/README.md#combined-import-cost)
and [ML-DSA and additional hashes](benchmarks/README.md#ml-dsa-and-additional-hashes)
for pinned standalone Luau measurements, including where the reference is faster.

For repeated signatures from one public key, [`ed25519.prepare`](docs/API.md#ed25519)
validates the key once and returns a verifier. [All results](benchmarks/README.md) cover
every size, both platforms and the raw data.

## Documentation

- [docs/API.md](docs/API.md) — every function, its arguments, errors and limits.
- [docs/SAFE_USAGE.md](docs/SAFE_USAGE.md) — keys, entropy, nonces, replay and side channels.
- [docs/DESIGN.md](docs/DESIGN.md) — constructions, arithmetic bounds and what was tried.
- [benchmarks/README.md](benchmarks/README.md) — every result, both platforms and how to reproduce them.
- [CHANGELOG.md](CHANGELOG.md) — release history.

## Development

With [Rokit](https://github.com/rojo-rbx/rokit), Python 3.10+ and Node.js 22+, from the
repository root:

```sh
rokit install
lune run tools/verify.luau      # the release gate that CI runs; writes build/*.rbxm
```

The gate checks generated code, formatting, every spec in Lune and in standalone Luau
(interpreted and native), other implementations, native compilation, types, both Argon
models and the minified source. Run one spec with `lune run tests/Spec/<name>.spec.luau`.

The unrolled code in `src` between `BEGIN GENERATED` and `END GENERATED`, and all of
`Sha256.luau`, comes from `tools/gen_*.py`. Edit the generator, run it, then run
`stylua src`.

### Benchmarks

Benchmarks run one at a time on an idle machine. On Windows, pin every run to the
performance cores:

```sh
python benchmarks/prepare.py
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/compare.luau -a hash 15 100 primary none shared
python benchmarks/report.py <result CSVs>
python benchmarks/publish.py    # rebuilds the data the site shows from the accepted runs
```

See [Reproduce](benchmarks/README.md#reproduce) for the full method and the Apple Silicon
runner.

### Documentation site

The site lives in `tools/site` (Astro Starlight). It reads this README, the
guides in `docs/`, the changelog and `benchmarks/results/published.csv`. Its dependencies
stay there and never enter the library:

```sh
cd tools/site
npm ci
npm test
npm run check
npm run build      # writes the site to public/ and checks every link
npm run dev        # local preview
```

## Licence

MIT. See [LICENSE](LICENSE).

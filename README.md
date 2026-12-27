# Munire

*Munire*, Latin for “to fortify”. Strictly typed, dependency-free hashing,
authenticated encryption, message authentication, binary encoding and checksums for Roblox and standalone
Luau. Part of [Struere](https://github.com/struere).

**Experimental and unaudited.** Roblox uses EncodingService for one-shot
SHA-256, BLAKE3 and standard Base64 encoding. Standalone Luau uses portable implementations.
Streaming hashes, HMAC, HKDF and strict decoding are portable on both runtimes.
It makes no constant-time or secure memory erasure guarantees. It does not provide
password storage. Keep secret keys on trusted
servers. CRC-32 and Adler-32 detect accidental corruption only.

## Getting started

In Roblox, import the Munire model from the [CI artifact](https://github.com/struere/munire/actions/workflows/ci.yml)
and require the root ModuleScript with its children intact. For standalone
Luau, require the source directory from your project.

```luau
local Munire = require("./src")
local hex = Munire.encoding.hex

print(hex(Munire.sha256("abc")))
-- ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

local stream = Munire.newSha256()
stream:update(buffer.fromstring("a"))
local prefix = stream:digest()
stream:update(buffer.fromstring("bc"))
assert(hex(stream:digest()) == hex(Munire.sha256("abc")))
```

## API

Strings are raw bytes. No normalization or character conversion is applied.
Hashes and tags are fresh buffers. SHA-512 and HMAC-SHA512 return 64 bytes. Other hashes and HMACs return 32. Use the encoding functions for text.

| Function | Input | Result |
| --- | --- | --- |
| `sha256(message)` | string or buffer | SHA-256 digest |
| `sha512(message)` | string or buffer | SHA-512 digest |
| `blake2s(message)` | string or buffer | unkeyed BLAKE2s-256 digest |
| `blake3(message)` | string or buffer | unkeyed BLAKE3-256 digest |
| `newBlake3()`, `newSha256()`, `newSha512()`, `newBlake2s()` | none | Hasher with `:update(buffer)` and repeatable `:digest()` |
| `hmacSha256(key, message)` | each a string or buffer | HMAC-SHA-256 tag |
| `hmacSha512(key, message)` | each a string or buffer | HMAC-SHA-512 tag |
| `verifyHmacSha256(key, message, tag)`, `verifyHmacSha512(key, message, tag)` | same inputs plus raw buffer tag | boolean, full-length tags only |
| `hkdfSha256(ikm, salt, info, length)` | three strings or buffers and an integer byte count | derived key material, 0 to 8160 bytes |
| `encoding.hex`, `encoding.base64`, `encoding.base64url` | buffer | lowercase hex, padded Base64 or unpadded Base64URL |
| `encoding.unhex`, `encoding.unbase64`, `encoding.unbase64url` | string | decoded buffer |
| `checksum.crc32`, `checksum.adler32` | buffer | unsigned 32-bit number |

HKDF implements [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) extract and expand.
Supply high-entropy input key material and a distinct info label for each purpose.
Pass an empty string for absent salt or info. HKDF does not harden passwords.

Decoders raise errors on malformed input. Hex accepts either case. Each Base64
variant enforces its alphabet, padding rules and zero trailing pad bits.
Use `pcall` to handle malformed transport data and limit input sizes before decoding.

## Authenticated encryption

`Munire.chacha20poly1305` implements [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439).
All arguments are buffers. Supply a secret 32-byte key and a 12-byte nonce.
**Never reuse a nonce with the same key**, including after a restart or across
servers. The caller must manage keys and nonces. Munire does not generate them.

- `seal(key, nonce, plaintext, aad)` returns ciphertext followed by a 16-byte tag.
  Store or send the nonce separately.
- `open(key, nonce, sealed, aad)` authenticates before decryption and returns
  plaintext or `nil` on authentication failure. Invalid key or nonce sizes raise errors.
- Associated data (`aad`) is authenticated but remains visible. Pass the same
  bytes on both calls, using `buffer.create(0)` for an empty value.

## Benchmarks

[Windows measurements](benchmarks/results.csv) use Luau 0.748.0 with native
code generation on a Core i7-12700F. Each operation processes a 64 KiB buffer,
with five warmups and seven timed samples of at least 100 ms each. The CSV
reports minimum, median and maximum throughput. These standalone measurements
exclude Roblox EncodingService. Run the tests before timing on an idle system.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/throughput.luau
```

## Verification

Install [Rokit](https://github.com/rojo-rbx/rokit), Python 3.10+ and Node.js 22+.
Run from the repository root.

```sh
rokit install
luau-lsp analyze --platform=standard src tests
luau tests/run.luau
lune run tests/run.luau
python tests/interop.py
node tests/aead.mjs
mkdir build
argon build default.project.json -o build/Munire.rbxm
lune run tools/model.luau
```

Tests cover SHA-256, SHA-512, BLAKE2s and HKDF known answers, [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231)
HMAC vectors, altered tags, snapshot isolation and strict codec handling.
The interoperability suite compares deterministic binary inputs against Python
hashlib, hmac, zlib and base64. Node crypto checks 261 authenticated encryption cases. All 35 official BLAKE3
vectors exercise both one-shot and streaming hashes. The model check compares packaged sources
with the files on disk.

[MIT license](LICENSE)

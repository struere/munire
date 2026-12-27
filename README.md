# Munire

*Munire*, Latin for “to fortify”. Strictly typed, dependency-free hashing,
message authentication, binary encoding and checksums for Roblox and standalone
Luau. Part of [Struere](https://github.com/struere).

**Experimental and unaudited.** Roblox uses EncodingService for one-shot
SHA-256 and standard Base64 encoding. Standalone Luau uses portable implementations.
Streaming hashes, HMAC, HKDF and strict decoding are portable on both runtimes.
It makes no constant-time or secure memory erasure guarantees. It provides
neither encryption nor password storage. Keep authentication keys on trusted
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
Hashes and tags are fresh buffers. SHA-512 returns 64 bytes and the other hashes and tags return 32. Use the encoding functions for text.

| Function | Input | Result |
| --- | --- | --- |
| `sha256(message)` | string or buffer | SHA-256 digest |
| `sha512(message)` | string or buffer | SHA-512 digest |
| `blake2s(message)` | string or buffer | unkeyed BLAKE2s-256 digest |
| `newSha256()`, `newSha512()`, `newBlake2s()` | none | Hasher with `:update(buffer)` and repeatable `:digest()` |
| `hmacSha256(key, message)` | each a string or buffer | HMAC-SHA-256 tag |
| `verifyHmacSha256(key, message, tag)` | same inputs plus raw buffer tag | boolean, full-length tags only |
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

## Verification

Install [Rokit](https://github.com/rojo-rbx/rokit) and Python 3.10 or later.
Run from the repository root.

```sh
rokit install
luau-lsp analyze --platform=standard src tests
luau tests/run.luau
lune run tests/run.luau
python tests/interop.py
mkdir build
argon build default.project.json -o build/Munire.rbxm
lune run tools/model.luau
```

Tests cover SHA-256, SHA-512, BLAKE2s and HKDF known answers, [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231)
HMAC vectors, altered tags, snapshot isolation and strict codec handling.
The interoperability suite compares deterministic binary inputs against Python
hashlib, hmac, zlib and base64. The model check compares packaged sources
with the files on disk.

[MIT license](LICENSE)

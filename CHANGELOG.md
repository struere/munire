# Changelog

All notable changes to Munire are documented here.

## 0.1.0 - 27 December 2026

First versioned release of Munire, part of [Struere](https://github.com/struere).

### Added
- **`encrypt` and `decrypt`:** authenticated encryption with no nonce to manage. The nonce is derived from the message, so it does not depend on randomness.
- **`xchacha20poly1305`:** 24-byte nonces.
- **`equal`:** compares byte strings without an early exit.
- **`VERSION`**, and exported types `Aead`, `Ed25519`, `X25519`, `Encoding` and `Checksum`.
- Every byte input takes a string or a buffer, including keys, nonces, tags and `Hasher:update`. `aad`, `salt` and `info` may be left out.

### Changed
- **Faster native code.** On 64 KiB inputs, against the last unversioned commit: SHA-256 2.5×, SHA-512 1.1×, BLAKE2s 13×, BLAKE3 3.1×, ChaCha20-Poly1305 2.4×, AES-256-GCM 2.4× and Base64 22×. Ed25519 signs 3.9× and verifies 3.7× faster, and X25519 agrees on a secret 2.8× faster.
- **Slower interpreted hashes.** In the interpreter, SHA-256 (and HMAC and HKDF with it) lost 23%, SHA-512 8% and BLAKE3 43%. Curves, BLAKE2s and Base64 got faster there too. [The design notes](docs/DESIGN.md#native-code-and-the-interpreter) explain the choice.
- Buffers that Munire fills with keys or values derived from them are overwritten before it returns. Scratch space no longer keeps parts of the last message or signature.
- An `EncodingService` call is used only if it matches the portable result at load, and falls back to portable code if it fails later.
- The release model is minified. `Munire-source.rbxm` holds the readable source.

### Migrating from an unversioned build
Results are identical for every existing function. Two things can break:
- **Error messages** now start with `Munire.` and the function's name, for example `Munire.encoding.unhex: odd length` instead of `invalid hex: odd length`. Change code that matches the old text.
- **Wrong argument types always raise an error.** `ed25519.verify`, `open` and the HMAC verifiers used to return `false` or `nil` for some of them, depending on the other arguments.

The types `Sha512Hasher`, `Blake2sHasher` and `Blake3Hasher` are gone. Every constructor returns `Hasher`.

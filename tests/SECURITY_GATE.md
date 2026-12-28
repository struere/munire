# Security Gate Tests (Pass 11)

Permanent regression tests added before Pass 11 optimizations. Every optimization in this
pass must keep all of these passing under `lune run tools/verify.luau`.

## Tests

| Test | Modes | Guards |
| --- | --- | --- |
| [aliasing.spec.luau](Spec/aliasing.spec.luau) | Lune, Luau `-O2`, Luau `--codegen -O2` | Every buffer-returning public API (hashes, streaming `Hasher:digest`, HMACs, HKDF, all AEADs, stream ciphers, Chaskey-12 one-shot & prepared, Ed25519, X25519, Ascon XOF/CXOF, `encrypt`/`decrypt`, decoders): distinct buffer identity on consecutive calls, overwriting returned buffers never affects earlier/later results, inputs (including self-aliased buffers) are never mutated, and cross-primitive interleaving (including failed opens/verifies) never leaks shared module scratch. |
| [base64-strict.spec.luau](Spec/base64-strict.spec.luau) | Lune, Luau `-O2`, Luau `--codegen -O2` | Adversarial RFC 4648 strictness for `unbase64` and `unbase64url`: empty and 1–3 byte round trips, every invalid byte `0..255` at every position of 4/8/12/16-char inputs (unpadded, padded, and URL tails), non-multiples of 4, non-final/trailing/excess `=`, exhaustive non-zero trailing bits in 1- and 2-`=` forms, cross-alphabet chars, whitespace/NUL, error precedence, and exact documented error messages. |
| [wycheproof.spec.luau](Spec/wycheproof.spec.luau) | Lune, Luau `-O2`, Luau `--codegen -O2` | Official C2SP/wycheproof v1 vectors (commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`) for Ed25519, X25519, AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC-SHA256, HMAC-SHA512, and HKDF-SHA256. Enforces exact output for valid vectors, rejection for invalid vectors, documented policy for acceptable vectors (Ed25519 small/mixed-order rejection; X25519 nil on all-zero secret, RFC 7748 twist/non-canonical handling), and loud rejection for unsupported parameters (non-standard AEAD nonce sizes raise errors; truncated HMAC tags make `verify` return `false`), with per-suite counts pinned. Provenance in [PROVENANCE.md](Spec/vectors/wycheproof/PROVENANCE.md); converter in [convert_wycheproof.py](../tools/convert_wycheproof.py). |
| [edge_hashes.py](Interop/edge_hashes.py) + [edge_hashes.luau](Interop/edge_hashes.luau) | Python + Lune | Edge-length interop at `0, 1, 2, 3, 15, 16, 31, 32, 33, 55, 56, 63, 64, 65, 111, 112, 127, 128, 255, 1000, 1024, 1025, 2048, 4097, 65535, 65536` bytes for SHA-256, SHA-512, BLAKE2s, BLAKE3 (independent pure-Python reference self-checked against official vectors), HMAC-SHA256, HMAC-SHA512, HKDF-SHA256 (lengths `0, 1, 32, 33, 64, 8160`), and Base64/Base64url encode+decode. |
| [edge_aead.mjs](Interop/edge_aead.mjs) + [edge_aead.luau](Interop/edge_aead.luau) | Node 22 + Lune | Edge-length interop across the same 26 plaintext sizes × AAD lengths `0, 1, 16, 17` for ChaCha20-Poly1305, XChaCha20-Poly1305, and AES-128/192/256-GCM (520 cases total) against Node OpenSSL and independent HChaCha20. |

## How to run

```sh
# Full release gate (includes all of the above plus minified specs)
lune run tools/verify.luau

# Individual standalone specs (run under Lune, interpreted Luau, and native Luau)
lune run tests/Spec/aliasing.spec.luau
luau -O2 tests/Spec/aliasing.spec.luau
luau --codegen -O2 tests/Spec/aliasing.spec.luau

lune run tests/Spec/base64-strict.spec.luau
luau -O2 tests/Spec/base64-strict.spec.luau
luau --codegen -O2 tests/Spec/base64-strict.spec.luau

lune run tests/Spec/wycheproof.spec.luau
luau -O2 tests/Spec/wycheproof.spec.luau
luau --codegen -O2 tests/Spec/wycheproof.spec.luau

# Individual edge-length interop runners
python tests/Interop/edge_hashes.py
node tests/Interop/edge_aead.mjs

# Regenerate Wycheproof Luau vector modules from vendored JSON
python tools/convert_wycheproof.py
stylua tests/Spec/vectors
```

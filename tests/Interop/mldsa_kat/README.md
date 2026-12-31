# ML-DSA fixture provenance

The generator uses RustCrypto `ml-dsa =0.1.3` for final FIPS 204 ML-DSA and `shake =0.1.0` for SHAKE256 input derivation. [RustCrypto ML-DSA API](https://docs.rs/ml-dsa/0.1.3/ml_dsa/) · [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

| Crate | Exact version | SHA-256 registry checksum |
| --- | --- | --- |
| `ml-dsa` | `0.1.3` | `38e28827319205698f363692c269e81a627ed8a4817b0e2e94e26a062c39614f` |
| `shake` | `0.1.0` | `09057cb2149ad4cbd2da1e26b351f9a4c354219421229c69c3063e6f61947c4a` |

`Cargo.lock` records all resolved registry versions and checksums. The JSON object and Luau module are keyed by `"44"`, `"65"`, and `"87"`, each with six cases. Every field holds lowercase hex. The fields are `seed`, `pk`, `sk`, `message`, `context`, `rnd`, `signature`, `signature_det`, `bad_signature`, and `wrong_context`. The `seed` field contains the 32-byte FIPS 204 key generation input ξ. The `sk` field contains the Algorithm 24 encoding `rho || K || tr || s1 || s2 || t0`.

For case indices 0 through 5, SHAKE256 absorbs the ASCII label `munire ml-dsa kat v1/{set}/{index}` and emits bytes for the 32-byte seed, 32-byte rnd, message, and context in that order. Their message lengths are 0, 1, 33, 1025, 64, and 137 bytes. The corresponding context lengths are 0, 1, 255, 0, 17, and 255 bytes. Case 0 replaces the derived seed and rnd with zero bytes. Case 1 replaces only the seed with `0xff` bytes.

The generator passes `0x00 || len(context) || context || message` to `sign_internal` and uses the case rnd. It repeats signing with zero rnd to obtain `signature_det` and checks those bytes against the crate's pure deterministic API. It verifies both serialized signatures using the encoded public key and the external context-aware verifier. For case index `i`, `bad_signature` XORs bit mask `1 << i` at the corresponding zero-based offset in `[0, 96, sig_len - 1, 17, 257, sig_len - 2]`. The rejection check includes signature decoding and verification. The wrong context is a single zero byte for an empty context. For each nonempty context, the generator flips the low bit of its first byte. Both valid signatures must fail with that context.

Run from the repository root. The Python wrapper writes the generator's stdout as bytes on Windows and Unix.

```sh
python -c "from pathlib import Path; from subprocess import check_output; Path('tests/Interop/mldsa_kat_vectors.json').write_bytes(check_output(['cargo', 'run', '--locked', '--release', '--jobs', '1', '--manifest-path', 'tests/Interop/mldsa_kat/Cargo.toml']))"
python tests/Interop/mldsa.py --write-luau
stylua tests/Interop/mldsa_kat_vectors.luau
stylua --check tests/Interop/mldsa_kat_vectors.luau
python tests/Interop/mldsa.py
```

The fixture checker uses the Python standard library to validate structure, encodings, input derivation, mutations, and the Luau copy. It independently checks `rho` and `K` from the seed and `tr = SHAKE256(pk, 64)` at bytes 64 through 127 of the expanded private key. Regenerating the JSON requires Rust.

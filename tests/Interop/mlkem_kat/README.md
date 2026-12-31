# ML-KEM fixture provenance

The generator uses RustCrypto `ml-kem =0.3.8` for final FIPS 203 ML-KEM and `sha3 =0.11.0` for a separate SHAKE256 check. The `hazmat` feature exposes deterministic encapsulation for the fixtures. Registry checksums are recorded in `Cargo.lock`.

| Crate | Exact version | SHA-256 registry checksum |
| --- | --- | --- |
| `ml-kem` | `0.3.8` | `9925a4d0a6f32ee14147ecbc92a268e7caf4d763225c7c71241d2bae0ac61d4c` |
| `sha3` | `0.11.0` | `be176f1a57ce4e3d31c1a166222d9768de5954f811601fb7ca06fc8203905ce1` |

The JSON object and its Luau copy are keyed by `"512"`, `"768"`, and `"1024"`. Each contains 10 cases with lowercase hex fields `d`, `z`, `ek`, `dk`, `m`, `c`, `k`, `c_bad`, and `k_bad`. The `dk` field holds the expanded encoding `dk_PKE || ek || SHA3-256(ek) || z`.

Case indices are zero-based. Case 0 uses all-zero `d`, `z`, and `m`. Case 1 uses `0xff` throughout. For indices 2 through 9, SHAKE256 of the ASCII string `munire ml-kem kat v1/{set}/{index}` yields 96 bytes, split into `d`, `z`, and `m` in that order. To produce `c_bad`, the generator XORs byte `index * (len(c) - 1) // 9` of `c` with `index + 1`. The offsets cover both ends of each ciphertext. The generator imports the expanded `dk`, checks valid decapsulation against `k`, and verifies that rejected decapsulation yields SHAKE256 of `z || c_bad` with 32 bytes of output.

Run from the repository root. The Python wrapper writes Cargo's stdout as bytes on both Windows and Unix.

```sh
python -c "from pathlib import Path; from subprocess import check_output; Path('tests/Interop/mlkem_kat_vectors.json').write_bytes(check_output(['cargo', 'run', '--locked', '--release', '--manifest-path', 'tests/Interop/mlkem_kat/Cargo.toml']))"
python tests/Interop/mlkem.py --write-luau
stylua tests/Interop/mlkem_kat_vectors.luau
stylua --check tests/Interop/mlkem_kat_vectors.luau
python tests/Interop/mlkem.py
```

The fixture check runs with Python 3.10+ and uses the standard library. Rust is only required to regenerate the JSON.

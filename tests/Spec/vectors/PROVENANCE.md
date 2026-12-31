# Ascon test vector and reference provenance

All vectors and the Python reference implementation match **NIST SP 800-232**
(*Ascon-Based Lightweight Cryptography Standards for Constrained Devices*, final,
August 2025, doi:10.6028/NIST.SP.800-232).

## Official KAT files (`ascon/ascon-c`)

- Repository: `https://github.com/ascon/ascon-c`
- Commit: `446347f21b209f3921c65ece70027c366cbe1693` (`update references to NIST SP 800-232 to final version`)

| Algorithm | Source URL | Upstream cases | Committed subset (`ascon.luau`) | Upstream SHA-256 |
| --- | --- | ---: | ---: | --- |
| Ascon-AEAD128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt` | 1089 | 256 | `bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33` |
| Ascon-Hash256 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt` | 1025 | 195 | `b7d6fbc51362f0d62bc7e57b21f3e83242983434a7c92320a4956d915749df17` |
| Ascon-XOF128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt` | 1025 | 195 | `d7f5a23f37fc969896e48246700bc859fa324f2d309164043361376068e30852` |
| Ascon-CXOF128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_cxof/asconcxof128/LWC_CXOF_KAT_128_512.txt` | 1089 | 256 | `abcbb0cc851a7f9cfc5ea2bcaf3eba5b2056e37fcb8ce541ceda1d1b960fc9dc` |

The committed subset in [ascon.luau](ascon.luau) preserves exact expected hex outputs
from the upstream files without modification:

- `aead128`: all 16×16 pairs of PT and AD lengths in `{0, 1, 2, 3, 7, 8, 9, 14, 15, 16, 17, 23, 24, 25, 31, 32}`.
- `hash256` and `xof128`: all message lengths `0..128`, every multiple of 16 from `144..1024`, plus boundary lengths `135, 136, 137, 255, 256, 257, 511, 512, 513, 767, 768, 769, 1023, 1024` (195 cases each).
- `cxof128`: all 16×16 pairs of message and customization lengths in `{0, 1, 2, 3, 7, 8, 9, 14, 15, 16, 17, 23, 24, 25, 31, 32}`.

## Vendored Python reference (`meichlseder/pyascon`)

- Repository: `https://github.com/meichlseder/pyascon`
- Commit: `ed24e54abf9507d26fa49b46a56091570c7e743e`
- License: CC0 1.0 Universal (`tests/Interop/pyascon_LICENSE`, SHA-256 `a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499`)
- File: `tests/Interop/ascon.py` (unmodified)
- Source URL: `https://raw.githubusercontent.com/meichlseder/pyascon/ed24e54abf9507d26fa49b46a56091570c7e743e/ascon.py`
- SHA-256: `b799653fc09e56fc4eb72c90b3574b967b3ead4c337b2402123148d5b1873eda`

`tests/Interop/ascon.py` was verified to match all 4,228 upstream KAT entries across
all four algorithms before being used as the differential oracle. Note that `pyascon`'s
upstream README still mentions the SP 800-232 initial public draft; the algorithm math
matches the final August 2025 standard and all final `ascon-c` KAT files.

## ML-KEM ACVP

Official **NIST FIPS 203** ML-KEM ACVP vectors (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`)
from **usnistgov/ACVP-Server** (`gen-val/json-files/`). Upstream JSON files are downloaded
into git-ignored `build/mlkem-vectors/acvp/` and verified by SHA-256 before trimming; only
the generated Luau module [mlkem_acvp.luau](mlkem_acvp.luau) is committed.

- Repository: `https://github.com/usnistgov/ACVP-Server`
- Commit: `3adf0837732eab0f801b387692b2db2166687208` (`2026-12-21T18:34:51Z`, `Changes from the v1.1.0.44 xofDRBG and ML-KEM decap hotfixes`)
- Converter: `tools/convert_mlkem_vectors.py` -> `tests/Spec/vectors/mlkem_acvp.luau`

| File | Source URL | Bytes | Upstream tests | Kept (`mlkem_acvp.luau`) | Upstream SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` | 558841 | 75 | 9 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | 1466549 | 165 | 99 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

Trimming rule (108 / 240 total cases kept, all hex lowercased):

- `keyGen` (AFT, 25 valid cases per parameter set): keep 0-based group indices `0, 12, 24` (`idx % 12 == 0` or last in group) -> **9 / 75** (3 per parameter set).
- `encap` (`encapsulation`, AFT, 25 valid cases per parameter set): keep 0-based group indices `0, 12, 24` (`idx % 12 == 0` or last in group) -> **9 / 75** (3 per parameter set).
- `decap` (`decapsulation`, VAL): keep **all 30 / 30** (10 per set: all 5 valid decapsulations and all 5 modified-ciphertext implicit-rejection cases).
- `encapKeyCheck` (`encapsulationKeyCheck`, VAL): keep **all 30 / 30** (10 per set: all 5 valid and all 5 out-of-range invalid keys).
- `decapKeyCheck` (`decapsulationKeyCheck`, VAL): keep **all 30 / 30** (10 per set: all 5 valid and all 5 modified-hash invalid keys).

To regenerate from upstream and verify:

```sh
python tools/convert_mlkem_vectors.py --fetch
python tools/convert_mlkem_vectors.py --check
```

## BLAKE2b

The official BLAKE2 keyed known-answer vectors come from the
[`BLAKE2/BLAKE2` repository](https://github.com/BLAKE2/BLAKE2) at master commit
`ed1974ea83433eba7b2d95c5dcd9ac33cb847913`.

| Source | Bytes | SHA-256 | Converted file |
| --- | ---: | --- | --- |
| [`testvectors/blake2b-kat.txt`](https://raw.githubusercontent.com/BLAKE2/BLAKE2/ed1974ea83433eba7b2d95c5dcd9ac33cb847913/testvectors/blake2b-kat.txt) | 135681 | `82fcb3cabe8ff6e1452849e3b2a26a3631f1e2b51beb62ffb537892d2b3e364f` | [`blake2b-kat.luau`](blake2b-kat.luau) |

The conversion keeps all 256 `hash` values in source order. Entry `n` uses the
first `n - 1` bytes of the sequence 0 through 254 as its message and bytes 0 through 63
as its key. Each source `in` and `key` field was checked against those sequences
before conversion. All 256 digests were also checked against Python `hashlib.blake2b`.

The spec also includes [RFC 7693 Appendix A](https://www.rfc-editor.org/rfc/rfc7693.html#appendix-A)
and variable-length expected values generated with `hashlib.blake2b`.

## NIST SP 800-185 KMAC sample values

Official **NIST SP 800-185** (*SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, and
ParallelHash*) KMAC128 and KMAC256 sample values from NIST CSRC *Cryptographic Standards
and Guidelines — Example Values* (`https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values`).

- Module: [kmac_samples.luau](kmac_samples.luau) (Samples #1–#6; all 6 samples in `KMAC_samples.pdf` are non-XOF KMAC128/KMAC256)
- Source URL: `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf`
- Source PDF bytes: `390705`
- Source PDF SHA-256: `445ee87689670da2bee611e88b765f22a43b4155295fd7f1cddea0ac671b24e1`
- Independent verifier: `tests/Interop/kmac.py` (pure-Python Keccak-f[1600], cSHAKE, and KMAC; self-checked against `hashlib.shake_128`/`shake_256`, all 6 NIST samples, and vendored Wycheproof KMAC128/KMAC256 vectors).

## FIPS 180-4 SHA-224 / SHA-384 and RFC 4231 HMAC-SHA-384

Official **FIPS 180-4** (*Secure Hash Standard*) example values for SHA-224 and SHA-384
and **RFC 4231** (*Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256,
HMAC-SHA-384, and HMAC-SHA-512*, Sections 4.2–4.8) test cases 1–7 for HMAC-SHA-384,
verified against Python 3.13 `hashlib` and `hmac`.

- Module: [sha2_extra.luau](sha2_extra.luau)

| Source | URL | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| NIST CSRC SHA-224 Examples (`SHA224.pdf`) | `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA224.pdf` | 92894 | `9f28241eef4e6adcc9bcb32fc85d6e6b90c0be3bdf71bf6fec1297b5a189d4fd` |
| NIST CSRC SHA-384 Examples (`SHA384.pdf`) | `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA384.pdf` | 158775 | `a8f9dbb34991238f3d12708a5fbc0dd380d324ed8237a355dbed2460744daea2` |
| IETF RFC 4231 (`rfc4231.txt`) | `https://www.rfc-editor.org/rfc/rfc4231.txt` | 17725 | `72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b` |

Notes on [sha2_extra.luau](sha2_extra.luau):

- `sha224` and `sha384` each include empty string `""`, `"abc"`, the 448-bit and 896-bit two-block messages, and one million `'a'` (`{ message = "a", ["repeat"] = 1000000 }`).
- `hmacSha384` includes RFC 4231 Test Cases 1–7. Test Case 5 specifies 128-bit truncation (`truncated = true`, `truncatedTag = "3abf34c3503b2a23a46efc619baef897"`); `tag` holds the full 384-bit digest.

## ML-DSA ACVP

Official **NIST FIPS 204** ML-DSA ACVP vectors (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
from **usnistgov/ACVP-Server** (`gen-val/json-files/`). Upstream JSON files are downloaded
into git-ignored `build/mldsa-vectors/acvp/` and verified by SHA-256 before trimming; only
the generated Luau module [mldsa_acvp.luau](mldsa_acvp.luau) is committed.

- Repository: `https://github.com/usnistgov/ACVP-Server`
- Commit: `3adf0837732eab0f801b387692b2db2166687208` (`2026-12-21T18:34:51Z`, same pinned commit as ML-KEM)
- Converter: `tools/convert_mldsa_vectors.py` -> `tests/Spec/vectors/mldsa_acvp.luau`

| File | Source URL | Bytes | Upstream tests | Skipped (HashML-DSA / externalMu) | Kept (`mldsa_acvp.luau`) | Upstream SHA-256 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `ML-DSA-keyGen-FIPS204/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json` | 882437 | 75 | 0 (0 / 0) | 9 | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json` | 8959562 | 360 | 180 (90 / 90) | 18 | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `ML-DSA-sigVer-FIPS204/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | 4641144 | 180 | 90 (45 / 45) | 78 | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

Filtering and trimming rule (105 / 615 total upstream cases kept; 270 skipped = 135 HashML-DSA `preHash` + 135 `externalMu`; all returned hex lowercased):

- **Skipped out-of-scope groups**: every HashML-DSA group (`preHash == "preHash"`: 90 in `sigGen`, 45 in `sigVer`) and every `externalMu == true` group (90 in `sigGen`, 45 in `sigVer`). Munire implements pure ML-DSA (`interface = "external"`, `preHash = "pure"`) plus raw-message internal interface (`interface = "internal"`, `externalMu = false`).
- `keyGen` (AFT, 25 valid cases per parameter set): keep 0-based group indices `0, 12, 24` (`idx % 12 == 0` or last in group) -> **9 / 75** (3 per parameter set).
- `sigGen` (AFT, 12 eligible groups of 15 = 180 eligible: `external`/`internal` × deterministic/hedged × 3 parameter sets): keep 0-based group indices `0` and `14` (first and last) for `external` groups and index `0` for `internal` groups -> **18 / 180 eligible** (6 per parameter set: 2 external-det, 2 external-hedged, 1 internal-det, 1 internal-hedged).
- `sigVer` (AFT, 6 eligible groups of 15 = 90 eligible: 72 invalid + 18 valid across `external`/`internal` × 3 parameter sets): keep **all 72 / 72 invalid** cases (`valid = false`, covering all four ACVP mutation reasons: `modified message`, `modified signature - commitment`, `modified signature - hint`, `modified signature - z`) plus the first valid case of each eligible group (**6 / 18 valid**, 2 per parameter set: 1 external + 1 internal) -> **78 / 90 eligible**.
- **Storage note**: byte strings >= 64 bytes are base64-encoded in the Luau source and decoded to lowercase hex at module load time via `dec(...)` so total committed ML-DSA vector bytes stay under ~3 MB.

To regenerate from upstream and verify:

```sh
python tools/convert_mldsa_vectors.py --fetch
python tools/convert_mldsa_vectors.py --check
```

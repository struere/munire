# Wycheproof test vector provenance

All files in this directory are unmodified test vectors from **C2SP/wycheproof**
(`testvectors_v1/`).

- Repository: `https://github.com/C2SP/wycheproof`
- Commit: `cb2308fa39a7451e03405ef4796d62dc9924d82d` (`2026-12-14T14:09:04Z`)
- Converter: `tools/convert_wycheproof.py` -> `tests/Spec/vectors/wycheproof_*.luau`

| File | Source URL | Bytes | Tests | SHA-256 |
| --- | --- | ---: | ---: | --- |
| `ed25519_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ed25519_test.json` | 172628 | 210 | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `x25519_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/x25519_test.json` | 253890 | 518 | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `aes_gcm_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/aes_gcm_test.json` | 213177 | 316 | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |
| `chacha20_poly1305_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/chacha20_poly1305_test.json` | 241127 | 325 | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| `xchacha20_poly1305_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/xchacha20_poly1305_test.json` | 232350 | 315 | `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` |
| `hmac_sha256_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hmac_sha256_test.json` | 69111 | 174 | `2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f` |
| `hmac_sha384_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hmac_sha384_test.json` | 78567 | 174 | `28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0` |
| `hmac_sha512_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hmac_sha512_test.json` | 88023 | 174 | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` |
| `hkdf_sha256_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hkdf_sha256_test.json` | 92505 | 86 | `bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e` |
| `hkdf_sha512_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hkdf_sha512_test.json` | 141660 | 83 | `bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f` |
| `kmac128_no_customization_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/kmac128_no_customization_test.json` | 70460 | 174 | `9482c88537dd71fe94048bffc479ce37398bc53299617d54a3d90dda07d293fa` |
| `kmac256_no_customization_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/kmac256_no_customization_test.json` | 112339 | 261 | `950b9e8f64bd4e614aa3d825f0cd0570ec33c6cdfc81cbd043c429265149a671` |

## ML-KEM

The 12 upstream **C2SP/wycheproof** ML-KEM files at the same pinned commit
(`cb2308fa39a7451e03405ef4796d62dc9924d82d`) total 8.39 MB and are therefore not
vendored verbatim in this directory. Instead, `tools/convert_mlkem_vectors.py`
downloads them into git-ignored `build/mlkem-vectors/wycheproof/`, verifies each
file's byte length and SHA-256 digest, and emits the trimmed module
[wycheproof_mlkem.luau](../wycheproof_mlkem.luau).

- Repository: `https://github.com/C2SP/wycheproof`
- Commit: `cb2308fa39a7451e03405ef4796d62dc9924d82d` (`2026-12-14T14:09:04Z`)
- Converter: `tools/convert_mlkem_vectors.py` -> `tests/Spec/vectors/wycheproof_mlkem.luau`

| File | Source URL | Bytes | Upstream tests | Kept (`wycheproof_mlkem.luau`) | SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| `mlkem_512_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_512_test.json` | 668135 | 200 | 56 | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` |
| `mlkem_512_encaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_512_encaps_test.json` | 696597 | 261 | 135 | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` |
| `mlkem_512_keygen_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_512_keygen_seed_test.json` | 519888 | 100 | 5 | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` |
| `mlkem_512_semi_expanded_decaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_512_semi_expanded_decaps_test.json` | 61508 | 9 | 9 | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` |
| `mlkem_768_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_768_test.json` | 935838 | 201 | 57 | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `mlkem_768_encaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_768_encaps_test.json` | 987465 | 265 | 139 | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_keygen_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_768_keygen_seed_test.json` | 750288 | 100 | 5 | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_semi_expanded_decaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_768_semi_expanded_decaps_test.json` | 88008 | 9 | 9 | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mlkem_1024_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_test.json` | 1269556 | 202 | 58 | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |
| `mlkem_1024_encaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_encaps_test.json` | 1323251 | 269 | 143 | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem_1024_keygen_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_keygen_seed_test.json` | 980689 | 100 | 5 | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_semi_expanded_decaps_test.json` | 117386 | 9 | 9 | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` |

Trimming rule (630 / 1,725 total cases kept):

- Keep **all** cases with `result != "valid"` (all 534 `invalid` cases across all 12 files; there are 0 `acceptable` cases).
- Keep **all** cases with non-empty `flags` (all 3 `Strcmp` and 30 `MalleableCiphertext` implicit-rejection cases).
- From the remaining unflagged `valid` cases in each `testGroup`, keep every 25th test starting at 0-based unflagged-valid index 0, plus the last unflagged `valid` test in that group (`validIdx % 25 == 0` or `validIdx == #unflaggedValid - 1`). All 27/27 `semi_expanded_decaps` cases are kept.
- Key format & omitted redundant fields: `semi_expanded_decaps` uses the standard FIPS 203 full decapsulation key (`dk` = `dk_PKE || ek_PKE || H(ek) || z`, 1632 / 2400 / 3168 bytes). Its separate `ek` field is omitted because it is embedded verbatim inside `dk`; `ek` is also omitted on `invalid` `decaps` cases where decapsulation rejects on length before `ek` is needed, and empty string fields on invalid cases (`c`, `K`) are omitted (`nil`).

To regenerate from upstream and verify:

```sh
python tools/convert_mlkem_vectors.py --fetch
python tools/convert_mlkem_vectors.py --check
```

## ML-DSA

The 9 upstream **C2SP/wycheproof** ML-DSA files at the same pinned commit
(`cb2308fa39a7451e03405ef4796d62dc9924d82d`) total 10.15 MB and are therefore not
vendored verbatim in this directory. Instead, `tools/convert_mldsa_vectors.py`
downloads them into git-ignored `build/mldsa-vectors/wycheproof/`, verifies each
file's byte length and SHA-256 digest, skips out-of-scope `Internal` (externalMu)
cases, and emits the trimmed module [wycheproof_mldsa.luau](../wycheproof_mldsa.luau).

- Repository: `https://github.com/C2SP/wycheproof`
- Commit: `cb2308fa39a7451e03405ef4796d62dc9924d82d` (`2026-12-14T14:09:04Z`)
- Converter: `tools/convert_mldsa_vectors.py` -> `tests/Spec/vectors/wycheproof_mldsa.luau`

| File | Source URL | Bytes | Upstream tests | Skipped (externalMu) | Kept (`wycheproof_mldsa.luau`) | SHA-256 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `mldsa_44_verify_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_44_verify_test.json` | 1082507 | 180 | 0 | 113 | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| `mldsa_44_sign_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_44_sign_seed_test.json` | 513942 | 86 | 8 | 13 | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` |
| `mldsa_44_sign_noseed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_44_sign_noseed_test.json` | 542359 | 73 | 7 | 12 | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` |
| `mldsa_65_verify_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_verify_test.json` | 1664284 | 210 | 0 | 141 | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `mldsa_65_sign_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_sign_seed_test.json` | 886331 | 105 | 17 | 13 | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `mldsa_65_sign_noseed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_sign_noseed_test.json` | 793290 | 78 | 10 | 12 | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |
| `mldsa_87_verify_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_87_verify_test.json` | 2590324 | 241 | 0 | 181 | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `mldsa_87_sign_seed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_87_sign_seed_test.json` | 1114925 | 96 | 17 | 13 | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa_87_sign_noseed_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_87_sign_noseed_test.json` | 964790 | 69 | 10 | 12 | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` |

Filtering and trimming rule (510 / 1,138 total upstream cases kept; 69 skipped):

- **Skipped out-of-scope cases**: all **69** `Internal` tests in the signing files (42 across `sign_seed`, 27 across `sign_noseed`; 0 in `verify`), all of which supply precomputed 64-byte `mu` without `msg` (externalMu).
- **Invalid/rejection cases**: keep **all 431 / 431** cases with `result != "valid"` (404 across `verify`, 12 across `sign_seed`, 15 across `sign_noseed`; 0 `acceptable` cases upstream), preserving every malformed-hint, wrong-length, infinity-norm-violation, zero-public-key, modified-signature, invalid-private-key, invalid-context, null-byte-challenge-hash, and missing-reduction rejection case.
- **Valid sample (79 cases)**: in each file, keep the first valid non-`Internal` test of every distinct sorted `flags` combination plus every valid test with an explicit `ctx` field. This yields 10/10/11 valid `verify` (including ML-DSA-87 `MissingReduction`), 9/9/9 valid `sign_seed`, and 7/7/7 valid `sign_noseed` cases (covering baseline, `ctx` lengths 0/7/255, `ManySteps`, `BoundaryCondition`, `InvalidPrivateKey`, `ZeroPublicKey`, and all 6 `Randomized` hedged-signing tests with non-zero 32-byte `rnd`).
- **Schema mapping & storage**: `group.publicKey -> pk`, `group.privateKey -> sk`, `group.privateSeed -> seed`, `test.msg -> message`, `test.ctx -> context`, `test.sig -> signature`, `test.rnd -> rnd`, `test.tcId -> id`, `test.flags -> comma-joined flags`. Empty upstream `sig` on invalid signing cases is omitted (`nil`); explicit empty strings (`seed = ""`, `message = ""`, `context = ""`) are preserved. DER/PKCS#8 wrappers and redundant `mu` are omitted. Repeated strings and shared signature prefixes/tails/patches are deduplicated in base64 pool `P` and decoded to lowercase hex at module load time.

To regenerate from upstream and verify:

```sh
python tools/convert_mldsa_vectors.py --fetch
python tools/convert_mldsa_vectors.py --check
```

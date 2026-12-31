# Pass 15: Luau-shaped rewrites of the post-quantum stack, SHA-3, the CSPRNG and Base64

31 December 2026. Branch `pass-15/luau-max`, from v0.3.0 (`79da959`). Not released or merged.

Pass 15 rewrote the modules that still lost to rbx-cryptography 6.1.0 and had no documented
ceiling: ML-DSA, ML-KEM, the native Keccak kernel and the glue between it and the two
post-quantum schemes, the CSPRNG refill, and Base64 in the interpreter. Curves, AES-GCM and
native Base64 were left alone; earlier passes documented why their remaining gaps come from
constraints Munire keeps (constant-time curve tables, table budgets, the string API).

Every output is unchanged. Each change passed an independent audit by a model that did not
write it, then a whole-pass review for interactions between modules, and the full release
gate. All measurements below are fresh.

## Results

Windows x64: Core i7-12700F pinned to its performance cores with `benchmarks/pinned.ps1`,
Windows 11, standalone Luau 0.751.0 at `-O2`. Three fresh processes per mode, 15 rotated
rounds of at least 100 ms per library, median of the three process medians. *Lead* is the
reference's time over Munire's, so above 1 favours Munire; ties follow `benchmarks/report.py`.
The v0.3.0 column is the same source as `build/pass15/base`, timed in the same processes.
Measured at `6628d91`. The last commit, `547aafd`, adds one check of an upvalue per ML-KEM and
ML-DSA operation and removes two fills from the interpreter's SHA-3 wipe.

### Scoreboard against rbx-cryptography 6.1.0 (57 shared rows)

| Mode | v0.3.0 (published) | Pass 15 | Geometric mean lead |
| --- | --- | --- | --- |
| Native | 24 wins, 5 ties, 28 losses (0.93×) | **26 wins, 6 ties, 25 losses** | **0.96×** |
| Interpreted | 37 wins, 4 ties, 16 losses (1.12×) | **54 wins, 0 ties, 3 losses** | **1.37×** |

Against v0.3.0 itself, the geometric mean over these rows is 1.04× native and 1.13×
interpreted. The three interpreted losses left are Ed25519 public key, Ed25519 sign and
X25519 public key, which keep their constant-time table scans.

### ML-KEM and ML-DSA

`benchmarks/mlkem-differential.luau` (301 rounds native, 31 interpreted) and
`benchmarks/mldsa-differential.luau` (41 and 15), each run once against the reference and once
against v0.3.0 (`../build/pass15/base/MlKem`, `../build/pass15/base/MlDsa`). Both check
that keys, ciphertexts, shared secrets and signatures agree first. Times are µs. The "kept key"
rows let the reference reuse expanded key objects and time Munire's plain call, except
verification and encapsulation, which use Munire's `prepare`.

Native:

| Operation | v0.3.0 µs | Pass 15 µs | Speedup | Reference µs | Lead |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 292.2 | 116.6 | 2.51× | 91.5 | 0.75× (loss) |
| ML-DSA-44 key preparation | – | – | – | 78.9 | 0.89× (loss) |
| ML-DSA-44 signing | 377.8 | 221.1 | 1.71× | 214.5 | 0.95× (loss) |
| ML-DSA-44 signing with kept key | – | – | – | 125.7 | 0.56× (loss) |
| ML-DSA-44 verification | 135.2 | 96.0 | 1.41× | 102.4 | 1.04× |
| ML-DSA-44 verification with kept key | – | – | – | 22.8 | 0.78× (loss) |
| ML-DSA-65 key generation | 431.7 | 187.8 | 2.30× | 158.0 | 0.81× (loss) |
| ML-DSA-65 key preparation | – | – | – | 143.4 | 0.89× (loss) |
| ML-DSA-65 signing | 878.4 | 521.4 | 1.68× | 449.0 | 0.84× (loss) |
| ML-DSA-65 signing with kept key | – | – | – | 292.9 | 0.55× (loss) |
| ML-DSA-65 verification | 222.5 | 156.6 | 1.42× | 168.6 | 1.05× |
| ML-DSA-65 verification with kept key | – | – | – | 26.5 | 0.76× (loss) |
| ML-DSA-87 key generation | 687.6 | 321.6 | 2.14× | 262.4 | 0.82× (loss) |
| ML-DSA-87 key preparation | – | – | – | 250.3 | 0.88× (loss) |
| ML-DSA-87 signing | 851.8 | 510.5 | 1.67× | 470.4 | 0.92× (loss) |
| ML-DSA-87 signing with kept key | – | – | – | 203.9 | 0.41× (loss) |
| ML-DSA-87 verification | 385.5 | 278.0 | 1.39× | 288.9 | 1.06× |
| ML-DSA-87 verification with kept key | – | – | – | 34.1 | 0.68× (loss) |
| ML-KEM-1024 decapsulation | 103.5 | 76.3 | 1.36× | 88.4 | 1.17× |
| ML-KEM-1024 decapsulation with kept key | – | – | – | 33.9 | 0.42× (loss) |
| ML-KEM-1024 encapsulation | 90.3 | 66.6 | 1.36× | 72.2 | 1.07× |
| ML-KEM-1024 encapsulation with kept key | – | – | – | 18.1 | 0.76× (loss) |
| ML-KEM-1024 exchange | 283.4 | 209.5 | 1.35× | 227.8 | 1.07× |
| ML-KEM-1024 key generation | 87.3 | 65.1 | 1.34× | 58.8 | 0.91× (loss) |
| ML-KEM-1024 key preparation | – | – | – | 56.7 | 1.24× |
| ML-KEM-512 decapsulation | 45.7 | 31.8 | 1.44× | 35.4 | 1.11× |
| ML-KEM-512 decapsulation with kept key | – | – | – | 20.4 | 0.64× (loss) |
| ML-KEM-512 encapsulation | 37.9 | 26.8 | 1.41× | 27.7 | 1.02× (tie) |
| ML-KEM-512 encapsulation with kept key | – | – | – | 11.6 | 0.86× (loss) |
| ML-KEM-512 exchange | 122.4 | 84.5 | 1.45× | 87.1 | 1.02× (tie) |
| ML-KEM-512 key generation | 38.3 | 25.8 | 1.48× | 24.7 | 0.94× (loss) |
| ML-KEM-512 key preparation | – | – | – | 14.8 | 1.08× |
| ML-KEM-768 decapsulation | 68.8 | 50.0 | 1.38× | 59.5 | 1.18× |
| ML-KEM-768 decapsulation with kept key | – | – | – | 25.8 | 0.51× (loss) |
| ML-KEM-768 encapsulation | 59.3 | 43.2 | 1.37× | 46.4 | 1.07× |
| ML-KEM-768 encapsulation with kept key | – | – | – | 14.0 | 0.80× (loss) |
| ML-KEM-768 exchange | 185.8 | 135.4 | 1.37× | 146.2 | 1.06× |
| ML-KEM-768 key generation | 56.6 | 41.4 | 1.37× | 38.2 | 0.91× (loss) |
| ML-KEM-768 key preparation | – | – | – | 33.1 | 1.20× |

Interpreted:

| Operation | v0.3.0 µs | Pass 15 µs | Speedup | Reference µs | Lead |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 5,386.7 | 4,121.7 | 1.31× | 5,514.3 | 1.34× |
| ML-DSA-44 key preparation | – | – | – | 4,358.1 | 1.74× |
| ML-DSA-44 signing | 7,661.3 | 6,541.4 | 1.17× | 10,005.7 | 1.54× |
| ML-DSA-44 signing with kept key | – | – | – | 5,853.1 | 0.90× (loss) |
| ML-DSA-44 verification | 3,284.3 | 3,068.4 | 1.07× | 5,220.6 | 1.71× |
| ML-DSA-44 verification with kept key | – | – | – | 861.1 | 1.43× |
| ML-DSA-65 key generation | 8,476.0 | 6,747.1 | 1.26× | 9,848.8 | 1.46× |
| ML-DSA-65 key preparation | – | – | – | 8,031.4 | 1.77× |
| ML-DSA-65 signing | 17,758.2 | 14,910.0 | 1.19× | 21,770.3 | 1.47× |
| ML-DSA-65 signing with kept key | – | – | – | 14,093.2 | 0.95× (loss) |
| ML-DSA-65 verification | 5,497.1 | 5,228.4 | 1.05× | 9,090.6 | 1.74× |
| ML-DSA-65 verification with kept key | – | – | – | 1,011.1 | 1.37× |
| ML-DSA-87 key generation | 13,917.0 | 11,183.0 | 1.24× | 17,648.9 | 1.53× |
| ML-DSA-87 key preparation | – | – | – | 14,738.1 | 1.78× |
| ML-DSA-87 signing | 17,137.5 | 14,980.2 | 1.14× | 24,241.5 | 1.61× |
| ML-DSA-87 signing with kept key | – | – | – | 10,336.0 | 0.67× (loss) |
| ML-DSA-87 verification | 9,535.0 | 9,088.6 | 1.05× | 15,806.0 | 1.75× |
| ML-DSA-87 verification with kept key | – | – | – | 1,266.0 | 1.31× |
| ML-KEM-1024 decapsulation | 2,622.2 | 2,395.9 | 1.09× | 4,383.9 | 1.86× |
| ML-KEM-1024 decapsulation with kept key | – | – | – | 1,355.9 | 0.57× (loss) |
| ML-KEM-1024 encapsulation | 2,401.1 | 2,220.7 | 1.08× | 3,686.6 | 1.68× |
| ML-KEM-1024 encapsulation with kept key | – | – | – | 697.4 | 1.18× |
| ML-KEM-1024 exchange | 7,425.2 | 6,827.5 | 1.09× | 11,644.1 | 1.74× |
| ML-KEM-1024 key generation | 2,343.6 | 2,166.7 | 1.08× | 3,551.2 | 1.66× |
| ML-KEM-1024 key preparation | – | – | – | 2,991.4 | 1.86× |
| ML-KEM-512 decapsulation | 1,039.4 | 942.7 | 1.10× | 1,726.8 | 1.85× |
| ML-KEM-512 decapsulation with kept key | – | – | – | 825.2 | 0.88× (loss) |
| ML-KEM-512 encapsulation | 929.3 | 847.9 | 1.10× | 1,379.9 | 1.61× |
| ML-KEM-512 encapsulation with kept key | – | – | – | 480.1 | 1.34× |
| ML-KEM-512 exchange | 2,894.6 | 2,633.8 | 1.10× | 4,454.3 | 1.71× |
| ML-KEM-512 key generation | 913.6 | 834.2 | 1.10× | 1,363.4 | 1.63× |
| ML-KEM-512 key preparation | – | – | – | 894.7 | 1.81× |
| ML-KEM-768 decapsulation | 1,688.2 | 1,544.5 | 1.09× | 2,850.0 | 1.88× |
| ML-KEM-768 decapsulation with kept key | – | – | – | 1,054.9 | 0.67× (loss) |
| ML-KEM-768 encapsulation | 1,534.2 | 1,407.1 | 1.09× | 2,324.3 | 1.65× |
| ML-KEM-768 encapsulation with kept key | – | – | – | 539.8 | 1.23× |
| ML-KEM-768 exchange | 4,719.9 | 4,309.9 | 1.10× | 7,364.3 | 1.72× |
| ML-KEM-768 key generation | 1,472.8 | 1,357.1 | 1.09× | 2,220.1 | 1.64× |
| ML-KEM-768 key preparation | – | – | – | 1,780.0 | 1.83× |

- **Native, against v0.3.0:** ML-KEM 1.34–1.48× faster in every operation, ML-DSA key
  generation 2.14–2.51×, signing 1.67–1.71× and verification 1.39–1.42×.
- **Native, against the reference:** ML-KEM now leads encapsulation (1.02–1.07×),
  decapsulation (1.11–1.18×), the exchange (1.02–1.07×) and key preparation (1.08–1.24×);
  key generation trails at 0.91–0.94×. ML-DSA leads verification (1.04–1.06×) and trails key
  generation (0.75–0.82×) and signing (0.84–0.95×). Before this pass those were 0.65–0.87×
  for ML-KEM and 0.30–0.77× for ML-DSA.
- **Interpreted:** Munire leads every plain operation, ML-KEM by 1.61–1.86× and ML-DSA by
  1.34–1.78×.

### Everything else, native

| Operation | Bytes | v0.3.0 | Pass 15 | Reference | Lead | Speedup vs v0.3.0 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CSPRNG bytes | 32 | 0.16 µs | **0.15 µs** | 0.12 µs | 0.84× (loss) | 1.08× |
| CSPRNG bytes | 64 | 281 MiB/s | **305 MiB/s** | 370 MiB/s | 0.82× (loss) | 1.08× |
| CSPRNG bytes | 1,024 | 521 MiB/s | **598 MiB/s** | 782 MiB/s | 0.76× (loss) | 1.15× |
| CSPRNG bytes | 65,536 | 584 MiB/s | **678 MiB/s** | 877 MiB/s | 0.77× (loss) | 1.16× |
| CSPRNG integer 1..100 |  | – | **0.06 µs** | 0.06 µs | 0.92× (loss) | – |
| CSPRNG integer 1..2^40 |  | – | **0.07 µs** | 0.07 µs | 1.03× | – |
| CSPRNG number |  | – | **0.06 µs** | 0.04 µs | 0.81× (loss) | – |
| SHA-256 | 64 | 150 MiB/s | **149 MiB/s** | 143 MiB/s | 1.04× | 0.99× (tie) |
| SHA-512 | 64 | 64.4 MiB/s | **64.2 MiB/s** | 63.5 MiB/s | 1.01× (tie) | 1.00× (tie) |
| BLAKE3 | 64 | 400 MiB/s | **402 MiB/s** | 400 MiB/s | 1.00× (tie) | 1.00× (tie) |
| BLAKE3 keyed | 64 | – | **335 MiB/s** | 146 MiB/s | 2.30× | – |
| SHA3-256 | 64 | 64.7 MiB/s | **82.6 MiB/s** | 90.5 MiB/s | 0.91× (loss) | 1.28× |
| SHA3-512 | 64 | 62.9 MiB/s | **80.5 MiB/s** | 86.8 MiB/s | 0.93× (loss) | 1.28× |
| SHAKE128 to 256 bytes | 64 | 34.9 MiB/s | **42.5 MiB/s** | 43.6 MiB/s | 0.97× (tie) | 1.22× |
| HMAC-SHA256 | 64 | 54.1 MiB/s | **54.2 MiB/s** | 43.2 MiB/s | 1.26× | 1.00× (tie) |
| HMAC-SHA512 | 64 | 16.6 MiB/s | **16.7 MiB/s** | 15.3 MiB/s | 1.09× | 1.00× (tie) |
| ChaCha20-Poly1305 | 64 | 102 MiB/s | **101 MiB/s** | 75.3 MiB/s | 1.34× | 1.00× (tie) |
| XChaCha20-Poly1305 | 64 | 82.0 MiB/s | **81.0 MiB/s** | 65.7 MiB/s | 1.23× | 0.99× (tie) |
| AES-256-GCM | 64 | 32.4 MiB/s | **32.3 MiB/s** | 27.7 MiB/s | 1.16× | 1.00× (tie) |
| base64 | 64 | 313 MiB/s | **307 MiB/s** | 518 MiB/s | 0.59× (loss) | 0.98× (tie) |
| unbase64 | 64 | 304 MiB/s | **304 MiB/s** | 415 MiB/s | 0.73× (loss) | 1.00× (tie) |
| SHA-256 | 1,024 | 401 MiB/s | **399 MiB/s** | 346 MiB/s | 1.15× | 0.99× (tie) |
| SHA-512 | 1,024 | 140 MiB/s | **140 MiB/s** | 127 MiB/s | 1.10× | 1.00× (tie) |
| BLAKE3 | 1,024 | 907 MiB/s | **908 MiB/s** | 866 MiB/s | 1.05× | 1.00× (tie) |
| BLAKE3 keyed | 1,024 | – | **904 MiB/s** | 689 MiB/s | 1.31× | – |
| SHA3-256 | 1,024 | 171 MiB/s | **196 MiB/s** | 201 MiB/s | 0.97× (tie) | 1.15× |
| SHA3-512 | 1,024 | 100 MiB/s | **111 MiB/s** | 116 MiB/s | 0.95× (loss) | 1.11× |
| SHAKE128 to 256 bytes | 1,024 | 163 MiB/s | **189 MiB/s** | 193 MiB/s | 0.98× (tie) | 1.16× |
| HMAC-SHA256 | 1,024 | 309 MiB/s | **308 MiB/s** | 255 MiB/s | 1.21× | 1.00× (tie) |
| HMAC-SHA512 | 1,024 | 101 MiB/s | **101 MiB/s** | 90.2 MiB/s | 1.12× | 1.00× (tie) |
| ChaCha20-Poly1305 | 1,024 | 376 MiB/s | **376 MiB/s** | 321 MiB/s | 1.17× | 1.00× (tie) |
| XChaCha20-Poly1305 | 1,024 | 361 MiB/s | **359 MiB/s** | 310 MiB/s | 1.16× | 1.00× (tie) |
| AES-256-GCM | 1,024 | 90.8 MiB/s | **90.8 MiB/s** | 110 MiB/s | 0.83× (loss) | 1.00× (tie) |
| base64 | 1,024 | 1182 MiB/s | **1198 MiB/s** | 1793 MiB/s | 0.67× (loss) | 1.01× (tie) |
| unbase64 | 1,024 | 908 MiB/s | **922 MiB/s** | 1407 MiB/s | 0.66× (loss) | 1.02× (tie) |
| SHA-256 | 65,536 | 439 MiB/s | **440 MiB/s** | 370 MiB/s | 1.19× | 1.00× (tie) |
| SHA-512 | 65,536 | 161 MiB/s | **161 MiB/s** | 146 MiB/s | 1.11× | 1.00× (tie) |
| BLAKE3 | 65,536 | 926 MiB/s | **927 MiB/s** | 974 MiB/s | 0.95× (tie) | 1.00× (tie) |
| BLAKE3 keyed | 65,536 | – | **932 MiB/s** | 971 MiB/s | 0.96× (loss) | – |
| SHA3-256 | 65,536 | 191 MiB/s | **216 MiB/s** | 224 MiB/s | 0.96× (loss) | 1.13× |
| SHA3-512 | 65,536 | 110 MiB/s | **121 MiB/s** | 127 MiB/s | 0.96× (loss) | 1.10× |
| SHAKE128 to 256 bytes | 65,536 | 228 MiB/s | **258 MiB/s** | 267 MiB/s | 0.97× (loss) | 1.13× |
| HMAC-SHA256 | 65,536 | 451 MiB/s | **451 MiB/s** | 380 MiB/s | 1.19× | 1.00× (tie) |
| HMAC-SHA512 | 65,536 | 162 MiB/s | **163 MiB/s** | 146 MiB/s | 1.12× | 1.00× (tie) |
| ChaCha20-Poly1305 | 65,536 | 484 MiB/s | **481 MiB/s** | 458 MiB/s | 1.05× | 0.99× (tie) |
| XChaCha20-Poly1305 | 65,536 | 488 MiB/s | **491 MiB/s** | 468 MiB/s | 1.05× | 1.01× (tie) |
| AES-256-GCM | 65,536 | 139 MiB/s | **141 MiB/s** | 180 MiB/s | 0.78× (loss) | 1.01× (tie) |
| base64 | 65,536 | 1587 MiB/s | **1571 MiB/s** | 2425 MiB/s | 0.65× (loss) | 0.99× (tie) |
| unbase64 | 65,536 | 1156 MiB/s | **1162 MiB/s** | 2179 MiB/s | 0.53× (loss) | 1.01× (tie) |
| BLAKE3 derive key | 32 | – | **0.47 µs** | 0.54 µs | 1.16× | – |
| HKDF-SHA256 to 32 bytes |  | 1.64 µs | **1.64 µs** | 1.98 µs | 1.21× | 1.00× (tie) |
| HKDF-SHA256 to 256 bytes |  | 4.39 µs | **4.41 µs** | 5.29 µs | 1.20× | 1.00× (tie) |
| Ed25519 public key |  | 22.13 µs | **22.23 µs** | 13.08 µs | 0.59× (loss) | 1.00× (tie) |
| Ed25519 sign |  | 44.74 µs | **45.27 µs** | 29.30 µs | 0.65× (loss) | 0.99× (tie) |
| Ed25519 verify |  | 93.56 µs | **95.16 µs** | 81.20 µs | 0.85× (loss) | 0.98× (tie) |
| X25519 public key |  | 20.90 µs | **21.08 µs** | 11.77 µs | 0.56× (loss) | 0.99× (tie) |
| X25519 shared secret |  | 68.82 µs | **69.40 µs** | 75.84 µs | 1.09× | 0.99× (tie) |

- Geometric mean against the checkpoint, 50 cases: 1.04×
- Geometric mean against the competitor, 57 cases: 0.96×
- 26 win, 6 tie, 25 loss

### Everything else, interpreted

| Operation | Bytes | v0.3.0 | Pass 15 | Reference | Lead | Speedup vs v0.3.0 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CSPRNG bytes | 32 | 3.97 µs | **2.43 µs** | 3.32 µs | 1.37× | 1.64× |
| CSPRNG bytes | 64 | 7.9 MiB/s | **13.2 MiB/s** | 9.5 MiB/s | 1.39× | 1.66× |
| CSPRNG bytes | 1,024 | 8.1 MiB/s | **13.5 MiB/s** | 9.8 MiB/s | 1.39× | 1.68× |
| CSPRNG bytes | 65,536 | 8.1 MiB/s | **13.5 MiB/s** | 9.6 MiB/s | 1.40× | 1.66× |
| CSPRNG integer 1..100 |  | – | **0.45 µs** | 0.55 µs | 1.21× | – |
| CSPRNG integer 1..2^40 |  | – | **0.78 µs** | 0.98 µs | 1.27× | – |
| CSPRNG number |  | – | **0.65 µs** | 0.83 µs | 1.28× | – |
| SHA-256 | 64 | 3.6 MiB/s | **3.7 MiB/s** | 2.6 MiB/s | 1.41× | 1.01× (tie) |
| SHA-512 | 64 | 1.9 MiB/s | **1.9 MiB/s** | 1.3 MiB/s | 1.46× | 0.99× (tie) |
| BLAKE3 | 64 | 10.2 MiB/s | **10.2 MiB/s** | 7.3 MiB/s | 1.40× | 0.99× (tie) |
| BLAKE3 keyed | 64 | – | **10.2 MiB/s** | 7.1 MiB/s | 1.43× | – |
| SHA3-256 | 64 | 2.2 MiB/s | **2.3 MiB/s** | 1.4 MiB/s | 1.69× | 1.05× |
| SHA3-512 | 64 | 2.1 MiB/s | **2.3 MiB/s** | 1.3 MiB/s | 1.70× | 1.07× |
| SHAKE128 to 256 bytes | 64 | 1.0 MiB/s | **1.1 MiB/s** | 0.7 MiB/s | 1.72× | 1.10× |
| HMAC-SHA256 | 64 | 1.4 MiB/s | **1.4 MiB/s** | 1.0 MiB/s | 1.42× | 1.00× (tie) |
| HMAC-SHA512 | 64 | 0.5 MiB/s | **0.5 MiB/s** | 0.3 MiB/s | 1.47× | 0.99× (tie) |
| ChaCha20-Poly1305 | 64 | 3.6 MiB/s | **3.6 MiB/s** | 3.1 MiB/s | 1.17× | 1.00× (tie) |
| XChaCha20-Poly1305 | 64 | 2.5 MiB/s | **2.5 MiB/s** | 2.1 MiB/s | 1.17× | 1.00× (tie) |
| AES-256-GCM | 64 | 2.1 MiB/s | **2.1 MiB/s** | 1.3 MiB/s | 1.64× | 0.99× (tie) |
| base64 | 64 | 46.4 MiB/s | **60.9 MiB/s** | 59.0 MiB/s | 1.03× | 1.31× |
| unbase64 | 64 | 40.0 MiB/s | **72.7 MiB/s** | 43.8 MiB/s | 1.66× | 1.82× |
| SHA-256 | 1,024 | 7.0 MiB/s | **7.0 MiB/s** | 5.0 MiB/s | 1.40× | 1.00× (tie) |
| SHA-512 | 1,024 | 3.5 MiB/s | **3.4 MiB/s** | 2.3 MiB/s | 1.46× | 0.99× (tie) |
| BLAKE3 | 1,024 | 11.1 MiB/s | **11.0 MiB/s** | 7.7 MiB/s | 1.42× | 0.99× (tie) |
| BLAKE3 keyed | 1,024 | – | **11.0 MiB/s** | 7.7 MiB/s | 1.42× | – |
| SHA3-256 | 1,024 | 4.4 MiB/s | **4.7 MiB/s** | 2.7 MiB/s | 1.72× | 1.06× |
| SHA3-512 | 1,024 | 2.6 MiB/s | **2.6 MiB/s** | 1.5 MiB/s | 1.74× | 1.03× |
| SHAKE128 to 256 bytes | 1,024 | 4.2 MiB/s | **4.5 MiB/s** | 2.7 MiB/s | 1.71× | 1.07× |
| HMAC-SHA256 | 1,024 | 6.0 MiB/s | **6.0 MiB/s** | 4.3 MiB/s | 1.41× | 1.00× (tie) |
| HMAC-SHA512 | 1,024 | 2.6 MiB/s | **2.6 MiB/s** | 1.7 MiB/s | 1.47× | 1.00× (tie) |
| ChaCha20-Poly1305 | 1,024 | 7.1 MiB/s | **7.1 MiB/s** | 5.9 MiB/s | 1.20× | 1.01× (tie) |
| XChaCha20-Poly1305 | 1,024 | 6.8 MiB/s | **6.8 MiB/s** | 5.6 MiB/s | 1.20× | 1.00× (tie) |
| AES-256-GCM | 1,024 | 3.7 MiB/s | **3.7 MiB/s** | 2.1 MiB/s | 1.78× | 1.01× (tie) |
| base64 | 1,024 | 61.4 MiB/s | **90.8 MiB/s** | 75.0 MiB/s | 1.21× | 1.48× |
| unbase64 | 1,024 | 48.8 MiB/s | **121 MiB/s** | 55.7 MiB/s | 2.18× | 2.49× |
| SHA-256 | 65,536 | 7.6 MiB/s | **7.6 MiB/s** | 5.4 MiB/s | 1.41× | 1.00× (tie) |
| SHA-512 | 65,536 | 3.9 MiB/s | **3.9 MiB/s** | 2.6 MiB/s | 1.47× | 0.99× (tie) |
| BLAKE3 | 65,536 | 10.5 MiB/s | **10.4 MiB/s** | 7.5 MiB/s | 1.39× | 0.99× (tie) |
| BLAKE3 keyed | 65,536 | – | **10.5 MiB/s** | 7.4 MiB/s | 1.41× | – |
| SHA3-256 | 65,536 | 4.7 MiB/s | **4.9 MiB/s** | 2.9 MiB/s | 1.72× | 1.06× |
| SHA3-512 | 65,536 | 2.7 MiB/s | **2.8 MiB/s** | 1.6 MiB/s | 1.73× | 1.03× |
| SHAKE128 to 256 bytes | 65,536 | 5.5 MiB/s | **5.9 MiB/s** | 3.4 MiB/s | 1.72× | 1.08× |
| HMAC-SHA256 | 65,536 | 7.6 MiB/s | **7.5 MiB/s** | 5.3 MiB/s | 1.41× | 0.99× (tie) |
| HMAC-SHA512 | 65,536 | 3.8 MiB/s | **3.9 MiB/s** | 2.6 MiB/s | 1.49× | 1.00× (tie) |
| ChaCha20-Poly1305 | 65,536 | 7.6 MiB/s | **7.7 MiB/s** | 6.3 MiB/s | 1.22× | 1.01× (tie) |
| XChaCha20-Poly1305 | 65,536 | 7.6 MiB/s | **7.7 MiB/s** | 6.3 MiB/s | 1.23× | 1.01× (tie) |
| AES-256-GCM | 65,536 | 4.3 MiB/s | **4.2 MiB/s** | 3.0 MiB/s | 1.38× | 0.98× (tie) |
| base64 | 65,536 | 62.8 MiB/s | **94.0 MiB/s** | 76.3 MiB/s | 1.23× | 1.50× |
| unbase64 | 65,536 | 50.2 MiB/s | **128 MiB/s** | 56.0 MiB/s | 2.29× | 2.56× |
| BLAKE3 derive key | 32 | – | **11.97 µs** | 16.55 µs | 1.38× | – |
| HKDF-SHA256 to 32 bytes |  | 67.54 µs | **67.67 µs** | 94.98 µs | 1.40× | 1.00× (tie) |
| HKDF-SHA256 to 256 bytes |  | 185 µs | **185 µs** | 261 µs | 1.41× | 1.00× (tie) |
| Ed25519 public key |  | 497 µs | **492 µs** | 313 µs | 0.64× (loss) | 1.01× (tie) |
| Ed25519 sign |  | 974 µs | **973 µs** | 744 µs | 0.76× (loss) | 1.00× (tie) |
| Ed25519 verify |  | 1403 µs | **1409 µs** | 1481 µs | 1.05× | 1.00× (tie) |
| X25519 public key |  | 460 µs | **454 µs** | 260 µs | 0.57× (loss) | 1.01× (tie) |
| X25519 shared secret |  | 1566 µs | **1564 µs** | 1614 µs | 1.03× | 1.00× (tie) |

- Geometric mean against the checkpoint, 50 cases: 1.13×
- Geometric mean against the competitor, 57 cases: 1.37×
- 54 win, 0 tie, 3 loss

### Import cost

`benchmarks/startup.py --launches 10 --base 79da959`, fresh processes, medians
([raw data](results/pass15-x64-startup.csv)). *v0.3.0* is the full import at `79da959`.

| Measurement | v0.3.0 | Pass 15, full | Pass 15, Lite |
| --- | ---: | ---: | ---: |
| Load, native | 337 ms | 382 ms (+13%) | 80.3 ms |
| Load, interpreted | 108 ms | 121 ms (+12%) | 26.1 ms |
| Heap after load | 2,158 KiB | 2,406 KiB (+11%) | 598 KiB |
| First workload, native | 56.3 µs | 70.9 µs | 76.5 µs |
| First workload, interpreted | 589 µs | 659 µs | 670 µs |
| Warm base64 of 1 KiB, interpreted | 15.9 µs | 11.0 µs | 10.9 µs |

The full import grew with the larger generated kernels (Sha3.luau 24 → 65 KB of source,
MlDsa.luau 115 → 154 KB, MlKem.luau 50 → 63 KB, Csprng.luau 25 → 36 KB) and the new
`EncodingInterpreted` module. The first workload now pays for the Base64 kernel pick, about
20 µs native once per process. Lite gains only `EncodingInterpreted`, which is not marked
`--!native`, so Roblox servers do not compile it.

## What changed

- **ML-DSA** (lane A, Claude Opus 5.6). Native key generation spent most of its time in the
  constant-time private sampler: 21 µs per polynomial, 13 µs of it compacting 1,024 lanes. The
  sampler now compacts accepted nibbles inside registers, so the oblivious network moves 128
  words, with flag bits in four registers; the steps and offsets stay fixed and it still
  examines FIPS 204 Appendix C's 512 bytes. Decompose works on exact doubles and packs w1 in
  the same pass, signing gets c·s1 and c·s2 from one transform and checks LowBits(w) − c·s2
  (equivalent to FIPS 204's predicate: proved, and checked for all 6.6 billion (w, c·s2) pairs),
  loops take eight coefficients per pass, and one weakly held workspace is reused and always
  cleared.
- **ML-KEM** (lane B, GPT-6.3 Astra). Key coefficients packed eight per group, the forward NTT
  fuses its last two layers with twiddle products reduced at generation time, the inverse
  reduces only the one butterfly per run of 16 that needs it, base multiplication handles eight
  pairs per pass, ciphertexts pack into words and decode with bounded overlapping loads, and
  message encoding and recovery are fused and unrolled. The generator proves every bound.
- **Keccak** (lane C, Gemini Helium, after Grok 4.7 hit its quota). Two rounds per iteration of
  the buffer kernel, theta corrections split four in locals and six in scratch, unrolled
  absorption and extraction for each rate, and direct output without a complement pass. Native
  SHA-3 is 1.10–1.28× faster; interpreted, unchanged or a little faster.
- **ML-KEM and ML-DSA glue** (lane E, Claude Opus 5.6). Seeds are absorbed once per
  operation into a seeded Keccak state that is copied for each nonce or index; ML-KEM noise is
  read straight from the state's even and odd words; lane conversion takes five swaps instead
  of eight; fixed hash inputs are hashed in place; ML-KEM reuses one workspace like ML-DSA.
  It also cut Sha3.luau from 111 KB back to 65 KB.
- **CSPRNG** (lane D, GPT-6.2 Sol). Refills write the keystream straight into the output,
  with only the block holding the next key in a 64-byte scratch, through a dedicated
  keystream kernel instead of XOR against a zero buffer. An interpreter-shaped kernel that
  delays 32-bit wrapping (bounded by 42 × (2^32 − 1)) is picked once by timing a public
  zero-key block. Interpreted draws are 1.64–1.68× faster, native ones 1.08–1.16×.
- **Base64** (lane F, Gemini Helium). An interpreter kernel in a new non-native module,
  `EncodingInterpreted`, picked once on first use: multi-return `string.byte`, four characters
  per `writeu32`, and for decoding no `buffer.fromstring` and four 122-entry flag tables
  (16 KiB). Interpreted encoding is 1.31–1.50× faster and decoding 1.82–2.56×; native code
  is unchanged.

## Audits and the fixes they produced

Every lane was audited by a different model: D, C and F by Gemini Neon; A, B and E by Gemini
Helium. A whole-pass review by Gemini Helium looked for interactions. Each audit re-ran the
specs, wrote its own randomized differentials against v0.3.0 and the reference (thousands of
cases per parameter set, under both Keccak kernels and both runtimes) and re-derived the
generators' bounds. Fixes:

- The one-shot SHA-3 sponge set only twelve words of its scratch and relied on the previous
  call's wipe; a call stopped by a script timeout would have corrupted every later hash. It now
  sets all 25 lanes (orchestrator).
- ML-DSA put secrets in its reused workspace before steps that could still raise; everything
  that can raise now runs first. A related bug let an interrupted `verify` make a later valid
  signature fail (lane E).
- The Base64 interpreter decoder's `pcall` could replace an unrelated error with "bad
  character"; it now re-raises unless the input holds a byte that the tables map to nil
  (lane F).
- When ML-KEM or ML-DSA was SHA-3's first caller, the kernel pick's allocation came after
  secrets were staged. `Sha3.ready()` now picks first, and the pick clears its own scratch
  (orchestrator, from the whole-pass review).
- Test gaps: both CSPRNG kernels forced in every runtime, cold-start allocation failures in the
  ML-KEM and ML-DSA cleanup harnesses, direct tests for ML-DSA's position sampling and signing
  predicates, and a SHA-3 cleanup mutation spec (64 wipes).

## Tried and rejected

| Experiment | Result |
| --- | --- |
| Luau `vector` type as SIMD for small-integer arithmetic | 3-wide float32; no faster than scalar code natively |
| Fused theta parity in chi, 4- or 6-round Keccak unrolls, literal round constants | 0.61–0.96× of the chosen kernel, some over the compiler's size limit |
| Keccak without the one-byte RC stores | 0.91–0.94×, and one variant fell back to the interpreter |
| ML-KEM matrix parser with an integer write offset | 20–25% faster natively, 23–30% slower interpreted |
| ML-KEM CBD2 biased differences; word-wide 10/11-bit unpacking | 0.92×; 0.80–0.83× natively |
| ML-DSA one gather for both eta values; four-way matrix rows | 2× slower; 22–28% slower |
| CSPRNG kernel taking a nonce and counter, for the RFC 8439 section 2.3.2 test | 2–3% slower natively; tested against RFC A.1 and the AEAD instead |
| Base64 encode tables indexed from 0 | 1.72× on random data, 1.25× on zeros (hash-part lookup for key 0) |
| Base64 256-entry decode tables | over the 32 KiB budget, and no faster than 122 entries with `pcall` |

## Remaining gaps

- **ML-DSA key generation and signing, native (0.75–0.95×).** Private sampling does fixed work
  (FIPS 204 Appendix C), so every private polynomial costs four Keccak permutations and the
  oblivious compaction; the reference stops as soon as it has enough coefficients. Rejected
  signing attempts run in full.
- **ML-KEM key generation, native (0.91–0.94×).**
- **Kept-key rows.** Munire does not cache secret keys; the reference's signer and
  decapsulation objects do.
- **Curves, AES-GCM from 1 KiB, native Base64 and the CSPRNG (native)**: unchanged, for the
  reasons in earlier reports. Interpreted, all but three curve rows now lead.
- **Import cost** grew by 12–13% for the full library.

## Reproduce

From the repository root on Windows, after `python benchmarks/prepare.py`, with `src` from
`79da959` extracted to `build/pass15/base` (`git archive 79da959 src`), on an idle machine, one
run at a time, three times per mode:

```powershell
$pin = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'benchmarks/pinned.ps1'
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a all 15 100 primary pass15/base shared
powershell @pin luau --codegen -O2 benchmarks/mlkem-differential.luau -a 301
powershell @pin luau --codegen -O2 benchmarks/mlkem-differential.luau -a 301 - ../build/pass15/base/MlKem
powershell @pin luau --codegen -O2 benchmarks/mldsa-differential.luau -a 41
powershell @pin luau --codegen -O2 benchmarks/mldsa-differential.luau -a 41 ../build/pass15/base/MlDsa
# and the same without --codegen, with 31 and 15 rounds for the differentials
powershell @pin python benchmarks/startup.py --launches 10 --base 79da959 --output pass15-x64-startup.csv
python benchmarks/report.py <the three compare CSVs of one mode>
```

The CSVs are `results/pass15-*.csv`, and the environment note is
[pass15-x64-env.txt](results/pass15-x64-env.txt).

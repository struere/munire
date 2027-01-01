# Pass 16: beating rbx-cryptography where the rules allow, and surviving stopped calls

1 January 2027. Branch `pass-16/beat-reference`, from v0.4.0 (`d5a0aac`). Not released or merged.

Pass 16 went after every row where Munire still trailed rbx-cryptography 6.1.0 (the
*reference*) and the gap was not a rule Munire keeps on purpose: curves in the interpreter,
native Base64, the prepared Ed25519 verifier, ML-KEM and ML-DSA kernels and prepared keys,
AES-GCM, SHA-3 and BLAKE3, and the native CSPRNG. Along the way it found and fixed a class of
bugs: a call that a Roblox script timeout stops part way could leave module scratch in a state
that made later calls return wrong results.

Every output is unchanged except where a stopped call used to corrupt later ones. Each lane
passed an independent audit by a model that did not write it, then one of two whole-pass
reviews for interactions between modules, and the full release gate. All measurements below are
fresh.

## Results

Windows x64: Core i7-12700F pinned to its performance cores with `benchmarks/pinned.ps1`,
Windows 11, standalone Luau 0.751.0 at `-O2`. Three fresh processes per mode, 15 rotated
rounds of at least 100 ms per library, median of the three process medians. *Lead* is the
reference's time over Munire's, so above 1 favours Munire; ties follow `benchmarks/report.py`.
Measured at `d1efffd`. The final commits change only keyed BLAKE3 and KMAC (allocation
order), tests and documentation; re-timed after them, every hash and MAC row stayed within
1.5% of `d1efffd`.

### Scoreboard against rbx-cryptography 6.1.0 (57 shared rows)

| Mode | v0.4.0 (Pass 15) | Pass 16 | Geometric mean lead |
| --- | --- | --- | --- |
| Native | 26 wins, 6 ties, 25 losses (0.96×) | **30 wins, 10 ties, 17 losses** | **0.99×** |
| Interpreted | 54 wins, 0 ties, 3 losses (1.37×) | **56 wins, 1 tie, 0 losses** | **1.42×** |

Against v0.4.0 itself, the geometric mean over the 50 rows both have is 1.03× native and
1.04× interpreted. Interpreted, which is what most Roblox clients run, Munire no longer loses a
single shared row: the three curve losses left by Pass 15 are now a tie (Ed25519 verify) and
two wins.

### ML-KEM and ML-DSA

`benchmarks/mlkem-differential.luau` (301 rounds native, 31 interpreted) and
`benchmarks/mldsa-differential.luau` (41 and 15), each run against the reference and against
v0.4.0 (`../build/pass16/base`). Both check that keys, ciphertexts, shared secrets and
signatures agree first. "Kept key" rows let the reference reuse its expanded key objects.
Munire's prepared verification and encapsulation use `prepare`; decapsulation and signing
have no prepared form, because Munire keeps no secret key between calls, so those rows time
its plain call.

#### Native

| Operation | v0.4.0 µs | Pass 16 µs | Speedup | Reference µs | Lead |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 118.0 | **95.8** | 1.23× | 89.6 | 0.94× (loss) |
| ML-DSA-44 key preparation | – | **70.4** | – | 75.3 | 1.07× |
| ML-DSA-44 signing | 225.5 | **210.4** | 1.05× | 206.2 | 0.98× (tie) |
| ML-DSA-44 signing with kept key | – | **207.5** | – | 122.0 | 0.59× (loss) |
| ML-DSA-44 verification | 98.3 | **89.4** | 1.07× | 98.7 | 1.10× |
| ML-DSA-44 verification with kept key | – | **23.9** | – | 21.7 | 0.91× (loss) |
| ML-DSA-65 key generation | 190.9 | **164.5** | 1.12× | 150.2 | 0.91× (loss) |
| ML-DSA-65 key preparation | – | **130.3** | – | 142.3 | 1.09× |
| ML-DSA-65 signing | 533.1 | **492.1** | 1.06× | 432.7 | 0.88× (loss) |
| ML-DSA-65 signing with kept key | – | **492.9** | – | 286.1 | 0.58× (loss) |
| ML-DSA-65 verification | 156.6 | **145.6** | 1.07× | 164.0 | 1.13× |
| ML-DSA-65 verification with kept key | – | **28.8** | – | 25.9 | 0.90× (loss) |
| ML-DSA-87 key generation | 313.5 | **269.7** | 1.17× | 258.1 | 0.96× (loss) |
| ML-DSA-87 key preparation | – | **233.8** | – | 253.3 | 1.08× |
| ML-DSA-87 signing | 511.6 | **478.9** | 1.09× | 480.0 | 1.00× (tie) |
| ML-DSA-87 signing with kept key | – | **468.3** | – | 207.5 | 0.44× (loss) |
| ML-DSA-87 verification | 272.7 | **257.5** | 1.07× | 292.8 | 1.14× |
| ML-DSA-87 verification with kept key | – | **40.3** | – | 35.1 | 0.87× (loss) |
| ML-KEM-1024 decapsulation | 74.9 | **72.4** | 1.03× | 85.9 | 1.19× |
| ML-KEM-1024 decapsulation with kept key | – | **73.0** | – | 32.3 | 0.44× (loss) |
| ML-KEM-1024 encapsulation | 67.4 | **64.5** | 1.03× (tie) | 72.0 | 1.12× |
| ML-KEM-1024 encapsulation with kept key | – | **20.6** | – | 17.6 | 0.85× (loss) |
| ML-KEM-1024 exchange | 205.7 | **204.4** | 1.03× (tie) | 221.9 | 1.09× |
| ML-KEM-1024 key generation | 63.9 | **62.0** | 1.03× (tie) | 58.6 | 0.95× (loss) |
| ML-KEM-1024 key preparation | – | **43.1** | – | 53.8 | 1.25× |
| ML-KEM-512 decapsulation | 31.0 | **30.5** | 1.03× (tie) | 34.7 | 1.14× |
| ML-KEM-512 decapsulation with kept key | – | **30.0** | – | 19.6 | 0.65× (loss) |
| ML-KEM-512 encapsulation | 25.9 | **25.6** | 1.02× (tie) | 26.7 | 1.04× |
| ML-KEM-512 encapsulation with kept key | – | **12.4** | – | 11.2 | 0.90× (loss) |
| ML-KEM-512 exchange | 84.2 | **80.4** | 1.04× | 85.1 | 1.06× |
| ML-KEM-512 key generation | 26.0 | **24.8** | 1.04× | 24.3 | 0.98× (tie) |
| ML-KEM-512 key preparation | – | **13.0** | – | 14.4 | 1.11× |
| ML-KEM-768 decapsulation | 50.9 | **48.0** | 1.03× (tie) | 58.2 | 1.21× |
| ML-KEM-768 decapsulation with kept key | – | **48.7** | – | 25.4 | 0.52× (loss) |
| ML-KEM-768 encapsulation | 43.8 | **42.0** | 1.03× (tie) | 46.3 | 1.10× |
| ML-KEM-768 encapsulation with kept key | – | **15.6** | – | 13.7 | 0.88× (loss) |
| ML-KEM-768 exchange | 136.9 | **129.6** | 1.03× | 143.4 | 1.11× |
| ML-KEM-768 key generation | 41.3 | **39.3** | 1.04× | 37.8 | 0.96× (loss) |
| ML-KEM-768 key preparation | – | **25.9** | – | 32.3 | 1.25× |

#### Interpreted

| Operation | v0.4.0 µs | Pass 16 µs | Speedup | Reference µs | Lead |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 4,217.4 | **3,461.5** | 1.20× | 5,559.4 | 1.61× |
| ML-DSA-44 key preparation | – | **2,468.6** | – | 4,439.6 | 1.80× |
| ML-DSA-44 signing | 6,510.2 | **6,396.3** | 1.01× (tie) | 10,221.2 | 1.60× |
| ML-DSA-44 signing with kept key | – | **6,470.4** | – | 5,899.9 | 0.91× (loss) |
| ML-DSA-44 verification | 3,087.5 | **3,139.4** | 1.00× (tie) | 5,433.1 | 1.73× |
| ML-DSA-44 verification with kept key | – | **558.2** | – | 870.2 | 1.56× |
| ML-DSA-65 key generation | 6,874.6 | **6,357.2** | 1.07× | 9,996.4 | 1.57× |
| ML-DSA-65 key preparation | – | **4,449.0** | – | 8,085.5 | 1.82× |
| ML-DSA-65 signing | 15,147.1 | **14,374.8** | 1.03× | 22,018.0 | 1.53× |
| ML-DSA-65 signing with kept key | – | **14,466.6** | – | 14,189.2 | 0.98× (tie) |
| ML-DSA-65 verification | 5,452.4 | **5,170.0** | 1.00× (tie) | 9,101.8 | 1.76× |
| ML-DSA-65 verification with kept key | – | **638.5** | – | 1,001.5 | 1.57× |
| ML-DSA-87 key generation | 11,410.2 | **10,056.6** | 1.13× | 17,009.2 | 1.69× |
| ML-DSA-87 key preparation | – | **8,112.1** | – | 14,795.4 | 1.82× |
| ML-DSA-87 signing | 15,117.4 | **14,769.9** | 1.02× (tie) | 24,577.5 | 1.66× |
| ML-DSA-87 signing with kept key | – | **14,874.8** | – | 10,041.9 | 0.68× (loss) |
| ML-DSA-87 verification | 9,285.9 | **9,118.7** | 1.02× (tie) | 16,045.0 | 1.76× |
| ML-DSA-87 verification with kept key | – | **830.1** | – | 1,296.3 | 1.56× |
| ML-KEM-1024 decapsulation | 2,409.7 | **2,385.1** | 1.00× (tie) | 4,421.1 | 1.85× |
| ML-KEM-1024 decapsulation with kept key | – | **2,353.6** | – | 1,372.6 | 0.58× (loss) |
| ML-KEM-1024 encapsulation | 2,195.5 | **2,215.2** | 1.02× (tie) | 3,691.6 | 1.67× |
| ML-KEM-1024 encapsulation with kept key | – | **500.2** | – | 691.1 | 1.38× |
| ML-KEM-1024 exchange | 6,887.9 | **6,785.5** | 1.02× (tie) | 11,739.4 | 1.73× |
| ML-KEM-1024 key generation | 2,168.9 | **2,172.6** | 1.01× (tie) | 3,622.9 | 1.67× |
| ML-KEM-1024 key preparation | – | **1,635.8** | – | 2,983.6 | 1.82× |
| ML-KEM-512 decapsulation | 916.9 | **945.4** | 1.00× (tie) | 1,778.1 | 1.88× |
| ML-KEM-512 decapsulation with kept key | – | **940.1** | – | 843.8 | 0.90× (loss) |
| ML-KEM-512 encapsulation | 827.4 | **849.3** | 1.00× (tie) | 1,394.9 | 1.64× |
| ML-KEM-512 encapsulation with kept key | – | **342.7** | – | 499.2 | 1.46× |
| ML-KEM-512 exchange | 2,597.1 | **2,669.2** | 1.01× (tie) | 4,585.6 | 1.72× |
| ML-KEM-512 key generation | 817.3 | **845.1** | 1.00× (tie) | 1,386.0 | 1.64× |
| ML-KEM-512 key preparation | – | **502.5** | – | 919.7 | 1.83× |
| ML-KEM-768 decapsulation | 1,542.3 | **1,531.4** | 1.01× (tie) | 2,874.5 | 1.88× |
| ML-KEM-768 decapsulation with kept key | – | **1,540.9** | – | 1,068.7 | 0.69× (loss) |
| ML-KEM-768 encapsulation | 1,425.5 | **1,434.4** | 1.02× (tie) | 2,382.5 | 1.66× |
| ML-KEM-768 encapsulation with kept key | – | **399.0** | – | 552.5 | 1.38× |
| ML-KEM-768 exchange | 4,363.7 | **4,290.4** | 1.01× (tie) | 7,472.0 | 1.74× |
| ML-KEM-768 key generation | 1,369.0 | **1,385.9** | 1.01× (tie) | 2,289.1 | 1.65× |
| ML-KEM-768 key preparation | – | **985.9** | – | 1,811.5 | 1.84× |

### Everything else, native

| Operation | Bytes | v0.4.0 | Pass 16 | Reference | Lead | Speedup vs v0.4.0 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CSPRNG bytes | 32 | 0.15 µs | **0.12 µs** | 0.13 µs | 1.02× (tie) | 1.23× |
| CSPRNG bytes | 64 | 303 MiB/s | **343 MiB/s** | 375 MiB/s | 0.91× (loss) | 1.13× |
| CSPRNG bytes | 1,024 | 577 MiB/s | **587 MiB/s** | 768 MiB/s | 0.76× (loss) | 1.02× (tie) |
| CSPRNG bytes | 65,536 | 688 MiB/s | **696 MiB/s** | 878 MiB/s | 0.79× (loss) | 1.01× (tie) |
| CSPRNG integer 1..100 |  | – | **0.06 µs** | 0.06 µs | 0.92× (loss) | – |
| CSPRNG integer 1..2^40 |  | – | **0.06 µs** | 0.07 µs | 1.07× | – |
| CSPRNG number |  | – | **0.05 µs** | 0.04 µs | 0.92× (loss) | – |
| SHA-256 | 64 | 150 MiB/s | **142 MiB/s** | 143 MiB/s | 0.99× (tie) | 0.94× |
| SHA-512 | 64 | 64.5 MiB/s | **63.4 MiB/s** | 63.7 MiB/s | 1.00× (tie) | 0.98× (tie) |
| BLAKE3 | 64 | 411 MiB/s | **413 MiB/s** | 411 MiB/s | 1.01× (tie) | 1.01× (tie) |
| BLAKE3 keyed | 64 | – | **373 MiB/s** | 148 MiB/s | 2.52× | – |
| SHA3-256 | 64 | 81.9 MiB/s | **89.4 MiB/s** | 90.2 MiB/s | 0.99× (tie) | 1.09× |
| SHA3-512 | 64 | 80.3 MiB/s | **87.2 MiB/s** | 87.6 MiB/s | 0.99× (tie) | 1.09× |
| SHAKE128 to 256 bytes | 64 | 43.4 MiB/s | **45.8 MiB/s** | 43.8 MiB/s | 1.05× | 1.05× |
| HMAC-SHA256 | 64 | 54.4 MiB/s | **55.2 MiB/s** | 43.7 MiB/s | 1.26× | 1.02× (tie) |
| HMAC-SHA512 | 64 | 16.8 MiB/s | **16.9 MiB/s** | 15.4 MiB/s | 1.10× | 1.00× (tie) |
| ChaCha20-Poly1305 | 64 | 104 MiB/s | **103 MiB/s** | 75.7 MiB/s | 1.36× | 0.99× (tie) |
| XChaCha20-Poly1305 | 64 | 83.7 MiB/s | **84.1 MiB/s** | 67.0 MiB/s | 1.25× | 1.00× (tie) |
| AES-256-GCM | 64 | 33.0 MiB/s | **33.1 MiB/s** | 28.2 MiB/s | 1.17× | 1.00× (tie) |
| base64 | 64 | 317 MiB/s | **324 MiB/s** | 525 MiB/s | 0.62× (loss) | 1.02× (tie) |
| unbase64 | 64 | 309 MiB/s | **314 MiB/s** | 425 MiB/s | 0.74× (loss) | 1.02× (tie) |
| SHA-256 | 1,024 | 406 MiB/s | **397 MiB/s** | 353 MiB/s | 1.13× | 0.98× (tie) |
| SHA-512 | 1,024 | 140 MiB/s | **139 MiB/s** | 126 MiB/s | 1.10× | 1.00× (tie) |
| BLAKE3 | 1,024 | 918 MiB/s | **923 MiB/s** | 874 MiB/s | 1.06× | 1.01× (tie) |
| BLAKE3 keyed | 1,024 | – | **917 MiB/s** | 678 MiB/s | 1.35× | – |
| SHA3-256 | 1,024 | 197 MiB/s | **214 MiB/s** | 204 MiB/s | 1.05× | 1.09× |
| SHA3-512 | 1,024 | 112 MiB/s | **119 MiB/s** | 116 MiB/s | 1.03× (tie) | 1.07× |
| SHAKE128 to 256 bytes | 1,024 | 190 MiB/s | **206 MiB/s** | 195 MiB/s | 1.05× | 1.08× |
| HMAC-SHA256 | 1,024 | 310 MiB/s | **309 MiB/s** | 255 MiB/s | 1.21× | 1.00× (tie) |
| HMAC-SHA512 | 1,024 | 102 MiB/s | **102 MiB/s** | 91.8 MiB/s | 1.11× | 1.00× (tie) |
| ChaCha20-Poly1305 | 1,024 | 378 MiB/s | **375 MiB/s** | 322 MiB/s | 1.16× | 0.99× (tie) |
| XChaCha20-Poly1305 | 1,024 | 359 MiB/s | **362 MiB/s** | 313 MiB/s | 1.16× | 1.01× (tie) |
| AES-256-GCM | 1,024 | 90.4 MiB/s | **111 MiB/s** | 108 MiB/s | 1.03× (tie) | 1.22× |
| base64 | 1,024 | 1184 MiB/s | **1186 MiB/s** | 1787 MiB/s | 0.66× (loss) | 1.00× (tie) |
| unbase64 | 1,024 | 928 MiB/s | **898 MiB/s** | 1425 MiB/s | 0.63× (loss) | 0.97× (tie) |
| SHA-256 | 65,536 | 454 MiB/s | **454 MiB/s** | 381 MiB/s | 1.19× | 1.00× (tie) |
| SHA-512 | 65,536 | 165 MiB/s | **164 MiB/s** | 146 MiB/s | 1.12× | 1.00× (tie) |
| BLAKE3 | 65,536 | 923 MiB/s | **930 MiB/s** | 978 MiB/s | 0.95× (loss) | 1.01× (tie) |
| BLAKE3 keyed | 65,536 | – | **940 MiB/s** | 966 MiB/s | 0.97× (tie) | – |
| SHA3-256 | 65,536 | 220 MiB/s | **237 MiB/s** | 228 MiB/s | 1.04× | 1.08× |
| SHA3-512 | 65,536 | 123 MiB/s | **132 MiB/s** | 128 MiB/s | 1.02× (tie) | 1.07× |
| SHAKE128 to 256 bytes | 65,536 | 262 MiB/s | **283 MiB/s** | 273 MiB/s | 1.04× | 1.08× |
| HMAC-SHA256 | 65,536 | 453 MiB/s | **451 MiB/s** | 380 MiB/s | 1.19× | 0.99× (tie) |
| HMAC-SHA512 | 65,536 | 164 MiB/s | **163 MiB/s** | 147 MiB/s | 1.11× | 1.00× (tie) |
| ChaCha20-Poly1305 | 65,536 | 487 MiB/s | **490 MiB/s** | 465 MiB/s | 1.05× | 1.01× (tie) |
| XChaCha20-Poly1305 | 65,536 | 491 MiB/s | **489 MiB/s** | 466 MiB/s | 1.05× | 0.99× (tie) |
| AES-256-GCM | 65,536 | 139 MiB/s | **154 MiB/s** | 179 MiB/s | 0.87× (loss) | 1.11× |
| base64 | 65,536 | 1553 MiB/s | **1549 MiB/s** | 2420 MiB/s | 0.64× (loss) | 1.00× (tie) |
| unbase64 | 65,536 | 1125 MiB/s | **1115 MiB/s** | 2140 MiB/s | 0.52× (loss) | 0.99× (tie) |
| BLAKE3 derive key | 32 | – | **0.47 µs** | 0.55 µs | 1.17× | – |
| HKDF-SHA256 to 32 bytes |  | 1.61 µs | **1.64 µs** | 2.00 µs | 1.22× | 0.98× (tie) |
| HKDF-SHA256 to 256 bytes |  | 4.32 µs | **4.33 µs** | 5.26 µs | 1.21× | 1.00× (tie) |
| Ed25519 public key |  | 21.87 µs | **21.18 µs** | 12.73 µs | 0.60× (loss) | 1.03× |
| Ed25519 sign |  | 43.71 µs | **42.42 µs** | 28.71 µs | 0.68× (loss) | 1.03× |
| Ed25519 verify |  | 90.13 µs | **90.88 µs** | 78.50 µs | 0.86× (loss) | 0.99× (tie) |
| X25519 public key |  | 20.84 µs | **19.98 µs** | 11.58 µs | 0.58× (loss) | 1.04× |
| X25519 shared secret |  | 68.46 µs | **68.05 µs** | 74.26 µs | 1.09× | 1.01× (tie) |

- Geometric mean against v0.4.0, 50 cases: 1.03×
- Geometric mean against the reference, 57 cases: 0.99×
- 30 wins, 10 ties, 17 losses

### Everything else, interpreted

| Operation | Bytes | v0.4.0 | Pass 16 | Reference | Lead | Speedup vs v0.4.0 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CSPRNG bytes | 32 | 2.40 µs | **2.40 µs** | 3.28 µs | 1.37× | 1.00× (tie) |
| CSPRNG bytes | 64 | 13.2 MiB/s | **13.2 MiB/s** | 9.5 MiB/s | 1.39× | 1.00× (tie) |
| CSPRNG bytes | 1,024 | 13.6 MiB/s | **13.6 MiB/s** | 9.8 MiB/s | 1.39× | 1.00× (tie) |
| CSPRNG bytes | 65,536 | 13.7 MiB/s | **13.7 MiB/s** | 9.8 MiB/s | 1.40× | 1.01× (tie) |
| CSPRNG integer 1..100 |  | – | **0.42 µs** | 0.54 µs | 1.28× | – |
| CSPRNG integer 1..2^40 |  | – | **0.72 µs** | 0.97 µs | 1.34× | – |
| CSPRNG number |  | – | **0.63 µs** | 0.81 µs | 1.28× | – |
| SHA-256 | 64 | 3.7 MiB/s | **3.6 MiB/s** | 2.6 MiB/s | 1.38× | 0.99× (tie) |
| SHA-512 | 64 | 1.9 MiB/s | **1.9 MiB/s** | 1.3 MiB/s | 1.45× | 0.99× (tie) |
| BLAKE3 | 64 | 10.3 MiB/s | **10.4 MiB/s** | 7.5 MiB/s | 1.37× | 1.00× (tie) |
| BLAKE3 keyed | 64 | – | **10.3 MiB/s** | 7.4 MiB/s | 1.41× | – |
| SHA3-256 | 64 | 2.3 MiB/s | **2.4 MiB/s** | 1.4 MiB/s | 1.71× | 1.01× (tie) |
| SHA3-512 | 64 | 2.2 MiB/s | **2.3 MiB/s** | 1.3 MiB/s | 1.71× | 1.01× (tie) |
| SHAKE128 to 256 bytes | 64 | 1.1 MiB/s | **1.1 MiB/s** | 0.6 MiB/s | 1.70× | 1.00× (tie) |
| HMAC-SHA256 | 64 | 1.4 MiB/s | **1.4 MiB/s** | 1.0 MiB/s | 1.39× | 0.99× (tie) |
| HMAC-SHA512 | 64 | 0.5 MiB/s | **0.5 MiB/s** | 0.3 MiB/s | 1.47× | 1.00× (tie) |
| ChaCha20-Poly1305 | 64 | 3.6 MiB/s | **3.5 MiB/s** | 3.1 MiB/s | 1.14× | 0.99× (tie) |
| XChaCha20-Poly1305 | 64 | 2.5 MiB/s | **2.5 MiB/s** | 2.1 MiB/s | 1.16× | 0.99× (tie) |
| AES-256-GCM | 64 | 2.0 MiB/s | **2.1 MiB/s** | 1.2 MiB/s | 1.65× | 1.01× (tie) |
| base64 | 64 | 62.6 MiB/s | **62.5 MiB/s** | 60.4 MiB/s | 1.03× | 1.00× (tie) |
| unbase64 | 64 | 71.9 MiB/s | **71.7 MiB/s** | 43.9 MiB/s | 1.63× | 1.00× (tie) |
| SHA-256 | 1,024 | 7.1 MiB/s | **7.1 MiB/s** | 5.0 MiB/s | 1.40× | 1.00× (tie) |
| SHA-512 | 1,024 | 3.4 MiB/s | **3.4 MiB/s** | 2.3 MiB/s | 1.47× | 0.99× (tie) |
| BLAKE3 | 1,024 | 11.0 MiB/s | **11.0 MiB/s** | 7.8 MiB/s | 1.41× | 1.01× (tie) |
| BLAKE3 keyed | 1,024 | – | **11.0 MiB/s** | 7.8 MiB/s | 1.41× | – |
| SHA3-256 | 1,024 | 4.6 MiB/s | **4.6 MiB/s** | 2.7 MiB/s | 1.73× | 1.00× (tie) |
| SHA3-512 | 1,024 | 2.6 MiB/s | **2.6 MiB/s** | 1.5 MiB/s | 1.73× | 1.00× (tie) |
| SHAKE128 to 256 bytes | 1,024 | 4.4 MiB/s | **4.5 MiB/s** | 2.6 MiB/s | 1.71× | 1.01× (tie) |
| HMAC-SHA256 | 1,024 | 5.9 MiB/s | **5.9 MiB/s** | 4.3 MiB/s | 1.39× | 0.99× (tie) |
| HMAC-SHA512 | 1,024 | 2.5 MiB/s | **2.5 MiB/s** | 1.7 MiB/s | 1.48× | 1.00× (tie) |
| ChaCha20-Poly1305 | 1,024 | 7.0 MiB/s | **6.9 MiB/s** | 5.7 MiB/s | 1.21× | 0.99× (tie) |
| XChaCha20-Poly1305 | 1,024 | 6.6 MiB/s | **6.6 MiB/s** | 5.5 MiB/s | 1.21× | 1.01× (tie) |
| AES-256-GCM | 1,024 | 3.6 MiB/s | **3.6 MiB/s** | 2.0 MiB/s | 1.78× | 1.00× (tie) |
| base64 | 1,024 | 89.2 MiB/s | **89.7 MiB/s** | 73.9 MiB/s | 1.21× | 1.01× (tie) |
| unbase64 | 1,024 | 121 MiB/s | **120 MiB/s** | 55.5 MiB/s | 2.17× | 1.00× (tie) |
| SHA-256 | 65,536 | 7.5 MiB/s | **7.5 MiB/s** | 5.4 MiB/s | 1.40× | 1.01× (tie) |
| SHA-512 | 65,536 | 3.8 MiB/s | **3.8 MiB/s** | 2.6 MiB/s | 1.47× | 1.00× (tie) |
| BLAKE3 | 65,536 | 10.4 MiB/s | **10.3 MiB/s** | 7.3 MiB/s | 1.41× | 0.99× (tie) |
| BLAKE3 keyed | 65,536 | – | **10.4 MiB/s** | 7.3 MiB/s | 1.43× | – |
| SHA3-256 | 65,536 | 4.9 MiB/s | **4.9 MiB/s** | 2.8 MiB/s | 1.72× | 1.00× (tie) |
| SHA3-512 | 65,536 | 2.8 MiB/s | **2.8 MiB/s** | 1.6 MiB/s | 1.74× | 1.00× (tie) |
| SHAKE128 to 256 bytes | 65,536 | 5.8 MiB/s | **5.9 MiB/s** | 3.4 MiB/s | 1.72× | 1.00× (tie) |
| HMAC-SHA256 | 65,536 | 7.5 MiB/s | **7.5 MiB/s** | 5.4 MiB/s | 1.40× | 1.00× (tie) |
| HMAC-SHA512 | 65,536 | 3.9 MiB/s | **3.8 MiB/s** | 2.6 MiB/s | 1.48× | 0.99× (tie) |
| ChaCha20-Poly1305 | 65,536 | 7.6 MiB/s | **7.6 MiB/s** | 6.3 MiB/s | 1.20× | 1.00× (tie) |
| XChaCha20-Poly1305 | 65,536 | 7.6 MiB/s | **7.6 MiB/s** | 6.3 MiB/s | 1.20× | 1.00× (tie) |
| AES-256-GCM | 65,536 | 4.3 MiB/s | **5.0 MiB/s** | 3.0 MiB/s | 1.64× | 1.17× |
| base64 | 65,536 | 93.0 MiB/s | **93.6 MiB/s** | 75.9 MiB/s | 1.23× | 1.01× (tie) |
| unbase64 | 65,536 | 128 MiB/s | **129 MiB/s** | 56.8 MiB/s | 2.26× | 1.00× (tie) |
| BLAKE3 derive key | 32 | – | **12.00 µs** | 16.38 µs | 1.37× | – |
| HKDF-SHA256 to 32 bytes |  | 67.91 µs | **67.86 µs** | 93.92 µs | 1.38× | 1.00× (tie) |
| HKDF-SHA256 to 256 bytes |  | 186 µs | **186 µs** | 259 µs | 1.39× | 1.00× (tie) |
| Ed25519 public key |  | 494 µs | **287 µs** | 311 µs | 1.08× | 1.72× |
| Ed25519 sign |  | 978 µs | **604 µs** | 741 µs | 1.23× | 1.62× |
| Ed25519 verify |  | 1411 µs | **1416 µs** | 1467 µs | 1.04× (tie) | 1.00× (tie) |
| X25519 public key |  | 460 µs | **250 µs** | 262 µs | 1.05× | 1.84× |
| X25519 shared secret |  | 1579 µs | **1518 µs** | 1616 µs | 1.06× | 1.04× |

- Geometric mean against v0.4.0, 50 cases: 1.04×
- Geometric mean against the reference, 57 cases: 1.42×
- 56 wins, 1 ties, 0 losses

### Import cost

`benchmarks/startup.py --launches 10 --base d5a0aac`, fresh processes, medians
([raw data](results/pass16-x64-startup.csv)).

| Measurement | v0.4.0 | Pass 16, full | Pass 16, Lite |
| --- | ---: | ---: | ---: |
| Load, native | 382 ms | 436 ms (+14%) | 80.4 ms |
| Load, interpreted | 121 ms | 135 ms (+11%) | 26.7 ms |
| Heap after load | 2,407 KiB | 2,573 KiB (+7%) | 599 KiB |
| First workload, native | 73.4 µs | 77.3 µs | 77.1 µs |
| First workload, interpreted | 674 µs | 670 µs | 670 µs |

The full import grew by two non-native companion modules (`Curve25519Interpreted`,
`AesGcmInterpreted`), the 32 KiB GHASH byte table, and larger ML-KEM, ML-DSA and CSPRNG
kernels. Lite is unchanged. Two lanes were cut down before merging because of this cost: the
first SHA-3/BLAKE3 version added 26% to the import and 611 KiB of heap, the merged one about
0.5% and 27 KiB; the first CSPRNG version added 76 KiB, the merged one 11 KiB.

## What changed

- **Curves, interpreted** (lane 1). A shorter signed fixed-base comb (3 initial signs plus
  2 × 25 additions, recoding `y = s − (4h + r)L`) and a register-based field kernel in the new
  non-native module `Curve25519Interpreted`, picked once by timing a public inversion.
  Interpreted Ed25519 public keys are 1.72×, signatures 1.62× and X25519 public keys 1.84× as
  fast; native gains 3–4%. Table scans stay constant time.
- **Prepared Ed25519** (lane 2). `prepare` now only decodes and checks the key (19 µs instead
  of 804 µs native); the per-key table is built on the call after the first valid signature.
- **Native Base64** (lane 3). A shorter encoding tail.
- **ML-KEM and ML-DSA kernels** (lane 4). Radix-4 inverse NTT, f64 tables, fused unpacking,
  faster matrix products and private sampling. ML-DSA private sampling first squeezes
  272 bytes (η = 2) or 408 bytes (η = 4) and, if that falls short, squeezes the full 512 bytes
  again from the same seed, so keys stay byte-identical to FIPS 204. The retry runs only in key
  generation, with probability about 2^-642 or 2^-154 per polynomial; it is the one deliberate
  branch on a secret, approved for this pass and documented in
  [DESIGN.md](../docs/DESIGN.md#sampling-and-cleanup).
- **AES-GCM** (lane 5). Little-endian Half-Shoup GHASH with a 32 KiB byte table and an
  interpreter kernel in the new non-native module `AesGcmInterpreted`, picked once.
  Native 1 KiB is 1.22× and 64 KiB 1.11× as fast; interpreted 64 KiB 1.17×.
- **Stopped calls** (lane 6 and the orchestrator). Module scratch may now hold anything at
  entry, and every call writes what it reads. Fixed: SHA-2 padding assumed a zero tail (a
  stopped SHA-2 call made every later SHA-2 and Ed25519 result wrong until reload); HMAC's key
  block, ChaCha20-Poly1305's scratch, Chaskey-12's last block and the CSPRNG's draw, wipe and
  reseed ordering; curve encoding now keeps private values in per-call buffers. A harness
  (`tests/Harness/Interrupt.luau`, `tests/Spec/interrupt-*.spec.luau`) stops every public
  operation at sampled buffer calls, fills scratch with junk and checks later results.
- **Prepared ML-KEM and ML-DSA keys** (lane 7). Encapsulation shares transformed coefficient
  pairs across matrix rows and folds noise into packing; verification samples the matrix into
  packed planes, checks the z bound while unpacking and computes low parts only at hinted
  positions. Prepared ML-DSA verification is 1.13–1.24× as fast natively and key preparation
  1.15× (now ahead of the reference); prepared ML-KEM encapsulation 1.02–1.07×.
- **SHA-3 and BLAKE3** (lane 8, merged in its audited, smaller form). All ten theta
  corrections kept in scratch, Keccak states stored split by plane everywhere, `absorb` looping
  over whole blocks, cheaper padding, buffer fast paths; BLAKE3's stack sized to the message.
  Native SHA-3 and SHAKE are 1.05–1.09× as fast and now lead the reference from 1 KiB up.
- **Native CSPRNG** (lane 9, merged in its audited, smaller form). Direct kernel dispatch,
  batched refills, fewer checks on the draw path and native word copies for 8–192-byte draws.
  32-byte draws are 1.23× and 64-byte 1.13× as fast; the 32-byte row ties the reference.

## Audits and the fixes they produced

Every lane was checked by at least one model that did not write it: a dedicated audit for
lanes 1, 2, 4, 5, 7, 8 and 9 (GPT-6.3 Astra, Claude Opus 5.6 or Gemini Helium), and the
first whole-pass review (GPT-6.3 Astra) for lanes 3 and 6. A second whole-pass review of lanes
7 to 9, started by GPT-6.3 Astra and finished by Claude Sonnet 5.6 after a usage limit, looked
for interactions. Fixes, each with a test that fails on the old code:

- ML-DSA's radix-4 inverse NTT could exceed 2^50 before reduction (operand up to 3.6e15);
  every sum is now bounded (lane 4 audit).
- AES-GCM's CTR counter did not stay monotonic across the `inc32` wrap, and the test reset did
  not clear probe inputs (lane 5 audit).
- The first interpreted public squeeze allocated a table after ML-KEM or ML-DSA had staged
  secrets; `Sha3.ready()` now builds it first (first review).
- ChaCha20-Poly1305 and XChaCha20-Poly1305 opening kept authentication state and the subkey in
  shared scratch across the plaintext allocation (first review).
- The CSPRNG could leave a duplicate key in its staging buffer or retired bytes behind the
  cursor after an interrupted draw followed by a wipe, and counted a whole batch of refills
  when the first one was interrupted (lane 9 audit).
- Keyed BLAKE3 and KMAC allocated after staging key material (second review). The first
  SHA-3/BLAKE3 version also left unkeyed BLAKE3 chaining values in a module buffer and dirty
  keyed scratch after an allocation failure; the merged version has neither (lane 8 audit).
- Test gaps closed: five Ed25519 prepared-comb mutants, ML-DSA UseHint inside `verify`
  (33,792 high parts), native-gate rows for every prepared ML-KEM and ML-DSA set and for ML-DSA
  preparation, all five kernel picks under odd clocks and entropy-provider re-entry.

## Tried and rejected

| Experiment | Result |
| --- | --- |
| SHA-3 split-plane sponge as a second native path with unrolled absorbs | 1.06–1.13× from 1 KiB, but +232 KiB heap and +6.6% import |
| BLAKE3 with seven specialized compression copies | closed the 64 KiB gap (1.04–1.06×), but +274 KiB heap and +9% import |
| BLAKE3 with one specialized chunk loop | 0.99–1.00× at 64 KiB |
| CSPRNG refill kernel with block 0 inlined | about 3% more on 1 KiB–64 KiB draws for +65 KiB heap |
| CSPRNG unwrapped `+` in the native ChaCha kernel | 4× slower: native IR keeps plain `+` in float64 |
| CSPRNG loop-carried key locals; single-body loop with a branch | 0.88–0.96×; 0.70× from spills |
| Wider ML-KEM prepared matrix | 1024 encapsulation 20.6 → 19.5 µs, but preparation 43 → 55 µs and keys 10,272 → 34,848 bytes |
| Caching secret keys for signing and decapsulation | not tried: Munire keeps no secret key between calls |

## Remaining gaps

- **Native curves (0.58–0.86×).** Fixed-base and variable-base scans stay constant time; the
  reference indexes its tables directly. Interpreted, all curve rows now lead or tie.
- **Native Base64 (0.52–0.74×).** Munire's API returns strings; the reference's fast path stays
  in buffers.
- **Native CSPRNG bytes from 64 bytes (0.76–0.91×).** Munire uses 20-round ChaCha20 with fast
  key erasure and wipes every byte it hands out; the reference uses 7-round BLAKE3 and does
  not wipe, about 1.45× less work per byte.
- **Native AES-256-GCM at 64 KiB (0.87×) and BLAKE3 at 64 KiB (0.95×).** Closing them cost more
  heap than the budget allows.
- **ML-DSA key generation (0.91–0.96×) and ML-DSA-65 signing (0.88×), native.** Private
  sampling does fixed work, and rejected signing attempts run in full. ML-KEM key generation
  is 0.95–0.98×.
- **Kept-key signing and decapsulation.** The reference's objects cache the secret key.
- **Prepared ML-KEM encapsulation and ML-DSA verification (0.85–0.91×, native).** Closer than
  before; a faster layout cost more memory than it saved time.
- **Import cost** grew by 11–14% for the full library; Lite is unchanged.

## Reproduce

From the repository root on Windows, after `python benchmarks/prepare.py`, with `src` from
`d5a0aac` extracted to `build/pass16/base` (`git archive d5a0aac src`), on an idle machine,
one run at a time, three times per mode (this is `build/pass16/qualify.sh`):

```powershell
$pin = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'benchmarks/pinned.ps1'
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a all 15 100 primary pass16/base shared
powershell @pin luau --codegen -O2 benchmarks/mlkem-differential.luau -a 301
powershell @pin luau --codegen -O2 benchmarks/mlkem-differential.luau -a 301 - ../build/pass16/base/MlKem
powershell @pin luau --codegen -O2 benchmarks/mldsa-differential.luau -a 41
powershell @pin luau --codegen -O2 benchmarks/mldsa-differential.luau -a 41 ../build/pass16/base/MlDsa
# and the same without --codegen, with 31 and 15 rounds for the differentials
powershell @pin python benchmarks/startup.py --launches 10 --base d5a0aac --output pass16-x64-startup.csv
python benchmarks/report.py <the three compare CSVs of one mode>
```

The CSVs are `results/pass16-*.csv`, and the environment note is
[pass16-x64-env.txt](results/pass16-x64-env.txt).

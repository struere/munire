# Munire benchmarks

Munire is timed in standalone Luau at `-O2`, as native code and in the interpreter,
against [rbx-cryptography 6.1.0](https://github.com/daily3014/rbx-cryptography/tree/ed9e39370bbe58413f7ed8cf1d0957f66cd6f937),
the *reference*. **Nothing here measures Roblox or its `EncodingService`.** Results from
Windows x64 (Luau 0.751.0) and Apple Silicon (Luau 0.748.0) are kept apart and never
compared with each other.

The [final-pass report](FINAL.md) covers the earlier x64 runs on Luau 0.748.0, the
[smaller import](#startup) and what was rejected. The tables below come from
[`results/published.csv`](results/published.csv), which `benchmarks/publish.py` builds
from the accepted runs listed in [`results/published.meta.json`](results/published.meta.json).

## Current results

*Lead* is the reference's time over Munire's, so above 1 favours Munire. A result in
brackets is a tie or a loss under the [noise rule](#method). 64 KiB inputs, or one call.

### Windows x64

Core i7-12700F pinned to its performance cores, Windows 11, for the code at
[`d1efffd`](https://github.com/struere/munire/tree/d1efffd0dbf7ac3ef03c30c7f490355aea925549)
([Pass 16](PASS16.md)), in Luau 0.751.0. Three fresh processes per mode, 15 rotated rounds of at
least 100 ms each. PBKDF2 is from the re-time of the MAC group at the final Pass 16 commit.

| Operation | Bytes | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHA-256 | 65,536 | **454 MiB/s** | 381 MiB/s | 1.19× | **7.5 MiB/s** | 5.4 MiB/s | 1.40× |
| SHA-512 | 65,536 | **164 MiB/s** | 146 MiB/s | 1.12× | **3.8 MiB/s** | 2.6 MiB/s | 1.47× |
| SHA3-256 | 65,536 | **237 MiB/s** | 228 MiB/s | 1.04× | **4.9 MiB/s** | 2.8 MiB/s | 1.72× |
| BLAKE3 | 65,536 | **930 MiB/s** | 978 MiB/s | 0.95× (loss) | **10.3 MiB/s** | 7.3 MiB/s | 1.41× |
| HMAC-SHA256 | 65,536 | **451 MiB/s** | 380 MiB/s | 1.19× | **7.5 MiB/s** | 5.4 MiB/s | 1.40× |
| HKDF-SHA256 to 32 bytes |  | **1.64 µs** | 2.00 µs | 1.22× | **67.9 µs** | 93.9 µs | 1.38× |
| ChaCha20-Poly1305 | 65,536 | **490 MiB/s** | 465 MiB/s | 1.05× | **7.6 MiB/s** | 6.3 MiB/s | 1.20× |
| XChaCha20-Poly1305 | 65,536 | **489 MiB/s** | 466 MiB/s | 1.05× | **7.6 MiB/s** | 6.3 MiB/s | 1.20× |
| AES-256-GCM | 65,536 | **154 MiB/s** | 179 MiB/s | 0.87× (loss) | **5.0 MiB/s** | 3.0 MiB/s | 1.64× |
| base64 | 65,536 | **1,549 MiB/s** | 2,420 MiB/s | 0.64× (loss) | **93.6 MiB/s** | 75.9 MiB/s | 1.23× |
| unbase64 | 65,536 | **1,115 MiB/s** | 2,140 MiB/s | 0.52× (loss) | **129 MiB/s** | 56.8 MiB/s | 2.26× |
| Ed25519 sign |  | **42.4 µs** | 28.7 µs | 0.68× (loss) | **604.3 µs** | 740.9 µs | 1.23× |
| Ed25519 verify |  | **90.9 µs** | 78.5 µs | 0.86× (loss) | **1.42 ms** | 1.47 ms | 1.04× (tie) |
| X25519 shared secret |  | **68.0 µs** | 74.3 µs | 1.09× | **1.52 ms** | 1.62 ms | 1.06× |
| CSPRNG bytes | 65,536 | **696 MiB/s** | 878 MiB/s | 0.79× (loss) | **13.7 MiB/s** | 9.8 MiB/s | 1.40× |
| PBKDF2-HMAC-SHA256 1000 iterations |  | **307.3 µs** | – | – | **16.63 ms** | – | – |
| PBKDF2-HMAC-SHA512 1000 iterations |  | **1.62 ms** | – | – | **63.73 ms** | – | – |

Across the 57 rows both libraries have, Munire wins 30, ties 10 and loses 17 in native code
(geometric mean 0.99×), and wins 56, ties 1 and loses none interpreted (1.42×). At v0.4.0 it was
26, 6 and 25 (0.96×) natively and 54, 0 and 3 (1.37×) interpreted.

These replace the v0.4.0 results. The [Pass 16 report](PASS16.md) has every row against both
v0.4.0 and the reference, ML-KEM and ML-DSA, and the import cost, and the
[environment note](results/pass16-x64-env.txt) describes the run. The
[benchmarks page](https://struere.github.io/munire/benchmarks/) charts every row.

### Apple Silicon

Apple M1 under macOS 26.6.2 on battery, in Luau 0.748.0, at an earlier commit, before Pass 15 and Pass 16. Three fresh processes per mode, 15 rotated rounds of at least 60 ms each. macOS
cannot pin a process to the performance cores.

| Operation | Bytes | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHA-256 | 65,536 | **371 MiB/s** | 427 MiB/s | 0.87× (loss) | **5.1 MiB/s** | 5.0 MiB/s | 1.01× (tie) |
| SHA-512 | 65,536 | **124 MiB/s** | 104 MiB/s | 1.20× | **3.7 MiB/s** | 2.4 MiB/s | 1.51× |
| SHA3-256 | 65,536 | **188 MiB/s** | 219 MiB/s | 0.86× (loss) | **2.5 MiB/s** | 2.5 MiB/s | 1.00× (tie) |
| BLAKE3 | 65,536 | **723 MiB/s** | 821 MiB/s | 0.88× (loss) | **7.6 MiB/s** | 6.6 MiB/s | 1.15× |
| HMAC-SHA256 | 65,536 | **369 MiB/s** | 424 MiB/s | 0.87× (loss) | **5.0 MiB/s** | 5.0 MiB/s | 1.01× (tie) |
| HKDF-SHA256 to 32 bytes |  | **1.91 µs** | 1.90 µs | 0.99× (tie) | **99.0 µs** | 101.1 µs | 1.02× (tie) |
| ChaCha20-Poly1305 | 65,536 | **416 MiB/s** | 438 MiB/s | 0.95× (loss) | **5.6 MiB/s** | 5.4 MiB/s | 1.04× |
| XChaCha20-Poly1305 | 65,536 | **416 MiB/s** | 438 MiB/s | 0.95× (loss) | **5.6 MiB/s** | 5.4 MiB/s | 1.04× |
| AES-256-GCM | 65,536 | **94.3 MiB/s** | 130 MiB/s | 0.72× (loss) | **4.1 MiB/s** | 2.8 MiB/s | 1.45× |
| base64 | 65,536 | **1,153 MiB/s** | 1,872 MiB/s | 0.62× (loss) | **72.4 MiB/s** | 76.7 MiB/s | 0.94× (loss) |
| unbase64 | 65,536 | **1,019 MiB/s** | 1,672 MiB/s | 0.61× (loss) | **51.0 MiB/s** | 54.9 MiB/s | 0.93× (loss) |
| Ed25519 sign |  | **53.6 µs** | 35.7 µs | 0.67× (loss) | **939.2 µs** | 698.2 µs | 0.74× (loss) |
| Ed25519 verify |  | **113.9 µs** | 102.6 µs | 0.90× (loss) | **1.33 ms** | 1.38 ms | 1.04× |
| X25519 shared secret |  | **82.8 µs** | 97.6 µs | 1.18× | **1.48 ms** | 1.52 ms | 1.03× (tie) |
| CSPRNG bytes | 65,536 | **491 MiB/s** | 800 MiB/s | 0.61× (loss) | **5.9 MiB/s** | 8.2 MiB/s | 0.71× (loss) |
| PBKDF2-HMAC-SHA256 1000 iterations |  | **369.6 µs** | – | – | **24.82 ms** | – | – |
| PBKDF2-HMAC-SHA512 1000 iterations |  | **2.13 ms** | – | – | **67.52 ms** | – | – |

Across the same 57 rows, Munire wins 14, ties 7 and loses 36 in native code (0.88×), and
wins 22, ties 20 and loses 15 interpreted (1.02×).

## Startup

`benchmarks/startup.py` starts a fresh process for every measurement and rotates the order of
the configurations. *Original* is the full import at `0d7b65d`, before the final pass.
*Full* is the current `src/init.luau` and *Lite* is `src/Lite.luau`. Windows x64, Luau
0.751.0, pinned, ten launches per configuration and mode, medians
([raw data](results/luau751-x64-startup.csv)).
Heap is what Luau retains after a full collection. The first workload is one call each of
`encrypt` and `decrypt` (64 bytes), `sha256` and `hmacSha256` (64 bytes), `hkdfSha256` (32
bytes) and `encoding.base64` (1 KiB).

| Measurement | Original | Full | Lite |
| --- | ---: | ---: | ---: |
| Load, native | 256 ms | 260 ms | **74.1 ms** |
| Load, interpreted | 84.8 ms | 86.6 ms | **26.0 ms** |
| Heap after load | 1,695 KiB | 1,695 KiB | **571 KiB** |
| Heap after the first workload | 1,704 KiB | 1,704 KiB | **580 KiB** |
| First workload, native | 60.3 µs | 60.2 µs | 64.3 µs |
| First workload, interpreted | 620 µs | 613 µs | 621 µs |

- Lite loads 3.5 times as fast as the original full import in native code and 3.3 times
  interpreted, and retains a third of its heap.
- The full import now loads 1–2% more slowly (4 ms native, 2 ms interpreted), because it
  loads two more small modules. Its heap is unchanged.
- The first workload agrees within 2% interpreted. In native code Lite's took 4 µs (7%)
  longer here, though it was the fastest of the three on Luau 0.748.0. Warm calls agree
  within 2.1% natively and 1% interpreted.
- On Luau 0.748.0, paired runs of `compare.luau` tied with `0d7b65d` in every hash, MAC, KDF
  and encoding row; see the [final report](FINAL.md#the-full-import-after-the-refactor).
- Load time includes compiling native code. Roblox compiles and loads modules its own way,
  so these numbers do not predict Studio or a live server.
- **With ML-KEM**, measured the same way against `087810e`
  ([raw data](results/mlkem-x64-startup.csv)), the full import loads in 268.7 ms [267.7, 269.7]
  native instead of 256.7 ms [256.0, 258.3], 4.7% longer, and 91.2 ms [91.0, 92.0] interpreted
  instead of 87.1 ms [86.6, 87.5], 4.8% longer. It retains 1,761 KiB after load instead of
  1,696 KiB. Lite is unchanged: 74.4 ms native, 25.5 ms interpreted and 570 KiB. Medians
  and quartiles of ten launches.

## Keccak in the interpreter

SHA-3 now carries a second Keccak kernel that keeps the state in locals, and picks the faster
kernel on first use; see [the design](../docs/DESIGN.md#sha-3). Windows x64, Core i7-12700F,
pinned with `benchmarks/pinned.ps1`, Luau 0.751.0 at `-O2`, three fresh processes per mode.
The baseline is the uncommitted source with only `src/Sha3.luau` restored to its previous
version and `src/KeccakInterpreted.luau` absent. In every sponge process, native runs picked
the buffer kernel and interpreted runs the locals kernel.

**SHA-3, SHAKE and KMAC.** The sponge at rates 136, 72 and 168 on 64-byte, 1 KiB and 64 KiB
inputs, with 300 ms samples alternating between the two versions after an output check, as
for the parity change below. Each figure is the median before-over-after ratio, with the
range across the three processes and rates in brackets:

| Input | Native | Interpreted |
| --- | ---: | ---: |
| 64 bytes | 1.001x to 1.008x [0.994, 1.055] | 1.460x to 1.498x [1.457, 1.507] |
| 1 KiB | 1.002x to 1.010x [0.998, 1.065] | 1.464x to 1.524x [1.462, 1.527] |
| 64 KiB | 1.001x to 1.005x [0.991, 1.074] | 1.464x to 1.531x [1.461, 1.533] |

Native hashing is unchanged. Interpreted SHA3-256 of 64 KiB takes 14.1 ms instead of 21.0 ms,
about 4.4 MiB/s, against 2.8 MiB/s for the reference in the [current results](#windows-x64),
which were measured at `f76a4cd`, before this change. One permutation takes 23.1 µs instead
of 38.0 µs interpreted. The pick costs about 0.39 ms once in the interpreter and 22 µs in
native code. Standalone `--codegen` compiles the locals kernel too. In Roblox that module stays
interpreted, so on a server the pick should take about 0.15 ms, six interpreted permutations.

**ML-KEM and ML-DSA**, paired with the previous module as for the earlier ML-KEM and ML-DSA
changes: `benchmarks/mlkem-differential.luau -a 301 - ../build/keccak-before/MlKem` (31 rounds
interpreted) and `benchmarks/mldsa-differential.luau -a 41 ../build/keccak-before/MlDsa`
(15 rounds interpreted). Both versions must agree on every key, ciphertext, shared secret and
signature first. Times are µs, the median of the three process medians [minimum, maximum].
The ratio is previous time over current time
([`mlkem-keccak-x64-*.csv`](results/mlkem-keccak-x64-native-1.csv),
[`mldsa-keccak-x64-*.csv`](results/mldsa-keccak-x64-native-1.csv)).

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 39.5 [39.2, 40.4] | 39.5 [39.1, 40.3] | 1.000x | 1,404 [1,382, 1,416] | 1,010 [1,004, 1,028] | 1.390x |
| ML-KEM-512 encapsulation | 39.2 [38.5, 39.7] | 39.2 [38.6, 39.9] | 1.000x | 1,396 [1,391, 1,404] | 1,023 [1,022, 1,030] | 1.364x |
| ML-KEM-512 decapsulation | 47.9 [47.5, 48.2] | 47.8 [47.4, 48.3] | 1.002x | 1,529 [1,515, 1,546] | 1,149 [1,140, 1,164] | 1.331x |
| ML-KEM-512 exchange | 131.1 [129.5, 132.4] | 130.0 [130.0, 133.1] | 1.008x | 4,329 [4,281, 4,415] | 3,167 [3,166, 3,277] | 1.367x |
| ML-KEM-768 key generation | 60.0 [58.8, 63.3] | 60.1 [59.0, 63.2] | 0.998x | 2,265 [2,264, 2,328] | 1,642 [1,639, 1,693] | 1.380x |
| ML-KEM-768 encapsulation | 61.8 [61.1, 62.0] | 62.1 [61.4, 62.6] | 0.995x | 2,365 [2,355, 2,427] | 1,736 [1,727, 1,769] | 1.362x |
| ML-KEM-768 decapsulation | 72.7 [72.5, 74.3] | 73.0 [73.0, 74.9] | 0.996x | 2,514 [2,489, 2,514] | 1,888 [1,881, 1,898] | 1.332x |
| ML-KEM-768 exchange | 192.2 [190.8, 195.0] | 193.1 [191.1, 195.3] | 0.995x | 7,165 [7,119, 7,196] | 5,319 [5,230, 5,371] | 1.347x |
| ML-KEM-1024 key generation | 92.7 [90.6, 93.6] | 92.3 [90.7, 93.0] | 1.004x | 3,639 [3,598, 3,673] | 2,649 [2,621, 2,677] | 1.374x |
| ML-KEM-1024 encapsulation | 93.7 [93.6, 94.7] | 94.1 [94.0, 94.4] | 0.996x | 3,722 [3,696, 3,758] | 2,718 [2,686, 2,756] | 1.369x |
| ML-KEM-1024 decapsulation | 109.0 [107.0, 109.8] | 109.4 [107.0, 110.6] | 0.996x | 3,902 [3,857, 3,944] | 2,883 [2,876, 2,916] | 1.353x |
| ML-KEM-1024 exchange | 294.1 [292.9, 295.7] | 294.2 [293.9, 294.6] | 1.000x | 11,263 [11,239, 11,371] | 8,243 [8,208, 8,383] | 1.366x |

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 302.7 [299.7, 305.8] | 302.2 [300.6, 303.2] | 1.002x | 7,699 [7,662, 7,874] | 6,068 [5,996, 6,078] | 1.269x |
| ML-DSA-44 signing | 405.1 [393.4, 405.4] | 402.4 [399.3, 404.0] | 1.007x | 10,882 [10,785, 11,074] | 8,461 [8,460, 8,471] | 1.286x |
| ML-DSA-44 verification | 144.0 [142.6, 145.2] | 144.5 [142.7, 146.9] | 0.997x | 5,268 [5,235, 5,319] | 3,825 [3,798, 3,839] | 1.377x |
| ML-DSA-65 key generation | 456.4 [454.4, 463.2] | 454.6 [450.9, 458.8] | 1.004x | 12,562 [12,528, 13,136] | 9,595 [9,572, 9,618] | 1.309x |
| ML-DSA-65 signing | 940.6 [939.5, 961.2] | 938.7 [932.6, 940.6] | 1.002x | 24,304 [24,297, 24,652] | 19,081 [18,942, 19,215] | 1.274x |
| ML-DSA-65 verification | 235.7 [232.7, 239.2] | 235.4 [231.1, 238.3] | 1.001x | 9,084 [8,978, 9,186] | 6,521 [6,454, 6,616] | 1.393x |
| ML-DSA-87 key generation | 716.1 [714.8, 741.9] | 721.6 [710.1, 732.2] | 0.992x | 20,637 [20,456, 20,780] | 15,590 [15,496, 15,668] | 1.324x |
| ML-DSA-87 signing | 868.5 [854.9, 887.5] | 869.0 [855.3, 887.1] | 0.999x | 25,408 [25,110, 25,623] | 19,320 [19,279, 19,377] | 1.315x |
| ML-DSA-87 verification | 399.3 [396.3, 403.5] | 399.0 [398.6, 399.1] | 1.001x | 15,736 [15,581, 15,816] | 11,272 [11,141, 11,318] | 1.396x |

Native code ties throughout. Interpreted, ML-KEM is 1.33 to 1.39 times as fast and ML-DSA
1.27 to 1.40 times, verification gaining most because it is almost all Keccak.

**Against rbx-cryptography 6.1.0**, run the same way without a previous module
([`mlkem-keccak-reference-x64-*.csv`](results/mlkem-keccak-reference-x64-native-1.csv),
[`mldsa-keccak-reference-x64-*.csv`](results/mldsa-keccak-reference-x64-native-1.csv)).
*Lead* is the reference's time over Munire's, and a lead within 3% is a tie. These replace the
interpreted Munire columns of the ML-KEM and ML-DSA reference tables below.

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 39.0 [39.0, 39.3] | 25.2 [25.1, 25.2] | 0.65× (loss) | 1,011 [1,005, 1,023] | 1,445 [1,406, 1,446] | 1.43× |
| ML-KEM-512 encapsulation | 38.8 [37.6, 39.0] | 27.1 [26.8, 27.9] | 0.70× (loss) | 1,024 [1,020, 1,033] | 1,437 [1,425, 1,444] | 1.40× |
| ML-KEM-512 decapsulation | 45.7 [45.1, 46.1] | 35.8 [35.5, 36.3] | 0.78× (loss) | 1,146 [1,145, 1,150] | 1,837 [1,813, 1,838] | 1.60× |
| ML-KEM-512 exchange | 126.0 [124.0, 126.4] | 91.9 [90.7, 92.0] | 0.73× (loss) | 3,185 [3,161, 3,242] | 4,718 [4,697, 4,722] | 1.48× |
| ML-KEM-768 key generation | 57.9 [57.6, 57.9] | 39.3 [39.2, 39.6] | 0.68× (loss) | 1,656 [1,652, 1,659] | 2,323 [2,320, 2,336] | 1.40× |
| ML-KEM-768 encapsulation | 60.3 [59.5, 60.6] | 48.0 [47.2, 48.6] | 0.80× (loss) | 1,757 [1,737, 1,770] | 2,451 [2,428, 2,505] | 1.40× |
| ML-KEM-768 decapsulation | 71.1 [70.4, 72.7] | 62.2 [61.1, 63.5] | 0.87× (loss) | 1,877 [1,865, 1,904] | 3,008 [2,969, 3,012] | 1.60× |
| ML-KEM-768 exchange | 188.9 [188.7, 193.1] | 152.1 [151.8, 154.7] | 0.81× (loss) | 5,308 [5,233, 5,359] | 7,769 [7,754, 7,920] | 1.46× |
| ML-KEM-1024 key generation | 91.2 [90.3, 92.2] | 61.5 [60.8, 61.6] | 0.67× (loss) | 2,624 [2,610, 2,767] | 3,702 [3,682, 3,837] | 1.41× |
| ML-KEM-1024 encapsulation | 93.5 [93.1, 93.7] | 75.9 [75.6, 76.5] | 0.81× (loss) | 2,716 [2,699, 2,772] | 3,850 [3,793, 3,920] | 1.42× |
| ML-KEM-1024 decapsulation | 107.1 [106.7, 108.6] | 92.6 [92.2, 94.9] | 0.86× (loss) | 2,896 [2,895, 2,915] | 4,606 [4,588, 4,628] | 1.59× |
| ML-KEM-1024 exchange | 295.6 [294.0, 296.3] | 236.6 [235.3, 239.0] | 0.80× (loss) | 8,275 [8,225, 8,291] | 12,249 [12,223, 12,310] | 1.48× |

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 309.8 [306.3, 312.7] | 92.4 [91.8, 92.8] | 0.30× (loss) | 5,987 [5,977, 5,994] | 5,786 [5,774, 5,822] | 0.97× (loss) |
| ML-DSA-44 signing | 398.5 [398.4, 406.7] | 216.3 [216.2, 220.5] | 0.54× (loss) | 8,450 [8,302, 8,545] | 10,696 [10,525, 10,886] | 1.27× |
| ML-DSA-44 verification | 144.9 [144.0, 146.6] | 105.1 [104.1, 106.3] | 0.73× (loss) | 3,807 [3,800, 3,856] | 5,498 [5,488, 5,588] | 1.44× |
| ML-DSA-65 key generation | 466.9 [461.4, 487.9] | 163.0 [160.8, 167.3] | 0.35× (loss) | 9,639 [9,523, 9,830] | 10,410 [10,280, 10,459] | 1.08× |
| ML-DSA-65 signing | 939.9 [939.1, 957.8] | 465.6 [463.1, 468.1] | 0.50× (loss) | 19,143 [18,856, 19,240] | 23,073 [23,028, 23,155] | 1.21× |
| ML-DSA-65 verification | 234.0 [227.4, 237.7] | 179.3 [173.3, 179.4] | 0.77× (loss) | 6,496 [6,491, 6,580] | 9,543 [9,462, 9,574] | 1.47× |
| ML-DSA-87 key generation | 719.6 [713.0, 728.4] | 270.1 [268.6, 271.1] | 0.38× (loss) | 15,598 [15,498, 15,695] | 17,678 [17,475, 17,746] | 1.13× |
| ML-DSA-87 signing | 859.4 [847.3, 860.5] | 500.5 [497.2, 500.6] | 0.58× (loss) | 19,172 [19,170, 19,201] | 25,428 [25,256, 25,525] | 1.33× |
| ML-DSA-87 verification | 388.7 [386.8, 395.3] | 299.2 [296.8, 304.1] | 0.77× (loss) | 11,230 [11,226, 11,233] | 16,569 [16,404, 16,618] | 1.48× |

Interpreted, as most Roblox clients run code, Munire now leads every ML-KEM operation by 1.40
to 1.60 times, and ML-DSA signing by 1.21 to 1.33 times and verification by 1.44 to 1.48
times. ML-DSA key generation ties for ML-DSA-44 and leads by 8% and 13% for the larger sets.
Native code is unchanged: the reference still leads there, for the reasons given below.

The reference can also keep its expanded key objects between calls, which Munire did not do
when this was measured; see [Prepared keys](#prepared-keys).
Its rows for that, against Munire's one-shot calls:

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 encapsulation with kept key | 39.1 [38.9, 39.2] | 12.0 [12.0, 12.0] | 0.31× (loss) | 1,031 [1,015, 1,034] | 508.9 [501.6, 510.0] | 0.49× (loss) |
| ML-KEM-512 decapsulation with kept key | 47.3 [47.2, 47.8] | 20.8 [20.7, 20.9] | 0.44× (loss) | 1,140 [1,133, 1,148] | 874.1 [857.3, 887.1] | 0.77× (loss) |
| ML-KEM-768 encapsulation with kept key | 60.0 [59.6, 60.1] | 14.2 [14.1, 14.3] | 0.24× (loss) | 1,722 [1,684, 1,725] | 560.1 [549.0, 561.7] | 0.33× (loss) |
| ML-KEM-768 decapsulation with kept key | 71.6 [70.9, 71.9] | 26.5 [26.3, 26.6] | 0.37× (loss) | 1,878 [1,869, 1,887] | 1,085 [1,082, 1,090] | 0.58× (loss) |
| ML-KEM-1024 encapsulation with kept key | 95.5 [94.7, 95.6] | 18.5 [18.3, 18.8] | 0.19× (loss) | 2,715 [2,704, 2,729] | 721.7 [720.4, 723.1] | 0.27× (loss) |
| ML-KEM-1024 decapsulation with kept key | 110.5 [109.7, 111.0] | 34.3 [34.2, 34.6] | 0.31× (loss) | 2,895 [2,892, 2,898] | 1,414 [1,395, 1,430] | 0.49× (loss) |

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 signing with kept key | 395.6 [390.9, 409.6] | 128.2 [128.1, 131.4] | 0.32× (loss) | 8,432 [8,431, 8,511] | 6,204 [6,169, 6,210] | 0.74× (loss) |
| ML-DSA-44 verification with kept key | 142.7 [142.0, 143.5] | 23.5 [23.4, 24.0] | 0.16× (loss) | 3,816 [3,780, 3,833] | 900.4 [891.7, 906.7] | 0.24× (loss) |
| ML-DSA-65 signing with kept key | 933.5 [932.8, 946.0] | 302.0 [301.8, 307.5] | 0.32× (loss) | 19,145 [19,005, 19,214] | 14,845 [14,784, 14,856] | 0.78× (loss) |
| ML-DSA-65 verification with kept key | 240.1 [228.4, 240.8] | 28.0 [27.6, 29.0] | 0.12× (loss) | 6,464 [6,442, 6,494] | 1,033 [1,031, 1,041] | 0.16× (loss) |
| ML-DSA-87 signing with kept key | 863.9 [850.3, 892.5] | 218.6 [217.7, 222.5] | 0.25× (loss) | 19,280 [19,242, 19,364] | 10,568 [10,487, 10,598] | 0.55× (loss) |
| ML-DSA-87 verification with kept key | 395.2 [392.5, 397.3] | 37.0 [36.6, 37.3] | 0.09× (loss) | 11,315 [11,240, 11,379] | 1,360 [1,356, 1,372] | 0.12× (loss) |

### Public matrix squeeze

With the locals kernel, matrix sampling in ML-KEM and ML-DSA now turns its SHAKE128 output
back into bytes through a lookup table, which is allowed only because that output depends on
nothing but the public seed; see [the design](../docs/DESIGN.md#sha-3). Apple M1 (4P+4E),
macOS 26.6.2, on battery with Low Power Mode off, Luau 0.751.0 at `-O2`, three fresh
processes per mode under `caffeinate`. macOS cannot pin a process, so both versions take turns
inside each process. The baseline, `build/squeeze-before`, is the uncommitted source with
only `src/Sha3.luau`, `src/MlKem.luau` and `src/MlDsa.luau` restored, and
`src/KeccakInterpreted.luau` without the table. Both versions must agree on every key,
ciphertext, shared secret and signature first. Run as for the kernel change above, with
`../build/squeeze-before/MlKem` and `../build/squeeze-before/MlDsa`. Times are µs, the median
of the three process medians [minimum, maximum]. The ratio is previous time over current
time ([`mlkem-squeeze-arm64-*.csv`](results/mlkem-squeeze-arm64-native-1.csv),
[`mldsa-squeeze-arm64-*.csv`](results/mldsa-squeeze-arm64-native-1.csv),
[environment](results/squeeze-arm64-env.txt)). These are Apple Silicon figures: compare the
ratios, not the times, with the Windows x64 tables.

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 34.1 [34.1, 34.5] | 34.2 [34.2, 34.4] | 0.999x | 995.1 [991.8, 1,032] | 928.1 [925.0, 952.3] | 1.072x |
| ML-KEM-512 encapsulation | 35.8 [35.8, 35.9] | 35.9 [35.8, 35.9] | 0.998x | 1,016 [1,014, 1,036] | 948.1 [945.7, 964.4] | 1.071x |
| ML-KEM-512 decapsulation | 45.9 [45.9, 46.0] | 45.9 [45.9, 46.0] | 1.000x | 1,125 [1,122, 1,203] | 1,059 [1,054, 1,128] | 1.063x |
| ML-KEM-512 exchange | 116.2 [115.8, 117.4] | 116.3 [116.0, 117.5] | 0.999x | 3,353 [3,133, 3,380] | 3,117 [2,935, 3,170] | 1.076x |
| ML-KEM-768 key generation | 54.8 [54.8, 54.9] | 54.8 [54.7, 54.9] | 1.000x | 1,742 [1,624, 1,744] | 1,559 [1,471, 1,581] | 1.118x |
| ML-KEM-768 encapsulation | 58.5 [58.3, 58.8] | 58.6 [58.5, 58.8] | 0.999x | 1,723 [1,718, 1,739] | 1,570 [1,563, 1,576] | 1.098x |
| ML-KEM-768 decapsulation | 71.2 [71.1, 72.4] | 71.2 [71.2, 72.5] | 0.999x | 1,854 [1,847, 1,860] | 1,694 [1,692, 1,703] | 1.094x |
| ML-KEM-768 exchange | 186.5 [185.0, 187.4] | 187.0 [185.2, 187.5] | 0.997x | 5,200 [5,198, 5,215] | 4,737 [4,733, 4,747] | 1.098x |
| ML-KEM-1024 key generation | 86.0 [86.0, 86.5] | 86.0 [86.0, 86.5] | 0.999x | 2,594 [2,590, 2,598] | 2,335 [2,321, 2,336] | 1.111x |
| ML-KEM-1024 encapsulation | 90.0 [89.7, 91.1] | 90.2 [89.9, 91.2] | 0.998x | 2,691 [2,688, 2,727] | 2,412 [2,410, 2,431] | 1.115x |
| ML-KEM-1024 decapsulation | 105.8 [105.7, 107.8] | 105.9 [105.8, 107.9] | 0.999x | 2,866 [2,860, 2,866] | 2,592 [2,588, 2,592] | 1.106x |
| ML-KEM-1024 exchange | 283.0 [282.7, 289.7] | 283.3 [283.2, 290.9] | 0.999x | 8,154 [8,144, 8,182] | 7,335 [7,318, 7,342] | 1.112x |

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 314.7 [311.2, 325.3] | 314.9 [311.2, 325.0] | 0.999x | 6,165 [6,148, 6,300] | 5,720 [5,707, 5,845] | 1.078x |
| ML-DSA-44 signing | 378.5 [375.4, 379.3] | 379.0 [373.9, 385.2] | 0.999x | 8,863 [8,862, 8,876] | 8,425 [8,422, 8,443] | 1.052x |
| ML-DSA-44 verification | 143.9 [143.8, 147.2] | 144.4 [144.3, 147.0] | 0.997x | 3,844 [3,838, 3,861] | 3,392 [3,388, 3,402] | 1.133x |
| ML-DSA-65 key generation | 469.6 [461.1, 473.6] | 469.7 [464.3, 473.8] | 1.000x | 9,808 [9,801, 9,812] | 8,972 [8,967, 9,008] | 1.093x |
| ML-DSA-65 signing | 917.1 [916.6, 920.4] | 921.7 [918.0, 925.4] | 0.995x | 20,377 [20,298, 20,407] | 19,476 [19,459, 19,495] | 1.046x |
| ML-DSA-65 verification | 235.1 [232.2, 244.5] | 235.2 [232.9, 245.2] | 0.999x | 6,510 [6,502, 6,587] | 5,666 [5,641, 5,723] | 1.149x |
| ML-DSA-87 key generation | 732.6 [726.0, 733.5] | 733.6 [725.3, 734.0] | 0.999x | 15,951 [15,931, 16,030] | 14,400 [14,379, 14,423] | 1.108x |
| ML-DSA-87 signing | 807.2 [807.2, 819.2] | 808.5 [806.8, 827.5] | 0.998x | 20,062 [20,003, 20,125] | 18,504 [18,456, 18,530] | 1.084x |
| ML-DSA-87 verification | 395.1 [394.6, 397.2] | 397.4 [396.5, 397.7] | 0.994x | 11,307 [11,306, 11,384] | 9,735 [9,715, 9,745] | 1.161x |

Native code ties, within 0.6%, because it never takes the table path. Interpreted, ML-KEM is
1.06 to 1.12 times as fast and ML-DSA 1.05 to 1.16 times. Verification gains most, since
expanding the matrix is most of its work. Signing gains least, since its masks and challenge
are secret and keep the shift-and-mask squeeze. Converting one 168-byte block took 2.0 µs
with the table against 7.6 µs with the swaps interpreted, and 0.48 µs against 0.13 µs native,
in a separate loop of 2,000 conversions, best of 15.

**Windows x64.** Core i7-12700F pinned through `pinned.ps1`, Luau 0.751.0, three fresh
processes per mode, as for the kernel change above. The baseline was rebuilt the same way,
from the source as it stood before this change. Because that is also before
[Prepared keys](#prepared-keys), the current side carries both changes. Both sides time the
plain calls only, so the table also shows that preparing did not slow them
([`mlkem-squeeze-x64-*.csv`](results/mlkem-squeeze-x64-native-1.csv),
[`mldsa-squeeze-x64-*.csv`](results/mldsa-squeeze-x64-native-1.csv),
[environment](results/squeeze-x64-env.txt)).

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 39.9 [39.6, 40.6] | 39.9 [39.8, 41.7] | 1.000x | 995.7 [990.2, 1,000] | 950.1 [928.7, 952.7] | 1.048x |
| ML-KEM-512 encapsulation | 39.7 [39.2, 40.1] | 39.9 [39.0, 40.0] | 0.995x | 1,017 [1,001, 1,018] | 965.7 [953.4, 966.8] | 1.053x |
| ML-KEM-512 decapsulation | 48.7 [47.3, 49.4] | 48.6 [47.2, 48.8] | 1.002x | 1,134 [1,107, 1,146] | 1,082 [1,073, 1,083] | 1.049x |
| ML-KEM-512 exchange | 128.5 [127.1, 137.0] | 128.3 [126.7, 137.4] | 1.002x | 3,233 [3,177, 3,273] | 3,093 [3,026, 3,097] | 1.045x |
| ML-KEM-768 key generation | 59.1 [58.2, 67.3] | 59.0 [58.5, 68.9] | 1.002x | 1,682 [1,652, 1,687] | 1,570 [1,536, 1,580] | 1.071x |
| ML-KEM-768 encapsulation | 61.2 [60.7, 70.3] | 61.1 [60.9, 72.1] | 1.002x | 1,753 [1,736, 1,762] | 1,634 [1,603, 1,645] | 1.072x |
| ML-KEM-768 decapsulation | 72.9 [72.5, 77.8] | 73.4 [71.8, 77.9] | 0.993x | 1,865 [1,860, 1,872] | 1,751 [1,735, 1,776] | 1.065x |
| ML-KEM-768 exchange | 193.4 [193.2, 202.1] | 193.6 [192.6, 205.9] | 0.999x | 5,270 [5,193, 5,323] | 4,884 [4,840, 4,962] | 1.079x |
| ML-KEM-1024 key generation | 90.0 [89.3, 93.1] | 90.2 [89.7, 96.7] | 0.998x | 2,650 [2,620, 2,661] | 2,414 [2,406, 2,465] | 1.098x |
| ML-KEM-1024 encapsulation | 93.4 [93.2, 109.7] | 93.7 [93.6, 108.8] | 0.997x | 2,749 [2,746, 2,770] | 2,529 [2,506, 2,552] | 1.087x |
| ML-KEM-1024 decapsulation | 107.5 [105.1, 111.9] | 108.5 [105.9, 112.7] | 0.991x | 2,920 [2,874, 2,973] | 2,703 [2,648, 2,713] | 1.080x |
| ML-KEM-1024 exchange | 303.3 [291.4, 304.4] | 304.8 [292.2, 309.0] | 0.995x | 8,335 [8,296, 8,418] | 7,674 [7,536, 7,840] | 1.086x |

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 305.6 [303.1, 318.2] | 307.5 [300.8, 321.9] | 0.994x | 6,105 [6,080, 6,138] | 5,730 [5,716, 5,736] | 1.065x |
| ML-DSA-44 signing | 398.3 [392.8, 398.3] | 396.6 [393.0, 404.0] | 1.004x | 8,610 [8,507, 8,632] | 8,311 [8,043, 8,320] | 1.036x |
| ML-DSA-44 verification | 141.7 [141.6, 142.0] | 141.8 [141.0, 143.4] | 0.999x | 3,814 [3,811, 3,921] | 3,474 [3,466, 3,532] | 1.098x |
| ML-DSA-65 key generation | 446.7 [444.0, 448.5] | 447.7 [444.5, 451.5] | 0.998x | 9,653 [9,626, 9,744] | 9,043 [9,018, 9,127] | 1.067x |
| ML-DSA-65 signing | 946.2 [930.6, 950.0] | 931.8 [928.3, 944.4] | 1.015x | 19,198 [19,114, 19,216] | 18,544 [18,440, 18,634] | 1.035x |
| ML-DSA-65 verification | 230.4 [226.6, 232.8] | 229.8 [229.7, 234.5] | 1.003x | 6,505 [6,429, 6,609] | 5,832 [5,776, 5,858] | 1.115x |
| ML-DSA-87 key generation | 698.9 [698.2, 706.9] | 703.5 [698.6, 710.4] | 0.993x | 15,803 [15,761, 16,022] | 14,475 [14,471, 14,520] | 1.092x |
| ML-DSA-87 signing | 841.3 [837.0, 843.3] | 841.6 [836.0, 842.4] | 1.000x | 19,390 [19,323, 19,552] | 17,994 [17,948, 18,278] | 1.078x |
| ML-DSA-87 verification | 385.7 [382.8, 391.7] | 389.4 [389.4, 389.8] | 0.990x | 11,382 [11,320, 11,508] | 10,059 [9,962, 10,125] | 1.131x |

Native code ties again, within 1.5%. Interpreted, ML-KEM is 1.045 to 1.098 times as fast
and ML-DSA 1.035 to 1.131 times, slightly less than on the M1, in the same order: verification
gains most and signing least. No operation is slower in either mode, so the table path stays
as it is, interpreter only.

**Against rbx-cryptography 6.1.0** on the same M1, run the same way without a previous module
([`mlkem-squeeze-reference-arm64-*.csv`](results/mlkem-squeeze-reference-arm64-native-1.csv),
[`mldsa-squeeze-reference-arm64-*.csv`](results/mldsa-squeeze-reference-arm64-native-1.csv),
[environment](results/squeeze-reference-arm64-env.txt)). *Lead* is the reference's time over
Munire's, and a lead within 3% is a tie. The "kept key" rows let the reference reuse key
objects that hold the expanded matrix, which Munire did not keep between calls when this was
measured; see [Prepared keys](#prepared-keys).

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 34.2 [34.2, 34.4] | 23.1 [23.1, 23.2] | 0.68× (loss) | 930.8 [927.4, 934.5] | 1,512 [1,509, 1,513] | 1.62× |
| ML-KEM-512 encapsulation | 36.0 [36.0, 36.3] | 24.8 [24.6, 24.9] | 0.69× (loss) | 954.5 [953.8, 960.0] | 1,505 [1,503, 1,508] | 1.58× |
| ML-KEM-512 decapsulation | 46.3 [46.1, 47.0] | 33.1 [32.5, 33.6] | 0.72× (loss) | 1,059 [1,058, 1,075] | 1,895 [1,895, 1,909] | 1.79× |
| ML-KEM-512 exchange | 115.8 [115.8, 117.3] | 80.3 [80.2, 81.5] | 0.69× (loss) | 2,959 [2,942, 2,976] | 4,929 [4,916, 4,939] | 1.67× |
| ML-KEM-512 encapsulation with kept key | 36.0 [35.9, 36.1] | 10.9 [10.9, 11.0] | 0.30× (loss) | 956.3 [951.8, 963.5] | 513.7 [513.5, 517.4] | 0.54× (loss) |
| ML-KEM-512 decapsulation with kept key | 46.0 [46.0, 49.3] | 18.2 [18.2, 19.3] | 0.40× (loss) | 1,067 [1,059, 1,067] | 893.1 [892.6, 906.3] | 0.84× (loss) |
| ML-KEM-768 key generation | 54.8 [54.8, 58.9] | 37.2 [37.2, 40.0] | 0.68× (loss) | 1,477 [1,473, 1,477] | 2,453 [2,451, 2,455] | 1.66× |
| ML-KEM-768 encapsulation | 58.5 [58.5, 61.8] | 40.3 [40.2, 43.1] | 0.69× (loss) | 1,580 [1,563, 1,587] | 2,566 [2,550, 2,590] | 1.62× |
| ML-KEM-768 decapsulation | 71.5 [71.4, 76.3] | 51.0 [51.0, 55.1] | 0.71× (loss) | 1,699 [1,698, 1,745] | 3,129 [3,119, 3,178] | 1.84× |
| ML-KEM-768 exchange | 184.3 [184.2, 197.0] | 128.8 [128.7, 138.8] | 0.70× (loss) | 4,745 [4,739, 4,752] | 8,130 [8,120, 8,152] | 1.71× |
| ML-KEM-768 encapsulation with kept key | 58.5 [58.5, 63.0] | 13.5 [13.5, 14.5] | 0.23× (loss) | 1,564 [1,561, 1,570] | 568.2 [567.7, 570.3] | 0.36× (loss) |
| ML-KEM-768 decapsulation with kept key | 71.4 [71.3, 77.0] | 23.5 [23.5, 25.3] | 0.33× (loss) | 1,700 [1,697, 1,704] | 1,118 [1,118, 1,118] | 0.66× (loss) |
| ML-KEM-1024 key generation | 86.1 [86.0, 90.8] | 58.8 [58.8, 61.3] | 0.68× (loss) | 2,319 [2,317, 2,326] | 3,927 [3,925, 3,940] | 1.69× |
| ML-KEM-1024 encapsulation | 89.9 [89.9, 93.2] | 62.0 [61.9, 66.4] | 0.69× (loss) | 2,416 [2,415, 2,420] | 4,049 [4,035, 4,053] | 1.68× |
| ML-KEM-1024 decapsulation | 106.2 [106.1, 107.7] | 75.9 [75.9, 77.2] | 0.71× (loss) | 2,597 [2,588, 2,622] | 4,790 [4,789, 4,814] | 1.84× |
| ML-KEM-1024 exchange | 282.3 [282.0, 283.0] | 198.2 [197.8, 199.5] | 0.70× (loss) | 7,344 [7,337, 7,723] | 12,787 [12,754, 13,683] | 1.74× |
| ML-KEM-1024 encapsulation with kept key | 90.0 [89.8, 91.4] | 17.7 [17.7, 17.9] | 0.20× (loss) | 2,413 [2,411, 2,435] | 724.8 [724.0, 728.5] | 0.30× (loss) |
| ML-KEM-1024 decapsulation with kept key | 106.8 [106.0, 107.7] | 30.8 [30.7, 30.9] | 0.29× (loss) | 2,592 [2,588, 2,601] | 1,454 [1,454, 1,455] | 0.56× (loss) |
| ML-DSA-44 key generation | 313.5 [313.2, 320.0] | 86.5 [86.4, 87.8] | 0.28× (loss) | 5,722 [5,720, 6,101] | 6,180 [6,110, 6,570] | 1.08× |
| ML-DSA-44 signing | 375.9 [375.6, 376.4] | 185.0 [184.8, 185.7] | 0.49× (loss) | 8,433 [8,424, 8,498] | 11,040 [11,004, 11,117] | 1.31× |
| ML-DSA-44 verification | 143.9 [143.2, 144.2] | 88.9 [88.0, 90.0] | 0.62× (loss) | 3,386 [3,385, 3,407] | 5,805 [5,799, 5,817] | 1.71× |
| ML-DSA-44 signing with kept key | 376.7 [374.5, 383.5] | 115.8 [115.6, 117.9] | 0.31× (loss) | 8,435 [8,416, 8,526] | 6,328 [6,297, 6,342] | 0.75× (loss) |
| ML-DSA-44 verification with kept key | 144.5 [143.5, 146.2] | 21.5 [21.4, 21.9] | 0.15× (loss) | 3,427 [3,406, 3,449] | 927.8 [914.9, 930.6] | 0.27× (loss) |
| ML-DSA-65 key generation | 465.5 [463.3, 466.5] | 151.0 [150.9, 151.0] | 0.32× (loss) | 8,967 [8,942, 8,968] | 10,905 [10,835, 10,933] | 1.22× |
| ML-DSA-65 signing | 914.8 [913.3, 916.7] | 398.9 [396.5, 400.9] | 0.44× (loss) | 19,460 [19,430, 19,473] | 23,933 [23,789, 23,937] | 1.23× |
| ML-DSA-65 verification | 233.4 [233.2, 241.6] | 146.2 [144.8, 150.7] | 0.63× (loss) | 5,654 [5,640, 5,657] | 9,997 [9,937, 10,009] | 1.77× |
| ML-DSA-65 signing with kept key | 913.9 [913.5, 915.3] | 275.0 [275.0, 275.5] | 0.30× (loss) | 19,640 [19,437, 20,862] | 15,257 [15,252, 16,394] | 0.78× (loss) |
| ML-DSA-65 verification with kept key | 233.0 [232.9, 233.5] | 26.0 [26.0, 26.1] | 0.11× (loss) | 5,639 [5,624, 5,686] | 1,047 [1,046, 1,048] | 0.19× (loss) |
| ML-DSA-87 key generation | 723.9 [723.2, 724.3] | 253.1 [252.9, 254.2] | 0.35× (loss) | 14,376 [14,372, 14,380] | 18,759 [18,622, 18,795] | 1.30× |
| ML-DSA-87 signing | 804.1 [799.7, 814.0] | 416.5 [416.4, 422.2] | 0.52× (loss) | 18,453 [18,443, 18,498] | 26,690 [26,493, 26,780] | 1.45× |
| ML-DSA-87 verification | 394.1 [393.5, 401.7] | 249.5 [249.4, 253.4] | 0.63× (loss) | 9,704 [9,696, 9,709] | 17,600 [17,455, 17,653] | 1.81× |
| ML-DSA-87 signing with kept key | 806.5 [805.7, 807.0] | 199.6 [199.5, 199.9] | 0.25× (loss) | 18,479 [18,426, 18,485] | 10,859 [10,791, 10,887] | 0.59× (loss) |
| ML-DSA-87 verification with kept key | 396.1 [396.0, 399.3] | 34.7 [34.7, 34.8] | 0.09× (loss) | 9,705 [9,688, 9,724] | 1,368 [1,364, 1,371] | 0.14× (loss) |

Interpreted, Munire leads every single call: ML-KEM by 1.58 to 1.84 times and ML-DSA by 1.08
to 1.81 times. Native, the reference leads. With its key objects kept, the reference is ahead
in both modes, most of all in verification, where the matrix is almost all the work.

## Prepared keys

`prepare` on an ML-KEM or ML-DSA table expands a public key once, as rbx-cryptography's key
objects do; see the [API](../docs/API.md#ml-kem) and [the design](../docs/DESIGN.md#ml-kem).
Apple M1, run as in [Public matrix squeeze](#public-matrix-squeeze) without a previous module:
`mlkem-differential.luau -a 301` (31 rounds interpreted) and `mldsa-differential.luau -a 41`
(15 interpreted), three fresh processes per mode. Each checks that the prepared result equals
the unprepared one before timing. *Key preparation* is Munire's `prepare` against the
reference's `NewEncapsulationKey` or `NewVerifier`. The *kept key* rows time Munire's
prepared key against the reference's kept object. Times are µs, the median of the three
process medians [minimum, maximum]
([`mlkem-prepared-reference-arm64-*.csv`](results/mlkem-prepared-reference-arm64-native-1.csv),
[`mldsa-prepared-reference-arm64-*.csv`](results/mldsa-prepared-reference-arm64-native-1.csv),
[environment](results/prepared-reference-arm64-env.txt)). The CSV files also hold the other
operations, unchanged from the table above, and decapsulation and signing with kept keys,
which Munire does not prepare.

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 encapsulation | 35.9 [35.9, 36.0] | 24.6 [24.5, 24.6] | 0.68× (loss) | 957.6 [956.2, 968.0] | 1,506 [1,504, 1,522] | 1.57× |
| ML-KEM-512 key preparation | 17.5 [17.5, 17.5] | 13.6 [13.5, 13.6] | 0.78× (loss) | 520.8 [518.7, 526.9] | 993.1 [985.0, 1,004] | 1.91× |
| ML-KEM-512 encapsulation with kept key | 18.7 [18.6, 18.9] | 10.9 [10.8, 11.0] | 0.58× (loss) | 435.4 [434.3, 437.1] | 512.6 [512.3, 514.5] | 1.18× |
| ML-KEM-768 encapsulation | 58.5 [58.5, 58.5] | 40.2 [40.2, 40.2] | 0.69× (loss) | 1,565 [1,563, 1,566] | 2,561 [2,550, 2,564] | 1.64× |
| ML-KEM-768 key preparation | 34.8 [34.8, 34.8] | 26.7 [26.6, 26.8] | 0.77× (loss) | 1,031 [1,028, 1,042] | 1,986 [1,979, 2,013] | 1.93× |
| ML-KEM-768 encapsulation with kept key | 23.9 [23.9, 24.0] | 13.5 [13.5, 13.5] | 0.56× (loss) | 537.9 [536.9, 547.5] | 569.7 [567.5, 577.2] | 1.06× |
| ML-KEM-1024 encapsulation | 90.0 [90.0, 90.9] | 62.2 [62.0, 63.0] | 0.69× (loss) | 2,424 [2,418, 2,424] | 4,055 [4,041, 4,069] | 1.67× |
| ML-KEM-1024 key preparation | 58.0 [58.0, 58.0] | 44.2 [44.1, 44.2] | 0.76× (loss) | 1,706 [1,703, 1,706] | 3,327 [3,314, 3,329] | 1.95× |
| ML-KEM-1024 encapsulation with kept key | 32.1 [32.0, 32.1] | 17.7 [17.6, 17.7] | 0.55× (loss) | 720.0 [712.2, 726.1] | 736.1 [723.3, 738.2] | tie |
| ML-DSA-44 verification | 143.2 [143.0, 143.3] | 87.5 [86.9, 88.1] | 0.61× (loss) | 3,392 [3,392, 3,632] | 5,829 [5,828, 6,221] | 1.72× |
| ML-DSA-44 key preparation | 103.4 [103.2, 104.5] | 66.1 [65.7, 66.5] | 0.64× (loss) | 2,652 [2,612, 2,829] | 4,920 [4,890, 5,199] | 1.85× |
| ML-DSA-44 verification with kept key | 47.8 [47.0, 47.8] | 21.5 [21.5, 21.7] | 0.45× (loss) | 805.8 [801.5, 816.0] | 918.0 [915.7, 933.1] | 1.14× |
| ML-DSA-65 verification | 233.6 [232.8, 237.5] | 146.2 [143.5, 147.2] | 0.63× (loss) | 5,670 [5,650, 5,722] | 10,052 [9,981, 10,142] | 1.77× |
| ML-DSA-65 key preparation | 183.8 [183.8, 190.7] | 118.1 [117.3, 123.5] | 0.64× (loss) | 4,766 [4,737, 4,892] | 8,962 [8,933, 9,284] | 1.88× |
| ML-DSA-65 verification with kept key | 59.3 [58.5, 60.5] | 26.3 [26.0, 26.7] | 0.44× (loss) | 940.2 [938.5, 955.1] | 1,048 [1,047, 1,064] | 1.11× |
| ML-DSA-87 verification | 394.4 [393.6, 394.5] | 245.8 [245.5, 247.8] | 0.62× (loss) | 9,745 [9,738, 9,765] | 17,630 [17,579, 17,636] | 1.81× |
| ML-DSA-87 key preparation | 330.5 [330.0, 336.6] | 213.5 [212.8, 215.4] | 0.65× (loss) | 8,541 [8,539, 8,558] | 16,243 [16,177, 16,254] | 1.90× |
| ML-DSA-87 verification with kept key | 80.9 [80.8, 81.5] | 34.6 [34.6, 34.7] | 0.43× (loss) | 1,235 [1,235, 1,249] | 1,363 [1,360, 1,368] | 1.10× |

Against its own plain calls, interpreted, a prepared ML-KEM encapsulation takes 0.30 to 0.45
times as long, and preparing 0.54 to 0.70 times as long as one encapsulation: preparing and
one prepared call cost about one plain call, so a prepared key pays from its second use.
Native, the ratios are 0.36 to 0.52 and 0.49 to 0.64. A prepared ML-DSA verification takes
0.13 to 0.24 times as long as a plain one interpreted and 0.21 to 0.33 native, and preparing
0.78 to 0.88 times as long as one verification. Interpreted, Munire's prepared keys lead the
reference's kept objects by 1.06 to 1.18 times for ML-KEM, with ML-KEM-1024 a tie, and by
1.10 to 1.14 times for ML-DSA, and prepare 1.85 to 1.95 times as fast. Native, the reference
stays ahead, at 0.43 to 0.58 times Munire's time.

**Windows x64.** Core i7-12700F pinned through `pinned.ps1`, Luau 0.751.0, run the same way,
three fresh processes per mode
([`mlkem-prepared-reference-x64-*.csv`](results/mlkem-prepared-reference-x64-native-1.csv),
[`mldsa-prepared-reference-x64-*.csv`](results/mldsa-prepared-reference-x64-native-1.csv),
[environment](results/prepared-reference-x64-env.txt)). The tables give every operation,
since they also replace the interpreted Munire columns of
[Keccak in the interpreter](#keccak-in-the-interpreter), which predate the
[public matrix squeeze](#public-matrix-squeeze). Decapsulation and signing "with kept key"
time Munire's plain call, since it has no prepared form for them.

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 38.5 [38.1, 41.7] | 24.6 [24.6, 26.4] | 0.64× (loss) | 958.0 [957.1, 969.5] | 1,459 [1,458, 1,491] | 1.52× |
| ML-KEM-512 encapsulation | 37.2 [37.1, 39.5] | 26.2 [26.1, 28.1] | 0.70× (loss) | 978.7 [978.5, 981.0] | 1,462 [1,459, 1,462] | 1.49× |
| ML-KEM-512 decapsulation | 45.4 [45.3, 47.0] | 35.7 [35.6, 37.2] | 0.79× (loss) | 1,086 [1,082, 1,093] | 1,848 [1,837, 1,865] | 1.70× |
| ML-KEM-512 exchange | 123.6 [121.1, 124.2] | 89.7 [88.3, 90.4] | 0.73× (loss) | 3,056 [3,034, 3,089] | 4,815 [4,779, 4,864] | 1.58× |
| ML-KEM-512 key preparation | 17.6 [17.6, 18.3] | 14.5 [14.4, 15.0] | 0.82× (loss) | 536.5 [532.7, 539.8] | 933.1 [931.5, 952.3] | 1.74× |
| ML-KEM-512 encapsulation with kept key | 20.7 [20.6, 21.0] | 11.8 [11.8, 12.0] | 0.57× (loss) | 435.0 [429.1, 445.0] | 506.9 [505.0, 516.2] | 1.17× |
| ML-KEM-512 decapsulation with kept key | 47.4 [46.7, 47.4] | 21.1 [20.7, 21.2] | 0.45× (loss) | 1,084 [1,080, 1,100] | 882.2 [873.2, 890.5] | 0.81× (loss) |
| ML-KEM-768 key generation | 58.0 [57.8, 58.5] | 39.5 [39.4, 40.0] | 0.68× (loss) | 1,539 [1,525, 1,544] | 2,400 [2,392, 2,400] | 1.56× |
| ML-KEM-768 encapsulation | 61.1 [59.4, 61.8] | 48.2 [47.7, 50.4] | 0.79× (loss) | 1,616 [1,613, 1,625] | 2,487 [2,484, 2,523] | 1.54× |
| ML-KEM-768 decapsulation | 70.6 [69.8, 71.6] | 61.9 [61.1, 63.4] | 0.88× (loss) | 1,787 [1,756, 1,794] | 3,048 [3,007, 3,107] | 1.71× |
| ML-KEM-768 exchange | 190.7 [186.4, 198.5] | 152.3 [149.4, 160.7] | 0.80× (loss) | 5,000 [4,956, 5,021] | 7,998 [7,860, 8,073] | 1.60× |
| ML-KEM-768 key preparation | 35.4 [35.1, 37.1] | 33.2 [32.8, 34.7] | 0.94× (loss) | 1,084 [1,074, 1,096] | 1,926 [1,895, 1,935] | 1.78× |
| ML-KEM-768 encapsulation with kept key | 24.3 [24.2, 25.7] | 14.0 [14.0, 14.7] | 0.58× (loss) | 553.8 [539.9, 555.6] | 572.4 [569.5, 593.5] | 1.03× |
| ML-KEM-768 decapsulation with kept key | 70.6 [70.0, 75.2] | 26.1 [26.0, 27.4] | 0.37× (loss) | 1,815 [1,774, 1,837] | 1,138 [1,118, 1,155] | 0.63× (loss) |
| ML-KEM-1024 key generation | 90.2 [88.2, 93.9] | 60.5 [60.0, 63.3] | 0.67× (loss) | 2,449 [2,434, 2,464] | 3,820 [3,800, 3,854] | 1.56× |
| ML-KEM-1024 encapsulation | 92.5 [91.5, 94.8] | 74.4 [73.9, 77.7] | 0.80× (loss) | 2,550 [2,536, 2,607] | 3,954 [3,923, 4,043] | 1.55× |
| ML-KEM-1024 decapsulation | 105.9 [105.3, 106.5] | 92.6 [91.5, 92.7] | 0.87× (loss) | 2,722 [2,711, 2,858] | 4,722 [4,659, 4,874] | 1.73× |
| ML-KEM-1024 exchange | 290.0 [285.3, 291.4] | 236.1 [229.0, 236.4] | 0.81× (loss) | 7,734 [7,610, 7,749] | 12,498 [12,482, 12,557] | 1.62× |
| ML-KEM-1024 key preparation | 58.5 [58.1, 58.7] | 55.5 [54.9, 56.3] | 0.95× (loss) | 1,775 [1,767, 1,777] | 3,201 [3,171, 3,206] | 1.80× |
| ML-KEM-1024 encapsulation with kept key | 33.8 [33.5, 34.9] | 18.1 [17.9, 18.4] | 0.54× (loss) | 715.6 [714.8, 725.4] | 722.6 [722.3, 727.0] | tie |
| ML-KEM-1024 decapsulation with kept key | 107.3 [105.1, 109.9] | 33.4 [33.0, 34.3] | 0.31× (loss) | 2,701 [2,668, 2,733] | 1,430 [1,422, 1,433] | 0.53× (loss) |

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 302.0 [299.8, 302.4] | 89.5 [89.4, 90.9] | 0.30× (loss) | 5,718 [5,712, 5,728] | 5,931 [5,916, 5,948] | 1.04× |
| ML-DSA-44 signing | 391.8 [386.9, 392.2] | 214.3 [211.2, 214.7] | 0.55× (loss) | 8,172 [8,159, 8,184] | 10,854 [10,840, 10,974] | 1.33× |
| ML-DSA-44 verification | 140.9 [138.3, 143.3] | 103.4 [100.7, 105.7] | 0.73× (loss) | 3,491 [3,478, 3,510] | 5,670 [5,650, 5,684] | 1.62× |
| ML-DSA-44 signing with kept key | 386.1 [381.7, 403.1] | 126.9 [126.6, 130.1] | 0.33× (loss) | 8,216 [8,158, 8,223] | 6,215 [6,171, 6,216] | 0.76× (loss) |
| ML-DSA-44 key preparation | 107.2 [105.8, 109.5] | 79.1 [78.7, 81.4] | 0.74× (loss) | 2,714 [2,707, 2,769] | 4,654 [4,572, 4,735] | 1.71× |
| ML-DSA-44 verification with kept key | 45.5 [44.6, 47.0] | 22.9 [22.9, 23.8] | 0.50× (loss) | 761.9 [755.9, 766.5] | 899.3 [897.1, 929.9] | 1.18× |
| ML-DSA-65 key generation | 456.2 [445.0, 463.4] | 159.7 [155.7, 164.6] | 0.35× (loss) | 9,059 [8,974, 9,126] | 10,517 [10,497, 10,600] | 1.16× |
| ML-DSA-65 signing | 919.2 [905.3, 951.1] | 451.9 [449.6, 475.2] | 0.49× (loss) | 18,526 [18,452, 18,553] | 23,183 [23,100, 23,317] | 1.25× |
| ML-DSA-65 verification | 236.4 [227.2, 239.0] | 178.3 [174.1, 179.4] | 0.75× (loss) | 5,778 [5,760, 5,809] | 9,571 [9,526, 9,653] | 1.66× |
| ML-DSA-65 signing with kept key | 935.9 [935.6, 961.7] | 303.2 [298.5, 309.8] | 0.32× (loss) | 18,613 [18,458, 18,640] | 14,939 [14,777, 15,024] | 0.80× (loss) |
| ML-DSA-65 key preparation | 198.1 [193.5, 198.2] | 148.3 [146.9, 148.4] | 0.75× (loss) | 4,896 [4,892, 4,969] | 8,467 [8,431, 8,592] | 1.73× |
| ML-DSA-65 verification with kept key | 56.6 [55.9, 58.3] | 27.1 [26.4, 27.1] | 0.48× (loss) | 881.7 [879.3, 908.8] | 1,031 [1,023, 1,051] | 1.17× |
| ML-DSA-87 key generation | 719.5 [708.7, 723.9] | 271.3 [265.9, 274.9] | 0.38× (loss) | 14,541 [14,353, 14,549] | 17,773 [17,713, 17,970] | 1.22× |
| ML-DSA-87 signing | 840.1 [833.6, 890.1] | 491.5 [482.8, 502.3] | 0.59× (loss) | 18,058 [17,828, 18,078] | 25,675 [25,506, 25,818] | 1.42× |
| ML-DSA-87 verification | 394.8 [390.5, 398.6] | 303.1 [303.0, 308.9] | 0.77× (loss) | 9,996 [9,938, 10,036] | 16,793 [16,788, 16,837] | 1.68× |
| ML-DSA-87 signing with kept key | 850.7 [843.6, 863.0] | 215.5 [213.8, 215.5] | 0.25× (loss) | 17,949 [17,911, 18,025] | 10,555 [10,538, 10,621] | 0.59× (loss) |
| ML-DSA-87 key preparation | 353.0 [347.0, 353.5] | 261.9 [260.3, 265.3] | 0.74× (loss) | 8,964 [8,836, 8,989] | 15,503 [15,346, 15,513] | 1.73× |
| ML-DSA-87 verification with kept key | 75.9 [74.1, 77.5] | 35.2 [35.0, 35.2] | 0.46× (loss) | 1,170 [1,159, 1,187] | 1,374 [1,348, 1,381] | 1.17× |

Against its own plain calls on x64, a prepared ML-KEM encapsulation takes 0.28 to 0.44 times
as long interpreted and 0.37 to 0.56 native, and preparing 0.55 to 0.70 and 0.47 to 0.63
times as long as one encapsulation. Preparing and one prepared call cost 0.98 to 1.03 times
one plain call in both modes, as on the M1. A prepared ML-DSA verification takes 0.12 to
0.22 times as long as a plain one interpreted and 0.19 to 0.32 native, and preparing 0.76 to
0.90 times as long as one verification.

Interpreted, Munire's prepared keys lead the reference's kept objects by 1.17 times for
ML-KEM-512 and 1.03 times for ML-KEM-768, tie for ML-KEM-1024, and lead by 1.17 to 1.18 times
for ML-DSA. Munire prepares a key 1.71 to 1.80 times as fast. Every plain call now leads
interpreted: ML-KEM by 1.49 to 1.73 times and ML-DSA by 1.04 to 1.68 times, against 1.40 to
1.60 and 0.97 to 1.48 before the public squeeze. The reference's kept objects still beat
Munire's plain decapsulation and signing, at 0.53 to 0.81 times Munire's time interpreted.
Native, the reference leads every row: kept keys at 0.46 to 0.58 times Munire's time and
preparation at 0.74 to 0.95 times.

## ML-KEM

### Eight-candidate sampling and Keccak parity

Pinned Windows x64, standalone Luau `-O2`, three fresh processes per mode.
Each cell gives the median of the process medians [minimum, maximum] in microseconds.
The ratio is previous time divided by current time. The six `mlkem-paired-x64-*.csv`
files under `benchmarks/results` also include within-process quartiles.

Run `benchmarks/mlkem-differential.luau -a 301 - ../build/scratch/kem-opt/before/MlKem`
with `--codegen` and 31 rounds interpreted through `benchmarks/pinned.ps1`.
The previous module path selects the local snapshot of both MlKem and Sha3.
Before timing, both revisions must agree on keys, ciphertexts, shared secrets
and implicit rejection. The usual rbx-cryptography checks also run. An exchange
times the three deterministic kernels on fixed inputs. It excludes caller-facing
argument checks and random draws. Neither implementation caches the matrix.

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 40.4 [40.2, 40.6] | 39.0 [38.9, 39.5] | 1.036x | 1,480.2 [1,466.7, 1,492.2] | 1,398.3 [1,383.9, 1,401.9] | 1.059x |
| ML-KEM-512 encapsulation | 40.0 [39.7, 41.1] | 38.5 [38.2, 39.3] | 1.039x | 1,491.8 [1,471.6, 1,503.0] | 1,417.5 [1,396.2, 1,419.3] | 1.052x |
| ML-KEM-512 decapsulation | 49.1 [48.1, 50.1] | 47.7 [46.4, 48.9] | 1.029x | 1,596.5 [1,595.9, 1,599.5] | 1,520.8 [1,514.6, 1,527.5] | 1.050x |
| ML-KEM-512 exchange | 130.5 [129.9, 130.6] | 125.6 [124.7, 125.9] | 1.039x | 4,600.2 [4,584.1, 4,620.3] | 4,370.0 [4,333.6, 4,374.1] | 1.053x |
| ML-KEM-768 key generation | 63.3 [62.8, 63.4] | 59.1 [58.9, 59.3] | 1.071x | 2,444.7 [2,402.8, 2,445.3] | 2,297.8 [2,248.9, 2,299.1] | 1.064x |
| ML-KEM-768 encapsulation | 65.1 [64.7, 66.4] | 61.1 [60.7, 62.3] | 1.065x | 2,504.8 [2,497.6, 2,539.6] | 2,369.1 [2,361.4, 2,403.3] | 1.057x |
| ML-KEM-768 decapsulation | 77.3 [76.3, 77.5] | 73.0 [72.1, 73.1] | 1.059x | 2,692.2 [2,663.2, 2,708.9] | 2,546.1 [2,541.1, 2,552.9] | 1.057x |
| ML-KEM-768 exchange | 208.6 [207.5, 210.4] | 195.0 [194.1, 197.5] | 1.070x | 7,642.4 [7,612.5, 7,676.2] | 7,236.9 [7,200.0, 7,260.3] | 1.056x |
| ML-KEM-1024 key generation | 101.0 [99.4, 101.3] | 93.3 [91.6, 93.5] | 1.083x | 3,832.2 [3,824.9, 3,888.1] | 3,602.1 [3,577.8, 3,657.4] | 1.064x |
| ML-KEM-1024 encapsulation | 102.0 [101.0, 103.3] | 94.9 [94.1, 95.5] | 1.075x | 3,989.3 [3,930.9, 4,006.0] | 3,764.7 [3,722.9, 3,803.1] | 1.060x |
| ML-KEM-1024 decapsulation | 117.3 [116.0, 118.0] | 109.3 [108.0, 109.4] | 1.073x | 4,231.3 [4,201.1, 4,233.2] | 3,967.0 [3,959.3, 4,033.8] | 1.067x |
| ML-KEM-1024 exchange | 319.6 [315.2, 327.7] | 298.0 [292.4, 304.2] | 1.072x | 12,003.3 [11,988.7, 12,549.1] | 11,304.3 [11,293.5, 11,887.6] | 1.062x |

Each operation uses 1,522 fewer bytes of polynomial workspace. The shared Keccak
round uses a five-input XOR and keeps just two theta corrections in locals. See
[the sampling bounds](../docs/DESIGN.md#ml-kem).

The Keccak change also affects SHA-3, SHAKE and KMAC. Both kernels produced identical output
before timing. The sponge was measured at rates 72, 136 and 168 on 64-byte, 1 KiB and 64 KiB
inputs, pinned, with three fresh processes per mode and 300 ms samples alternating between the
kernels. Each figure is the median before-over-after ratio, with the range across the three
processes in brackets:

| Input | Native | Interpreted |
| --- | ---: | ---: |
| 64 bytes | 1.011x to 1.026x [1.007, 1.035] | 1.062x to 1.065x [1.051, 1.068] |
| 1 KiB | 0.992x to 0.999x [0.985, 1.004] | 1.059x to 1.066x [1.058, 1.073] |
| 64 KiB | 0.989x to 0.996x [0.987, 0.997] | 1.060x to 1.068x [1.056, 1.068] |

Interpreted hashing is about 6% faster at every size. Native hashing of short inputs is 1% to
3% faster. Native hashing of long inputs is about 1% slower, for example 334.0 µs instead of
330.4 µs for 64 KiB of SHA3-256. All three processes show that slowdown, so it is not
measurement noise.

### Reference comparison before the sampling change

`benchmarks/mlkem-differential.luau` first checks that Munire and the reference agree in
both directions for 16 keys per parameter set: each library's keys are encapsulated by the
other and decapsulated by the first, and both give the same implicit-rejection secret for a
damaged ciphertext. It then times one call at a time, rotating the order of the libraries
every round. Windows x64, Core i7-12700F, pinned, Luau 0.751.0 at `-O2`, three fresh
processes per mode, 61 rounds native and 15 interpreted. Each cell is the median of the three
process medians, in µs, with the lowest and highest of the three in brackets
([raw data](results/mlkem-x64-native-1.csv), [2](results/mlkem-x64-native-2.csv),
[3](results/mlkem-x64-native-3.csv), [interpreted](results/mlkem-x64-interpreted-1.csv),
[2](results/mlkem-x64-interpreted-2.csv), [3](results/mlkem-x64-interpreted-3.csv)).

The reference's encapsulation and decapsulation keys expand the public matrix once and keep
it. Munire keeps no key material between calls, so these rows build the reference's key
objects inside the timed call, as a single exchange does. An *exchange* is key generation,
encapsulation and decapsulation.

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 key generation | 40.6 [40.0, 45.1] | 24.7 [24.6, 27.4] | 0.61× (loss) | 1,461 [1,453, 1,476] | 1,431 [1,419, 1,435] | 0.98× (tie) |
| ML-KEM-512 encapsulation | 40.9 [40.3, 44.9] | 27.7 [27.3, 30.7] | 0.68× (loss) | 1,461 [1,444, 1,474] | 1,432 [1,403, 1,437] | 0.98× (tie) |
| ML-KEM-512 decapsulation | 49.2 [48.3, 52.3] | 37.1 [36.7, 40.0] | 0.75× (loss) | **1,569** [1,556, 1,579] | 1,800 [1,769, 1,853] | 1.15× |
| ML-KEM-512 exchange | 135.8 [135.4, 153.1] | 95.9 [95.4, 109.6] | 0.71× (loss) | **4,514** [4,463, 4,591] | 4,697 [4,665, 4,743] | 1.04× |
| ML-KEM-768 key generation | 64.4 [62.9, 65.9] | 39.3 [38.7, 40.2] | 0.61× (loss) | 2,385 [2,367, 2,418] | 2,321 [2,321, 2,356] | 0.97× (tie) |
| ML-KEM-768 encapsulation | 65.7 [65.1, 66.2] | 50.2 [47.9, 51.9] | 0.76× (loss) | 2,494 [2,429, 2,498] | 2,419 [2,373, 2,435] | 0.97× (tie) |
| ML-KEM-768 decapsulation | 78.8 [75.4, 79.8] | 63.9 [63.1, 66.6] | 0.81× (loss) | **2,642** [2,568, 2,702] | 2,955 [2,944, 3,004] | 1.12× |
| ML-KEM-768 exchange | 205.8 [198.4, 208.6] | 154.1 [152.2, 156.3] | 0.75× (loss) | **7,495** [7,338, 7,565] | 7,706 [7,593, 7,781] | 1.03× (tie) |
| ML-KEM-1024 key generation | 103.2 [99.7, 104.4] | 61.4 [60.1, 63.3] | 0.59× (loss) | 3,784 [3,765, 3,861] | 3,692 [3,661, 3,733] | 0.98× (tie) |
| ML-KEM-1024 encapsulation | 102.4 [98.3, 104.1] | 76.0 [73.4, 76.7] | 0.74× (loss) | 3,909 [3,868, 4,000] | 3,855 [3,725, 3,873] | 0.99× (tie) |
| ML-KEM-1024 decapsulation | 114.5 [112.4, 116.2] | 91.0 [90.3, 92.8] | 0.79× (loss) | **4,070** [3,998, 4,143] | 4,542 [4,453, 4,724] | 1.12× |
| ML-KEM-1024 exchange | 309.5 [303.8, 319.7] | 231.0 [223.1, 231.6] | 0.75× (loss) | **11,828** [11,598, 11,833] | 11,949 [11,935, 12,184] | 1.01× (tie) |

- **Interpreted**, as Roblox clients run code, the two are level, and Munire's decapsulation
  is 12–15% faster. About six sevenths of the time is the Keccak permutation, which both
  libraries run at about the same speed there.
- **Native**, the reference leads by a third. Its permutation is about 15% faster natively,
  and it reads noise and matrix samples straight from the Keccak state, where Munire calls
  its SHA-3 module, which costs about 0.3 µs more per call.
- **Kept keys.** Reusing its key objects, the reference encapsulates in 11.8, 14.3 and 18.4 µs
  natively and 506, 559 and 715 µs interpreted, 2.3 to 5.4 times as fast as its own one-shot
  calls. Munire's rules exclude keeping expanded key material between calls.
- **Sensation Hub's older copy** of rbx-cryptography's ML-KEM gives identical results. Its
  ML-KEM-512 exchange took 739 µs [734, 823] natively, 5.4 times as long as Munire's, and
  4,598 µs [4,563, 4,691] interpreted, level with Munire. Under Lune 0.11.2, which compiles
  `--!native` modules, it took 0.74 ms against Munire's 0.13 ms.
- **Size.** Through Munire's Darklua configuration, `MlKem.luau` and `Sha3.luau` together
  were 44.3 KB before KMAC, and the older copy's 16 files are 99.4 KB.

## ML-DSA and additional hashes

### Merged transforms and branchless sampling

Windows x64, standalone Luau `-O2`, pinned with `benchmarks/pinned.ps1`, three fresh
processes per mode, 41 rounds native and 15 interpreted. Times are microseconds, the
median of the three process medians [minimum, maximum]. The ratio is previous time divided
by current time. Before timing, each process checks that the previous module and
rbx-cryptography give the same keys and signatures. Run
`benchmarks/mldsa-differential.luau -a 41 ../build/scratch/dsa-opt2/before/MlDsa`. The
baseline is the uncommitted source with MlDsa SHA-256
`4d1e2b0d65a681ad388cf8a4605485f47a932cfa25e6d9c8747c7bd7bc8759c6`. The
`mldsa-transform-x64-*.csv` files include quartiles.

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 334.2 [333.7, 340.6] | 305.4 [301.9, 310.4] | 1.094x | 8,151.2 [8,049.9, 8,207.7] | 7,798.4 [7,683.9, 7,868.5] | 1.045x |
| ML-DSA-44 signing | 518.7 [503.0, 524.5] | 402.5 [389.9, 407.8] | 1.289x | 11,181.4 [11,011.0, 11,338.0] | 11,012.2 [10,774.3, 11,088.9] | 1.015x |
| ML-DSA-44 verification | 160.4 [159.1, 168.0] | 145.3 [144.5, 152.6] | 1.104x | 5,269.0 [5,260.8, 5,334.0] | 5,218.7 [5,218.4, 5,279.4] | 1.010x |
| ML-DSA-65 key generation | 498.4 [493.2, 507.4] | 457.7 [457.2, 462.0] | 1.089x | 13,062.6 [12,860.4, 13,285.2] | 12,580.5 [12,421.9, 12,779.2] | 1.038x |
| ML-DSA-65 signing | 1,230.2 [1,216.2, 1,244.0] | 933.0 [920.1, 953.6] | 1.319x | 24,649.3 [24,615.0, 25,138.2] | 23,942.6 [23,853.7, 24,391.6] | 1.030x |
| ML-DSA-65 verification | 260.0 [257.3, 264.4] | 237.1 [233.1, 237.1] | 1.097x | 8,942.8 [8,936.0, 9,419.2] | 8,903.7 [8,837.4, 9,384.9] | 1.004x |
| ML-DSA-87 key generation | 783.8 [773.6, 787.6] | 714.4 [710.3, 718.7] | 1.097x | 21,368.9 [21,205.3, 22,693.8] | 20,844.1 [20,759.8, 21,630.0] | 1.025x |
| ML-DSA-87 signing | 1,047.4 [1,044.0, 1,077.4] | 846.7 [840.9, 878.5] | 1.237x | 25,794.6 [25,437.3, 25,835.5] | 25,073.1 [24,972.9, 25,398.3] | 1.029x |
| ML-DSA-87 verification | 434.4 [425.5, 438.8] | 395.0 [392.8, 399.5] | 1.100x | 15,799.4 [15,736.3, 15,930.4] | 15,692.4 [15,654.6, 15,753.8] | 1.007x |

The changes:

- **Transforms.** Three butterfly layers of each forward pass run as one linear map with
  combined zetas and one reduction per output. Twiddle tables are doubles. Signing feeds
  the coefficient-wise product straight into the inverse transform. The inverse's second
  pass skips the reductions its bounds do not need. A single forward transform went from
  1.78 to 0.90 µs native and 20.9 to 19.1 µs interpreted. The inverse went from 1.95 to 1.07 µs
  and 24.0 to 22.4 µs. Outputs are bit-identical.
- **Matrix sampling** decodes eight candidates from six words and writes them without a
  branch: 1.04 times as fast for native verification.
- **Bounded sampling** decodes two candidates per byte. Its compaction carries a word
  between steps for short strides, at the same offsets: about 1.1 times as fast native and
  1.08 interpreted.
- **The signing challenge** lives in 16 locals with mask-selected updates, in place of a
  scratch buffer: 1.05 times as fast for native signing. One fewer buffer holds a secret.

Interpreted, Keccak is 65% to 88% of the time, so these changes gain 0.4% to 4.5% there.
Early exit from rejected signing attempts and variable-time secret sampling would gain
more. Both would break Munire's rule that no branch depends on a secret, so they were left
out.

Against rbx-cryptography 6.1.0, run the same way without a previous module path
(`mldsa-reference-x64-*.csv`). The reference rebuilds its signer or verifier in each
call, as Munire does. With kept keys, its rows are in the CSV files. *Lead* is the
reference's time over Munire's, so above 1 favours Munire, and a lead within 3% is a tie.

| Operation | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 302.9 [301.5, 305.2] | 91.4 [91.0, 92.3] | 0.30x | 7,708.1 [7,663.8, 8,037.5] | 5,722.4 [5,708.3, 5,879.7] | 0.74x |
| ML-DSA-44 signing | 393.4 [390.4, 397.5] | 216.7 [216.0, 216.9] | 0.55x | 10,787.4 [10,755.1, 10,989.3] | 10,513.0 [10,428.4, 10,774.7] | 0.97x (tie) |
| ML-DSA-44 verification | 141.7 [139.9, 142.6] | 104.7 [101.9, 105.0] | 0.74x | 5,212.0 [5,117.2, 5,263.1] | 5,436.2 [5,394.6, 5,494.9] | 1.04x |
| ML-DSA-65 key generation | 448.8 [447.2, 449.7] | 159.2 [158.7, 160.1] | 0.35x | 12,522.7 [12,496.2, 12,795.0] | 10,216.0 [10,191.1, 10,350.0] | 0.82x |
| ML-DSA-65 signing | 928.0 [913.6, 946.4] | 454.7 [451.3, 463.2] | 0.49x | 23,927.9 [23,910.4, 24,048.9] | 22,688.5 [22,539.7, 22,749.7] | 0.95x |
| ML-DSA-65 verification | 230.3 [224.9, 246.2] | 174.7 [174.7, 185.5] | 0.76x | 8,900.3 [8,871.8, 8,931.4] | 9,416.6 [9,309.8, 9,431.9] | 1.06x |
| ML-DSA-87 key generation | 708.1 [699.0, 712.2] | 269.1 [268.5, 269.7] | 0.38x | 20,711.9 [20,582.6, 20,942.7] | 17,580.6 [17,542.5, 17,709.5] | 0.85x |
| ML-DSA-87 signing | 841.0 [831.5, 854.8] | 485.9 [482.2, 487.3] | 0.58x | 24,919.3 [24,871.1, 24,991.7] | 25,099.8 [25,042.7, 25,264.5] | 1.01x (tie) |
| ML-DSA-87 verification | 390.1 [387.5, 391.5] | 298.5 [296.3, 299.1] | 0.77x | 15,605.9 [15,479.6, 15,642.7] | 16,444.0 [16,343.7, 16,592.8] | 1.05x |

Interpreted, Munire now leads verification by 4% to 6% and ties signing for ML-DSA-44 and
ML-DSA-87. ML-DSA-65 signing takes 5% longer than the reference, and key generation takes
18% to 35% longer. Native code still takes 1.3 to 3.3 times as long. Most of the remaining gap comes
from fixed-work private sampling, full work on rejected signing attempts, and the
reference's faster native Keccak.

### Packed sampling and fused signing

The paired measurements below compare the optimized module with the implementation
immediately before this pass. Windows x64, standalone Luau `-O2`, pinned with
`benchmarks/pinned.ps1`. Times are microseconds, median of three process medians
[minimum, maximum]. Ratios divide previous time by current time. Treat differences
within 3% or overlapping spreads as ties. Interpreted verification tied on all sets.

Before timing, each process checks agreement with the previous module and
rbx-cryptography, including the exact signing inputs used for the paired run.
The fixed message and randomness hold the retry count constant for each set.
The measurements exclude random generation and do not describe tail latency.
Use `benchmarks/mldsa-differential.luau -a 41 ../build/scratch/dsa-opt/before/MlDsa`
with `--codegen` and 15 rounds interpreted. The local baseline is a snapshot of
the uncommitted source with MlDsa SHA-256
`42e1cb7b6b5476430dc7aeacd2fc4a72e68def8277ad9a73dbb5f258e41aee45`.
The six `mldsa-paired-x64-*.csv` files under `benchmarks/results` include quartiles.

| Operation | Native before | Native after | Ratio | Interpreted before | Interpreted after | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 439.1 [437.5, 456.7] | 342.0 [341.2, 348.7] | 1.284x | 10,162.7 [10,105.7, 10,167.2] | 8,374.7 [8,337.3, 8,507.6] | 1.214x |
| ML-DSA-44 signing | 587.4 [580.5, 642.6] | 519.9 [506.5, 552.5] | 1.130x | 12,253.1 [12,191.5, 12,262.0] | 11,574.5 [11,539.2, 11,667.9] | 1.059x |
| ML-DSA-44 verification | 183.1 [182.0, 196.3] | 161.3 [159.9, 170.1] | 1.135x | 5,714.7 [5,710.8, 5,755.5] | 5,624.2 [5,619.3, 5,720.0] | 1.016x |
| ML-DSA-65 key generation | 643.2 [626.9, 696.8] | 498.5 [490.2, 554.3] | 1.290x | 16,096.2 [15,965.3, 16,137.7] | 13,558.3 [13,520.8, 13,684.7] | 1.187x |
| ML-DSA-65 signing | 1,427.6 [1,412.9, 1,519.3] | 1,217.4 [1,203.6, 1,305.1] | 1.173x | 27,568.5 [27,538.4, 28,004.2] | 26,116.9 [25,742.8, 26,120.4] | 1.056x |
| ML-DSA-65 verification | 292.0 [286.2, 311.9] | 260.7 [255.0, 274.2] | 1.120x | 9,740.5 [9,699.8, 10,451.5] | 9,800.1 [9,559.2, 10,314.5] | 0.994x |
| ML-DSA-87 key generation | 976.2 [970.3, 1,013.2] | 787.5 [787.1, 807.1] | 1.240x | 25,908.4 [25,745.6, 26,052.0] | 22,350.6 [22,308.5, 22,914.4] | 1.159x |
| ML-DSA-87 signing | 1,207.6 [1,196.2, 1,216.6] | 1,059.5 [1,049.0, 1,071.4] | 1.140x | 27,980.2 [27,942.0, 29,265.8] | 27,487.7 [26,731.9, 27,809.5] | 1.018x |
| ML-DSA-87 verification | 477.6 [471.4, 509.0] | 438.4 [434.1, 454.8] | 1.089x | 17,033.7 [16,878.8, 17,509.8] | 17,017.6 [16,673.6, 17,134.3] | 1.001x |

ML-DSA-65 uses 32 KiB less scratch for signing and 12 KiB less for verification.
These are differences in allocated polynomial storage, excluding GC and allocator
overhead. The private challenge scan touches 16 words per swap, down from 64.
See [the design](../docs/DESIGN.md#signing-workspace-and-hints).

### Reference comparison before packed sampling

The following reference comparison, combined import measurements and module sizes
were recorded before the paired optimization above.

Windows x64 standalone Luau `-O2`, pinned with `benchmarks/pinned.ps1`. Times in
microseconds are medians of three fresh process medians [minimum, maximum].
The CSV files also give within-process quartiles. Run `mldsa-differential.luau -a 15`
and `hashes2-differential.luau -a 9 25` under `luau -O2` with and without `--codegen`.
Raw files in `benchmarks/results` start with `mldsa-x64-` and `hashes2-x64-`.

For each set, eight seeded keys and deterministic and hedged signatures matched
rbx-cryptography 6.1.0. Both libraries verified each other's signatures and rejected
damage. Timings use a fixed 100-byte message, eight-byte context and fixed random input
per set, excluding random generation. This holds retry counts constant. Real signing
latency varies with retries. The reference reconstructs its signer or verifier unless
the row says kept key. Munire always takes serialized keys. Private sampling and
full scans add work. The reference leads on ML-DSA-65 in both modes.

Comparable hash and MAC outputs were checked for equality before timing.
The reference has no BLAKE2b. Python interoperability covers that algorithm.

| Operation | Native Munire | Native reference | Interpreted Munire | Interpreted reference |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 key generation | 432.80 [429.90, 454.40] | 93.00 [91.90, 96.20] | 10,237.00 [10,225.00, 10,333.10] | 5,838.30 [5,838.10, 5,856.50] |
| ML-DSA-44 signing | 598.40 [586.50, 598.90] | 221.20 [218.70, 223.30] | 12,307.80 [12,270.90, 12,481.90] | 10,557.70 [10,476.90, 10,671.60] |
| ML-DSA-44 verification | 184.40 [181.60, 186.60] | 105.00 [104.80, 109.90] | 5,737.70 [5,659.80, 5,767.40] | 5,541.40 [5,424.60, 5,570.30] |
| ML-DSA-44 signing with kept key | 593.50 [593.00, 595.40] | 133.60 [129.70, 135.20] | 12,245.40 [12,231.50, 12,297.30] | 6,113.00 [6,079.60, 6,162.80] |
| ML-DSA-44 verification with kept key | 180.70 [178.70, 182.40] | 23.40 [23.30, 23.70] | 5,675.30 [5,650.60, 5,676.20] | 894.90 [894.60, 907.10] |
| ML-DSA-65 key generation | 633.90 [622.20, 650.80] | 161.30 [160.40, 162.30] | 15,908.20 [15,809.70, 16,008.00] | 10,271.00 [10,186.70, 10,289.20] |
| ML-DSA-65 signing | 1,440.60 [1,405.30, 1,445.60] | 454.50 [453.40, 466.70] | 27,585.60 [27,333.50, 28,708.20] | 22,822.20 [22,778.00, 24,166.70] |
| ML-DSA-65 verification | 294.40 [287.40, 295.30] | 176.70 [173.60, 186.10] | 9,827.00 [9,692.40, 10,000.70] | 9,458.20 [9,444.80, 9,755.60] |
| ML-DSA-65 signing with kept key | 1,425.30 [1,402.00, 1,430.00] | 302.80 [300.10, 308.60] | 27,741.10 [27,500.50, 27,789.50] | 14,703.40 [14,665.30, 14,776.10] |
| ML-DSA-65 verification with kept key | 289.60 [283.10, 290.00] | 27.60 [27.20, 27.90] | 9,808.10 [9,673.20, 9,878.80] | 1,054.60 [1,031.30, 1,069.70] |
| ML-DSA-87 key generation | 951.50 [942.80, 980.60] | 267.90 [265.00, 275.60] | 25,673.40 [25,668.50, 25,907.20] | 17,496.10 [17,484.40, 17,700.20] |
| ML-DSA-87 signing | 1,204.80 [1,204.30, 1,205.80] | 490.70 [489.60, 493.40] | 27,930.80 [27,794.60, 28,078.10] | 25,609.10 [25,202.40, 25,643.00] |
| ML-DSA-87 verification | 473.90 [470.20, 483.00] | 304.10 [299.50, 311.80] | 17,174.00 [16,853.40, 18,359.90] | 16,697.30 [16,663.70, 17,544.80] |
| ML-DSA-87 signing with kept key | 1,195.10 [1,191.60, 1,196.70] | 218.90 [216.50, 223.60] | 28,485.20 [28,242.30, 30,755.30] | 10,810.20 [10,736.60, 11,292.00] |
| ML-DSA-87 verification with kept key | 474.10 [464.90, 484.80] | 36.90 [36.60, 37.30] | 17,741.90 [17,060.40, 18,043.90] | 1,423.70 [1,365.40, 1,429.70] |
| SHA-224 64 B | 0.49 [0.49, 0.50] | 0.46 [0.45, 0.47] | 17.53 [17.38, 17.59] | 24.39 [24.01, 24.57] |
| SHA-384 64 B | 1.11 [1.10, 1.11] | 1.01 [1.01, 1.02] | 33.35 [33.12, 34.11] | 49.77 [49.11, 50.01] |
| BLAKE2b 64 B | 1.29 [1.28, 1.29] | — | 30.84 [30.48, 31.41] | — |
| BLAKE2b keyed 64 B | 2.44 [2.44, 2.47] | — | 61.25 [60.68, 61.90] | — |
| HMAC-SHA384 64 B | 4.07 [3.99, 4.10] | 4.25 [4.18, 4.26] | 135.08 [132.67, 136.39] | 199.95 [196.09, 201.99] |
| KMAC128 64 B | 3.14 [3.10, 3.24] | 2.62 [2.59, 2.66] | 141.97 [141.16, 144.48] | 135.67 [134.32, 135.83] |
| KMAC256 64 B | 3.15 [3.12, 3.17] | 2.66 [2.62, 2.71] | 142.99 [138.95, 145.64] | 138.29 [137.13, 138.62] |
| SHA-224 1024 B | 2.61 [2.59, 2.61] | 2.92 [2.91, 3.02] | 145.76 [142.42, 149.68] | 203.36 [198.62, 216.61] |
| SHA-384 1024 B | 7.44 [7.36, 7.45] | 8.00 [7.97, 8.23] | 300.62 [294.20, 301.46] | 436.07 [435.55, 450.80] |
| BLAKE2b 1024 B | 8.11 [7.90, 8.20] | — | 242.91 [241.24, 246.79] | — |
| BLAKE2b keyed 1024 B | 9.30 [9.28, 9.35] | — | 270.62 [269.98, 273.02] | — |
| HMAC-SHA384 1024 B | 10.32 [10.23, 10.41] | 11.28 [11.12, 11.44] | 394.95 [392.33, 396.64] | 587.24 [579.62, 593.85] |
| KMAC128 1024 B | 7.98 [7.90, 8.36] | 6.60 [6.48, 6.84] | 420.35 [419.95, 422.15] | 422.58 [422.08, 429.36] |
| KMAC256 1024 B | 8.57 [8.49, 9.62] | 7.15 [7.00, 7.47] | 462.10 [458.72, 467.43] | 473.37 [463.69, 475.16] |
| SHA-224 65536 B | 145.32 [144.94, 146.83] | 172.28 [170.17, 177.09] | 8,590.73 [8,564.33, 8,811.77] | 12,131.20 [12,009.57, 12,397.60] |
| SHA-384 65536 B | 402.42 [398.92, 414.88] | 447.16 [443.94, 457.83] | 17,735.75 [16,682.05, 17,736.40] | 26,091.30 [24,947.40, 26,124.60] |
| BLAKE2b 65536 B | 501.62 [496.49, 506.33] | — | 15,587.85 [15,332.10, 16,113.45] | — |
| BLAKE2b keyed 65536 B | 499.76 [493.95, 551.84] | — | 15,705.40 [15,419.20, 16,796.20] | — |
| HMAC-SHA384 65536 B | 409.12 [401.80, 420.00] | 453.59 [446.50, 472.15] | 16,992.05 [16,779.55, 17,175.00] | 25,240.20 [25,005.60, 25,283.90] |
| KMAC128 65536 B | 326.53 [325.83, 327.92] | 248.43 [246.78, 248.83] | 18,756.20 [18,520.25, 18,944.85] | 19,434.45 [19,138.25, 19,508.60] |
| KMAC256 65536 B | 375.61 [374.73, 384.13] | 291.11 [290.89, 296.13] | 22,408.95 [22,382.20, 23,064.30] | 23,264.40 [23,047.05, 23,617.15] |
| HKDF-SHA512 to 64 bytes | 8.14 [7.94, 8.21] | 7.85 [7.65, 8.13] | 271.28 [266.97, 273.47] | 394.27 [394.05, 395.56] |
| HKDF-SHA512 to 256 bytes | 14.07 [13.67, 14.18] | 13.73 [13.52, 13.75] | 466.21 [462.77, 468.89] | 696.06 [683.32, 698.88] |

Across 24 existing SHA-256, SHA-512, SHA-3, SHAKE and HMAC cases, the geometric
mean speed ratio against the pre-hash-change snapshot was 1.000 native and 0.997
interpreted. Individual ratios ranged from 0.989 to 1.014 and 0.975 to 1.011.

### Combined import cost

Nine launches per mode and configuration against `087810e`, median [Q1, Q3].
The [full run](results/pq-x64-startup.csv) used `startup.py --base 087810e --launches 9`.
The [Lite comparison](results/pq-lite-x64-startup.csv) used the same harness with the
original path ending in `/Lite` and only original and Lite enabled.

| Import | Before (ms) | After (ms) | Retained heap before and after |
| --- | ---: | ---: | ---: |
| Full native | 261.05 [259.95, 264.95] | 336.66 [335.93, 337.73] | 1,696 to 2,097 KiB |
| Full interpreted | 86.23 [86.04, 87.01] | 110.01 [109.69, 111.13] | 1,696 to 2,097 KiB |
| Lite native | 74.57 [73.94, 74.63] | 75.61 [75.12, 77.18] | 571 to 580 KiB |
| Lite interpreted | 25.79 [25.45, 26.49] | 25.58 [25.13, 25.93] | 571 to 580 KiB |

Lite still loads 11 modules. Its shared SHA-2 and HMAC modules grew.
Darklua output in bytes using the release configuration follows.

| Module | Source | Minified |
| --- | ---: | ---: |
| MlDsa | 77,735 | 56,171 |
| MlKem | 46,188 | 33,448 |
| Sha3 | 21,358 | 13,306 |
| Blake2b | 124,328 | 71,970 |
| Sha256 | 39,505 | 26,598 |
| Sha512 | 52,444 | 34,678 |
| Hmac | 20,939 | 11,956 |
| Input | 1,888 | 1,192 |
| init | 28,221 | 20,359 |

## Reading the results

- **Native code on x64.** Munire leads in SHA-256 and SHA-512 from 1 KiB, HMAC, HKDF,
  ChaCha20-Poly1305, BLAKE3 at 1 KiB, keyed BLAKE3 up to 1 KiB, AES-GCM at 64 bytes and X25519
  key agreement. The
  reference leads in SHA-3 and SHAKE, BLAKE3 at 64 KiB, AES-GCM from 1 KiB, Base64, the
  CSPRNG, Ed25519 and X25519 key generation.
- **Interpreted**, Munire leads in nearly every hash, MAC, KDF and cipher row. It trails in
  Base64, the CSPRNG and curve key generation and signing.
- **Apple Silicon is different.** SHA-256's native lead on x64 becomes a loss on arm64. See
  [Pass 13](PASS13.md#arm64-against-x64).
- Ed25519 verification is not like for like. Munire also checks that the public key and `R`
  have prime order. Curve code never looks up a table by a secret value; see
  [side channels](../docs/DESIGN.md#side-channels).
- Base64 trails in native code because Munire returns strings and keeps smaller decode
  tables. Both libraries reject the same inputs.
- The reference offers cipher and signer objects that keep a prepared key. These runs create
  one for each call, to do the same work as Munire.
- PBKDF2 has no counterpart in the reference. Its rows show what one call costs.
- Speed says nothing about security.

## Method

Every library must give the same bytes before it is timed. Each is then warmed up and
sampled in rounds that rotate which one goes first. The median averages the middle two
rounds. Ciphers include key setup, use a new nonce for each call and have no associated
data. The reference returns the tag separately, so its time includes joining it.

Rows of the same case from several processes are combined by the median of their medians.
Two libraries **tie** when their medians are within 3%, or when the difference is smaller
than the spread of either: the larger half interquartile range within a run, or half the
range of the medians between runs, both relative to the median (`benchmarks/report.py`).

On Windows, `benchmarks/pinned.ps1` pins each run, and every process it starts, to the
fastest cores with a job object, and checks that the affinity took effect. On macOS,
`benchmarks/run_macos.sh` keeps both libraries in the same processes, takes turns between
them and records the spread instead.

## Reproduce

Use a full Git checkout with Python 3.10+, Git and Rokit. From the Munire root, on an idle
machine, one run at a time:

```powershell
python benchmarks/prepare.py
$pin = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'benchmarks/pinned.ps1'
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a hash 15 100 primary none shared
powershell @pin luau -O2 benchmarks/compare.luau -a hash 15 100 primary none shared
python benchmarks/report.py <the CSV files of independent runs>
```

The groups are `hash`, `mac`, `aead`, `envelope`, `encoding`, `curve`, `random`, `xor`,
`checksum` and `stream`. `shared` keeps the rows the reference also has; leave it out for
PBKDF2 and the envelope. A snapshot of an earlier `src` under `build/`, in place of `none`,
adds a `checkpoint` column for paired comparisons.

On an Apple Silicon Mac, with the pinned tools native (not under Rosetta):

```sh
python3 benchmarks/prepare.py
benchmarks/run_macos.sh <label>        # 3 processes x 15 rounds, native and interpreted
python3 benchmarks/report.py benchmarks/results/<label>-native-*.csv
```

Startup, through fresh processes, eight launches per configuration by default:

```powershell
powershell @pin python benchmarks/startup.py --output <name>.csv
```

To publish new results, add their files to `benchmarks/publish.py`, then run
`python benchmarks/publish.py`. `python benchmarks/publish.py --check` fails if the
published files are out of date.

`prepare.py` puts the previous version, 0.1.0 and the reference in the ignored `build/`.
The reference is timed unmodified. Luau 0.748 rejects `@noinline`, so for the Apple Silicon
runs `prepare.py` still removed that attribute from its error-formatting helpers.

## Data

[`results/published.csv`](results/published.csv) has one row per platform, mode, operation
and size: the median time per call in nanoseconds and the relative spread for Munire and
the reference, the lead, the verdict, the number of processes and the raw files behind it.
[`results/published.meta.json`](results/published.meta.json) describes each platform, its
method and every raw file. The raw files are the CSV output of `compare.luau`, one per
process, next to their environment notes.

## Historical reports

Each report describes the code of its time. Later passes changed most of it.

| Report | What it covers |
| --- | --- |
| [Final pass](FINAL.md) | x64 qualification of Passes 13 and 14, the smaller import, PBKDF2 on x64 and AES-GCM cleanup tests |
| [Pass 14](PASS14.md) | Keyed BLAKE3, SHA-3, PBKDF2 and faster CSPRNG refills, on Apple Silicon |
| [Pass 13](PASS13.md) | Apple Silicon qualification and the CSPRNG |
| [Pass 12](PASS12.md) | Luau-shaped rewrites of AES-GCM, GHASH, HKDF and Base64, on x64 |
| [Pass 11](PASS11.md) | Security gate tests and kernel tuning |
| [Pass 10](PASS10.md) | Base64, HKDF and first measurements of the newer ciphers |
| [Pass 9](PASS9.md) | Split-challenge Ed25519 verification and prepared keys |
| [Pass 7](PASS7.md), [Pass 6](PASS6.md), [Pass 5](PASS5.md), [Curves](CURVES.md), [Rewrite](REWRITE.md) | Curve tables, signing and the curve rewrite |

## 0.1.0 release

These tables record the 0.1.0 release (commit `25a5991`) on the same Windows x64 machine,
with [native code](results/native.csv) and [interpreted](results/interpreted.csv). Units are
MiB/s or microseconds per call. *Previous* is
[83d25eb](https://github.com/struere/munire/tree/83d25eb3d1f404fb0e4c21a9cc9cc85c7dee62f4),
the last commit before 0.1.0.

### 0.1.0, native code

| Throughput in MiB/s, higher is better | Bytes | Previous | Munire | Reference |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 64 | 55.1 | **102** | 135 |
|  | 1,024 | 127 | **297** | 344 |
|  | 65,536 | 139 | **343** | 378 |
| SHA-512 | 64 | 29.0 | **30.2** | 61.9 |
|  | 1,024 | 66.4 | **73.8** | 126 |
|  | 65,536 | 78.1 | **86.5** | 143 |
| BLAKE2s | 64 | 33.2 | **119** | – |
|  | 1,024 | 41.3 | **439** | – |
|  | 65,536 | 41.3 | **540** | – |
| BLAKE3 | 64 | 167 | **377** | 383 |
|  | 1,024 | 213 | **757** | 857 |
|  | 65,536 | 193 | **603** | 954 |
| HMAC-SHA256 | 64 | 19.0 | **25.4** | – |
|  | 1,024 | 99.1 | **190** | – |
|  | 65,536 | 137 | **336** | – |
| ChaCha20-Poly1305 | 64 | 53.1 | **58.3** | 72.0 |
|  | 1,024 | 128 | **263** | 277 |
|  | 65,536 | 142 | **341** | 374 |
| AES-256-GCM | 64 | 9.3 | **18.6** | 26.8 |
|  | 1,024 | 28.1 | **39.6** | 87.4 |
|  | 65,536 | 34.4 | **82.5** | 156 |
| `decrypt` | 64 | – | **6.8** | – |
|  | 1,024 | – | **82.0** | – |
|  | 65,536 | – | **290** | – |
| Base64 | 64 | 25.5 | **239** | – |
|  | 1,024 | 26.8 | **508** | – |
|  | 65,536 | 27.2 | **602** | – |

| Microseconds per call, lower is better | Previous | Munire | Reference |
| --- | ---: | ---: | ---: |
| Ed25519 public key | 323 | **76.0** | 13.3 |
| Ed25519 sign | 677 | **173** | 29.7 |
| Ed25519 verify | 958 | **262** | 81.4 |
| X25519 public key | 356 | **71.7** | 12.1 |
| X25519 shared secret | 354 | **127** | 77.4 |

### 0.1.0, interpreted

| Throughput in MiB/s, higher is better | Bytes | Previous | Munire | Reference |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 64 | 4.5 | **3.7** | 2.4 |
|  | 1,024 | 9.2 | **7.2** | 4.8 |
|  | 65,536 | 9.9 | **7.6** | 5.1 |
| SHA-512 | 64 | 2.1 | **1.9** | 1.2 |
|  | 1,024 | 4.0 | **3.7** | 2.2 |
|  | 65,536 | 4.4 | **4.0** | 2.4 |
| BLAKE2s | 64 | 6.0 | **6.5** | – |
|  | 1,024 | 6.4 | **7.3** | – |
|  | 65,536 | 6.3 | **7.2** | – |
| BLAKE3 | 64 | 17.5 | **10.1** | 7.2 |
|  | 1,024 | 18.3 | **10.5** | 7.6 |
|  | 65,536 | 16.9 | **9.7** | 7.1 |
| HMAC-SHA256 | 64 | 1.8 | **1.4** | – |
|  | 1,024 | 7.5 | **6.1** | – |
|  | 65,536 | 9.7 | **7.6** | – |
| ChaCha20-Poly1305 | 64 | 3.6 | **3.5** | 2.9 |
|  | 1,024 | 6.9 | **7.1** | 5.7 |
|  | 65,536 | 7.5 | **7.8** | 6.1 |
| AES-256-GCM | 64 | 1.7 | **1.6** | 1.2 |
|  | 1,024 | 3.0 | **3.0** | 2.0 |
|  | 65,536 | 3.5 | **3.8** | 3.0 |
| `decrypt` | 64 | – | **0.4** | – |
|  | 1,024 | – | **3.7** | – |
|  | 65,536 | – | **7.6** | – |
| Base64 | 64 | 10.9 | **31.8** | – |
|  | 1,024 | 11.6 | **36.3** | – |
|  | 65,536 | 11.5 | **36.9** | – |

| Microseconds per call, lower is better | Previous | Munire | Reference |
| --- | ---: | ---: | ---: |
| Ed25519 public key | 1928 | **933** | 332 |
| Ed25519 sign | 3977 | **2006** | 780 |
| Ed25519 verify | 6189 | **3374** | 1540 |
| X25519 public key | 2392 | **874** | 272 |
| X25519 shared secret | 2399 | **1976** | 1688 |

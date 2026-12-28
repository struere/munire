# Pass 10

27–28 December 2026. Pass 10 measured the tree after `d1db964` for the first time,
added seven primitives and sped up four existing ones. [Pass 11](PASS11.md)
continues from its committed checkpoint `353251f`.

## Summary

- New primitives: ChaCha8/12-Poly1305 and raw ChaCha8/12/20 streams, Chaskey-12,
  Xoodyak, SPARKLE (Schwaemm256-128, Esch256) and Ascon (SP 800-232). Every one is
  checked against official vectors and an independent implementation in the gate.
- Base64 encoding is up to 2.1× faster natively. Strict decoding is up to 1.6×
  faster natively and faster in the interpreter too.
- AES-GCM is 6.5% faster at 64 KiB natively, from a 32 KiB GHASH byte table
  built and wiped per call.
- HKDF-SHA256 is 5% faster at 32 bytes and allocates 56% less.
- Ed25519 verification is 3.6% faster natively, from a shorter decoding root,
  one-hot table selection and paired encoding.
- Against rbx-cryptography, native code: 15 wins, 2 ties and 17 losses after
  these changes, against 16, 2 and 16 in the baseline. The difference is run
  noise on SHA-256 64 B and BLAKE3 64 KiB, whose code did not change. See the
  [Pass 11 baseline](PASS11.md#baseline).

27 December 2026. Windows 11 on a Core i7-12700F with standalone Luau 0.748.0 at
-O2, pinned with `benchmarks/pinned.ps1`. HEAD is `fa23c66`. Original is Munire
0.1.0. Reference is rbx-cryptography 6.1.0. The checkpoint snapshot is
`build/pass10/start`. Tables report one-shot calls. Signing derives the public
key, and verification decodes and validates the key on every call. Prepared-key
results are never substituted for one-shot results.

## Baseline

This draft records the current source against 0.1.0 and the reference. Commit
`d1db964` rewrote the symmetric primitives after the 0.1.0 tables in
[README.md](README.md). Curves were last reported in [PASS9.md](PASS9.md).

Each primary cell is the median of three process medians. Each process uses 15
rounds of at least 100 ms, rotating order, warmups, and a byte-equality check
before timing. Ratios measure throughput. Ties use the larger of 3% and the
observed spread. The 10% target is the reference median divided by 1.10, in the
same units as the native columns. HMAC and AEAD create a reference handle on
every call, matching Munire's per-call key setup. The reference returns the
AEAD tag separately, so its time includes joining it. Short-message screens,
changing keys, prepared keys, cold first calls, footprint and compiler
statistics are in `results/pass10-base-*.csv`.

### Ranked gap

Every operation and primary size that Munire shares with the reference, ranked
by native throughput ratio, worst first. Throughput rows are MiB/s. Other rows
are microseconds. Cold ratio is the native first call at 64 bytes, or the
curve first call. A dash means that first call was not measured.

| Operation | Bytes | Native Munire | Native reference | Native ratio | Interpreted ratio | Cold ratio | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base64 decode | 65,536 | 557 MiB/s | 1915 MiB/s | 0.29× (loss) | 0.93× (loss) | – | 1741 MiB/s |
| Base64 encode | 65,536 | 607 MiB/s | 2085 MiB/s | 0.29× (loss) | 0.64× (loss) | – | 1896 MiB/s |
| Base64 encode | 1,024 | 545 MiB/s | 1653 MiB/s | 0.33× (loss) | 0.64× (loss) | – | 1502 MiB/s |
| Base64 decode | 1,024 | 512 MiB/s | 1319 MiB/s | 0.39× (loss) | 0.92× (loss) | – | 1199 MiB/s |
| Base64 encode | 64 | 230 MiB/s | 464 MiB/s | 0.50× (loss) | 0.67× (loss) | 1.03× | 422 MiB/s |
| X25519 public key | | 22.52 µs | 12.37 µs | 0.55× (loss) | 0.56× (loss) | 1.58× | 11.24 µs |
| Ed25519 public key | | 24.61 µs | 13.73 µs | 0.56× (loss) | 0.62× (loss) | 1.52× | 12.48 µs |
| Base64 decode | 64 | 212 MiB/s | 375 MiB/s | 0.57× (loss) | 0.94× (loss) | – | 341 MiB/s |
| AES-256-GCM | 65,536 | 93.1 MiB/s | 160 MiB/s | 0.58× (loss) | 1.52× | – | 145 MiB/s |
| Ed25519 sign | | 45.79 µs | 29.81 µs | 0.65× (loss) | 0.75× (loss) | 1.51× | 27.10 µs |
| AES-256-GCM | 1,024 | 76.2 MiB/s | 96.2 MiB/s | 0.79× (loss) | 1.88× | – | 87.5 MiB/s |
| Ed25519 verify | | 100 µs | 81.67 µs | 0.82× (loss) | 1.00× (tie) | 0.83× | 74.25 µs |
| HKDF-SHA256 | 32 | 2.58 µs | 2.14 µs | 0.83× (loss) | 1.39× | – | 1.95 µs |
| HKDF-SHA256 | 256 | 6.50 µs | 5.81 µs | 0.89× (loss) | 1.38× | – | 5.28 µs |
| BLAKE3 | 64 | 325 MiB/s | 350 MiB/s | 0.93× (loss) | 1.35× | 10727× | 318 MiB/s |
| AES-256-GCM | 64 | 24.1 MiB/s | 25.1 MiB/s | 0.96× (loss) | 1.49× | 11.24× | 22.8 MiB/s |
| BLAKE3 | 65,536 | 869 MiB/s | 895 MiB/s | 0.97× (tie) | 1.38× | – | 813 MiB/s |
| SHA-512 | 64 | 56.6 MiB/s | 57.4 MiB/s | 0.99× (tie) | 1.44× | 0.64× | 52.1 MiB/s |
| SHA-256 | 64 | 133 MiB/s | 128 MiB/s | 1.04× | 1.40× | 0.75× | 116 MiB/s |
| BLAKE3 | 1,024 | 844 MiB/s | 797 MiB/s | 1.06× | 1.40× | – | 725 MiB/s |
| ChaCha20-Poly1305 | 65,536 | 441 MiB/s | 416 MiB/s | 1.06× | 1.22× | – | 378 MiB/s |
| HMAC-SHA512 | 64 | 15.2 MiB/s | 14.2 MiB/s | 1.07× | 1.46× | – | 12.9 MiB/s |
| X25519 shared secret | | 72.32 µs | 79.02 µs | 1.09× | 1.04× | – | 71.84 µs |
| SHA-512 | 1,024 | 128 MiB/s | 117 MiB/s | 1.09× | 1.46× | – | 107 MiB/s |
| HMAC-SHA512 | 65,536 | 151 MiB/s | 137 MiB/s | 1.10× | 1.46× | – | 124 MiB/s |
| HMAC-SHA512 | 1,024 | 93.5 MiB/s | 84.5 MiB/s | 1.11× | 1.46× | – | 76.9 MiB/s |
| SHA-512 | 65,536 | 151 MiB/s | 136 MiB/s | 1.11× | 1.45× | – | 124 MiB/s |
| SHA-256 | 1,024 | 359 MiB/s | 315 MiB/s | 1.14× | 1.40× | – | 286 MiB/s |
| SHA-256 | 65,536 | 418 MiB/s | 351 MiB/s | 1.19× | 1.40× | – | 319 MiB/s |
| HMAC-SHA256 | 65,536 | 417 MiB/s | 350 MiB/s | 1.19× | 1.41× | – | 318 MiB/s |
| ChaCha20-Poly1305 | 1,024 | 335 MiB/s | 280 MiB/s | 1.19× | 1.21× | – | 255 MiB/s |
| HMAC-SHA256 | 1,024 | 286 MiB/s | 234 MiB/s | 1.22× | 1.41× | – | 212 MiB/s |
| HMAC-SHA256 | 64 | 49.1 MiB/s | 39.1 MiB/s | 1.25× | 1.38× | 1.37× | 35.6 MiB/s |
| ChaCha20-Poly1305 | 64 | 89.1 MiB/s | 65.1 MiB/s | 1.37× | 1.17× | 1.19× | 59.2 MiB/s |

Against the reference in native code: 16 wins, 2 ties, 16 losses. The largest
gaps are Base64, X25519 and Ed25519 public keys, AES-256-GCM at 1 KiB and
64 KiB, and Ed25519 signing. SHA-256, HMAC-SHA256, ChaCha20-Poly1305 and
X25519 shared secret lead the reference. SHA-256 at 64 KiB is 418 MiB/s
against 351 MiB/s.

### Vs 0.1.0

Native code is faster than 0.1.0 on SHA-256, SHA-512, BLAKE2s, HMAC,
HKDF, ChaCha20-Poly1305, AES-GCM, `encrypt` and `decrypt`. BLAKE3 at
64 bytes and Base64 encode tie 0.1.0. Base64 decode ties at 64 bytes and
is 5% to 7% faster at 1 KiB and 64 KiB. The interpreter is slower on
SHA-256, SHA-512, HMAC-SHA512, HMAC-SHA256 at 1 KiB and 64 KiB,
ChaCha20-Poly1305 at 1 KiB, `encrypt` and `decrypt` at 64 bytes and
1 KiB. It is faster on AES-GCM, Base64, BLAKE2s at 64 bytes and
HKDF-SHA256 to 256 bytes. BLAKE3 interpreted is unchanged within the
tie band.

| Operation | Bytes | Native original | Native Munire | Native speedup | Interpreted original | Interpreted Munire | Interpreted speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHA-256 | 64 | 90.8 MiB/s | 133 MiB/s | 1.46× | 3.4 MiB/s | 3.3 MiB/s | 0.95× |
| SHA-256 | 1,024 | 274 MiB/s | 359 MiB/s | 1.31× | 6.8 MiB/s | 6.4 MiB/s | 0.94× |
| SHA-256 | 65,536 | 322 MiB/s | 418 MiB/s | 1.30× | 7.2 MiB/s | 6.8 MiB/s | 0.94× |
| SHA-512 | 64 | 27.4 MiB/s | 56.6 MiB/s | 2.07× | 1.9 MiB/s | 1.7 MiB/s | 0.91× |
| SHA-512 | 1,024 | 67.6 MiB/s | 128 MiB/s | 1.90× | 3.5 MiB/s | 3.1 MiB/s | 0.89× |
| SHA-512 | 65,536 | 81.1 MiB/s | 151 MiB/s | 1.86× | 3.9 MiB/s | 3.5 MiB/s | 0.89× |
| BLAKE2s | 64 | 99.6 MiB/s | 268 MiB/s | 2.69× | 6.6 MiB/s | 7.0 MiB/s | 1.07× |
| BLAKE2s | 1,024 | 391 MiB/s | 613 MiB/s | 1.57× | 7.0 MiB/s | 7.2 MiB/s | 1.03× (tie) |
| BLAKE2s | 65,536 | 507 MiB/s | 688 MiB/s | 1.36× | 7.1 MiB/s | 7.2 MiB/s | 1.02× (tie) |
| BLAKE3 | 64 | 320 MiB/s | 325 MiB/s | 1.01× (tie) | 9.8 MiB/s | 9.6 MiB/s | 0.98× (tie) |
| BLAKE3 | 1,024 | 697 MiB/s | 844 MiB/s | 1.21× | 10.1 MiB/s | 10.2 MiB/s | 1.01× (tie) |
| BLAKE3 | 65,536 | 572 MiB/s | 869 MiB/s | 1.52× | 9.4 MiB/s | 9.5 MiB/s | 1.01× (tie) |
| HMAC-SHA256 | 64 | 23.1 MiB/s | 49.1 MiB/s | 2.12× | 1.3 MiB/s | 1.3 MiB/s | 0.97× (tie) |
| HMAC-SHA256 | 1,024 | 177 MiB/s | 286 MiB/s | 1.62× | 5.6 MiB/s | 5.3 MiB/s | 0.95× |
| HMAC-SHA256 | 65,536 | 318 MiB/s | 417 MiB/s | 1.31× | 7.2 MiB/s | 6.7 MiB/s | 0.93× |
| HMAC-SHA512 | 64 | 7.6 MiB/s | 15.2 MiB/s | 2.01× | 0.5 MiB/s | 0.4 MiB/s | 0.91× |
| HMAC-SHA512 | 1,024 | 48.0 MiB/s | 93.5 MiB/s | 1.95× | 2.5 MiB/s | 2.3 MiB/s | 0.90× |
| HMAC-SHA512 | 65,536 | 80.4 MiB/s | 151 MiB/s | 1.88× | 3.8 MiB/s | 3.4 MiB/s | 0.89× |
| HKDF-SHA256 | 32 | 5.15 µs | 2.58 µs | 2.00× | 77.25 µs | 77.87 µs | 0.99× (tie) |
| HKDF-SHA256 | 256 | 22.73 µs | 6.50 µs | 3.50× | 339 µs | 209 µs | 1.62× |
| ChaCha20-Poly1305 | 64 | 52.5 MiB/s | 89.1 MiB/s | 1.70× | 3.4 MiB/s | 3.4 MiB/s | 0.99× (tie) |
| ChaCha20-Poly1305 | 1,024 | 254 MiB/s | 335 MiB/s | 1.32× | 6.9 MiB/s | 6.6 MiB/s | 0.96× |
| ChaCha20-Poly1305 | 65,536 | 342 MiB/s | 441 MiB/s | 1.29× | 7.5 MiB/s | 7.3 MiB/s | 0.97× (tie) |
| AES-256-GCM | 64 | 17.5 MiB/s | 24.1 MiB/s | 1.38× | 1.5 MiB/s | 1.7 MiB/s | 1.09× |
| AES-256-GCM | 1,024 | 39.4 MiB/s | 76.2 MiB/s | 1.93× | 2.9 MiB/s | 3.6 MiB/s | 1.25× |
| AES-256-GCM | 65,536 | 79.2 MiB/s | 93.1 MiB/s | 1.18× | 3.7 MiB/s | 4.2 MiB/s | 1.14× |
| Base64 encode | 64 | 224 MiB/s | 230 MiB/s | 1.03× (tie) | 29.8 MiB/s | 36.5 MiB/s | 1.22× |
| Base64 encode | 1,024 | 545 MiB/s | 545 MiB/s | 1.00× (tie) | 33.7 MiB/s | 43.0 MiB/s | 1.28× |
| Base64 encode | 65,536 | 613 MiB/s | 607 MiB/s | 0.99× (tie) | 35.2 MiB/s | 44.6 MiB/s | 1.27× |
| Base64 decode | 64 | 213 MiB/s | 212 MiB/s | 0.99× (tie) | 25.8 MiB/s | 37.3 MiB/s | 1.44× |
| Base64 decode | 1,024 | 487 MiB/s | 512 MiB/s | 1.05× | 29.2 MiB/s | 46.6 MiB/s | 1.59× |
| Base64 decode | 65,536 | 522 MiB/s | 557 MiB/s | 1.07× | 29.9 MiB/s | 48.3 MiB/s | 1.61× |
| `encrypt` | 64 | 4.6 MiB/s | 8.8 MiB/s | 1.93× | 0.3 MiB/s | 0.3 MiB/s | 0.93× |
| `encrypt` | 1,024 | 50.2 MiB/s | 84.1 MiB/s | 1.68× | 2.1 MiB/s | 2.0 MiB/s | 0.94× |
| `encrypt` | 65,536 | 144 MiB/s | 202 MiB/s | 1.40× | 3.6 MiB/s | 3.5 MiB/s | 0.95× |
| `decrypt` | 64 | 6.2 MiB/s | 12.6 MiB/s | 2.02× | 0.4 MiB/s | 0.4 MiB/s | 0.93× |
| `decrypt` | 1,024 | 73.6 MiB/s | 136 MiB/s | 1.84× | 3.4 MiB/s | 3.2 MiB/s | 0.94× |
| `decrypt` | 65,536 | 296 MiB/s | 419 MiB/s | 1.42× | 7.2 MiB/s | 7.1 MiB/s | 0.97× (tie) |

### BLAKE2s

The reference has no BLAKE2s. Munire takes 268 MiB/s, 613 MiB/s and 688 MiB/s
in native code at 64 bytes, 1 KiB and 64 KiB. The interpreter takes 7.0 MiB/s,
7.2 MiB/s and 7.2 MiB/s.

### Mode disagreements

Native and interpreted results disagree on the winner for AES-256-GCM at every
primary size, HKDF-SHA256 at both lengths, BLAKE3 at 64 bytes, SHA-512 at
64 bytes, BLAKE3 at 64 KiB, and Ed25519 verify. AES-GCM and HKDF lose in
native code and win in the interpreter. Ed25519 verify loses in native code
and ties in the interpreter. BLAKE3 at 64 KiB and SHA-512 at 64 bytes tie in
native code and win in the interpreter.

### First use, memory and code size

Six fresh launches per mode, medians in microseconds, excluding module load
(`results/pass10-base-cold.csv`):

| First call | Native Munire | Native reference | Interpreted Munire | Interpreted reference |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 3.4 | 2.5 | 22.1 | 34.0 |
| SHA-512 | 6.8 | 4.3 | 40.8 | 58.7 |
| BLAKE2s | 2.9 | – | 11.4 | – |
| BLAKE3 | 3.4 | 36473 | 8.9 | 11620 |
| HMAC-SHA256 | 7.9 | 10.8 | 50.7 | 71.7 |
| ChaCha20-Poly1305 seal | 6.5 | 7.8 | 23.2 | 31.7 |
| AES-256-GCM seal | 12.4 | 140 | 44.6 | 2796 |
| `encrypt` | 23.9 | – | 221 | – |
| Base64 encode | 13.5 | 13.9 | 84.6 | 106 |
| Ed25519 public key | 759 | 1155 | 8015 | 16118 |
| Ed25519 sign | 780 | 1176 | 8285 | 16668 |
| Ed25519 verify | 303 | 253 | 3196 | 3791 |
| X25519 public key | 744 | 1179 | 7813 | 16046 |

The reference BLAKE3 first call is the outlier: 36.5 ms native and 11.6 ms
interpreted, against 3.4 µs and 8.9 µs for Munire. The reference AES-GCM first
call is 140 µs native and 2.80 ms interpreted. Munire SHA-256 and SHA-512
first calls are slower than the reference in native code, then faster in the
warm loops.

Single-process native heap samples (`results/pass10-base-footprint.csv`) show
Munire retaining 1,098 KiB after load and 1,237 KiB after first calls. The
loaded reference modules retain 779 KiB after load and 1,621 KiB after first
calls. Most of that growth is AES-GCM table construction. The reference first
BLAKE3 call takes 34.9 ms, and its first AES-GCM seal takes 136 µs. Munire
prepare takes 738 µs against 17.1 µs. Warmed prepared verify is reported only
in the prepared CSVs.

Compiler statistics (`results/pass10-base-compiler.csv`) cover all 19 `src`
modules on x64_ms and a64, with no skipped functions or lowering errors.
Summed native code is 1,236,681 bytes on Windows x64 and 739,140 bytes on
ARM64. Source is 548,371 bytes. The six curve modules still total 499,367 and
285,132 native bytes.

## Changes

Each change was screened against `build/pass10/start` or a later snapshot, then
qualified with three processes per mode. Raw CSVs are under `results/` with the
prefixes given.

### Base64 (`pass10-g5-*`, `pass10-a2-*`)

Encoding byte-swaps three input bytes into two 12-bit pair-table lookups and
one 32-bit store, unrolled for 12- and 96-byte blocks. Decoding reads two, then
four, four-character groups per iteration and checks validity once per group.
No tables were added. Strictness is pinned by 353,581 differential decodes that
compare error messages exactly.

| Native MiB/s | 64 B | 1 KiB | 64 KiB |
| --- | ---: | ---: | ---: |
| Encode, before → after | 229 → 266 | 534 → 986 | 594 → 1232 |
| Decode, before → after | 213 → 254 | 484 → 757 | 522 → 839 |
| Reference encode / decode | 478 / 390 | 1615 / 1416 | 1940 / 1928 |

Interpreted encoding is 17–28% faster. Interpreted decoding first lost 4–7% to
the two-group unroll, a native-first trade signed off by the orchestrator. The
four-group decoder then recovered it, so interpreted decoding now beats the
pass start at every size (64 KiB: 48.2 → 50.6 MiB/s).

Rejected: a 64 KiB decode pair table. It is the fastest variant, but it reaches
only 0.70× the reference at 64 KiB, adds 60 KiB retained and makes the cold
call 5.6× slower. 32 KiB pair tables were not faster natively. Encoding's
remaining gap is `buffer.tostring`, which the string-returning API requires.

### AES-GCM (`pass10-g7-*`)

From 4 KiB of input, GHASH builds a 32 KiB byte table for the first eight bytes
of each block from the existing nibble tables, and wipes it before returning.
64 KiB native: 94.0 → 100.1 MiB/s (+6.5%). Other sizes and interpreted throughput
are unchanged. Retained memory grows by 41 KiB and the cold call by 3%.
Rejected after measurement: two-block CTR (−4–5%, spills tripled), two-way
GHASH aggregation (−5 to −13%), CTR/GHASH pipelining, unrolled key expansion
(cold call +36%), and the byte table from 1 KiB on (−74% at 1 KiB).

### HKDF (`pass10-g6-*`)

Expansion keeps its key states in module scratch, wiped before return. HKDF to
32 bytes: 2.48 → 2.35 µs. To 256 bytes: 6.15 → 6.03 µs. Allocation per call:
512 → 224 bytes. Rejected: shared scratch for one-shot SHA-256 (−10% at 64 B), a
rewritten 64-byte BLAKE3 path, SHA-512 setup changes and eight-round SHA-512
groups.

### Ed25519 and X25519 (`pass10-a1-*`)

Decoding takes x = u (u v)^((p − 5)/8). This saves two squarings and two
multiplications per point with identical acceptance (see the
[design notes](../docs/DESIGN.md)). Scans flag entries with `1 << digit`.
Encoding computes quotients in pairs. Native: verify 104.4 → 100.8 µs, Ed25519
public key 24.4 → 23.6, sign 47.2 → 46.8, X25519 public key 23.0 → 22.4. Native
code shrank by 5 KB. Rejected:
- shared signing scans (projected 0.8 µs);
- a wider comb (+70% table for 1.5%);
- pre-scaled squaring (interpreted −3%);
- three carry chains (could not keep the precision peak);
- a no-allocation `isZero` (a tie on verify for 2.8% more Field code);
- a 53-bit Lehmer window (a product reaches 2^53.82).

## Reproduction in PowerShell

`none` skips `build/previous`. Omit it to restore the historical comparison
with 83d25eb. `luau-compile` comes from the official Luau 0.748 release
archive.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        $out = "benchmarks/results/pass10-base-sym-$mode-$i.csv"
        powershell @pin luau @flags benchmarks/compare.luau -a hash 15 100 primary none |
            Set-Content -Encoding ascii $out
        foreach ($group in 'mac','aead','envelope','encoding') {
            powershell @pin luau @flags benchmarks/compare.luau -a $group 15 100 primary none |
                Select-Object -Skip 1 | Add-Content -Encoding ascii $out
        }
    }
}
foreach ($mode in 'native','interp') {
    $flags = @('-O2')
    if ($mode -eq 'native') { $flags += '--codegen' }
    $out = "benchmarks/results/pass10-base-small-$mode.csv"
    powershell @pin luau @flags benchmarks/compare.luau -a hash 9 60 small none |
        Set-Content -Encoding ascii $out
    foreach ($group in 'mac','aead') {
        powershell @pin luau @flags benchmarks/compare.luau -a $group 9 60 small none |
            Select-Object -Skip 1 | Add-Content -Encoding ascii $out
    }
}
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        powershell @pin luau @flags benchmarks/compare.luau -a curve 15 100 primary none |
            Set-Content -Encoding ascii "benchmarks/results/pass10-base-curve-$mode-$i.csv"
    }
}
foreach ($mode in 'native','interp') {
    $flags = @('-O2')
    if ($mode -eq 'native') { $flags += '--codegen' }
    foreach ($group in 'prepared','changing') {
        powershell @pin luau @flags benchmarks/compare.luau -a $group 15 100 primary none |
            Set-Content -Encoding ascii "benchmarks/results/pass10-base-$group-$mode.csv"
    }
}
powershell @pin python benchmarks/first_call.py | Set-Content -Encoding ascii benchmarks/results/pass10-base-cold.csv
powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a munire |
    Set-Content -Encoding ascii benchmarks/results/pass10-base-footprint.csv
powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a rbx-cryptography |
    Select-Object -Skip 1 | Add-Content -Encoding ascii benchmarks/results/pass10-base-footprint.csv
python benchmarks/curve_stats.py path/to/luau-compile.exe src |
    Set-Content -Encoding ascii benchmarks/results/pass10-base-compiler.csv
```

## Merge qualification

This draft records the merged tree against `build/pass10/start` and the G3
candidate against the merged tree. Current `src` is the merge. Checkpoint
`pass10/start` is the pre-merge source. For the G3 A/B, `munire` is the merge
and checkpoint `pass10/merged-g3` is the merge plus G3. Each primary cell is
the median of three process medians, 15 rounds of at least 100 ms. Small
sizes use one process, 9 rounds of 60 ms. Ties use the larger of 3% and the
observed spread. Speedup is checkpoint time divided by Munire time for the
refactor check, and Munire time divided by G3 time for the G3 A/B, so a
value above 1 means the later tree is faster.

### ChaCha refactor

The merge rebuilt ChaCha20-Poly1305 as `sealToWith`/`openFromWith` with the
block function as a parameter, and built the public table through
`chachaAead` in `init.luau`. Current source against `pass10/start` ties on
every primary ChaCha20-Poly1305, XChaCha20-Poly1305, `encrypt` and `decrypt`
cell, native and interpreted. Small-size AEAD cells also tie. No cell is
slower than the tie band, so the function-parameter kernel and the
`chachaAead` wrapper are not findings.

| Operation | Bytes | Native checkpoint | Native Munire | Native speedup | Interpreted checkpoint | Interpreted Munire | Interpreted speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ChaCha20-Poly1305 | 64 | 93.3 MiB/s | 92.8 MiB/s | 0.99× (tie) | 3.5 MiB/s | 3.5 MiB/s | 1.00× (tie) |
| ChaCha20-Poly1305 | 1,024 | 338 MiB/s | 338 MiB/s | 1.00× (tie) | 6.9 MiB/s | 6.9 MiB/s | 0.99× (tie) |
| ChaCha20-Poly1305 | 65,536 | 435 MiB/s | 433 MiB/s | 1.00× (tie) | 7.4 MiB/s | 7.5 MiB/s | 1.01× (tie) |
| ChaCha20-Poly1305 open | 64 | 95.7 MiB/s | 96.5 MiB/s | 1.01× (tie) | 3.5 MiB/s | 3.5 MiB/s | 1.00× (tie) |
| ChaCha20-Poly1305 open | 1,024 | 345 MiB/s | 345 MiB/s | 1.00× (tie) | 6.8 MiB/s | 6.7 MiB/s | 0.99× (tie) |
| ChaCha20-Poly1305 open | 65,536 | 442 MiB/s | 447 MiB/s | 1.01× (tie) | 7.3 MiB/s | 7.2 MiB/s | 1.00× (tie) |
| XChaCha20-Poly1305 | 64 | 76.8 MiB/s | 78.1 MiB/s | 1.02× (tie) | 2.4 MiB/s | 2.4 MiB/s | 1.00× (tie) |
| XChaCha20-Poly1305 | 1,024 | 316 MiB/s | 321 MiB/s | 1.01× (tie) | 6.5 MiB/s | 6.5 MiB/s | 0.99× (tie) |
| XChaCha20-Poly1305 | 65,536 | 446 MiB/s | 442 MiB/s | 0.99× (tie) | 7.3 MiB/s | 7.3 MiB/s | 1.00× (tie) |
| `encrypt` | 64 | 8.8 MiB/s | 8.8 MiB/s | 1.00× (tie) | 0.3 MiB/s | 0.3 MiB/s | 1.00× (tie) |
| `encrypt` | 1,024 | 84.5 MiB/s | 84.2 MiB/s | 1.00× (tie) | 2.0 MiB/s | 2.0 MiB/s | 1.01× (tie) |
| `encrypt` | 65,536 | 204 MiB/s | 203 MiB/s | 1.00× (tie) | 3.5 MiB/s | 3.4 MiB/s | 1.00× (tie) |
| `decrypt` | 64 | 12.5 MiB/s | 12.5 MiB/s | 1.00× (tie) | 0.4 MiB/s | 0.4 MiB/s | 1.00× (tie) |
| `decrypt` | 1,024 | 135 MiB/s | 134 MiB/s | 0.99× (tie) | 3.2 MiB/s | 3.3 MiB/s | 1.01× (tie) |
| `decrypt` | 65,536 | 433 MiB/s | 430 MiB/s | 0.99× (tie) | 7.1 MiB/s | 7.1 MiB/s | 1.00× (tie) |

Raw CSVs: `results/pass10-merge-aead-*.csv`,
`results/pass10-merge-envelope-*.csv` and `results/pass10-merge-small-*.csv`.

### G3 A/B

G3 is a no-allocation `Field.isZero` and a decode sign bit taken from
canonical digits. One-shot Ed25519 verify is 104 µs without G3 and 102 µs
with G3 in native code, a 1.01× tie. Interpreted verify is 1,587 µs against
1,571 µs, also a 1.01× tie. Changing-key verify ties in both modes. The
other curve operations tie. An earlier screen reported native verify
+1.4% and interpreted verify +0.9%; the three-process medians are +1.1%
and +1.0%, both inside the tie band.

Twelve cold launches per mode (`results/pass10-g3-cold.csv`): native first
verify is 324 µs without G3 and 331 µs with G3. Interpreted first verify is
3,645 µs without G3 and 3,371 µs with G3. The earlier six-launch screen
said interpreted cold verify lost 2.3%; the twelve-launch medians show G3
faster. Native launch 9 of G3 took 528 µs.

Compiler statistics (`results/pass10-g3-compiler.csv`): Field25519 native
code is 129,075 bytes without G3 and 132,742 bytes with G3 on x64_ms, a
2.84% increase, matching the earlier 2.8% claim. ARM64 Field25519 grows
from 79,944 to 82,580 bytes. Edwards25519 is 232,769 against 232,499 bytes
on x64_ms.

Footprint (`results/pass10-g3-footprint.csv`): retained heap after load is
1,191 KiB without G3 and 1,195 KiB with G3. After first calls it is
1,332 KiB against 1,336 KiB. Allocation per one-shot verify is 3,296 bytes
without G3 and 2,832 bytes with G3, a 14.1% reduction. The earlier screen
said 15%.

| Dimension | Merge | Merge + G3 | Result |
| --- | ---: | ---: | --- |
| Native verify | 104 µs | 102 µs | 1.01× (tie) |
| Interpreted verify | 1,587 µs | 1,571 µs | 1.01× (tie) |
| Cold native verify | 324 µs | 331 µs | 0.98× |
| Cold interpreted verify | 3,645 µs | 3,371 µs | 1.08× |
| Field25519 native x64 | 129,075 B | 132,742 B | +2.84% |
| Bytes allocated per verify | 3,296 | 2,832 | −14.1% |

Drop G3. Warm verify does not leave the tie band, Field native code grows,
and the allocation saving is real but smaller than the earlier screen.

## New primitives

This draft measures ChaCha12-Poly1305, ChaCha8-Poly1305, raw
`chacha20`/`chacha12`/`chacha8` `.xor` at counter 0, and Chaskey-12
one-shot and prepared. Prepared Chaskey keeps `prepare` outside the timed
call and is a separate row. HMAC-SHA256 rows stay in the same processes so
readers can compare. Primary sizes are three-process medians. Sizes 16,
32, 128 and 256 bytes are one-process small screens. Cold first calls are
six launches at 64 bytes.

### ChaCha12 and ChaCha8 against ChaCha20

Native ChaCha12-Poly1305 is 1.13× ChaCha20-Poly1305 at 64 bytes and 1.29×
at 64 KiB. ChaCha8-Poly1305 is 1.18× and 1.54×. Interpreted speedups are
larger: about 1.5× for ChaCha12 and 2.0× for ChaCha8. Cold native seal at
64 bytes is 8.3 µs, 8.7 µs and 7.9 µs. Cold interpreted seal is 25.5 µs,
20.5 µs and 20.9 µs.

| Bytes | Native ChaCha20 | Native ChaCha12 | Native ChaCha8 | Native 12/20 | Native 8/20 | Interpreted ChaCha20 | Interpreted ChaCha12 | Interpreted ChaCha8 | Interpreted 12/20 | Interpreted 8/20 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 0.75 µs | 0.69 µs | 0.67 µs | 1.09× | 1.13× | 17.41 µs | 11.79 µs | 8.55 µs | 1.48× | 2.04× |
| 32 | 0.80 µs | 0.73 µs | 0.71 µs | 1.09× | 1.13× | 17.67 µs | 12.02 µs | 9.01 µs | 1.47× | 1.96× |
| 64 | 88.8 MiB/s | 101 MiB/s | 105 MiB/s | 1.13× | 1.18× | 3.3 MiB/s | 4.9 MiB/s | 6.5 MiB/s | 1.49× | 1.95× |
| 128 | 137 MiB/s | 151 MiB/s | 162 MiB/s | 1.10× | 1.19× | 4.5 MiB/s | 6.7 MiB/s | 8.7 MiB/s | 1.48× | 1.94× |
| 256 | 208 MiB/s | 242 MiB/s | 268 MiB/s | 1.16× | 1.29× | 5.3 MiB/s | 7.8 MiB/s | 10.4 MiB/s | 1.48× | 1.96× |
| 1,024 | 334 MiB/s | 423 MiB/s | 472 MiB/s | 1.27× | 1.42× | 6.6 MiB/s | 9.9 MiB/s | 13.4 MiB/s | 1.50× | 2.04× |
| 65,536 | 436 MiB/s | 563 MiB/s | 670 MiB/s | 1.29× | 1.54× | 7.2 MiB/s | 11.0 MiB/s | 14.9 MiB/s | 1.53× | 2.07× |

Raw xor, native, Munire only: ChaCha20 takes 202 MiB/s, 507 MiB/s and
620 MiB/s at 64 bytes, 1 KiB and 64 KiB. ChaCha12 takes 228 MiB/s,
709 MiB/s and 931 MiB/s. ChaCha8 takes 239 MiB/s, 941 MiB/s and
1,209 MiB/s.

### Chaskey-12 against HMAC-SHA256

Native Chaskey-12 one-shot is 4.69× Munire HMAC-SHA256 at 64 bytes and
1.37× at 64 KiB. Prepared is 5.45× and 1.37×. Against the reference HMAC
the one-shot ratios are 5.92× and 1.65×. Interpreted one-shot is 10.70×
Munire HMAC at 64 bytes and 2.27× at 64 KiB. Cold native first call is
5.0 µs against 9.5 µs for Munire HMAC and 15.3 µs for the reference.
Cold interpreted first call is 9.2 µs against 53.1 µs and 73.0 µs.

| Bytes | Native HMAC Munire | Native HMAC reference | Native Chaskey-12 | Native prepared | Native one-shot / HMAC | Native one-shot / reference | Interpreted HMAC Munire | Interpreted HMAC reference | Interpreted Chaskey-12 | Interpreted prepared | Interpreted one-shot / HMAC | Interpreted one-shot / reference |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 1.10 µs | 1.37 µs | 0.16 µs | 0.15 µs | 6.91× | 8.58× | 37.91 µs | 53.05 µs | 1.44 µs | 1.27 µs | 26.41× | 36.95× |
| 32 | 1.09 µs | 1.36 µs | 0.19 µs | 0.17 µs | 5.78× | 7.23× | 38.50 µs | 53.64 µs | 2.44 µs | 2.28 µs | 15.79× | 22.01× |
| 64 | 49.1 MiB/s | 39.0 MiB/s | 231 MiB/s | 268 MiB/s | 4.69× | 5.92× | 1.3 MiB/s | 0.9 MiB/s | 13.5 MiB/s | 14.2 MiB/s | 10.70× | 15.10× |
| 128 | 88.2 MiB/s | 70.2 MiB/s | 349 MiB/s | 362 MiB/s | 3.96× | 4.98× | 2.2 MiB/s | 1.5 MiB/s | 14.3 MiB/s | 14.6 MiB/s | 6.59× | 9.29× |
| 256 | 146 MiB/s | 117 MiB/s | 435 MiB/s | 445 MiB/s | 2.99× | 3.70× | 3.3 MiB/s | 2.3 MiB/s | 14.7 MiB/s | 14.9 MiB/s | 4.53× | 6.36× |
| 1,024 | 283 MiB/s | 228 MiB/s | 523 MiB/s | 525 MiB/s | 1.85× | 2.29× | 5.3 MiB/s | 3.8 MiB/s | 15.0 MiB/s | 15.1 MiB/s | 2.86× | 3.98× |
| 65,536 | 416 MiB/s | 346 MiB/s | 570 MiB/s | 570 MiB/s | 1.37× | 1.65× | 6.6 MiB/s | 4.7 MiB/s | 15.1 MiB/s | 15.1 MiB/s | 2.27× | 3.19× |

### Code size and memory

Compiler statistics (`results/pass10-new-compiler.csv`) against
`pass10/start`: ChaCha20Poly1305 native code grows from 90,440 to
117,981 bytes on x64_ms and from 52,420 to 70,464 bytes on ARM64. The
reduced-round kernels add 27,541 and 18,044 bytes. Chaskey is a new
module of 27,619 and 19,128 native bytes. `init` grows from 79,805 to
108,058 bytes on x64_ms. No skipped functions or lowering errors.

Footprint (`results/pass10-new-footprint.csv`): Munire retains 1,191 KiB
after load and 1,332 KiB after first calls. Seal of ChaCha20, ChaCha12
and ChaCha8 allocates 1,088 bytes. Raw xor allocates 1,024 bytes.
Chaskey-12 one-shot and prepared mac allocate 16 bytes.

Raw CSVs: `results/pass10-new-*.csv`.

## Lightweight primitives

This draft measures Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 to 32 bytes,
Xoodyak AEAD, Xoodyak hash, Schwaemm256-128 and Esch256 against
ChaCha20-Poly1305, ChaCha12-Poly1305, SHA-256, BLAKE2s and BLAKE3 in the
same processes. Primary sizes are three-process medians, 15 rounds of at
least 100 ms. Sizes 16 and 256 bytes are one-process small screens. Cold
first calls are six launches at 64 bytes. Native Ascon is unchanged after
tuning. Xoodyak hash takes a whole-word absorb on full 16-byte blocks.
Xoodyak seal and open take a whole-word crypt on full 24-byte blocks.
SPARKLE `sparkle11` loads the 12-word state once and stores it once.

A 12-argument lane rewrite of all three permutations was dropped: native
64 KiB Ascon-Hash256, Xoodyak hash and Esch256 slowed from 80.2, 153.0
and 196.8 MiB/s to 76.3, 129.5 and 154.1 MiB/s on a one-process screen.

### Native throughput

| Operation | Bytes | Before | After | After / ChaCha20 or SHA-256 | After / BLAKE3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ascon-AEAD128 | 16 | 0.56 µs | 0.56 µs | 1.12× | – |
| Ascon-AEAD128 | 64 | 63.0 MiB/s | 66.4 MiB/s | 0.70× | – |
| Ascon-AEAD128 | 256 | 114.8 MiB/s | 110.6 MiB/s | 0.48× | – |
| Ascon-AEAD128 | 1,024 | 124.7 MiB/s | 132.7 MiB/s | 0.37× | – |
| Ascon-AEAD128 | 65,536 | 138.0 MiB/s | 143.7 MiB/s | 0.31× | – |
| Xoodyak | 16 | 0.55 µs | 0.57 µs | 1.11× | – |
| Xoodyak | 64 | 74.1 MiB/s | 76.7 MiB/s | 0.81× | – |
| Xoodyak | 256 | 155.1 MiB/s | 150.5 MiB/s | 0.66× | – |
| Xoodyak | 1,024 | 188.3 MiB/s | 199.1 MiB/s | 0.56× | – |
| Xoodyak | 65,536 | 218.2 MiB/s | 229.2 MiB/s | 0.49× | – |
| Schwaemm256-128 | 16 | 0.56 µs | 0.55 µs | 1.14× | – |
| Schwaemm256-128 | 64 | 97.1 MiB/s | 104.2 MiB/s | 1.10× | – |
| Schwaemm256-128 | 256 | 230.5 MiB/s | 226.2 MiB/s | 0.99× | – |
| Schwaemm256-128 | 1,024 | 294.3 MiB/s | 310.3 MiB/s | 0.87× | – |
| Schwaemm256-128 | 65,536 | 349.9 MiB/s | 372.2 MiB/s | 0.79× | – |
| Ascon-Hash256 | 16 | 0.70 µs | 0.71 µs | 0.44× | 0.32× |
| Ascon-Hash256 | 64 | 46.6 MiB/s | 47.8 MiB/s | 0.34× | 0.14× |
| Ascon-Hash256 | 256 | 71.5 MiB/s | 72.7 MiB/s | 0.25× | 0.11× |
| Ascon-Hash256 | 1,024 | 77.6 MiB/s | 80.1 MiB/s | 0.21× | 0.09× |
| Ascon-Hash256 | 65,536 | 80.2 MiB/s | 84.3 MiB/s | 0.20× | 0.09× |
| Ascon-XOF128 | 16 | 0.71 µs | 0.75 µs | 0.42× | 0.30× |
| Ascon-XOF128 | 64 | 46.1 MiB/s | 47.2 MiB/s | 0.34× | 0.14× |
| Ascon-XOF128 | 256 | 72.9 MiB/s | 72.2 MiB/s | 0.25× | 0.11× |
| Ascon-XOF128 | 1,024 | 77.3 MiB/s | 80.0 MiB/s | 0.21× | 0.09× |
| Ascon-XOF128 | 65,536 | 80.0 MiB/s | 84.3 MiB/s | 0.20× | 0.09× |
| Xoodyak hash | 16 | 0.39 µs | 0.38 µs | 0.83× | 0.59× |
| Xoodyak hash | 64 | 85.5 MiB/s | 97.0 MiB/s | 0.70× | 0.28× |
| Xoodyak hash | 256 | 130.2 MiB/s | 147.7 MiB/s | 0.51× | 0.22× |
| Xoodyak hash | 1,024 | 140.3 MiB/s | 165.9 MiB/s | 0.43× | 0.19× |
| Xoodyak hash | 65,536 | 153.0 MiB/s | 177.0 MiB/s | 0.41× | 0.20× |
| Esch256 | 16 | 0.37 µs | 0.38 µs | 0.81× | 0.58× |
| Esch256 | 64 | 96.7 MiB/s | 100.9 MiB/s | 0.72× | 0.29× |
| Esch256 | 256 | 161.1 MiB/s | 161.9 MiB/s | 0.56× | 0.24× |
| Esch256 | 1,024 | 179.9 MiB/s | 186.8 MiB/s | 0.49× | 0.21× |
| Esch256 | 65,536 | 196.8 MiB/s | 202.8 MiB/s | 0.47× | 0.22× |

SHA-256 after tuning is 139.3, 384.3 and 430.9 MiB/s at 64 bytes, 1 KiB
and 64 KiB. BLAKE3 is 344.4, 883.4 and 905.5 MiB/s. ChaCha20-Poly1305 is
94.6, 357.2 and 469.7 MiB/s. The same-process SHA-256 64 KiB median moved
from 416.0 MiB/s at baseline to 430.9 MiB/s, so Ascon's 5% 64 KiB change
is machine drift. Xoodyak hash at 64 KiB is 1.16× its baseline after that
drift.

### Interpreted throughput

| Operation | Bytes | Before | After | After / ChaCha20 or SHA-256 | After / BLAKE3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ascon-AEAD128 | 16 | 0.9 MiB/s | 0.9 MiB/s | 1.00× | – |
| Ascon-AEAD128 | 64 | 1.9 MiB/s | 2.0 MiB/s | 0.57× | – |
| Ascon-AEAD128 | 256 | 2.9 MiB/s | 2.9 MiB/s | 0.52× | – |
| Ascon-AEAD128 | 1,024 | 3.2 MiB/s | 3.3 MiB/s | 0.49× | – |
| Ascon-AEAD128 | 65,536 | 3.4 MiB/s | 3.4 MiB/s | 0.46× | – |
| Xoodyak | 16 | 1.1 MiB/s | 1.1 MiB/s | 1.22× | – |
| Xoodyak | 64 | 2.5 MiB/s | 2.6 MiB/s | 0.74× | – |
| Xoodyak | 256 | 3.9 MiB/s | 3.9 MiB/s | 0.70× | – |
| Xoodyak | 1,024 | 4.5 MiB/s | 4.7 MiB/s | 0.69× | – |
| Xoodyak | 65,536 | 4.8 MiB/s | 4.9 MiB/s | 0.66× | – |
| Schwaemm256-128 | 16 | 0.8 MiB/s | 0.8 MiB/s | 0.89× | – |
| Schwaemm256-128 | 64 | 2.3 MiB/s | 2.4 MiB/s | 0.69× | – |
| Schwaemm256-128 | 256 | 3.8 MiB/s | 3.7 MiB/s | 0.66× | – |
| Schwaemm256-128 | 1,024 | 4.4 MiB/s | 4.6 MiB/s | 0.68× | – |
| Schwaemm256-128 | 65,536 | 4.8 MiB/s | 4.9 MiB/s | 0.66× | – |
| Ascon-Hash256 | 16 | 0.5 MiB/s | 0.5 MiB/s | 0.31× | 0.21× |
| Ascon-Hash256 | 64 | 1.0 MiB/s | 1.0 MiB/s | 0.29× | 0.10× |
| Ascon-Hash256 | 256 | 1.3 MiB/s | 1.4 MiB/s | 0.25× | 0.14× |
| Ascon-Hash256 | 1,024 | 1.4 MiB/s | 1.5 MiB/s | 0.22× | 0.14× |
| Ascon-Hash256 | 65,536 | 1.5 MiB/s | 1.5 MiB/s | 0.21× | 0.15× |
| Ascon-XOF128 | 16 | 0.5 MiB/s | 0.5 MiB/s | 0.31× | 0.21× |
| Ascon-XOF128 | 64 | 1.0 MiB/s | 1.0 MiB/s | 0.29× | 0.10× |
| Ascon-XOF128 | 256 | 1.3 MiB/s | 1.3 MiB/s | 0.24× | 0.13× |
| Ascon-XOF128 | 1,024 | 1.5 MiB/s | 1.5 MiB/s | 0.22× | 0.14× |
| Ascon-XOF128 | 65,536 | 1.5 MiB/s | 1.5 MiB/s | 0.21× | 0.15× |
| Xoodyak hash | 16 | 1.7 MiB/s | 1.7 MiB/s | 1.06× | 0.71× |
| Xoodyak hash | 64 | 2.5 MiB/s | 2.7 MiB/s | 0.79× | 0.28× |
| Xoodyak hash | 256 | 3.1 MiB/s | 3.2 MiB/s | 0.58× | 0.31× |
| Xoodyak hash | 1,024 | 3.2 MiB/s | 3.3 MiB/s | 0.49× | 0.31× |
| Xoodyak hash | 65,536 | 3.2 MiB/s | 3.4 MiB/s | 0.48× | 0.34× |
| Esch256 | 16 | 1.0 MiB/s | 1.0 MiB/s | 0.63× | 0.42× |
| Esch256 | 64 | 1.7 MiB/s | 1.8 MiB/s | 0.53× | 0.18× |
| Esch256 | 256 | 2.2 MiB/s | 2.3 MiB/s | 0.42× | 0.23× |
| Esch256 | 1,024 | 2.3 MiB/s | 2.5 MiB/s | 0.37× | 0.24× |
| Esch256 | 65,536 | 2.4 MiB/s | 2.5 MiB/s | 0.35× | 0.25× |

### Cold, footprint and compiler

Six-launch native first calls at 64 bytes, before → after: Ascon-AEAD128
7.9 → 7.2 µs, Xoodyak 5.0 → 5.3 µs, Schwaemm256-128 5.3 → 5.7 µs,
Ascon-Hash256 5.6 → 5.7 µs, Ascon-XOF128 5.7 → 6.0 µs, Xoodyak hash
4.9 → 4.3 µs, Esch256 4.3 → 5.1 µs. Interpreted first calls: 34.9 →
35.2, 26.8 → 28.2, 29.6 → 31.0, 63.2 → 64.0, 61.9 → 63.5, 27.1 → 26.4
and 39.2 → 37.6 µs. ChaCha20-Poly1305 native first seal is 6.8 → 7.8 µs
across the same two cold runs.

Footprint after load is 1,390 KiB before and 1,420 KiB after. After first
calls it is 1,533 KiB against 1,562 KiB. Seal of Ascon-AEAD128, Xoodyak
and Schwaemm256-128 allocates 1,040 bytes before and 1,056 bytes after.
The four hashes allocate 32 bytes before and 48 bytes after. SHA-256 in
the same footprint process moved from 48 to 32 bytes, so the 16-byte
steps are collector sampling.

Compiler statistics, x64_ms native bytes, before → after: Ascon 97,115 →
97,115, Xoodyak 48,621 → 51,085, Sparkle 59,525 → 61,797. ARM64: 57,856
→ 57,856, 29,672 → 31,508, 38,064 → 42,416. No skipped functions or
lowering errors. Sparkle x64 spills rise from 107 to 156.

Raw CSVs: `results/pass10-lwc-base-*.csv` and `results/pass10-lwc-final-*.csv`.
The baseline native process 2 was rerun after an Esch256 64 KiB outlier.


# Munire performance

The [Pass 14 report](PASS14.md) measures SHA-3, keyed BLAKE3, PBKDF2 and the faster CSPRNG
refills on Apple Silicon, and lists the files to re-qualify on x64. The [Pass 13 report](PASS13.md) qualifies the code on Apple Silicon, compares its leads with
x64 and measures the new CSPRNG. The [Pass 12 report](PASS12.md) compares that source with the
Pass 12 start and the reference on every shared row on x64. [Pass 11](PASS11.md), [Pass 10](PASS10.md) and [Pass 9](PASS9.md)
cover earlier changes.
The tables below record the 0.1.0 release.

Measured in standalone Luau 0.748.0 at `-O2` on a Core i7-12700F under Windows, pinned to its
fast cores, with [native code](results/native.csv) and
[interpreted](results/interpreted.csv). Nothing here measures Roblox or its EncodingService.

*Previous* is [83d25eb](https://github.com/struere/munire/tree/83d25eb3d1f404fb0e4c21a9cc9cc85c7dee62f4),
the last commit before 0.1.0. *Reference* is
[rbx-cryptography v6.1.0](https://github.com/daily3014/rbx-cryptography/tree/ed9e39370bbe58413f7ed8cf1d0957f66cd6f937).

## Native code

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

## Interpreted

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

## Reading the results

- **As native code**, Munire beats its previous version in every row, and the reference beats
  Munire in every row they share. The gap is 2% to 58% for SHA-256, BLAKE3 and
  ChaCha20-Poly1305, 1.5 to 2.2 times for SHA-512 and AES-GCM, and 1.6 to 6 times for curves.
- **Interpreted**, Munire beats the reference by 21% to 68% in hashes and ciphers. The
  reference is up to 3.2 times faster on curves.
- SHA-256, SHA-512 and BLAKE3 run 23%, 8% and 43% slower in the interpreter than the
  previous version at 64 KiB. That is a deliberate trade for native speed; see
  [the design notes](../docs/DESIGN.md#native-code-and-the-interpreter).
- Ed25519 verification is not like for like. Munire also checks that the public key has
  prime order, which takes about a third of its time.
- The reference offers cipher and signer objects that keep a prepared key. These runs create
  one for each call, to do the same work as Munire.
- Speed says nothing about security.

## Reproduce

Use a full Git checkout with Python 3.12+, Git and Rokit. From the Munire root, on an idle
machine, one at a time:

```powershell
python benchmarks/prepare.py
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/compare.luau
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau -O2 benchmarks/compare.luau
```

On an Apple Silicon Mac, with the pinned tools native (not under Rosetta):

```sh
python3 benchmarks/prepare.py
benchmarks/run_macos.sh <label>        # 3 processes x 15 rounds, native and interpreted
python3 benchmarks/report.py benchmarks/results/<label>-native-*.csv
```

macOS cannot pin a process to the performance cores, so the runner keeps both libraries in
the same processes, takes turns between them, and records the spread instead. Do not
compare its results with the Windows x64 ones; see [Pass 13](PASS13.md).

`prepare.py` puts the previous version, 0.1.0 and the reference in the ignored `build/`. Luau 0.748
rejects `@noinline`, so it removes that attribute from three error-formatting helpers of the
reference. No measured algorithm is changed.

Every library must give the same bytes before it is timed. Each is then warmed up and sampled
in six rounds of at least 40 ms that rotate which one goes first. The median averages the
middle two rounds. Ciphers include key setup, use a new nonce for each call and have no
associated data. The reference returns the tag separately, so its time includes joining it.

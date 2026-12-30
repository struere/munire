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
[`f76a4cd`](https://github.com/struere/munire/tree/f76a4cda71da2b45dc616f9a3216be777a89bd38),
in Luau 0.751.0. Three fresh processes per mode, 15 rotated rounds of at least 100 ms each.

| Operation | Bytes | Munire native | Reference native | Lead | Munire interpreted | Reference interpreted | Lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SHA-256 | 65,536 | **441 MiB/s** | 370 MiB/s | 1.19× | **7.4 MiB/s** | 5.2 MiB/s | 1.40× |
| SHA-512 | 65,536 | **158 MiB/s** | 142 MiB/s | 1.11× | **3.7 MiB/s** | 2.5 MiB/s | 1.47× |
| SHA3-256 | 65,536 | **191 MiB/s** | 221 MiB/s | 0.86× (loss) | **2.9 MiB/s** | 2.8 MiB/s | 1.04× |
| BLAKE3 | 65,536 | **896 MiB/s** | 936 MiB/s | 0.96× (loss) | **10.1 MiB/s** | 7.2 MiB/s | 1.41× |
| HMAC-SHA256 | 65,536 | **434 MiB/s** | 364 MiB/s | 1.19× | **7.3 MiB/s** | 5.2 MiB/s | 1.40× |
| HKDF-SHA256 to 32 bytes |  | **1.67 µs** | 2.00 µs | 1.20× | **69.0 µs** | 95.5 µs | 1.38× |
| ChaCha20-Poly1305 | 65,536 | **465 MiB/s** | 448 MiB/s | 1.04× | **7.4 MiB/s** | 6.2 MiB/s | 1.20× |
| XChaCha20-Poly1305 | 65,536 | **467 MiB/s** | 447 MiB/s | 1.04× | **7.5 MiB/s** | 6.2 MiB/s | 1.20× |
| AES-256-GCM | 65,536 | **135 MiB/s** | 172 MiB/s | 0.79× (loss) | **4.2 MiB/s** | 3.0 MiB/s | 1.38× |
| base64 | 65,536 | **1,510 MiB/s** | 2,349 MiB/s | 0.64× (loss) | **60.5 MiB/s** | 73.6 MiB/s | 0.82× (loss) |
| unbase64 | 65,536 | **1,107 MiB/s** | 2,080 MiB/s | 0.53× (loss) | **48.1 MiB/s** | 55.2 MiB/s | 0.87× (loss) |
| Ed25519 sign |  | **45.0 µs** | 29.9 µs | 0.67× (loss) | **999.8 µs** | 745.6 µs | 0.75× (loss) |
| Ed25519 verify |  | **93.2 µs** | 80.9 µs | 0.87× (loss) | **1.43 ms** | 1.50 ms | 1.05× |
| X25519 shared secret |  | **70.4 µs** | 76.8 µs | 1.09× | **1.59 ms** | 1.65 ms | 1.04× |
| CSPRNG bytes | 65,536 | **569 MiB/s** | 794 MiB/s | 0.72× (loss) | **7.9 MiB/s** | 9.5 MiB/s | 0.83× (loss) |
| PBKDF2-HMAC-SHA256 1000 iterations |  | **313.7 µs** | – | – | **17.18 ms** | – | – |
| PBKDF2-HMAC-SHA512 1000 iterations |  | **1.67 ms** | – | – | **64.91 ms** | – | – |

Across the 57 rows both libraries have, Munire wins 24, ties 5 and loses 28 in native code
(geometric mean 0.93×), and wins 37, ties 4 and loses 16 interpreted (1.12×).

These replace the results from Luau 0.748.0. Munire's median row is 7% faster than there, as
is the reference's, but little of that comes from Luau. A 0.748.0 control in the same session gave the same mean
leads, and 0.751.0 ran both libraries only 1–2% faster than it. The first process of the
session was about 20% slow throughout, control included, so it was replaced. The
[environment note](results/luau751-x64-env.txt) has the details and the rejected files.

### Apple Silicon

Apple M1 under macOS 26.6.2 on battery, in Luau 0.748.0, at an earlier commit with the same
algorithms. Three fresh processes per mode, 15 rotated rounds of at least 60 ms each. macOS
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

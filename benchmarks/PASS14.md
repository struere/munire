# Pass 14: keyed BLAKE3, SHA-3, PBKDF2 and a faster CSPRNG

28 December 2026. Branch `macos/pass-14`, from the Pass 13 report commit `df812d6`, which is
also the start snapshot (`build/pass14/start`). Claude Opus led, merged and gated. GPT Astra
implemented keyed BLAKE3 and SHA-3 and then tuned SHA-3. Gemini Neon implemented PBKDF2 and the
CSPRNG refill change. Gemini Helium wrote independent vectors and adversarial tests for every
new function, from the API spec alone, without seeing the code. No helper committed. Every
commit passed the release gate (Luau, Python and Node) and regenerated all three Rust vector
sets byte for byte, run in a clean worktree at that commit.

The machine and method are those of [Pass 13](PASS13.md#method): standalone Luau 0.748.0 at
`-O2`, native arm64, on an Apple M1 under macOS 26.6.2, on battery, with rbx-cryptography 6.1.0
as the reference. `benchmarks/run_macos.sh` ran three processes per mode, each with 15
rotated rounds of at least 60 ms, timing the start snapshot in the same processes. Nothing
here measures Roblox, and **these timings must not be compared with Windows x64 ones.**

This pass added functions. It did not tune any existing kernel. The one edit inside a
symmetric kernel is a functional one: `Blake3.compress` now keeps the mode flags in the
message block instead of clearing them. That function's instruction count and spills are
unchanged on both targets. Every changed source file is listed for
[x64 re-qualification](#x64-re-qualification-checklist).

## Scoreboard

| 37 shared rows | Wins | Ties | Losses | Geometric mean against the reference |
| --- | ---: | ---: | ---: | ---: |
| Native, start | 10 | 7 | 20 | 0.886× |
| **Native, end** | **10** | **7** | **20** | **0.886×** |
| Interpreted, start | 18 | 11 | 8 | 1.083× |
| **Interpreted, end** | **18** | **11** | **8** | **1.081×** |

The end is 1.00× the start in both modes across all 37 rows, as expected, because none of
their code changed. The largest movement is native unbase64 at 64 B, 1.04× faster than
the start on unchanged code, the same noise Pass 13 saw on that row. Counting the 20 new rows
with a reference counterpart, the totals are 14/7/36 at 0.88× natively and 22/20/15 at 1.02×
interpreted (`results/pass14-macos-arm64-final-*`).

## New rows

*Lead* is the reference time over Munire's, above 1 favouring Munire. Times are combined
medians of the three processes.

| Native | 64 B | 1 KiB | 64 KiB |
| --- | ---: | ---: | ---: |
| BLAKE3 keyed | 279 MiB/s, 2.00× | 708 MiB/s, 1.26× | 720 MiB/s, 0.88× |
| SHA3-256 | 65.4 MiB/s, 0.73× | 168 MiB/s, 0.84× | 188 MiB/s, 0.86× |
| SHA3-512 | 63.5 MiB/s, 0.73× | 99.4 MiB/s, 0.86× | 108 MiB/s, 0.87× |
| SHAKE128 to 256 bytes | 35.0 MiB/s, 0.80× | 162 MiB/s, 0.84× | 221 MiB/s, 0.86× |

| Interpreted | 64 B | 1 KiB | 64 KiB |
| --- | ---: | ---: | ---: |
| BLAKE3 keyed | 7.2 MiB/s, 1.10× | 7.9 MiB/s, 1.14× | 7.6 MiB/s, 1.15× |
| SHA3-256 | 1.2 MiB/s, 0.99× (tie) | 2.4 MiB/s, 1.00× (tie) | 2.5 MiB/s, 1.00× (tie) |
| SHA3-512 | 1.2 MiB/s, 1.00× (tie) | 1.3 MiB/s, 1.00× (tie) | 1.4 MiB/s, 1.00× (tie) |
| SHAKE128 to 256 bytes | 0.6 MiB/s, 1.00× (tie) | 2.3 MiB/s, 1.00× (tie) | 3.0 MiB/s, 1.00× (tie) |

| One call | Native | Interpreted |
| --- | ---: | ---: |
| BLAKE3 derive key, 32 bytes | 0.57 µs, 1.03× | 17.07 µs, 1.07× |
| PBKDF2-HMAC-SHA256, 1,000 iterations | 0.370 ms | 24.8 ms |
| PBKDF2-HMAC-SHA512, 1,000 iterations | 2.13 ms | 67.5 ms |

- **Keyed BLAKE3** shares the plain BLAKE3 kernel, so it follows plain BLAKE3's leads:
  1.02×, 1.08× and 0.88× natively. The keyed lead at 64 B and 1 KiB comes from the reference
  side. At 64 B its keyed call is 2.4× slower than its own plain call, while Munire's is
  1.23× slower.
- **SHA-3** is a new kernel. Natively it trails by 13–27%. The reference unrolls two Keccak
  rounds per loop and has separate tail and padding code. Munire keeps one rolled round, by
  the footprint rule. Interpreted, the two tie at every size.
- **PBKDF2** has no reference counterpart, so its rows are Munire only, from one `mac` run
  per mode without a snapshot (`results/pass14-macos-arm64-pbkdf2-*`). At
  OWASP's 600,000 iterations for SHA-256, a native call takes about 0.22 s, and an
  interpreted one 15 s. [API](../docs/API.md#password-based-key-derivation) warns that
  calls are synchronous.

### CSPRNG

The final run timed no snapshot generator, so a second run, `results/pass14-macos-arm64-csprng-*`,
added the start's `csprng.nextBytes` to the `random` group (the `compare.luau` change in this
commit). Same settings, after the final run.

| `nextBytes` | Native, start → end | Interpreted, start → end |
| --- | ---: | ---: |
| 32 bytes | 0.17 → 0.17 µs, 1.00× (tie) | 5.34 → 5.36 µs, 1.00× (tie) |
| 64 bytes | 264 → 266 MiB/s, 1.01× (tie) | 5.8 → 5.8 MiB/s, 1.00× (tie) |
| 1 KiB | 438 → 449 MiB/s, 1.03× (tie) | 5.9 → 5.9 MiB/s, 1.00× (tie) |
| 64 KiB | 473 → 496 MiB/s, **1.05×** | 5.9 → 5.9 MiB/s, 1.00× (tie) |

Large draws now skip the pool. The output is byte-identical: the 171 operations of the CSPRNG
vectors match in lune, interpreted and native Luau. Against the reference the bulk rows
improve from 0.59× to 0.61× natively. They remain losses, for the reason in
[Pass 13](PASS13.md#new-csprng-rows): 20-round ChaCha20 against 7-round BLAKE3. Interpreted
code spends its time in ChaCha20, so the copy saved is lost in the noise.

## First use, memory and code size

| Native code, Munire | Start | End |
| --- | ---: | ---: |
| Functions compiled, a64 / x64 | 410 / 410 | 451 / 451 |
| Skipped functions and errors | 0 | 0 |
| a64 native bytes / spills | 1,042,628 / 273 | 1,126,084 / 275 |
| x64 native bytes / spills | 1,710,202 / 2,666 | 1,860,761 / 2,675 |
| Retained heap after load | 1,552 KiB | 1,626 KiB |
| Retained heap after first calls | 1,694 KiB | 1,770 KiB |

| Module | a64 functions, bytes, spills/restores | x64 functions, bytes, spills/restores |
| --- | --- | --- |
| `Blake3` | 9, 29,288, 12/16 → 17, 45,880, 12/23 | 9, 45,833, 117/16 → 17, 75,280, 124/26 |
| `Hmac` | 15, 23,424, 1/5 → 18, 39,504, 1/12 | 15, 44,061, 1/7 → 18, 75,272, 1/14 |
| `Csprng` | 21, 41,500, 12/103 → 23, 52,064, 14/132 | 21, 73,931, 12/105 → 23, 94,272, 14/134 |
| `Sha3` (new) | 13, 20,376, 0/6 | 13, 33,844, 0/12 |
| `init` | 55, 77,120, 11/201 → 70, 96,964, 11/216 | 55, 142,424, 11/201 → 70, 178,140, 11/216 |

No other module changed. In `Blake3` the new spills are all in `extend`, the XOF loop;
`compress` stays at 12/7 on a64 and 117/7 on x64. `Csprng`'s two new spills are in the
`refillInto` path. The 74 KiB of extra retained heap is the new code and tables, about
31 KiB of it SHA-3. The SHA-3 calls allocate only their output (32–64 bytes for digests, 256
for the SHAKE rows), and every existing operation allocates what it did in Pass 13, within the
16-byte sampling step of `footprint.luau`. The reference retains 940 KiB after load and
1,781 KiB after first calls, now including its SHA-3 module
(`results/pass14-macos-arm64-final-footprint-*.csv`).

## What changed

| Commit | Work |
| --- | --- |
| `915bf08` | `blake3Xof`, `blake3Keyed`, `verifyBlake3Keyed`, `blake3DeriveKey`, `newBlake3Keyed` and `newBlake3DeriveKey`. Implementation by Astra. Rust (`blake3` 1.8.9) and pure-Python vectors and the adversarial spec by Helium, 339 checks. Review by Opus: an error-level fix, wiping of keyed intermediate state, and test fixes. |
| `5dd4ad5` | `pbkdf2Sha256` and `pbkdf2Sha512`. Implementation and spec by Neon. Independent checks against Python `hashlib` and Node `crypto` by Helium, 434 checks. |
| `a8bf3c7` | Whole CSPRNG refills written straight into the output. Implementation by Neon, refactored into one `advance` step by Opus. |
| `8139139` | `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`, `shake128`, `shake256`, `newSha3_256` and `newSha3_512`, from the new `tools/gen_keccak.py`. Implementation and 331 `hashlib` messages by Astra. Adversarial spec by Helium. |
| `22db2c5` | SHA-3 round schedule, inverted lanes kept across absorption, and a shorter final block. By Astra. |
| this commit | This report, its results, and a start-snapshot row for `csprng.nextBytes` in `compare.luau`. |

Opus wrote the API spec each helper worked from (lengths, defaults, error text and tag
bounds), merged the patches and reviewed every line before each commit.

### Keyed BLAKE3 and key derivation

The construction is in [DESIGN](../docs/DESIGN.md#blake3-modes). The key, or the derived
context key, becomes the chaining value of every chunk and parent. The mode flag rides along
in the block that `compress` already reads. Output past 32 bytes recompresses the root node
with a rising counter in a separate, rolled `extend`. `verifyBlake3Keyed` accepts tags of 16 to
64 bytes and compares in constant time, and returns false for any other length. A hasher made
by `newBlake3Keyed` copies its key, so later changes to the caller's buffer do not reach it.

In review Opus added wiping of the root block, the parent buffer, the chaining stack and the
XOF block for keyed and derived hashes, since they hold key-dependent values. The length check
first raised its error at level 3 from a helper. `luau -O2` inlines local functions, so
that level pointed at the wrong frame in interpreted code, and Helium's spec caught it. Each
public function now raises at level 2 itself.

### PBKDF2

Each call computes the HMAC inner and outer states of the password once, so each iteration
costs two compressions and allocates nothing. Iterations run from 1 to 2^31−1 and output from
1 byte to 1 GiB. All intermediate state is wiped, including the SHA-512 scratch and passwords
given as strings. The RFC 7914 section 11 vectors are in the specs. The 80,000-iteration
vector runs once, in Helium's spec; Neon's copy was removed to keep the suite fast.

### SHA-3

The Keccak state is 25 lanes kept as bit-interleaved pairs of 32-bit words, so each 64-bit
rotation is two 32-bit ones. Six lanes stay inverted, which saves `bit32.bnot` in chi. The state
starts as inverted zeros and absorption by XOR preserves that, so only squeezing undoes it.
The final block converts only the lanes up to the suffix byte and sets the last padding bit
directly. The tuning commit added these last two steps and a cheaper per-round schedule.
Measured by Astra against the previous commit, it made native SHA3-256 13.2%, 7.4% and 6.7% faster
at 64 B, 1 KiB and 64 KiB, and SHA3-512 and SHAKE128 6–10% faster. The interpreter gained at
every size. It cut x64 instructions per round from 643 to 620 and x64 module spills from 15
to 12, but adds one to four `vcvttsd2si` float-to-integer conversions per round on x64, a cost
only a real x64 run can price.

## Rejected or not attempted

| Change | Status | Why |
| --- | --- | --- |
| Two Keccak rounds per loop, as in the reference | Not attempted | Most of the native SHA-3 gap, but a duplicated unrolled loop is against the footprint rule |
| A ChaCha20 entry point that writes into the caller's buffer | Not attempted | An estimated further 8–10% on bulk CSPRNG output, but it changes `ChaCha20Poly1305`, a guarded kernel |
| A second 80,000-iteration PBKDF2 vector | Removed | Duplicate; it added 10 s to every lune run of the suite |
| Memory-hard password hashing (scrypt, Argon2) | Not included | Documented in [API](../docs/API.md) as not included |

## Security review

- **Aliasing.** Every new function returns a new buffer. The specs check that overwriting the
  output, the key or the input after a call changes neither later results nor hasher state.
- **Validation.** No existing check changed. Ed25519 `S < L` and small-order checks, AES-GCM
  tags, constant-time MAC compares and strict Base64 are untouched. `verifyBlake3Keyed` uses
  the same constant-time compare as the other verifiers. Every new argument error is tested
  under lune, interpreted and native Luau, and the type fixtures cover every new signature.
- **Footprint.** No existing kernel grew. The new loops are rolled: BLAKE3's `extend`, the
  Keccak round and the PBKDF2 iteration. Costs are listed under
  [memory](#first-use-memory-and-code-size).
- **Constant time.** X25519 and Ed25519 did not change. No new branch or table index depends on
  a key, password or message byte. Loop counts depend only on lengths and the iteration count.
- **Erasure.** Keyed BLAKE3 and PBKDF2 wipe their key-dependent intermediate buffers, and
  SHA-3 wipes its scratch after each digest. The CSPRNG keeps its fast key erasure: the key is replaced before any
  output of a refill is returned, and pool bytes are zeroed when handed out.

## x64 re-qualification checklist

Each file needs a pinned run on the Windows x64 machine (`CodysPC`, `benchmarks/pinned.ps1`)
before release, native and interpreted, against `results/pass12-final-*`, together with the
[Pass 13 list](PASS13.md#x64-re-qualification-checklist).

| File | Change | What to confirm on x64 |
| --- | --- | --- |
| `src/Blake3.luau` | Mode flags kept in `compress`; key and mode threaded through; new `extend` | Plain BLAKE3 rows unchanged from Pass 12. `compress` stays 117/7 spills; module 124/26. Record the keyed and derive-key rows. |
| `src/Hmac.luau` | `pbkdf2Sha256` and `pbkdf2Sha512` | HMAC and HKDF rows unchanged. Record both PBKDF2 rows. Module spills 1/14. |
| `src/Csprng.luau` | Whole refills written into the output | `random` group: bytes rows a few percent faster at 1 KiB and above, others unchanged. Spills 14/134. |
| `src/Sha3.luau` (`tools/gen_keccak.py`) | New module | Record SHA3-256, SHA3-512 and SHAKE128 rows and their leads. Spills 0/12. Check whether the extra `vcvttsd2si` per round costs more than the 23 instructions the tuning removed. |
| `src/init.luau` | 16 new exports | Load time and retained heap after load. |

## Reproduction on macOS

```sh
python3 benchmarks/prepare.py
# A start snapshot: copy src at df812d6 to build/pass14/start. Then:
benchmarks/run_macos.sh pass14-macos-arm64-final pass14/start 3 15 60
python3 benchmarks/report.py benchmarks/results/pass14-macos-arm64-final-native-*.csv
python3 benchmarks/report.py benchmarks/results/pass14-macos-arm64-final-interp-*.csv
luau --codegen -O2 benchmarks/compare.luau -a random 15 60 primary pass14/start shared
luau --codegen -O2 benchmarks/compare.luau -a mac 15 60 primary none   # PBKDF2 rows
python3 benchmarks/curve_stats.py "$(command -v luau-compile)" src build/pass14/start
luau --codegen -O2 benchmarks/footprint.luau -a munire
```

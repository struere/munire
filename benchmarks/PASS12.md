# Pass 12: Luau-shaped rewrites

28 December 2026. An unattended pass on branch `overnight/luau-rewrite`, from the Pass 11
report commit `661aba2`, which is also the start snapshot (`build/luau-rewrite/start`). Claude
Opus orchestrated and gated. Gemini Helium designed and audited, and later also implemented.
Grok 4.7 and then GPT Sol profiled and implemented. Standalone Luau 0.748.0 at `-O2` on a
Core i7-12700F under Windows 11, pinned with `benchmarks/pinned.ps1`. The reference is
rbx-cryptography 6.1.0. Nothing here measures Roblox.

The goal was to make the slow rows faster by changing how the code fits Luau. Pass 11 had
already used up the micro-tuning.

## Scoreboard

The final run timed the start snapshot (`checkpoint`), the finished code, Munire 0.1.0 and the
reference in the same processes. That was three processes per mode, each running 15 rotated
rounds of at least 100 ms, with byte equality checked before timing. A tie means within the
larger of 3% and the observed spread. Raw CSVs: `results/pass12-final-*` (end) and
`results/pass12-base-*` (start).

| 37 shared rows | Wins | Ties | Losses | Geometric mean against the reference |
| --- | ---: | ---: | ---: | ---: |
| Native, start | 19 | 2 | 16 | 0.910× |
| **Native, end** | **20** | **4** | **13** | **0.951×** |
| Interpreted, start | 28 | 3 | 6 | 1.185× |
| **Interpreted, end** | **28** | **0** | **9** | **1.182×** |

Three native rows moved from loss to win: AES-256-GCM at 64 B and HKDF-SHA256 to 32 and 256
bytes. Two rows whose code did not change moved from win to tie: SHA-256 at 64 B (1.03×) and
ChaCha20-Poly1305 at 64 KiB (1.02×). Their start-to-end ratios are 1.00× and 0.98×, so that
movement is run-to-run noise. Interpreted, the three unbase64 rows moved from tie to loss. They
are 2–5% slower than the start, inside the 10% interpreter limit. The start run called them ties
only because its spread was 12%. Across all 37 rows the end is 1.047× the start natively and
0.998× interpreted.

## Primary rows

*Speedup* is the start against the end, and *Lead* is the reference against the end. Above 1
favours the end in both. Bulk rows are throughput. One-call rows are times per call.

### Native code

| Operation | Size | Original 0.1.0 | Pass 11 checkpoint | Pass 12 | Reference | Speedup | Lead over reference | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| AES-256-GCM | 64 B | 18.2 MiB/s | 25.3 MiB/s | **31.6 MiB/s** | 27.1 MiB/s | 1.25× | 1.17× | **win** |
| AES-256-GCM | 1 KiB | 42.2 MiB/s | 80.6 MiB/s | **93.4 MiB/s** | 108 MiB/s | 1.16× | 0.86× | loss |
| AES-256-GCM | 64 KiB | 84.1 MiB/s | 102 MiB/s | **137 MiB/s** | 176 MiB/s | 1.34× | 0.78× | loss |
| base64 | 64 B | 248 MiB/s | 287 MiB/s | **309 MiB/s** | 515 MiB/s | 1.08× | 0.60× | loss |
| base64 | 1 KiB | 593 MiB/s | 1099 MiB/s | **1177 MiB/s** | 1813 MiB/s | 1.07× | 0.65× | loss |
| base64 | 64 KiB | 649 MiB/s | 1391 MiB/s | **1453 MiB/s** | 2148 MiB/s | 1.04× | 0.68× | loss |
| unbase64 | 64 B | 233 MiB/s | 270 MiB/s | **298 MiB/s** | 403 MiB/s | 1.10× | 0.74× | loss |
| unbase64 | 1 KiB | 529 MiB/s | 786 MiB/s | **923 MiB/s** | 1458 MiB/s | 1.17× | 0.63× | loss |
| unbase64 | 64 KiB | 553 MiB/s | 859 MiB/s | **1038 MiB/s** | 1946 MiB/s | 1.21× | 0.53× | loss |
| HKDF-SHA256 to 32 bytes | – | 4.73 µs | 2.12 µs | **1.68 µs** | 2.03 µs | 1.26× | 1.21× | **win** |
| HKDF-SHA256 to 256 bytes | – | 21.28 µs | 5.59 µs | **4.53 µs** | 5.43 µs | 1.23× | 1.20× | **win** |
| BLAKE3 | 64 KiB | 609 MiB/s | 917 MiB/s | **917 MiB/s** | 949 MiB/s | 1.00× | 0.97× | loss |
| Ed25519 public key | – | 75.72 µs | 22.79 µs | **22.72 µs** | 13.12 µs | 1.00× | 0.58× | loss |
| Ed25519 sign | – | 172 µs | 45.01 µs | **45.17 µs** | 29.71 µs | 1.00× | 0.66× | loss |
| Ed25519 verify | – | 264 µs | 92.79 µs | **92.83 µs** | 80.42 µs | 1.00× | 0.87× | loss |
| X25519 public key | – | 70.46 µs | 21.36 µs | **21.49 µs** | 11.98 µs | 0.99× | 0.56× | loss |
| X25519 shared secret | – | 123 µs | 69.70 µs | **69.85 µs** | 76.79 µs | 1.00× | 1.10× | **win** |

Geometric mean over these 17 rows: 1.106× the start, 0.781× the reference.

### Interpreted

| Operation | Size | Original 0.1.0 | Pass 11 checkpoint | Pass 12 | Reference | Speedup | Lead over reference | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| AES-256-GCM | 64 B | 1.6 MiB/s | 1.8 MiB/s | **2.0 MiB/s** | 1.2 MiB/s | 1.14× | 1.67× | **win** |
| AES-256-GCM | 1 KiB | 3.0 MiB/s | 3.8 MiB/s | **3.6 MiB/s** | 2.0 MiB/s | 0.96× | 1.76× | **win** |
| AES-256-GCM | 64 KiB | 3.9 MiB/s | 4.5 MiB/s | **4.1 MiB/s** | 3.0 MiB/s | 0.92× | 1.36× | **win** |
| base64 | 64 B | 31.5 MiB/s | 45.0 MiB/s | **45.3 MiB/s** | 58.6 MiB/s | 1.01× | 0.77× | loss |
| base64 | 1 KiB | 36.5 MiB/s | 58.6 MiB/s | **59.0 MiB/s** | 71.8 MiB/s | 1.01× | 0.82× | loss |
| base64 | 64 KiB | 37.3 MiB/s | 61.0 MiB/s | **61.5 MiB/s** | 75.2 MiB/s | 1.01× | 0.82× | loss |
| unbase64 | 64 B | 27.7 MiB/s | 40.5 MiB/s | **39.6 MiB/s** | 42.6 MiB/s | 0.98× | 0.93× | loss |
| unbase64 | 1 KiB | 31.1 MiB/s | 50.5 MiB/s | **47.8 MiB/s** | 53.4 MiB/s | 0.95× | 0.90× | loss |
| unbase64 | 64 KiB | 31.6 MiB/s | 52.7 MiB/s | **49.9 MiB/s** | 55.4 MiB/s | 0.95× | 0.90× | loss |
| HKDF-SHA256 to 32 bytes | – | 70.66 µs | 72.09 µs | **71.19 µs** | 100 µs | 1.01× | 1.41× | **win** |
| HKDF-SHA256 to 256 bytes | – | 324 µs | 199 µs | **197 µs** | 279 µs | 1.01× | 1.42× | **win** |
| BLAKE3 | 64 KiB | 9.8 MiB/s | 10.1 MiB/s | **10.1 MiB/s** | 7.3 MiB/s | 1.00× | 1.39× | **win** |
| Ed25519 public key | – | 932 µs | 521 µs | **523 µs** | 330 µs | 1.00× | 0.63× | loss |
| Ed25519 sign | – | 1993 µs | 1023 µs | **1018 µs** | 770 µs | 1.01× | 0.76× | loss |
| Ed25519 verify | – | 3398 µs | 1467 µs | **1457 µs** | 1540 µs | 1.01× | 1.06× | **win** |
| X25519 public key | – | 886 µs | 485 µs | **480 µs** | 273 µs | 1.01× | 0.57× | loss |
| X25519 shared secret | – | 1964 µs | 1626 µs | **1648 µs** | 1705 µs | 0.99× | 1.03× | **win** |

Geometric mean over these 17 rows: 0.997× the start, 1.015× the reference. The largest
interpreted cost is AES-GCM at 64 KiB, at 0.92× the start, inside the 10% limit. The
small-size set (`results/pass12-final-small-*`, one process, 9 × 60 ms) stays at or above
0.94× the start for every AES-GCM, Base64 and HMAC size in both modes.

## What changed

| Commit | Change | Implemented by | Audited by |
| --- | --- | --- | --- |
| `127fc90` | AES CTR: each round writes the state as words into one half of a 32-byte scratch, and the next reads it back with `readu8`. Little-endian T-tables and key schedule, no byteswaps. Same 4,352-byte tables. x64 spills in the CTR kernels go from 157 to 0, and key expansion is twice as fast. | GPT Sol (s2), from a Grok draft (g2) and Helium's design (h1) | Gemini Helium (h5): 1,158 independent cases, FIPS 197 Appendix C, NIST GCM, wipes, 5/5 planted bugs caught |
| `d338909` | GHASH: a two-nibble Shoup kernel with four 128-byte product planes for short inputs, and a reworked hybrid kernel with integer table offsets for large ones. The 1 KiB tier keeps the nibble kernel. New generator `tools/gen_ghash.py`. +512 B retained. | GPT Sol (s1), from a Grok draft (g1) | Gemini Helium (h7): 2,826 seal/open and 3,755 rejection cases, 51,840 table entries against a bitwise GF(2^128) multiply, 5/5 planted bugs caught |
| `55e4e1e` | HKDF: internal SHA-256 helpers, exact-length inputs, full blocks written in place, one wipe at the end | GPT Sol (s3), from Helium's design (h2) | Gemini Helium (h6): 11,880-case grid against Python, 5/5 planted bugs caught, including Pass 11's oversized-scratch bug |
| `5a89ec5` | Base64: decoding folds each quartet as soon as it is read, with integer indices. A shorter encode loop. Buffer arguments skip the conversion helper. No new tables. | GPT Sol (s4), from a Grok profile (g3) | Gemini Helium (h8): 284,106 strictness checks, Python equivalence, engine path, 7/7 planted bugs caught |
| `2d71f7c` | HKDF without the two extra unrolled SHA-256 kernels. It reuses `Sha256.compress`, which is both faster and 122 KiB smaller. | Gemini Helium (h9) | Opus: own 17,160-case grid against Python in both modes, RFC 5869 cases 1–3, instrumented wipe check, planted bug caught |

Every commit passed `lune run tools/verify.luau` in a clean worktree. The branch tip passed it
again before the final run.

## What made the difference

- **Let memory extract the bytes.** The old AES round pulled each byte out of a word with a
  shift and a mask, and kept four state words, round keys and table bases live at once. x64
  spilled 157 values. Writing the state to a small buffer and reading it back byte by byte
  costs one load per byte instead of two operations. It also frees enough registers that
  nothing spills. The reference uses the same idea.
- **Keep index arithmetic in integers.** `a + 4` on a `bit32` result goes through floating
  point in native code. `bit32.bor(a + 4, 0)` stays in an integer register and costs the
  interpreter less than the one-argument `bor(a + 4)`. `bor(a, 4)` defeats bounds-check
  coalescing. Helium measured all three in the compiler output (`build/luau-rewrite/h1/`).
- **Specialised unrolled copies can lose.** HKDF's first version added two fully unrolled
  SHA-256 compressions. They spilled 463 more values on x64 and added 124 KiB of retained
  heap. Reusing the one existing compression with word-order inputs was faster: 1.21× the
  reference against 1.13×.
- **Per-size composition.** The new GHASH kernels were up to 1.8× faster native but up to 44%
  slower interpreted. Choosing a kernel per size tier kept the native gains at 64 B and 64 KiB
  inside the interpreter limit. The 1 KiB tier stays on the old kernel.

## First use, memory and code size

| Measure | Start | End |
| --- | ---: | ---: |
| Retained KiB after load | 1,490 | 1,526 |
| Retained KiB after first calls | 1,632 | 1,669 |
| First `aesgcm.seal`, µs | 23.4 | 18.3 |
| First `hkdfSha256`, µs | 7.5 | 7.3 |
| First `unbase64`, µs | 4.4 | 5.1 |
| Bytes allocated per `hkdfSha256` | 80 | 112 |
| x64 native code, bytes | 1,650,425 | 1,630,853 |
| x64 slot spills | 3,129 | 2,654 |
| a64 native code, bytes | 1,003,504 | 997,568 |
| a64 slot spills | 228 | 261 |

Measured with `footprint.luau` and `first_call.py` (`results/pass12-start-footprint.csv`,
`results/pass12-final-footprint.csv`, `results/pass12-final-cold.csv`). The 36 KiB of extra
retained heap is code: AES-GCM grew 20 KiB, Hmac and Sha256 together 13 KiB, and Encoding 3 KiB. There are no new
tables apart from GHASH's 512 B. Per-module heap was measured with
`build/luau-rewrite/modheap.luau`. Both targets compile with no skipped functions and no
lowering or register-allocation errors (`results/pass12-final-compiler.csv`). The a64 spills
come from the GHASH short-table builder (+33). HKDF allocates 32 more bytes per call, from its
exact-length expansion input. First-call times are single launches and noisy. None moved by more
than about 1 µs except AES-GCM, which improved.

## Rejected or stopped

| Attempt | Author | Result |
| --- | --- | --- |
| Transient 64 KiB GHASH byte table built per call | Grok g1, GPT Sol s1 | Slower native at 64 KiB than the kept 32 KiB hybrid, and less consistent at the 1 KiB tier. Not taken, so no new cache-timing decision was needed. |
| Planar GHASH tables (four word planes) and packed two- or four-position gathers for 1 KiB | GPT Sol s1 | Native gains of 1.6% at most, inside the spread. The 1 KiB tier keeps the old kernel. |
| GHASH `luau-hybrid` everywhere and `bor`-wrapped nibble kernel | Grok g1 | Native AES-GCM up to 1.21×, but interpreted 0.78× at 1 KiB and 0.87× at 64 KiB, over the 10% limit |
| Interleaved 4 KiB T-table, `T0` plus rotate, register-only CTR | Grok g2, GPT Sol s2 | Faster native CTR (up to 1.18×) but 25–35% slower interpreted, or slower in both modes |
| Two unrolled SHA-256 kernels for HKDF | GPT Sol s3 | Replaced by `2d71f7c`: +124 KiB retained, and slower than the shared compression |
| BLAKE3 single-lane without per-chunk wipes (B3) and interleaved two-chunk compression (B1) | Grok g6 | B3: +1.9% at 64 KiB, −4.5% at 64 B. B1: slower native. Third failed attempt on this row, so it stopped. |
| Curve verify bundle (52-bit split, fewer encodes), `choosePoint` register fix, 120-byte comb entries | Grok g4, Gemini Helium h4 | Every screen within noise. The register fix was 10% slower native. The comb-entry step was never screened, because its process died. |
| 32 KiB Base64 bijection pair table, SWAR decoding | Gemini Helium h2 | Not built: over the cold-call budget, or about 5× slower interpreted |

## Remaining losses

| Row (native) | End | What blocks it |
| --- | ---: | --- |
| AES-256-GCM 1 KiB / 64 KiB | 0.86× / 0.78× | The reference uses a 256 KiB pair table (88 loads per CTR block against Munire's 181) and a 64 KiB GHASH byte table. Both are far over the retained-memory budget and widen the cache-timing surface. Three tries at the 1 KiB GHASH tier could not speed up native code without breaking the interpreter limit. AES-GCM wins interpreted by 1.36–1.76×. |
| base64 ×3 | 0.60–0.68× | `base64` returns a string, so every call pays `buffer.tostring` (about 14 µs at 64 KiB). The reference returns a buffer. Changing the return type would break the API. |
| unbase64 ×3 | 0.53–0.74× | `unbase64` takes a string (`buffer.fromstring`), and decoding does 4 dependent loads per quartet against the reference's 2. The reference's 2 come from a 64 KiB pair table, over the 32 KiB table budget and its cold-call budget. |
| BLAKE3 64 KiB | 0.97× | The reference hashes two chunks in lockstep. On x64 Luau there are too few registers to keep both chunks' state, and three attempts lost. |
| Ed25519 public key, sign; X25519 public key | 0.56–0.66× | The reference indexes its fixed-base table with the secret digit. Munire reads every entry in a fixed order. Changing that would add a secret-dependent memory access. |
| Ed25519 verify | 0.87× | Munire checks that the public key has prime order on every call (about 12 µs). The reference does not. |

Interpreted, the losses are Base64 (0.77–0.93×) and the three fixed-base curve rows (0.57–0.76×),
for the same reasons.

## Security review

Each accepted change was audited by a different model from the one that wrote it. Each audit
compared the change against independent implementations (Python `hmac`/`hashlib`/`base64`,
Node `crypto`) or published vectors, checked that scratch buffers are zero after every public
call including failures, and planted bugs to show the tests would catch them. Every planted bug
was caught. Algorithms, parameters, APIs, error messages, strict Base64 rejection and the curve
paths are unchanged. The curve code was not modified.

AES still indexes its tables with secret bytes, as documented. The table sizes and the 8-bit
index widths are the same as at the start. GHASH adds four 128-byte planes indexed by 4-bit
nibbles for short inputs. The retained 32 KiB byte table for large inputs is unchanged. Luau
gives no constant-time guarantee.

One gap remains: nothing in the repository's specs checks that AES-GCM's module scratch is wiped.
The audits checked it with instrumented copies, but a regression there would only show up in
another audit.

## Operations

- Grok 4.7 hit its weekly usage limit about an hour in. All six of its lanes stopped, and
  nothing switched over until the owner named GPT Sol and Gemini Helium. GPT Sol then hit its
  own usage limit at 13:49. Its runner scripts died with their threads, so Opus ran the
  remaining timing and gating. The owner had Opus audit Helium's last change directly.
- Every timing ran under `build/luau-rewrite/BENCH.lock`, pinned to the fast cores. A queue
  file gave starved children the next slot. Stale locks left by dead runs were cleared only
  after confirming no `luau`, `lune` or `python` process was running, and every clearing is
  logged in `build/luau-rewrite/LOG.md`.
- The start baseline ran while children were working, and its curve rows show 5–9% spread.
  The final run ran with no children active, and its spreads are 1–3%.

## Reproduction in PowerShell

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
# A start snapshot: copy src at 661aba2 to build/luau-rewrite/start. Then, per mode and process:
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($group in 'hash','mac','aead','encoding','curve') {
    powershell @pin luau --codegen -O2 benchmarks/compare.luau -a $group 15 100 primary luau-rewrite/start
    powershell @pin luau -O2 benchmarks/compare.luau -a $group 15 100 primary luau-rewrite/start
}
powershell @pin python benchmarks/first_call.py luau-rewrite/start
powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a munire
python benchmarks/curve_stats.py <path to luau-compile.exe> src
python benchmarks/report.py <the three CSVs per mode>
```

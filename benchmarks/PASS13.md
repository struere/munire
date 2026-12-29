# Pass 13: Apple Silicon qualification and a CSPRNG

28 December 2026. Branch `macos/pass-13`, from the Pass 12 report commit `93c2df0`, which is
also the start snapshot (`build/pass13/start`). Claude Opus led, merged and gated. Gemini Helium
designed the CSPRNG tests and vectors and diagnosed Ed25519 verification. GPT Astra implemented
the CSPRNG and its benchmarks, taking the implementation role Grok 4.7 had in Pass 12. Gemini
Neon audited Base64 and the curve modules. No helper committed. Every commit passed the release
gate (Luau, Python and Node) and regenerated both Rust vector sets byte for byte, run in a clean
worktree at that commit.

Standalone Luau 0.748.0 at `-O2`, native arm64, on an Apple M1 (4 performance and 4 efficiency
cores) under macOS 26.6.2, on battery, not in low power mode. The reference is rbx-cryptography
6.1.0. Nothing here measures Roblox.

This pass added features and qualified the code on arm64. It did not tune symmetric kernels. A
kernel tuned on arm64's 31 registers can spill on x64's 16, so no change to `Sha256`, `Sha512`,
`AesGcm`, `Blake3` or `ChaCha20Poly1305` was allowed. The source files that did change are listed
for [x64 re-qualification](#x64-re-qualification-checklist).

## Method

macOS cannot pin a process to the performance cores, and `taskpolicy` only sets a scheduling
preference. Instead `benchmarks/run_macos.sh` checks that it runs on arm64 with an arm64 `luau`,
holds off sleep with `caffeinate -i`, and runs both libraries in the same processes, taking
turns. That was three processes per mode, each running 15 rotated rounds of at least 60 ms, with
byte equality checked before timing. A tie means within the larger of 3% and the observed spread.
Each run records the chip, macOS version, power source, load average and commit in
`results/<label>-env.txt`.

The baseline `results/pass13-macos-arm64-base-*` ran before `src/` changed. The final run
`results/pass13-macos-arm64-final-*` also timed the start snapshot in the same processes, so the
before and after columns share conditions. Its env file names `5762f0a`, which became `82a07b1`
when two provider tests were squashed into the CSPRNG commit. Their `src/` and `benchmarks/` are
identical.

**Do not compare these timings with Windows x64 ones.** The [ratio table](#arm64-against-x64)
compares leads over the reference, measured on the same machine, which is the only
comparison that carries across.

## Scoreboard

| 37 shared rows | Wins | Ties | Losses | Geometric mean against the reference |
| --- | ---: | ---: | ---: | ---: |
| Native, start | 10 | 7 | 20 | 0.886× |
| **Native, end** | **10** | **7** | **20** | **0.886×** |
| Interpreted, start | 19 | 10 | 8 | 1.082× |
| **Interpreted, end** | **17** | **12** | **8** | **1.080×** |

The end is 1.00× the start in both modes across all 37 rows. Only Base64 code changed among
them. Interpreted base64 is 3–4% faster (64 B 1.03×, 1 KiB 1.04×, 64 KiB 1.03×), and native
code is unchanged. Two interpreted rows went from win to tie, both on unchanged code:
SHA-256 at 64 B (1.05× to 1.00×) and HKDF to 256 bytes (1.03× to 1.02×). Their start-to-end
ratios are 1.00×, so this is run-to-run noise at the 3% line. The same holds for native unbase64 at
64 B (1.04× faster than the start on unchanged code).

Pass 12 on Windows x64 ended at 20/4/13 (0.951×) natively and 28/0/9 (1.182×) interpreted.
Those are leads, not speeds: on arm64 the reference closes more of its gap on SHA-256 and
ChaCha20. See the next section.

### New CSPRNG rows

The reference is rbx-cryptography's `Utilities.CSPRNG` (`RandomBytes`, `RandomInt`,
`Random`). Times are medians of the three processes, in ns per call, with the larger spread.

| Native | Munire | Reference | Lead |
| --- | ---: | ---: | ---: |
| bytes, 32 | 165.7 ±0.5% | 124.3 ±0.5% | 0.75× |
| bytes, 64 | 231.7 ±0.4% | 162.9 ±0.6% | 0.70× |
| bytes, 1 KiB | 2,242 ±0.3% | 1,352 ±0.4% | 0.60× |
| bytes, 64 KiB | 132,637 ±0.5% | 78,031 ±0.3% | 0.59× |
| integer in 1..100 | 56.5 ±0.8% | 49.0 ±0.3% | 0.87× |
| integer in 1..2^40 | 76.3 ±0.5% | 72.5 ±0.2% | 0.95× |
| number in [0, 1) | 42.5 ±0.6% | 35.0 ±0.3% | 0.82× |

| Interpreted | Munire | Reference | Lead |
| --- | ---: | ---: | ---: |
| bytes, 32 | 5,431 ±0.3% | 3,907 ±0.3% | 0.72× |
| bytes, 64 | 10,641 ±0.4% | 7,664 ±0.3% | 0.72× |
| bytes, 1 KiB | 167,197 ±0.4% | 119,318 ±0.4% | 0.71× |
| bytes, 64 KiB | 10,676,750 ±0.3% | 7,599,609 ±0.3% | 0.71× |
| integer in 1..100 | 878.9 ±0.3% | 662.5 ±0.2% | 0.75× |
| integer in 1..2^40 | 1,564 ±0.4% | 1,172 ±0.7% | 0.75× |
| number in [0, 1) | 1,397 ±0.3% | 960.8 ±0.3% | 0.69× |

All seven rows are losses, accepted for the construction. Both generators erase their keys as
they go. The reference produces each 64-byte block with one 7-round BLAKE3 compression and
replaces its key after every 4 KiB. Munire uses 20-round ChaCha20, the standard fast-key-erasure
DRBG. It replaces the key after every 1 KiB and zeroes each byte it hands out, so a later memory
read cannot recover output already drawn. Bulk output runs at the speed of the existing ChaCha20
kernel, which this pass was not allowed to touch. Astra's tuning of the draw paths, which left the
kernels alone, made integers 1.25–1.59× and numbers 1.62× faster than the first version.

## arm64 against x64

*Lead* is the reference time over Munire's, above 1 favouring Munire. The x64 column is the Pass
12 final run on a Core i7-12700F under Windows 11, pinned, with 100 ms rounds. The arm64 column is
the final run here. The last column divides the two. Rows marked † moved by more than 10%.

| Native | x64 lead | arm64 lead | arm64 / x64 |
| --- | ---: | ---: | ---: |
| SHA-256, 64 / 1 KiB / 64 KiB | 1.03 / 1.15 / 1.19 | 0.87 / 0.87 / 0.87 | 0.84 / 0.76 / 0.73 † |
| HMAC-SHA256, 64 / 1 KiB / 64 KiB | 1.25 / 1.23 / 1.20 | 0.98 / 0.91 / 0.87 | 0.79 / 0.74 / 0.73 † |
| HKDF-SHA256 to 32 / 256 bytes | 1.21 / 1.20 | 0.99 / 0.99 | 0.82 / 0.83 † |
| SHA-512, 64 / 1 KiB / 64 KiB | 0.99 / 1.09 / 1.11 | 1.09 / 1.19 / 1.20 | 1.10 † / 1.09 / 1.08 |
| HMAC-SHA512, 64 / 1 KiB / 64 KiB | 1.08 / 1.11 / 1.11 | 1.15 / 1.19 / 1.20 | 1.06 / 1.07 / 1.09 |
| BLAKE3, 64 / 1 KiB / 64 KiB | 0.98 / 1.08 / 0.97 | 1.03 / 1.10 / 0.88 | 1.04 / 1.02 / 0.91 |
| ChaCha20-Poly1305, 64 / 1 KiB / 64 KiB | 1.34 / 1.18 / 1.02 | 1.08 / 1.03 / 0.95 | 0.81 † / 0.87 † / 0.93 |
| XChaCha20-Poly1305, 64 / 1 KiB / 64 KiB | 1.23 / 1.15 / 1.04 | 1.03 / 1.02 / 0.95 | 0.83 † / 0.88 † / 0.91 |
| AES-256-GCM, 64 / 1 KiB / 64 KiB | 1.17 / 0.86 / 0.78 | 0.99 / 0.88 / 0.72 | 0.85 † / 1.02 / 0.93 |
| base64, 64 / 1 KiB / 64 KiB | 0.60 / 0.65 / 0.68 | 0.54 / 0.62 / 0.62 | 0.90 / 0.96 / 0.91 |
| unbase64, 64 / 1 KiB / 64 KiB | 0.74 / 0.63 / 0.53 | 0.67 / 0.65 / 0.61 | 0.91 / 1.02 / 1.14 † |
| Ed25519 public key / sign / verify | 0.58 / 0.66 / 0.87 | 0.60 / 0.67 / 0.90 | 1.04 / 1.02 / 1.03 |
| X25519 public key / shared secret | 0.56 / 1.10 | 0.58 / 1.18 | 1.03 / 1.07 |

| Interpreted | x64 lead | arm64 lead | arm64 / x64 |
| --- | ---: | ---: | ---: |
| SHA-256, 64 / 1 KiB / 64 KiB | 1.41 / 1.43 / 1.42 | 1.00 / 1.01 / 1.01 | 0.71 / 0.71 / 0.71 † |
| HMAC-SHA256, all sizes | 1.41–1.42 | 1.01–1.02 | 0.71–0.72 † |
| HKDF-SHA256 to 32 / 256 bytes | 1.41 / 1.42 | 1.02 / 1.02 | 0.72 / 0.72 † |
| BLAKE3, 64 / 1 KiB / 64 KiB | 1.35 / 1.39 / 1.39 | 1.08 / 1.14 / 1.15 | 0.80 / 0.82 / 0.82 † |
| ChaCha20 and XChaCha20-Poly1305 | 1.17–1.21 | 1.02–1.05 | 0.86–0.88 † |
| SHA-512 and HMAC-SHA512 | 1.42–1.45 | 1.50–1.52 | 1.05–1.07 |
| AES-256-GCM, 64 / 1 KiB / 64 KiB | 1.67 / 1.76 / 1.36 | 1.73 / 1.77 / 1.46 | 1.03 / 1.01 / 1.07 |
| base64, 64 / 1 KiB / 64 KiB | 0.77 / 0.82 / 0.82 | 0.88 / 0.94 / 0.94 | 1.14 / 1.14 / 1.15 † |
| unbase64, 64 / 1 KiB / 64 KiB | 0.93 / 0.90 / 0.90 | 1.01 / 0.93 / 0.93 | 1.08 / 1.04 / 1.03 |
| Ed25519 public key / sign / verify | 0.63 / 0.76 / 1.06 | 0.60 / 0.75 / 1.04 | 0.95 / 0.99 / 0.98 |
| X25519 public key / shared secret | 0.57 / 1.03 | 0.53 / 1.03 | 0.93 / 0.99 |

The interpreted base64 rows include this pass's offset fix. Every other row is the same code on
both machines.

What the divergences are:

- **SHA-256 and everything built on it, native.** Munire's x64 lead comes from register
  allocation. On x64 `Sha256.compress` is 3,275 machine instructions against the reference's
  3,867 (−15%). On a64 they are 2,551 and 2,554, equal. With 31 general registers both
  libraries keep the state in registers, and the advantage disappears.
- **ChaCha20, native.** The block function is 1,267 a64 instructions against the reference's
  1,211 (+5%), and 1,536 against 1,515 on x64 (+1%). Instruction counts do not explain the
  1.18–1.34× x64 lead at 1 KiB and below, and the cause was not found.
- **SHA-256, BLAKE3 and ChaCha20, interpreted.** The bytecode is the same on both machines, so
  the swing comes from the interpreter build or the CPU running it. These are the kernels that wrap each addition as
  `bit32.bor(a + b, 0)` for native code (see [DESIGN](../docs/DESIGN.md#native-code-and-the-interpreter)).
  Munire's SHA-256 is 12,244 bytecode instructions against the reference's 10,766. The extra
  are `FASTCALL2K` and `LOADK` pairs, and upvalue reads where the reference uses imports. That
  they cost relatively more here, whether from the clang-built interpreter or the M1, is a
  hypothesis consistent with the data, not a measurement. SHA-512 and AES-GCM, which wrap
  little or not at all, hold or gain their leads.
- **SHA-512 gains natively** (1.08–1.20×). It does 64-bit arithmetic in 32-bit halves, so it
  has the most live values of any kernel. That the extra a64 registers favour Munire's layout is
  likely but was not measured.
- **Curves and Base64** stay within about 10% of their x64 leads, except native unbase64 at
  64 KiB (+14%) and interpreted base64, which has the offset fix.

Nothing on arm64 was tuned to recover these. Whether Munire leads SHA-256 on a given server
depends on its architecture, which Roblox does not document.

### Precision and code generation

Field25519, Invert25519 and the other exact-float modules rely on separate rounding of
multiplication and addition (the `1.5 × 2^k` rounding trick and the exact limb products). A fused
multiply-add would round once and break them silently. `luau-compile --codegen` for both `a64` and
`x64_ms` emits no `fmadd`, `fmsub`, `fnmadd`, `fnmsub` or `vfmadd` in any module. The full suite,
the curve specs and all Python, Node and Rust interop vectors pass on arm64, in native and
interpreted code.

## First use, memory and code size

| Native code, Munire | Start | End |
| --- | ---: | ---: |
| Functions compiled, a64 / x64 | 383 / 383 | 410 / 410 |
| Skipped functions and errors | 0 | 0 |
| a64 native bytes / spills | 997,600 / 261 | 1,042,628 / 273 |
| x64 native bytes / spills | 1,630,885 / 2,654 | 1,710,202 / 2,666 |
| Retained heap after load | 1,525 KiB | 1,552 KiB |
| Retained heap after first calls | 1,668 KiB | 1,694 KiB |

All new functions, code and spills belong to `Csprng` (21 functions; 12 spills on each target)
and 6 new functions in `Native`. In the existing modules spills are unchanged or lower:
Edwards25519 x64 13/53 to 13/52, Encoding 21/157 and 3/43 unchanged. Allocation per call is
unchanged or lower on every existing operation, and `csprng.nextBytes(4096)` allocates 96 bytes.
The 27 KiB of extra retained heap is the new modules' code and the generator's state.
The reference retains 779 KiB after load and 1,620 KiB after first calls
(`results/pass13-macos-arm64-*-footprint-*.csv`).

## What changed

| Commit | Workstream | Work |
| --- | --- | --- |
| `736b1fa` | 1 | `benchmarks/run_macos.sh`, the `shared` mode of `compare.luau`, and the arm64 baseline. Opus. |
| `51082ed` | 2 | `src/Csprng.luau` and `Munire.csprng`. Implementation, benchmarks and draw-path tuning by Astra. Spec, Rust and Python vectors, and adversarial tests by Helium, written from the spec without seeing the code. Spec, merge and review by Opus. |
| `f6f5e0b` | 3 | Base64 generator offset fold and the documented Base64 trade-off. Diagnosis by Neon; fix by Opus. |
| `82a07b1` | 4 | Package contents spec; unused `KEY_SIZE` and `signedDigits` export removed. Audit by Neon; spec by Opus. |
| this commit | – | This report, its results and the macOS instructions in `benchmarks/README.md`. |

### The CSPRNG

The full construction is in [DESIGN](../docs/DESIGN.md#random-numbers) and the API in
[API](../docs/API.md#random-numbers). In short:

- **Refill.** Generate 1,024 bytes of ChaCha20 under the current key, with a zero nonce and
  counter. The first 32 bytes become the new key and the other 992 become the pool. The old key
  and stream are wiped. Bytes handed out are zeroed in the pool.
- **Seeding.** `K' = BLAKE3("munire csprng v1" ‖ K ‖ len₁ ‖ part₁ ‖ …)` with 32-bit
  little-endian lengths. In Roblox the system generator seeds on first draw from four
  `GenerateGUID(false)`, `DateTime` milliseconds, `os.clock`, `os.time`, the job ID, 64 timing
  samples and two table addresses. It then calls registered providers in order and reseeds
  every 4,096 refills. The docs state that Roblox guarantees no randomness for GUIDs and tell
  users to register a provider for long-term keys.
- **Draws.** `nextInteger` uses Lemire's method for ranges up to 2^21. Larger ranges up to 2^53
  use masked rejection. `nextNumber` is a uniform multiple of 2^-53. `shuffle` is Fisher-Yates
  on `nextInteger`. `fromSeed` gives a deterministic, separate generator.
- **Verification.** 18 scripts and 171 operations, generated by an independent Rust program
  (`chacha20` 0.10.2, `blake3` 1.8.9) and recomputed by a pure-Python reference, match in lune,
  interpreted and native Luau. That includes the rejection paths: 2 Lemire, 15 32-bit and 19
  53-bit rejections. The spec also checks bias with χ² tests, every bound, erasure of the key
  and pool, failing, recursive and yielding providers, use after `wipe`, argument validation and
  output aliasing.

The API uses dot calls and lowerCamel names (`nextInteger`, `nextBytes`, `nextNumber`,
`shuffle`, `reseed`, `wipe`) to match the rest of Munire. The PascalCase names in the original
brief would have been the library's only ones.

### Ed25519 verification (no change)

Verification already uses variable-time wNAF on public inputs only: width 8 for the base point,
width 5 for A and R, after a half-size scalar split. Helium profiled it at 114.4 µs natively:
the double-scalar loop 61.4 µs, decoding A and R 21.4 µs, the prime-order subgroup check 14.6 µs,
hashing 2.7 µs and the split 2.3 µs. The reference skips the subgroup check. Without it Munire
would lead natively (98.9 against 102.9 µs) and interpreted (1,215 against 1,388 µs). The check
stays, because it is part of what Munire accepts. `S < L` and the small-order checks were not
touched. Signing and key generation keep their constant-time scans.

### Base64 (documented trade-off)

Neon checked first whether strict validation explains the gap. It does not. A sweep of 3,072
single-byte changes plus padding, trailing-bit and whitespace cases found no input that one
library accepts and the other rejects.

- **Native encoding.** Interning the returned string is 90–100% of the gap. The buffer kernel
  runs at 0.94–1.00× the reference's speed, with the same 8 KiB pair table and no spills.
- **Native decoding.** At 64 B the gap is `buffer.fromstring`. At 1 KiB and above, 72–88% of it
  is the reference's 64 KiB pair table against Munire's 4 KiB.

The one clean fix was in the generator, which emitted `outAt + 4 + 2`. It now emits
`outAt + 6`, which removes 18 additions from the interpreted loop. That is recorded in
[DESIGN](../docs/DESIGN.md#native-code-and-the-interpreter).

### Release hygiene

- `pesde.toml` and `wally.toml` already left out `benchmarks/` and `tests/`. The new
  `tools/tests/package.spec.luau` applies each tool's include and exclude rules to the tracked
  files. It fails if a package would ship anything but `src/`, the readme, changelog, licence,
  manifests and project file, or would leave out a source file. It caught three mistakes
  planted to test it.
- `src/init.luau` and `docs/API.md` already make 20-round ChaCha20 the default (`encrypt`,
  `chacha20poly1305`, `chacha20`) and label the 8- and 12-round variants as reduced.
- Field25519, Invert25519, Split25519 and X25519 have no dead code. Edwards25519 had an unused
  constant and an export nothing called. The single fence byte in Field25519 looks unused but
  must stay: without it three functions stop compiling natively. `Quartic.symbolBytes` stays
  because the quartic spec uses it for unreduced inputs.

## Rejected or stopped

| Change | Result | Why rejected |
| --- | --- | --- |
| Lehmer-batched Gaussian GCD in the quartic symbol | 0.85× native, 0.84× interpreted | Slower |
| Binary Gaussian GCD | More steps | Slower |
| Removing the subgroup `powRoot` | – | Ruled out: with p ≡ 5 (mod 8) a pairing over F_p cannot separate the 2-torsion |
| Reusing the decoder's `powRoot` | – | It does not give the square root the subgroup test needs |
| Jacobi-symbol pre-test | – | Only speeds up invalid keys |
| Overhead bundle in `verify` (locals, fused copies) | +0.81% native, +0.38% interpreted | Within noise; x64 spills 13/53 to 14/68 |
| Width-4 tables for A and R | +0.46 µs native, −5.6 µs interpreted | Slower in native code |
| Affine A and R tables | Net loss | Slower |
| Base-point width 9 | Small gain | +36 KiB retained heap |
| Three-way scalar split | More additions | Slower |
| Two-lane `powRoot` | – | Risks x64 spills |
| Dropping R's full decode | About 19% slower | Undoes the Pass 9 split |
| Cofactored verification, or skipping the prime-order check | – | Changes which signatures are accepted |
| `readu32` input in the Base64 decoder | +7% native, −16% interpreted | Breaks the 10% interpreter limit |
| One 4 KiB table instead of four 1 KiB tables | −4–6% native, −22% interpreted | Slower |
| 64 KiB decode pair table, as in the reference | Closes most of the gap | Twice the 32 KiB table budget, and a 5.6× slower first call (Pass 10) |
| ChaCha20 kernel changes for CSPRNG bulk speed | – | Not attempted: guardrail on symmetric kernels |

The CSPRNG needed one correction before merge. Astra's first version kept the pool inside the
1,024-byte stream buffer, so the inspection hook reported 1,024 bytes where the spec says 992.
Helium's spec caught the mismatch; the fix keeps a separate 992-byte pool. In review Opus added
tests for providers that draw from the system generator or yield. Removing the recursion guard
makes the first fail. The yield test only shows that such a provider is never resumed and the
generator keeps working, because whether a yielded value is used cannot be observed from outside.

## Security review

Each commit was checked against these rules:

- **Aliasing.** `nextBytes` returns a new buffer, and the CSPRNG spec checks that overwriting it
  changes neither later output nor state.
- **Validation.** Ed25519, AES-GCM, the MAC comparisons and Base64 kept their checks. The
  CSPRNG spec checks the argument errors of each new function, and the type fixtures check its
  types.
- **Footprint.** No existing kernel grew, and no loop was duplicated or unrolled. The new
  module's cost is listed under [memory](#first-use-memory-and-code-size).
- **Constant time.** No secret-dependent branch or index was added. `nextInteger` rejection
  sampling leaks only how many draws it took, which depends on the output, not the key, as
  in every rejection sampler.

## x64 re-qualification checklist

These are the source files this pass changed. Each needs a pinned run on the Windows x64 machine
(`CodysPC`, `benchmarks/pinned.ps1`) before release, both native and interpreted, against
`results/pass12-final-*`.

| File | Change | What to confirm on x64 |
| --- | --- | --- |
| `src/Csprng.luau` | New module | Record the `random` group. 21 functions compile natively with 12 spills (`luau-compile --record-stats`). |
| `src/Native.luau` | `millis`, `jobId` and `guid` engine helpers | No change in rows that use the engine. These run only on the Roblox engine path. |
| `src/init.luau` | `csprng` export and two types | Load time and retained heap after load. |
| `src/Encoding.luau` (`tools/gen_base64.py`) | `outAt + N + 2` emitted as one constant offset | Interpreted base64 should gain 3–4%. Native encoding loses one `vaddsd`. Spills stay 21/157. |
| `src/Edwards25519.luau` | Unused constant and export removed | Native bytes 233,587 to 233,248, spills 13/53 to 13/52. All curve rows unchanged. |

No file among `Sha256`, `Sha512`, `AesGcm`, `Blake3` and `ChaCha20Poly1305` changed. Nothing
in this pass was tuned on arm64.

## Reproduction on macOS

```sh
python3 benchmarks/prepare.py
# A start snapshot: copy src at 93c2df0 to build/pass13/start. Then:
benchmarks/run_macos.sh pass13-macos-arm64-final pass13/start 3 15 60
python3 benchmarks/report.py benchmarks/results/pass13-macos-arm64-final-native-*.csv
python3 benchmarks/report.py benchmarks/results/pass13-macos-arm64-final-interp-*.csv
python3 benchmarks/curve_stats.py "$(command -v luau-compile)" src
luau --codegen -O2 benchmarks/footprint.luau -a munire
```

# Paired Ed25519 encoding

This is the checkpoint before the [table construction changes](PASS7.md).

27 December 2026. Windows 11 on a Core i7-12700F with standalone Luau
0.748.0 at -O2. The checkpoint is the [two-round implementation](PASS5.md)
in the local snapshot `build/pass6/start`. Original is Munire 0.1.0.
Reference is rbx-cryptography 6.1.0. These measurements cover one-shot calls.
Signing includes public key derivation, and verification validates the key
on every call. Neither implementation reuses a prepared signer or verifier.

## Change and rationale

A pinned component profile of the checkpoint measured 18.61 µs for fixed-base
multiplication and 2.73 µs for encoding, including a 2.13 µs field inversion.
Interpreted times were 400.32, 92.21 and 89.32 µs respectively. Signing used
two of each. The nonce depends on the message and private prefix, so both
points can be computed before encoding. The new implementation uses one
inversion and three extra field multiplications to recover both reciprocals.
It also reuses the cleared multiplication workspace and digit buffer within a
single signature. No new state survives the call. The X25519 ladder is unchanged.

The [design notes](../docs/DESIGN.md#ed25519-verification) describe the
lifetime of the intermediates. Both fixed-base operations still scan every
entry. The generator checks the new product and both reciprocal bounds.
The peak bound stayed at 2^52.54 against a limit of 2^53. The public API,
canonical output, signature checks and input ownership are unchanged.

## Measurements

Each cell gives the median of three process medians in microseconds per call.
Each implementation was warmed up and sampled for 15 rounds of at least
100 ms per round with rotating order and output checks. Signing and verification
use 64-byte messages. [Raw CSVs](results/) named `pass6-curve-*` include
the quartiles and range of round means. Ratios measure throughput. Ties cover
3% or the observed uncertainty, whichever is larger, using the relative
half-interquartile range and half-range of process medians. The reference's
acceptance policy differs, so the timing comparison covers valid inputs only.

### Native Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 77.37 | 23.76 | 24.08 | 13.54 | 3.213× win | 0.987× tie | 0.562× loss | 12.31 |
| Ed25519 sign | 177.94 | 50.65 | 47.74 | 30.62 | 3.727× win | 1.061× win | 0.641× loss | 27.84 |
| Ed25519 verify | 279.66 | 125.52 | 124.48 | 84.67 | 2.247× win | 1.008× tie | 0.680× loss | 76.97 |
| X25519 public key | 73.99 | 22.56 | 22.70 | 12.36 | 3.260× win | 0.994× tie | 0.545× loss | 11.24 |
| X25519 shared secret | 129.24 | 72.71 | 72.64 | 79.51 | 1.779× win | 1.001× tie | 1.094× win | 72.28 |
| Geometric mean | | | | | 2.746× | 1.010× | 0.681× | |

### Interpreted Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 964.66 | 545.84 | 543.35 | 338.99 | 1.775× win | 1.005× tie | 0.624× loss | 308.18 |
| Ed25519 sign | 2076.39 | 1169.50 | 1072.40 | 794.12 | 1.936× win | 1.091× win | 0.741× loss | 721.93 |
| Ed25519 verify | 3499.98 | 2039.69 | 2027.69 | 1584.32 | 1.726× win | 1.006× tie | 0.781× loss | 1440.29 |
| X25519 public key | 921.50 | 500.26 | 499.24 | 281.61 | 1.846× win | 1.002× tie | 0.564× loss | 256.01 |
| X25519 shared secret | 2032.22 | 1685.64 | 1688.35 | 1743.34 | 1.204× win | 0.998× tie | 1.033× win | 1584.86 |
| Geometric mean | | | | | 1.675× | 1.020× | 0.732× | |

Signing gained 6.1% native and 9.1% interpreted throughput relative to the
checkpoint. Other operations tied the checkpoint. The reference led on the four
primary operations. Munire led on shared-secret generation. The target column
divides the measured reference median by 1.10.

The first native process showed about 7% slower public-key generation for
both curves. Neither later process reproduced it. A [changing-key rerun](results/pass6-layout.csv)
compared the checkpoint, isolated workspace reuse and integrated code. Operations
1 through 4 are Ed25519 public key, sign, verify and X25519 public key. Public-key
medians differed by less than 1% across layouts. The initial outlier remains
unexplained and is included in the main measurements.

## Memory and compiler checks

Single-process native heap samples for the [checkpoint](results/pass6-footprint-start.csv)
and [current source](results/pass6-footprint-munire.csv) estimated 6,064 and
4,016 bytes allocated per signature respectively, a reduction of about 34%.
Public-key generation went from 2,784 to 2,672 bytes, and one-shot Ed25519
verification from 12,976 to 12,864 bytes. The heap after first calls was
1,171 versus 1,172 KiB. Loading including compilation took 165.9 versus
166.7 ms. Garbage collection can affect these estimates. No peak or
cold-start advantage is claimed.

[Compiler statistics](results/pass6-compiler.csv) for the five curve modules
show 84 functions emitted without skips or lowering errors on both targets.
Source grew from 244,354 to 245,838 bytes. Summed per-function native sizes
grew from 408,722 to 414,949 bytes for Windows x64 and 234,112 to 236,836
bytes for ARM64. Slot spill counts stayed at 287 and 28 respectively.

## Screening and qualification

The [screening data](results/pass6-screen.csv) covers short paired tests
using 48 changing keys and seven 55 ms rounds after warmup in each mode.
These are experiments by Codex, separate from the longer qualification above.

- A tested paired inversion and different pairs of inlined final coordinates
  in the ladder-style generated workspace. No alternative coordinate pair
  produced consistent gains across the four operations.
- B compared paired inversion alone, a shared coordinate temporary, a cleared
  workspace reused for both products and passing the expanded digest directly.
  Workspace reuse retained the interpreter gain while reducing allocation.
  The digest shortcut had no clear advantage.
- C changed column order, traversal of high terms and operand order in
  generated convolutions. Differences from workspace reuse alone were too
  small or inconsistent to justify changing the arithmetic schedule.

The release gate passed source and minified tests under Luau and Lune,
generation and type checks, interoperability including 72 Node curve cases,
and both Roblox model builds. The standalone differential test checked 128
changing keys in each mode. The added regression compares paired and
independently encoded products for zero, one, the group order, full-width
carry cases and shared input buffers. This is functional testing. It does
not establish constant-time execution or replace independent security review.
Roblox Studio and ARM64 execution remain unmeasured.

## Reproduction in PowerShell

Use the repository toolchain. The local checkpoint is uncommitted. On a fresh
checkout, omit the checkpoint argument from the comparison and differential
commands and skip its footprint and compiler inputs.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        powershell @pin luau @flags benchmarks/compare.luau -a curve 15 100 primary pass6/start |
            Set-Content -Encoding ascii "benchmarks/results/pass6-curve-$mode-$i.csv"
    }
}
foreach ($mode in 'native','interp') {
    python benchmarks/report.py (Get-ChildItem "benchmarks/results/pass6-curve-$mode-*.csv").FullName
}
luau --codegen -O2 benchmarks/curve-differential.luau -a pass6/start
luau -O2 benchmarks/curve-differential.luau -a pass6/start
foreach ($lib in 'pass6/start','munire') {
    powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a $lib
}
python benchmarks/curve_stats.py luau-compile build/pass6/start src
```

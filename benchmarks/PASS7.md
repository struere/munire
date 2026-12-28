# Table construction

This is the checkpoint before any later curve changes.

28 December 2026. Windows 11 on a Core i7-12700F with standalone Luau
0.748.0 at -O2. The checkpoint is the [paired-encoding implementation](PASS6.md)
in the local snapshot `build/pass7/start`. Original is Munire 0.1.0.
Reference is rbx-cryptography 6.1.0. These measurements cover one-shot calls.
Signing includes public key derivation, and verification validates the key
on every call. Neither implementation reuses a prepared signer or verifier.

## Change and rationale

The shared comb builder previously rebuilt each doubled tooth from the
current power and formed every new table entry with two additions. It now
saves the doubled tooth while walking to the next power, then appends each
new entry with one addition. All 416 fixed-base points, or all 512 prepared
points, are still normalized in one batch before packing. Only public points
enter this builder. Secret operations keep the same full scan of sixteen
entries. The public API, canonical output, signature checks and input
ownership are unchanged.

Warm one-shot times match the checkpoint. The gain is first-use latency
and prepared-key setup, because those paths pay for table construction.

## Measurements

Each cell gives the median of three process medians in microseconds per call.
Each implementation was warmed up and sampled for 15 rounds of at least
100 ms per round with rotating order and output checks. Signing and verification
use 64-byte messages. [Raw CSVs](results/) named `pass7-curve-*` include
the quartiles and range of round means. Ratios measure throughput. Ties cover
3% or the observed uncertainty, whichever is larger, using the relative
half-interquartile range and half-range of process medians. The reference's
acceptance policy differs, so the timing comparison covers valid inputs only.

### Native Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 77.29 | 23.91 | 23.90 | 13.55 | 3.23× win | 1.00× tie | 0.57× loss | 12.32 |
| Ed25519 sign | 178 | 48.15 | 47.83 | 30.64 | 3.72× win | 1.01× tie | 0.64× loss | 27.85 |
| Ed25519 verify | 279 | 123 | 124 | 84.26 | 2.24× win | 0.99× tie | 0.68× loss | 76.60 |
| X25519 public key | 72.86 | 22.86 | 22.48 | 12.37 | 3.24× win | 1.02× tie | 0.55× loss | 11.25 |
| X25519 shared secret | 129 | 72.62 | 72.58 | 79.63 | 1.78× win | 1.00× tie | 1.10× win | 72.39 |
| Geometric mean | | | | | 2.74× | 1.00× | 0.68× | |

### Interpreted Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 951 | 539 | 536 | 333 | 1.77× win | 1.01× tie | 0.62× loss | 302.73 |
| Ed25519 sign | 2048 | 1054 | 1058 | 782 | 1.93× win | 1.00× tie | 0.74× loss | 710.91 |
| Ed25519 verify | 3496 | 2020 | 2015 | 1575 | 1.74× win | 1.00× tie | 0.78× loss | 1431.82 |
| X25519 public key | 915 | 498 | 498 | 279 | 1.84× win | 1.00× tie | 0.56× loss | 253.64 |
| X25519 shared secret | 2005 | 1654 | 1690 | 1720 | 1.19× win | 0.98× tie | 1.02× tie | 1563.64 |
| Geometric mean | | | | | 1.67× | 1.00× | 0.73× | |

The reference led on the four primary operations. Munire led on native
shared-secret generation and tied it in the interpreter. The target column
divides the measured reference median by 1.10.

## First use and prepared verification

Five fresh launches per mode compared the checkpoint with the current
source. [Cold samples](results/pass7-cold.csv) exclude module load.

| Measurement | Native checkpoint | Native current | Interpreted checkpoint | Interpreted current |
| --- | ---: | ---: | ---: | ---: |
| First Ed25519 public key | 936 µs | 754 µs | 12.04 ms | 8.18 ms |
| First prepare | 900 µs | 691 µs | 11.45 ms | 8.12 ms |
| First prepared verify | 1.03 ms | 812 µs | 12.24 ms | 8.82 ms |
| Retained heap with verifier and base table | 144 KiB | 145 KiB | 144 KiB | 145 KiB |

A separate single process per mode used 15 rounds of at least 100 ms.
[Native prepared results](results/pass7-prepared-native-1.csv) put warmed
verification at 25.75 µs against 28.59 µs for the reference. Preparation
itself was 730 µs against 8.27 µs. [Interpreted prepared results](results/pass7-prepared-interp-1.csv)
put warmed verification at 566 µs against 656 µs. Prepared-key times are
not substituted for the one-shot tables above.

## Compiler checks

[Compiler statistics](results/pass7-compiler.csv) for the five curve modules
show 84 functions emitted without skips or lowering errors on both targets.
Edwards25519 source grew from 23,263 to 24,000 bytes. Summed per-function
native sizes for that module grew from 182,375 to 187,687 bytes on Windows
x64 and from 91,968 to 95,012 bytes on ARM64.

## Screening after this checkpoint

A later idle-machine profile measured native field multiplication at 42 ns,
affine addition at 250 ns, a sixteen-entry scan at 67 ns, fixed-base
multiplication at 18.7 µs and the reference fixed-base encode at 12.0 µs.
The 52 constant-time scans and additions dominate key generation. Isolated
screens of a specialized affine addition, pre-extracted digits and unpacked
tables did not produce a consistent gain. Unpacked tables slowed native
public-key derivation from 25.0 to 39.7 µs. Those candidates stayed in
`build/pass8` and were not integrated.

## Reproduction in PowerShell

Use the repository toolchain. The local checkpoint is uncommitted. On a fresh
checkout, omit the checkpoint argument from the comparison and skip its
compiler inputs.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        powershell @pin luau @flags benchmarks/compare.luau -a curve 15 100 primary pass7/start |
            Set-Content -Encoding ascii "benchmarks/results/pass7-curve-$mode-$i.csv"
    }
}
foreach ($mode in 'native','interp') {
    python benchmarks/report.py (Get-ChildItem "benchmarks/results/pass7-curve-$mode-*.csv").FullName
}
```

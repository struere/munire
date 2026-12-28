# Two-round curve measurements

This is the checkpoint before [paired encoding in Ed25519 signing](PASS6.md).

27 December 2026. Core i7-12700F, Windows 11, standalone Luau 0.748.0, -O2,
pinned to performance cores. The [previous rewrite](REWRITE.md) is the checkpoint
for this pass. Original is Munire 0.1.0 and reference is rbx-cryptography 6.1.0.
The reference still wins the four primary one-shot operations. No prepared keys
or cached signatures enter these tables.

The [CSV files](results/) named `pass5-curve-*` contain three independent
processes per mode, with warmup, rotating order, and 15 samples of at least
100 ms per implementation per operation in each process. All implementations
had to agree on the output before timing. Sign and verify include per-call setup
and use a 64-byte message. The reference and Munire have different acceptance
policies. A table entry is the median of process medians in microseconds.
Speedups compare throughput. A tie means within 3% or the larger of the measured
half-interquartile and half-process ranges, relative to the median. Targets
divide the fresh reference median by 1.10.

## Native Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 77.65 | 25.47 | 23.96 | 13.50 | 3.241× win | 1.063× win | 0.564× loss | 12.28 |
| Ed25519 sign | 177.48 | 53.07 | 51.35 | 30.60 | 3.456× win | 1.033× win | 0.596× loss | 27.82 |
| Ed25519 verify | 279.09 | 127.51 | 124.09 | 85.10 | 2.249× win | 1.028× tie | 0.686× loss | 77.36 |
| X25519 public key | 72.72 | 23.79 | 22.47 | 12.35 | 3.236× win | 1.059× win | 0.550× loss | 11.23 |
| X25519 shared secret | 127.42 | 72.66 | 72.23 | 79.57 | 1.764× win | 1.006× tie | 1.102× win | 72.34 |
| Geometric mean | | | | | 2.701× | 1.037× | 0.674× | |

## Interpreted Luau

| Operation | Original | Checkpoint | Current | Reference | vs original | vs checkpoint | vs reference | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 963.45 | 553.25 | 540.01 | 335.94 | 1.784× win | 1.025× tie | 0.622× loss | 305.40 |
| Ed25519 sign | 2053.96 | 1184.11 | 1156.92 | 787.83 | 1.775× win | 1.023× tie | 0.681× loss | 716.21 |
| Ed25519 verify | 3507.87 | 2182.10 | 2028.10 | 1588.72 | 1.730× win | 1.076× win | 0.783× loss | 1444.29 |
| X25519 public key | 926.15 | 518.42 | 497.12 | 280.47 | 1.863× win | 1.043× win | 0.564× loss | 254.98 |
| X25519 shared secret | 2033.99 | 1699.51 | 1688.93 | 1763.60 | 1.204× win | 1.006× tie | 1.044× tie | 1603.27 |
| Geometric mean | | | | | 1.652× | 1.034× | 0.721× | |

## Prepared verification cross-check

A separate single process per mode used 15 rounds of at least 100 ms.
Warmed calls measured [27.34 vs 29.74 µs native](results/pass5-prepared-native.csv)
and [592 vs 687 µs interpreted](results/pass5-prepared-interp.csv), Munire first.
The CSVs also include preparation and preparation plus first verification.
These comparisons exclude the much larger setup cost from warmed calls and
do not count toward one-shot results.

## What changed

The fixed-base comb now makes two passes over 26 tables. It performs the same 52
additions and 832 entry reads, but only one doubling instead of three. All
selections on secret paths still read every entry in a fixed order. The new
builder starts with a positive highest tooth and expands each of the four lower
teeth. It also builds the separate public-only prepared tables. Only public
points enter these tables. No memoized keys or shared secret scratch was added.

For one-shot verification, the base window increased from six to eight bits,
with 64 cached odd multiples and a maximum signed digit of 127. A generated
squaring loop keeps intermediate limbs in locals across each run of squarings,
carrying after every square as before. Only the X and Y finishing products in
addition are inlined. The Z product for a projective operand now uses the shared
multiply routine. The generator checks the 16-, 64- and 128-entry inversion
batches. Its peak bound remains 2^52.54 against a 2^53 limit.

## Experiment log

[Short screens](results/pass5-screen.csv) used 48 changing keys, one warmup
and seven 55 ms rounds in rotating order per candidate and mode. Times are
microseconds. Each candidate had to match key and signature bytes, verify the
valid messages and reject altered messages before timing. These screens guided
implementation choices. Final comparisons above have longer independent runs.
All variants in this pass were implemented locally by Codex in `build/pass5`.
Rejected variants received no release or cold-start qualification.

| Group | Hypothesis and outcome |
| --- | --- |
| A | Sharing all point multiplications through one helper (`compact`) increased native key time from 24.66 to 26.43 µs. Skipping runs of zero digits (`sparse`) did not help. Keeping squares in locals (`powers`) helped the interpreter. A wider public base window (`wide`) reduced additions. |
| B | Separating scans from point additions (`batch`) needed 7,540 extra bytes of wiped scratch and slowed native public-key derivation by 13%. Full inlining after batching (`batchin`) still lost. Inlining doubling alone (`dbl`) or both finishing paths (`partial`, `first`) did not improve all operations. |
| C | Two rounds (`two`) saved doublings. A separate affine kernel (`aff`) duplicated code without a clear gain. Inlining only two products in addition (`partadd`) helped key generation but slowed verification. Reusing the new squaring loop for single squares (`square`) avoided a duplicate kernel. Combining it with width eight (`combo`) helped verification. |
| D | Sharing the projective-only product (`shrink`) freed code space for selective inlining (`mix`). Combining this with two rounds (`twomix`) beat the two-round version without that specialization (`twocombo`) on native key operations. Fully unrolling digit extraction (`unroll`) added code for little gain. |
| E | Building from the high tooth (`initfast`) preserved the warm gain. Extracting two digits together (`pair`) was a tie. Using buffer.readbits (`bits`) increased native key time from 24.72 to 31.98 µs. |
| F | The final candidate shares table construction across prepared and fixed-base paths. It uses no tuning switches. |

## Initialization and memory

[Three native launches per build](results/pass5-cold.csv) gave these medians.
The first verify uses a 1 KiB message after the first sign. The cold operations
include building their tables. A caller using a single key once pays more even
though repeated key generation is faster. At the observed native medians it
takes roughly 240 Ed25519 public-key derivations to recover the extra 358 µs
of first-use cost, ignoring module load time.

| Measurement | Checkpoint | Current |
| --- | ---: | ---: |
| Module load including compilation | 159.42 ms | 162.58 ms |
| First Ed25519 public key | 574.1 µs | 932.0 µs |
| First Ed25519 verify | 161.6 µs | 233.5 µs |
| Retained heap after load | 1061 KiB | 1063 KiB |
| Retained heap after first calls | 1115 KiB | 1170 KiB |

The packed table payload doubled from 29,952 to 59,904 bytes. The verification
table now holds 64 rather than 16 public multiples. [Compiler statistics](results/pass5-compiler.csv)
show all 80 curve functions emitted with zero skips and zero lowering or register
allocation errors. Source grew from 240,171 to 244,354 bytes. Sums of reported
per-function native sizes fell from 416,060 to 408,722 bytes on Windows x64
and from 237,556 to 234,112 on ARM64. Slot spill counts stayed at 287 and 28.
These sizes include compiler overhead and do not measure resident memory.

## Correctness and scope

The release gate checks source and minified Luau and Lune, deterministic
regeneration, types, formatting, Node interoperability, model builds and
native execution. The additional regression compares all odd byte patterns
across byte boundaries using the fixed-base, joint and prepared paths.
The changing-key runner matched 128 cases against the checkpoint and
reference in both Luau modes. Existing tests cover all unclamped bit positions
against the independent X25519 ladder, subgroup rejection and buffer ownership.
Runtime results cover this x64 machine only. No Roblox Studio or ARM64 runtime
measurement, hardware constant-time guarantee or independent audit is claimed.

## Reproduction

The previous working tree is the local snapshot `build/pass5/start`. On a fresh
checkout, omit the snapshot argument and skip its footprint and compiler inputs.
The matching luau-compile binary must be on PATH for compiler statistics.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        powershell @pin luau @flags benchmarks/compare.luau -a curve 15 100 primary pass5/start |
            Set-Content -Encoding ascii "benchmarks/results/pass5-curve-$mode-$i.csv"
    }
    foreach ($lib in 'pass5/start','munire') {
        powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a $lib cold
    }
}
foreach ($mode in 'native','interp') {
    python benchmarks/report.py (Get-ChildItem "benchmarks/results/pass5-curve-$mode-*.csv").FullName
    $flags = @('-O2')
    if ($mode -eq 'native') { $flags += '--codegen' }
    powershell @pin luau @flags benchmarks/compare.luau -a prepared 15 100 primary
}
luau --codegen -O2 benchmarks/curve-differential.luau -a pass5/start
luau -O2 benchmarks/curve-differential.luau -a pass5/start
python benchmarks/curve_stats.py luau-compile build/pass5/start src
```

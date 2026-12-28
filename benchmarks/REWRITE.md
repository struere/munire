# Curve rewrite results

This is the checkpoint before the [two-round comb measurements](PASS5.md).

27 December 2026, Windows 11, Core i7-12700F, standalone Luau 0.748.0 at -O2.
Ed25519 verification improved in both modes. The other four operations tied the
working-tree checkpoint. The reference still leads in both public-key operations,
signing and one-shot verification. Only X25519 shared-secret generation leads the
reference in both main tables. Prepared verification is a separate workload.

## One-shot calls

Times are microseconds per call. Original is Munire 0.1.0 (25a5991f), checkpoint
is the local pre-rewrite snapshot in `build/rw-start`, and reference is
rbx-cryptography 6.1.0 (ed9e3937), also the newest release tag found. Each cell
is the median of three process medians. Each process warmed up, checked outputs
and rotated execution order over 15 rounds of at least 100 ms per library.
[Raw CSVs](results/) named `rewrite-curve-*` include quartiles and ranges of
round averages. A ratio above one favors Munire. The report treats differences
within 3% or the observed uncertainty as ties, using the larger of half the
relative interquartile range and half the relative range of process medians.
Sign and verify include per-call key setup and use a 64-byte message. The
reference has different validation policies. Results compare valid inputs only.

### Native

| Operation | Original | Checkpoint | Optimized | Reference | vs original | vs checkpoint | vs reference | 10% lead target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 76.84 | 25.11 | 25.14 | 13.44 | 3.06× | 1.00× tie | 0.53× loss | 12.22 |
| Ed25519 sign | 179 | 53.09 | 53.41 | 30.57 | 3.36× | 0.99× tie | 0.57× loss | 27.79 |
| Ed25519 verify | 277 | 171 | 126 | 83.98 | 2.21× | 1.36× | 0.67× loss | 76.35 |
| X25519 public key | 72.76 | 23.70 | 23.67 | 12.42 | 3.07× | 1.00× tie | 0.52× loss | 11.29 |
| X25519 shared secret | 128 | 73.03 | 72.46 | 79.39 | 1.77× | 1.01× tie | 1.096× win | 72.17 |
| Geometric mean | | | | | 2.62× | 1.06× | 0.65× | |

The throughput target is the paired reference latency divided by 1.10. Even
the shared-secret lead falls just short before rounding. The historical 75.23 µs
shared-secret stretch target was met.

### Interpreted

| Operation | Original | Checkpoint | Optimized | Reference | vs original | vs checkpoint | vs reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 963 | 553 | 555 | 336 | 1.74× | 1.00× tie | 0.61× loss |
| Ed25519 sign | 2057 | 1181 | 1188 | 786 | 1.73× | 0.99× tie | 0.66× loss |
| Ed25519 verify | 3493 | 3216 | 2186 | 1586 | 1.60× | 1.47× | 0.73× loss |
| X25519 public key | 920 | 511 | 514 | 286 | 1.79× | 0.99× tie | 0.56× loss |
| X25519 shared secret | 2039 | 1692 | 1691 | 1749 | 1.21× | 1.00× tie | 1.03× win |
| Geometric mean | | | | | 1.60× | 1.08× | 0.70× |

### Changing keys

A separate run rotated 64 prebuilt inputs, with a fresh caller key on each
successive invocation. Input generation was outside timing, and key derivation,
signer or verifier construction and peer setup stayed inside their respective
operations. All four implementations agreed on each input before timing.
One process per mode makes this a workload check. In particular the interpreted
shared-secret difference was a tie here.

| Operation | [Native](results/rewrite-changing-native.csv) | Reference | [Interpreted](results/rewrite-changing-interp.csv) | Reference |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 public key | 25.29 | 13.67 | 552 | 333 |
| Ed25519 sign | 53.81 | 31.50 | 1177 | 781 |
| Ed25519 verify | 129 | 85.88 | 2162 | 1560 |
| X25519 public key | 23.92 | 12.35 | 520 | 281 |
| X25519 shared secret | 73.40 | 80.88 | 1725 | 1767 |

## Repeated verification

Three processes per mode, same round policy, 64-byte messages. The reference
uses NewVerifier and its Verify method. Its setup is lazy. Both implementations
verified three messages before the warmed trials. See `rewrite-prepared-*`
in the [results directory](results/).

| Work in µs | Native | Reference | Interpreted | Reference |
| --- | ---: | ---: | ---: | ---: |
| Prepare | 960 | 8.67 | 11651 | 136 |
| Prepare and verify once, shared tables warm | 970 | 83.31 | 12243 | 1589 |
| Warmed verification | 27.57 | 29.36 | 602 | 700 |

Preparation and first-use totals are independently sampled. Subtracting
their medians is unreliable. In a [fresh native process](results/rewrite-footprint-munire.csv)
with a 1 KiB message, preparation took 952 µs and first verification alone
took 1002 µs including the shared base table. With that table already available,
the approximate break-even against Munire one-shot calls is ten messages native
or eight interpreted, based on setup divided by per-call savings. The first
verifier in a process costs more. See the [API guide](../docs/API.md#ed25519).

## Cost and experiment log

- R1, Opus, accepted. The snapshot profile put point decoding near 9 µs,
  subgroup validation near 70 µs and joint multiplication near 80 µs native.
  The new public subgroup predicate in Edwards25519 uses two field power
  chains. The previous multiplication check remains a regression oracle.
  The joint multiplication remains the largest one-shot cost.
- R2, Opus, prototype. Generic public combs with four six-tooth key tables
  used 18 KiB per key and measured about 50–51 µs native and 739–743 µs
  interpreted warmed. Generated unpacking and four eight-tooth tables
  brought short native trials to 30–33 µs at 72 KiB per key. Runtime
  shape selection and profiling exports were discarded.
- R3, Codex, accepted. Fixed eight-round indexing reads public digits directly
  without intermediate digit arrays. Field generation shares the unpack step
  with the full scan. Preparation owns its key bytes, and only a public base
  table is shared. See the timings above and the [design notes](../docs/DESIGN.md).
- H1, Gemini Helium and Sonnet, rejected from partial local trials. Constant
  offsets and inlining improved isolated point addition from 271 to 241 ns,
  but native public-key time increased from 26.27 to 30.16 µs and signing
  from 54.82 to 62.73 µs. Interpreted changes were within 2% for those calls.
  Both delegates hit usage limits. No completed independent review was available.
  No cold or heap qualification was performed for these rejected variants.
- R4, Codex, rejected. An isolated six-tooth comb used 44 additions and
  scanned 32 entries per addition instead of 52 additions scanning 16 each.
  The field bounds passed and 128 keys matched for both public-key operations
  and signing. Seven paired 80 ms screening rounds after warmup gave native
  Ed25519 key/sign and X25519 key times of 25.09/52.69/23.37 µs versus
  24.77/51.87/23.21 µs. Interpreted times rose to 567/1205/527 µs from
  551/1167/512 µs. The scan reads 1408 entries instead of 832, consistent
  with the roughly 3% interpreter slowdown. Retained table payload grew from
  29952 to 50688 bytes. No cold qualification followed the failed screen.
- Secret fixed-base multiplication took 20.1 µs native and 408 µs interpreted
  in the snapshot profile, versus 25.2 and 539 µs for public-key generation.
  One affine add took 298 ns and a 16-entry scan 90 ns native. The private
  path retains full scans and the existing 13-table layout. See the
  [earlier experiments](CURVES.md) for rejected layouts and scan schedules.
  The measurements do not establish a lower bound.

## Footprint and code generation

Single native process per version, including compilation. [Checkpoint](results/rewrite-footprint-rw-start.csv)
and [current](results/rewrite-footprint-munire.csv) loads took 176 and 163 ms.
Retained heap after load went from 1044 to 1060 KiB, and after first calls
from 1097 to 1114 KiB. The first prepared key and shared table added 144 KiB
retained. Sampled heap growth during setup reached 1030 KiB. This is a lower
bound on peak heap usage. Approximate allocated bytes per call were 12832 to
12992 for one-shot verification and 2912 for prepared verification. Public-key
derivation, signing and shared secret stayed at 2784, 6016 and 2384 bytes.
GC and sampling make small differences uncertain.

[Compiler statistics](results/rewrite-compiler.csv) cover the five curve modules.
Source grew from 227824 to 240171 bytes. All 79 functions compiled on both
targets, up from 70, with zero skips, register allocation errors or lowering
errors. Sums of per-function instruction and assembly byte counts include
compiler overhead and do not measure resident executable memory.

| Target | Instructions before / after | Reported bytes before / after | Slot spills before / after | Restores before / after |
| --- | ---: | ---: | ---: | ---: |
| Windows x64 | 82861 / 100760 | 349244 / 416060 | 280 / 287 | 1952 / 1984 |
| ARM64 | 51410 / 59389 | 205640 / 237556 | 28 / 28 | 420 / 435 |

## Readable and minified distributions

[Native](results/rewrite-distribution-native.csv), [interpreted](results/rewrite-distribution-interp.csv)
and [Lune 0.10.4](results/rewrite-distribution-lune.csv) runs alternated source and
minified calls after checking equality. Each mode used one process with 15 rounds
of at least 100 ms, covering all five calls and warmed verification. Signing and
verification used 0, 64, 1024 and 65536 bytes. All paired medians differed by
less than 1.5%. These are consistency checks. No speed advantage is claimed.

| 64-byte message in µs | Source verify | Minified verify | Source warmed | Minified warmed |
| --- | ---: | ---: | ---: | ---: |
| Native | 124.00 | 123.65 | 27.50 | 27.58 |
| Interpreted | 2160 | 2166 | 592 | 589 |
| Lune | 2523 | 2522 | 683 | 684 |

## Verification and limits

The release gate exercised source and minified code under native and interpreted
Luau and Lune. It checked generators, static analysis, RFC vectors, malformed
inputs, 72 Node curve cases, the other primitive suites and both Roblox models.
The differential runner also checked 128 changing keys against the snapshot and
reference in both Luau modes. Prepared checks include corrupted signatures,
invalid key encodings, subgroup fixtures, response and challenge boundaries,
input ownership, interleaved keys and reused buffers. Secret paths retain their
existing cleanup and fixed scans. No timing guarantee or independent security
audit is implied. Studio, live servers and ARM64 execution were not tested.

## Reproduce in PowerShell

Use the repository toolchain. The checkpoint is local and uncommitted.
Without it omit `rw-start` from compare calls, run the differential script
without arguments and skip its footprint and compiler inputs. The compiler
command needs the matching standalone luau-compile binary on PATH.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
darklua process src build/rw-min -c .darklua.json5
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($mode in 'native','interp') {
    $flags = @('-O2')
    if ($mode -eq 'native') { $flags += '--codegen' }
    luau @flags benchmarks/curve-differential.luau -a rw-start
    foreach ($group in 'curve','prepared') {
        foreach ($i in 1..3) {
            powershell @pin luau @flags benchmarks/compare.luau -a $group 15 100 primary rw-start |
                Set-Content -Encoding ascii "benchmarks/results/rewrite-$group-$mode-$i.csv"
        }
        python benchmarks/report.py (Get-ChildItem "benchmarks/results/rewrite-$group-$mode-*.csv").FullName
    }
    powershell @pin luau @flags benchmarks/compare.luau -a changing 15 100 primary rw-start
    powershell @pin luau @flags benchmarks/distribution.luau
}
powershell @pin lune run benchmarks/distribution.luau
foreach ($lib in 'rw-start','munire') {
    powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a $lib
}
python benchmarks/curve_stats.py luau-compile build/rw-start src
```

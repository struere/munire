# Ed25519 and X25519 performance

This report covers the earlier checkpoint. See the [latest measurements](PASS5.md) for the current implementation.

27 December 2026. Windows 11 Home 10.0.26300, Core i7-12700F, standalone Luau
0.748.0 at -O2, pinned to the performance cores. The original is Munire
`25a5991f1fbf16488f5baaedf7a50e389ad6ffe5`. The optimized version is this working
tree, including the SHA-512 changes. The reference is rbx-cryptography 6.1.0
`ed9e39370bbe58413f7ed8cf1d0957f66cd6f937`.

Two processes per mode, each with 15 rounds of at least 100 ms per implementation
and operation, rotating order after warmup. Each value is the median of the two
process medians. The CSV files retain the range and quartiles of round means in
nanoseconds. They do not measure individual tail latency. Ratios above one favor
the optimized build. The report treats differences within 3% or the measured
spread as ties. Sign and verify use a 64-byte message and include key setup.
Munire checks prime-order public keys, so verification has different requirements.

The checkpoint is a local snapshot of the previous uncommitted implementation
from the start of this pass. The improvement column compares against 0.1.0.
The final column isolates this pass. The shared-secret operation is included
as a regression check. All four other operations still trail the reference.

## Native Luau

| Operation | Original | Checkpoint | Optimized | Competitor | Improvement | Competitive lead | Speedup vs checkpoint |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 80.28 µs | 27.55 µs | **26.65 µs** | 14.06 µs | 3.01× | 0.53× (loss) | 1.03× |
| Ed25519 sign | 189 µs | 58.04 µs | **56.99 µs** | 32.70 µs | 3.31× | 0.57× (loss) | 1.02× (tie) |
| Ed25519 verify | 282 µs | 206 µs | **177 µs** | 86.95 µs | 1.60× | 0.49× (loss) | 1.17× |
| X25519 public key | 75.82 µs | 25.75 µs | **25.19 µs** | 12.88 µs | 3.01× | 0.51× (loss) | 1.02× (tie) |
| X25519 shared secret | 134 µs | 75.72 µs | **75.97 µs** | 82.75 µs | 1.76× | 1.09× | 1.00× (tie) |

- Geometric mean against the checkpoint, 5 cases: 1.05×
- Geometric mean against the original, 5 cases: 2.43×
- Geometric mean against the competitor, 5 cases: 0.61×

[Run one](results/curves-native.csv) and [run two](results/curves-repeat-native.csv).

## Interpreted Luau

| Operation | Original | Checkpoint | Optimized | Competitor | Improvement | Competitive lead | Speedup vs checkpoint |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 965 µs | 553 µs | **560 µs** | 344 µs | 1.72× | 0.61× (loss) | 0.99× (tie) |
| Ed25519 sign | 2077 µs | 1183 µs | **1194 µs** | 804 µs | 1.74× | 0.67× (loss) | 0.99× (tie) |
| Ed25519 verify | 3523 µs | 3146 µs | **3179 µs** | 1603 µs | 1.11× | 0.50× (loss) | 0.99× (tie) |
| X25519 public key | 929 µs | 513 µs | **519 µs** | 286 µs | 1.79× | 0.55× (loss) | 0.99× (tie) |
| X25519 shared secret | 2046 µs | 1711 µs | **1714 µs** | 1765 µs | 1.19× | 1.03× (tie) | 1.00× (tie) |

- Geometric mean against the checkpoint, 5 cases: 0.99×
- Geometric mean against the original, 5 cases: 1.48×
- Geometric mean against the competitor, 5 cases: 0.65×

[Run one](results/curves-interp.csv) and [run two](results/curves-repeat-interp.csv).

## What changed

- The profile put the strict order check and a trivial response near 83 µs.
  The full verification path checks the order for each signature, including
  when a benchmark repeats a public key. The reference has different acceptance
  criteria. We kept the original validation and full scans for secret inputs.
- Sharing the final products reduced the generated code footprint. Direct
  operand reads removed three or four copies per public addition. The result
  reuses the buffers for the selected coordinates, and the caller clears them.
  Verification uses signed bytes for its two digit arrays. Gemini Helium
  suggested direct operand reads and reducing intermediate storage.
- Three- and six-column products lost to four-column products in the short
  trials. Six different scan schedules gave similar times. A 52-table variant
  used four times the table payload for a small signing improvement. We kept
  thirteen tables, 29,952 bytes in all. With every entry scanned, these trials
  did not close the gap in private-key operations.
- The five curve modules shrank from 259,776 to 227,824 source bytes.
  In [three fresh native processes per version](results/curves-cold.csv),
  checkpoint and optimized median whole-library loads were 172.8 and 162.3 ms,
  including standalone compilation. Retained memory after load was
  1,078.0 and 1,043.0 KiB. First Ed25519 key generation took
  642.1 and 604.2 µs. These cold measurements are sensitive
  to the host. The [original](results/curves-footprint-original.csv) and
  [optimized](results/curves-footprint-munire.csv) heap samples include other
  library operations. GC makes these estimates unsuitable for exact allocation counts.
- The release gate passed for source and minified builds, including 72 Node
  curve comparisons. A further 128 changing-key cases matched the checkpoint
  and reference under native and interpreted Luau. The compiler emitted all 70 functions from the five curve
  modules for Windows x64 and ARM64 without skips or lowering errors. Only
  x64 ran. Roblox Studio and live servers remain unmeasured.

## Reproduce

Run from Munire in PowerShell. The optional snapshot name, `ed-before3`, requires the
pre-edit snapshot at `build/ed-before3`. It is local and uncommitted. Omit the snapshot argument and skip its footprint run
on a fresh checkout to compare 0.1.0, the current tree and the reference
alongside the older historical baseline.

```powershell
lune run tools/verify.luau
python benchmarks/prepare.py
luau --codegen -O2 benchmarks/curve-differential.luau -a ed-before3
luau -O2 benchmarks/curve-differential.luau -a ed-before3
foreach ($run in 'curves', 'curves-repeat') {
    powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/compare.luau -a curve 15 100 primary ed-before3 | Set-Content -Encoding ascii "benchmarks/results/$run-native.csv"
    powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau -O2 benchmarks/compare.luau -a curve 15 100 primary ed-before3 | Set-Content -Encoding ascii "benchmarks/results/$run-interp.csv"
}
foreach ($mode in 'native', 'interp') {
    python benchmarks/report.py benchmarks/results/curves-$mode.csv benchmarks/results/curves-repeat-$mode.csv
}
foreach ($lib in 'original', 'ed-before3', 'munire') {
    powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/footprint.luau -a $lib
}
```

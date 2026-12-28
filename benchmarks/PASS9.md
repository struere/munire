# Split-challenge verification

28 December 2026. Windows 11 on a Core i7-12700F with standalone Luau 0.748.0 at
-O2, pinned with `benchmarks/pinned.ps1`. The checkpoint is the
[table-construction source](PASS7.md), snapshotted locally as `build/pass9/start`
before any edit. Original is Munire 0.1.0. Reference is rbx-cryptography 6.1.0.
Tables report one-shot calls. Signing derives the public key, and verification
decodes and validates the key on every call. Prepared-key results are reported
separately and never substituted.

## Summary

One-shot Ed25519 verification is 1.19× faster in native code and 1.29× faster in
the interpreter. In the interpreter it now ties the reference. Key generation,
signing and X25519 public keys are unchanged. They still trail the reference by
35 to 45% in native code. The X25519 shared-secret lead is preserved. None of
the four primary operations reaches the 10% target in native code. The
[remaining bottlenecks](#remaining-bottlenecks) section explains why.

## Change and rationale

The direct check computed S B − k A with about 253 doublings, encoded the result
and compared it with R. One-shot verification now writes k = c / d modulo L, with
c and d near 2^127 and d odd, and checks d S B = d R + c A. The joint
multiplication needs about 127 doublings. This follows Pornin's lattice
reduction (ePrint 2020/454), which the reference also uses.

- `src/Split25519.luau` runs the extended Euclidean algorithm on (L, k) and stops
  once the remainder falls below 2^126. Lehmer's method batches about 73
  quotients into about 6 double-precision rounds. Every update is an integer
  combination of the two lattice vectors, so c = d k modulo L holds for any
  quotient sequence. When the final cofactor is even, the shorter odd neighbour
  is used.
- d S modulo L splits at bit 127. The halves use 64 cached odd multiples of B
  and of 2^127 B. The second point is a public constant reproduced by
  `tests/Spec/split.py`. A and R use width-five tables, which are built in the
  private workspace into reused tables.
- R is decoded with the same strict decoder as the key. The identity encoding
  is rejected, as the direct comparison rejected it.
- Decoding, the subgroup test, the power chain and the verification tables use
  module-level scratch for public values. A 96-byte allocation costs about as
  much as a field multiplication, about 40 ns. Allocation per one-shot verify fell
  from 12,864 to 3,296 bytes.
- Decoding checks canonical encodings directly on the bytes instead of
  re-encoding y.

## Security review

Acceptance is unchanged for every input. A must still have order exactly L,
using the same subgroup test on every call. Write R = R′ + τ, with R′ of order
dividing L and τ of order dividing 8. Then d (S B − k A − R) is the identity
exactly when both d (S B − k A − R′) and d τ are. The first holds exactly when
S B − k A = R′, because d is a unit modulo L. The second holds exactly when τ is
the identity, because d is odd and τ has 2-power order. Rejecting the identity
encoding and non-canonical or off-curve R reproduces the remaining rejections of
the encoding comparison. Docs: [design notes](../docs/DESIGN.md#ed25519-verification).

The reference multiplies by the cofactor before testing, which accepts
torsioned commitments. Munire does not.

Only public values (A, R, S, k and their derived digits and tables) reach the
new variable-time code and module-level scratch. Verification never yields, so
sharing that scratch preserves reentrancy as the existing point scratch does.
Secret paths are untouched. They still scan every table entry in a fixed order.

Evidence:

- `tests/Spec/split.spec.luau` checks c = d k modulo L and odd d for 3,000
  uniform challenges, 0 to 8, values near L, every 2^i and L − 2^i from 120 to
  252, and golden-ratio challenges whose quotients are all 1. It checks 64
  Python vectors R = S B − k A + j T8 across all eight torsion cosets. Only
  j = 0 passes, matching the direct comparison. 1,248 API cases cover valid
  signatures, bit flips, S + L, small-order and non-canonical commitments, and
  small-order keys. Each case must match the direct check.
- An isolated screen compared 20,000 splits and 4,080 API cases with the
  snapshot before integration.
- `lune run tools/verify.luau` passed all 116 checks. They include generator
  reproduction and the precision proof (unchanged peak 2^52.54 of 2^53), every
  spec under Lune and under interpreted and native Luau, Node interoperability,
  native-code checks, strict types, Darklua minification with minified specs,
  and both Roblox models.
- The split's double-precision arithmetic is exact or decided by magnitude:
  quotients, cofactor products and limb products stay below 2^53, and any
  inexact comparison involves a value of at least 2^53 against one below it.

## Native Luau

Each cell gives the median of three process medians in microseconds. Each run uses 15
rounds of at least 100 ms with rotating order, warmups and an output-equality
check before timing. Ratios measure throughput. Ties use the larger of 3% and the
observed spread. The target column is the reference median divided by 1.10.
Raw CSVs: `results/pass9-curve-native-{1,2,3}.csv`.

| Operation | Original | Previous checkpoint | Optimized | Reference | Speedup | Competitive lead | 10% target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 77.35 | 23.86 | **24.09** | 13.54 | 0.99× (tie) | 0.56× (loss) | 12.31 |
| Ed25519 sign | 177 | 47.25 | **47.19** | 30.60 | 1.00× (tie) | 0.65× (loss) | 27.82 |
| Ed25519 verify | 276 | 125 | **105** | 84.41 | 1.19× | 0.81× (loss) | 76.74 |
| X25519 public key | 74.00 | 22.67 | **22.72** | 12.65 | 1.00× (tie) | 0.56× (loss) | 11.50 |
| X25519 shared secret | 130 | 73.68 | **74.09** | 80.79 | 0.99× (tie) | 1.09× (win) | – |
| Geometric mean | | | | | 1.03× | 0.71× | |

Against the reference: 1 win, 0 ties, 4 losses. Against the original: 2.83×.

## Interpreted Luau

Raw CSVs: `results/pass9-curve-interp-{1,2,3}.csv`.

| Operation | Original | Previous checkpoint | Optimized | Reference | Speedup | Competitive lead |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 967 | 549 | **545** | 338 | 1.01× (tie) | 0.62× (loss) |
| Ed25519 sign | 2073 | 1073 | **1070** | 798 | 1.00× (tie) | 0.75× (loss) |
| Ed25519 verify | 3537 | 2028 | **1569** | 1590 | 1.29× | 1.01× (tie) |
| X25519 public key | 925 | 497 | **498** | 280 | 1.00× (tie) | 0.56× (loss) |
| X25519 shared secret | 2042 | 1721 | **1712** | 1740 | 1.01× (tie) | 1.02× (tie) |
| Geometric mean | | | | | 1.06× | 0.77× |

Against the reference: 0 wins, 2 ties, 3 losses. Against the original: 1.77×.

## Changing keys

One process per mode rotates 64 keys, messages and peers. Every implementation
must produce identical output for every input. CSVs: `results/pass9-changing-*.csv`.

| Operation | Native checkpoint | Native optimized | Native reference | Interpreted checkpoint | Interpreted optimized | Interpreted reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 23.51 | 23.44 | 13.46 | 539 | 545 | 341 |
| Ed25519 sign | 47.78 | 47.13 | 30.89 | 1061 | 1066 | 786 |
| Ed25519 verify | 126 | **106** | 86.20 | 2005 | **1550** | 1560 |
| X25519 public key | 22.67 | 22.60 | 12.52 | 498 | 499 | 278 |
| X25519 shared secret | 72.94 | 72.38 | 79.65 | 1713 | 1719 | 1783 |

## Prepared keys

Unchanged code paths, measured separately. Native warmed verification takes
26.60 µs against 29.15 µs for the reference, a 1.10× lead. Interpreted, it takes
589 µs against 687 µs, a 1.17× lead. Preparation still takes 764 µs natively
against 8.65 µs, and 8.27 ms interpreted against 137 µs. CSVs:
`results/pass9-prepared-*.csv`.

## First use, memory and code size

Six fresh launches per mode, medians in microseconds, excluding module load
(`results/pass9-cold.csv`):

| First call | Native checkpoint | Native optimized | Native reference | Interpreted checkpoint | Interpreted optimized | Interpreted reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 public key | 759 | 757 | 1132 | 8217 | 8054 | 16649 |
| Ed25519 sign | 793 | 820 | 1168 | 8637 | 8678 | 17237 |
| Ed25519 verify | 245 | 304 | 254 | 2849 | 3294 | 3800 |
| X25519 public key | 821 | 805 | 1197 | 7962 | 8198 | 16591 |

The first verification builds the 64-entry 2^127 B table once. Embedding 2^127 B
as a constant cut that cost from about 100 µs to 59 µs natively. Single-process
heap samples (`results/pass9-footprint-*.csv`) show 1,100 KiB retained after load
against 1,066 KiB, and 1,239 KiB after first calls against 1,173 KiB. Most of the
difference is the new table and the reused verification scratch. The
retained verifier and base comb stay at 144 KiB.

Compiler statistics (`results/pass9-compiler.csv`) for the six curve modules
show no skipped functions or lowering errors. Summed native code grew from
420,261 to 499,367 bytes on Windows x64 and from 239,880 to 285,132 bytes on
ARM64. Of that, `Split25519` takes 29,863 and 17,908 bytes, and `Edwards25519`
grew by 45,082 and 25,300 bytes. Curve source grew from 246,575 to 261,852 bytes.

## Profile after the change

Native, `build/pass9/prof2.luau`, best of five:

| Component | Munire | Reference |
| --- | ---: | ---: |
| Decode one point | 8.3 µs | 7.6 µs |
| Prime-order subgroup test | 15.2 µs | not performed |
| Challenge hash and reduction | 2.1 µs | similar |
| Split | 2.3 µs | 1.3 µs |
| Joint multiplication with tables | ~59 µs | 61.5 µs (57.7 + 2 × 1.9) |

Excluding the subgroup test, both verifiers do comparable work. The strict test
costs two field exponentiations, about 15% of native verification.

## Experiments

Accepted:

- Split-challenge verification as described.
- Module-level scratch for public verification values: `checkSplit` fell from
  67.4 µs to 61.8 µs, and decoding from 9.0 µs to 8.3 µs.
- The shorter odd neighbour when the last cofactor is even. Taking only the
  previous vector left 18% of splits above 127 bits. Over 20,179 challenges,
  the current rule leaves 29% above 126 bits and 0.7% above 129 bits.
- A division-free path for quotient 1 and limb counts limited to live limbs in
  the split, from 2.85 µs to 2.27 µs.
- Splitting d S at bit 127 instead of 128, saving one doubling.
- 2^127 B as a constant rather than 127 doublings at first use.

Rejected, with measurements:

- Two- and three-lane interleaved squaring for running power chains side by
  side: 250 squarings took 6.06 µs on one lane and 12.09 µs on two. The kernels
  are throughput-bound, so lanes cost exactly their sum.
- Alternating two independent point-addition chains: 52 additions took 12.92 µs
  in one chain and 12.86 µs in two, so there is no latency to recover.
- Workspace-built odd-multiple tables without reusing storage: 5.81 µs against
  5.78 µs. Allocation, not arithmetic, dominated them.
- Karatsuba-style field multiplication was not built. The precision proof peaks
  at 2^52.54 of 2^53 for point formulas, leaving no room for the larger middle
  products.

## Remaining bottlenecks

Fixed-base multiplication sets the cost of public keys and signing. Measured
natively, 52 sixteen-entry scans take 3.47 µs and 52 affine additions take
12.82 µs. That is 16.4 µs of core work in an 18.6 µs multiplication. The
reference performs 32 additions on entries it indexes by the secret digit. With
t teeth, a constant-time comb needs about 256 / t additions of about 246 ns
each, plus scans over 2^(t−1) entries at about 4.2 ns per entry. That models
18.1, 16.2, 16.4 and 19.0 µs for t = 4 to 7. So no comb shape under the
full-scan rule approaches the reference's roughly 9.5 µs. Each addition already
uses the minimum seven products for extended coordinates. Each product is near
the measured throughput limit of 33 to 43 ns. Reaching the 10% targets on these
three operations would require much cheaper field arithmetic or a lookup that is
faster than a linear scan while keeping memory access independent of the secret.
These experiments found neither. That is a result of these experiments, not a
proof of impossibility.

Verification spends about 15 µs on the strict subgroup test. Decoding A and the
first subgroup root take independent square roots, and the second test needs
a quartic character. That leaves four exponentiations, against two for the
reference.

## Reproduction in PowerShell

The checkpoint is a local, uncommitted snapshot. On a fresh checkout, omit the
checkpoint argument and its footprint and compiler inputs. `luau-compile` comes
from the official Luau 0.748 release archive.

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($i in 1..3) {
    foreach ($mode in 'native','interp') {
        $flags = @('-O2')
        if ($mode -eq 'native') { $flags += '--codegen' }
        powershell @pin luau @flags benchmarks/compare.luau -a curve 15 100 primary pass9/start |
            Set-Content -Encoding ascii "benchmarks/results/pass9-curve-$mode-$i.csv"
    }
}
foreach ($mode in 'native','interp') {
    $flags = @('-O2')
    if ($mode -eq 'native') { $flags += '--codegen' }
    foreach ($group in 'changing','prepared') {
        powershell @pin luau @flags benchmarks/compare.luau -a $group 15 100 primary pass9/start |
            Set-Content -Encoding ascii "benchmarks/results/pass9-$group-$mode.csv"
    }
    python benchmarks/report.py (Get-ChildItem "benchmarks/results/pass9-curve-$mode-*.csv").FullName
}
powershell @pin python benchmarks/first_call.py pass9/start | Set-Content -Encoding ascii benchmarks/results/pass9-cold.csv
foreach ($lib in 'munire','pass9/start') {
    powershell @pin luau --codegen -O2 benchmarks/footprint.luau -a $lib |
        Set-Content -Encoding ascii "benchmarks/results/pass9-footprint-$($lib -replace '/','-').csv"
}
python benchmarks/curve_stats.py path/to/luau-compile.exe build/pass9/start src |
    Set-Content -Encoding ascii benchmarks/results/pass9-compiler.csv
python tests/Spec/split.py
```

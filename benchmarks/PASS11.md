# Pass 11

28 December 2026. An unattended overnight pass on branch `overnight/pass-11`, run by Claude
Opus as orchestrator and gatekeeper, with Gemini Helium (algorithms and adversarial audit)
and Grok 4.7 (native codegen and profiling) as subagents. Windows 11 on a Core i7-12700F with
standalone Luau 0.748.0 at -O2, pinned with `benchmarks/pinned.ps1`. The reference is
rbx-cryptography 6.1.0. The start is the Pass 10 checkpoint `353251f`, snapshotted as
`build/pass11/start`. The end is `1e27373`.

## Scoreboard

The final run timed the Pass 11 start (as the harness's `checkpoint`), the finished code and
the reference in the same processes. Each cell is the median of three process medians. Each
process ran 15 rounds of at least 100 ms per library, rotated the order and checked byte
equality before timing. A tie means within the larger of 3% and the observed spread.

| 34 shared rows | Wins | Ties | Losses |
| --- | ---: | ---: | ---: |
| Native, start | 15 | 2 | 17 |
| **Native, end** | **16** | **3** | **15** |
| Interpreted, start | 24 | 4 | 6 |
| **Interpreted, end** | **25** | **3** | **6** |

No row moved against Munire. The start-of-pass baseline run, taken separately at 03:43
(`results/pass11-base-*`), gave native 15/2/17 and interpreted 24/1/9. Three interpreted
Base64 decode rows sit at 0.94–0.95×, on the edge of the tie band, and fell on different
sides of it in the two runs.

The HKDF rows changed harness with commit `1e27373`. Before it, only Munire received
`"salt"` and `"info"` as strings, while the reference received prebuilt buffers. Both
"before" and "after" HKDF cells below use the equalized harness, so the code change is
measured alone. Under the old harness the start was 0.89× and 0.91×.

| Row | Native before | Native after | ± | Verdict | Interp before | Interp after | ± | Verdict |
| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| SHA-256 64 B | 1.02× | 1.04× | 1.7% | **win** (was tie) | 1.39× | 1.40× | 1.1% | win |
| SHA-256 1024 B | 1.15× | 1.15× | 1.4% | win | 1.42× | 1.42× | 1.6% | win |
| SHA-256 65536 B | 1.19× | 1.19× | 3.5% | win | 1.42× | 1.43× | 2.4% | win |
| SHA-512 64 B | 0.99× | 1.01× | 1.9% | tie | 1.44× | 1.44× | 1.2% | win |
| SHA-512 1024 B | 1.09× | 1.09× | 1.4% | win | 1.45× | 1.46× | 1.1% | win |
| SHA-512 65536 B | 1.12× | 1.11× | 1.5% | win | 1.45× | 1.46× | 1.6% | win |
| BLAKE3 64 B | 0.92× | 0.97× | 3.0% | **tie** (was loss) | 1.34× | 1.35× | 1.1% | win |
| BLAKE3 1024 B | 1.07× | 1.07× | 1.6% | win | 1.40× | 1.39× | 1.1% | win |
| BLAKE3 65536 B | 0.96× | 0.95× | 1.1% | loss | 1.39× | 1.39× | 1.0% | win |
| HMAC-SHA256 64 B | 1.23× | 1.24× | 1.5% | win | 1.42× | 1.41× | 1.3% | win |
| HMAC-SHA256 1024 B | 1.23× | 1.23× | 1.1% | win | 1.42× | 1.44× | 1.1% | win |
| HMAC-SHA256 65536 B | 1.19× | 1.20× | 1.5% | win | 1.42× | 1.43× | 1.9% | win |
| HMAC-SHA512 64 B | 1.08× | 1.09× | 1.4% | win | 1.45× | 1.45× | 1.4% | win |
| HMAC-SHA512 1024 B | 1.11× | 1.11× | 1.0% | win | 1.45× | 1.47× | 1.9% | win |
| HMAC-SHA512 65536 B | 1.11× | 1.11× | 1.2% | win | 1.45× | 1.46× | 1.1% | win |
| HKDF-SHA256 to 32 bytes | 0.92× | 0.97× | 1.0% | loss | 1.40× | 1.40× | 1.8% | win |
| HKDF-SHA256 to 256 bytes | 0.93× | 0.97× | 1.5% | **tie** (was loss) | 1.42× | 1.43× | 1.1% | win |
| ChaCha20-Poly1305 64 B | 1.36× | 1.35× | 1.9% | win | 1.16× | 1.16× | 1.3% | win |
| ChaCha20-Poly1305 1024 B | 1.15× | 1.16× | 2.4% | win | 1.20× | 1.20× | 2.6% | win |
| ChaCha20-Poly1305 65536 B | 1.06× | 1.06× | 1.6% | win | 1.19× | 1.19× | 1.3% | win |
| AES-256-GCM 64 B | 0.95× | 0.95× | 1.9% | loss | 1.46× | 1.46× | 1.3% | win |
| AES-256-GCM 1024 B | 0.75× | 0.75× | 2.3% | loss | 1.85× | 1.86× | 1.2% | win |
| AES-256-GCM 65536 B | 0.58× | 0.58× | 1.8% | loss | 1.50× | 1.48× | 1.4% | win |
| base64 64 B | 0.57× | 0.57× | 2.3% | loss | 0.77× | 0.77× | 1.0% | loss |
| base64 1024 B | 0.62× | 0.61× | 2.6% | loss | 0.81× | 0.81× | 1.3% | loss |
| base64 65536 B | 0.65× | 0.65× | 4.1% | loss | 0.80× | 0.81× | 1.8% | loss |
| unbase64 64 B | 0.65× | 0.67× | 4.0% | loss | 0.94× | 0.94× | 7.0% | tie |
| unbase64 1024 B | 0.54× | 0.54× | 1.4% | loss | 0.94× | 0.94× | 7.7% | tie |
| unbase64 65536 B | 0.45× | 0.44× | 2.8% | loss | 0.95× | 0.95× | 8.1% | tie |
| Ed25519 public key | 0.58× | 0.58× | 1.4% | loss | 0.63× | 0.64× | 1.9% | loss |
| Ed25519 sign | 0.65× | 0.65× | 1.2% | loss | 0.75× | 0.75× | 1.2% | loss |
| Ed25519 verify | 0.83× | 0.87× | 2.0% | loss | 1.02× | 1.04× | 1.0% | **win** (was tie) |
| X25519 public key | 0.56× | 0.56× | 1.7% | loss | 0.57× | 0.57× | 1.4% | loss |
| X25519 shared secret | 1.10× | 1.09× | 2.0% | win | 1.06× | 1.06× | 2.4% | win |

XChaCha20-Poly1305, outside the 34 rows, wins at every size in both modes (1.08–1.27×).
Raw CSVs: `results/pass11-final-*` (end, with the checkpoint column) and
`results/pass11-base-*` (start).

## What changed

- **Ed25519 verify (Phase 4).** The strict subgroup test decides its fourth power with an
  exact Gaussian-integer quartic residue symbol, falling back to exponentiation whenever a
  guard trips. Native verify 0.83× → 0.87×. Interpreted verify goes from a tie to a win.
- **HKDF, SHA-256 and BLAKE3 at small sizes (Phase 1).** HKDF extraction runs in wiped
  scratch, and expansion reuses an exact-length input. Buffer arguments skip conversion.
  SHA-256 64 B is now a win, and BLAKE3 64 B and HKDF 256 B are ties.
- **Xoodyak and SPARKLE.** Whole-word absorption and single load/store permutations: 3–16%
  faster at 64 KiB. These have no reference rows.
- **Security gate.** Aliasing checks on every public function, 546 edge-size interop cases,
  strict RFC 4648 Base64, and Wycheproof for eight suites with pinned counts. Grok planted
  14 bugs to test it, and every one was caught. Helium's final sweep of every source change
  from `fa23c66` to `e8d1b55` found nothing at any severity. The later Phase 1 commit had
  its own audit, a 4,608-case HKDF grid against Python, with zero defects.

## Root causes of the native-versus-interpreted inversions

The brief observed that AES-GCM and Base64 lose far worse in native code than in the
interpreter. The diagnosis (`P11-G2`, then `P11-G5` and `P11-G4` measurements) found
no native-compiler failure. Every module compiles with zero skipped functions and zero
lowering errors, and no hot loop exits to the VM. The inversion has two causes.

**Lookup count.** rbx-cryptography is built for native code with much larger tables. It
therefore does far fewer memory loads per byte:

| Kernel | Munire loads | Reference loads | Reference table |
| --- | ---: | ---: | --- |
| AES-256 CTR, per 16-byte block | 181 T-table | 88 pair-table | 256 KiB Te0[lo] ⊕ Te1[hi] |
| GHASH at 64 KiB, per block | 96 | 64 | 64 KiB byte table |
| Base64 decode, per 4 characters | 4 (dependent `readu8` then `readu32`) | 2 | 64 KiB pair table |

The interpreter pays a dispatch cost on every operation, so the reference's extra
arithmetic and setup cost it more than Munire's extra loads. Native code removes that
dispatch, so load count decides the result. Native code speeds up the reference's GHASH
120× but Munire's only 24×. For the same reason, Munire wins AES-GCM interpreted by
1.4–1.8× and loses native.

**Spills are not the AES bottleneck.** The diagnosis also found 157 x64 spills in
`xorBlocks256`. Cutting them to 63 (a combined T-table, one load at a time) moved native
throughput by about 1%. Every larger spill cut broke the 10% interpreted cap. The
remaining AES gap is the lookup count, and closing it needs the reference's 256 KiB pair
table. That is about ten times the remaining memory budget, and it would make the first
call roughly 16 times slower (8 µs against about 131 µs).

**Fixed conversion costs (Base64).** Munire's `base64` returns a string and `unbase64`
takes one, so each call pays `buffer.tostring` (about 14 µs at 64 KiB) or
`buffer.fromstring` (about 8 µs). Native code cannot speed those up. The reference works on
buffers. When both sides return a string, Munire's encode kernel runs at 0.96× the
reference, which is parity. Decoding stays at about 0.5× even buffer to buffer, because
of the load count above.

## Commit log and attribution

All commits are on `overnight/pass-11`, from `fa23c66`. Each passed the full release gate in
a clean worktree or in the main checkout before it was committed.

| Commit | Change | Implemented by | Cross-audited by |
| --- | --- | --- | --- |
| `82d6f45` | ChaCha8/12-Poly1305 and streams, Chaskey-12, Xoodyak, SPARKLE, Ascon (Pass 10) | Gemini Helium | Opus review; Grok measurement |
| `09fa5fb` | Base64 encode and decode speedups (Pass 10) | Grok 4.7, GPT-6.3 Astra | Opus |
| `7815f43` | AES-GCM 32 KiB GHASH byte table (Pass 10) | Grok 4.7 | Opus |
| `68fb80e` | HKDF expansion scratch (Pass 10) | Grok 4.7 | Opus |
| `fcae220` | Ed25519 decoding root, one-hot selection, paired encoding (Pass 10) | GPT-6.3 Astra | Opus |
| `353251f` | Benchmark harness and Pass 10 results | Grok 4.7 | Opus |
| `e629ef4` | Security-gate suite: aliasing, edge sizes, strict Base64, Wycheproof | Gemini Helium | Grok mutation testing (14/14 bugs caught); Opus fixes |
| `79dd07b` | Quartic residue symbol for the Ed25519 subgroup test | Gemini Helium | Grok qualification and fuzzing (0 wrong answers) |
| `e8d1b55` | Xoodyak and SPARKLE tuning | Grok 4.7 | Gemini Helium (2,258 differential checks) |
| `7b8a9de` | Phase 5 sweep spec, SPARKLE design note | Gemini Helium | Grok native-health sweep |
| `080ae7c` | HKDF rewrite, buffer fast paths | Grok 4.7 | Gemini Helium (4,608-case grid against Python) |
| `1e27373` | Equal HKDF salt and info buffers in the benchmark | Opus | Gemini Helium |

## Rejected or reverted in Pass 11

| Proposal | Author | Why |
| --- | --- | --- |
| HKDF rewrite with an optional `dataLength` for `Sha256.finish` | Grok (P11-G1) | Wrong output for every input. The pad path still read `buffer.len(data)` of an oversized scratch. Its own specs passed; the Python interop caught it. |
| SHA-256 fast path for `size == 64` | Grok (P11-G1) | Special-cases the benchmark size. The general path already does the same work. |
| One-slot cache of the last HKDF salt and info strings | Grok (P11-G8) | Keeps a copy of HMAC key material (the salt) across calls, and only helps a benchmark that repeats its arguments. |
| Packed `readu32` Base64 decoding | Grok (P11-G4) | Native +5–7% with no row flipped, interpreted −10.2% and −10.5% at 256 B on two runs (over the 10% cap). Nine other variants were slower. |
| AES pairwise round fold | Grok (P11-G5) | Native +0.6–3.0% (within the tie band) for −5% to −9% interpreted and +6.9% interpreted cold. Larger spill cuts broke the interpreted cap. |
| Removing the verify-loop native fallback (`entry.z2`) | Grok (P11-G10) | The fallback is gone, but verify moved −0.37% native and +0.40% interpreted, inside the spread, for 2.9 KB more code. |
| Two-chunk BLAKE3, an f64 SHA-512 wipe, an `xorPad` unroll, a one-block HKDF pad | Grok (P11-G8) | Measured slower or flat; dropped by the author. |
| ref10/libsodium fixed-base tables; Straus without the split challenge | Owner's brief | Modelled at 18.85 µs against the current 16.53 µs, and +17 µs per verify (Helium, P11-H3). Munire already uses a precomputed comb and a Straus-style joint multiplication. |

## Operational notes

- The Grok provider failed five runs overnight with "unable to reach the model provider"
  (P11-G1 three times, P11-G5 and P11-G7 once each). Work resumed in the same thread or a
  fresh one. The model was not switched.
- Two crashed runs left the shared benchmark lock held with no benchmark running. The
  orchestrator cleared both after confirming no `luau`, `lune` or `python` process was
  active, and logged them. No timing ran during those windows.
- Every reported timing ran under the lock, on cores pinned by `benchmarks/pinned.ps1`.
  The final run measured the Pass 11 start as a checkpoint in the same processes as the
  finished code and the reference.

## Remaining red bars

| Row (native) | Ratio | Why it remains | Trade-off to close it |
| --- | ---: | --- | --- |
| Ed25519 public key, sign; X25519 public key | 0.58×, 0.65×, 0.56× | Munire's comb reads every table entry in a fixed order. The reference indexes its table with the secret digit (32 additions against 52 plus scans). Helium's model puts the current comb within 4% of the constant-time floor. | Secret-dependent memory access. **Unacceptable.** |
| Ed25519 verify | 0.87× | Munire checks that the public key has prime order on every call, about 12 µs after the quartic change. The reference does not. Munire's joint multiplication is already faster than the reference's. | Dropping the subgroup check. **Unacceptable.** |
| AES-256-GCM 64 B / 1 KiB / 64 KiB | 0.95× / 0.75× / 0.58× | Lookup count: 181 against 88 loads per CTR block, and 96 against 64 per GHASH block at 64 KiB. Spill cuts were measured and do not help. | The reference's 256 KiB pair table and 64 KiB GHASH table. Over the memory budget, the first call about 16× slower, and a larger cache-timing surface. **Not worth it.** AES-GCM already wins interpreted by 1.5–1.9×. |
| Base64 encode ×3 | 0.57–0.65× | `buffer.tostring` on the returned string. The kernel is at parity (0.96× work-equalized). | Returning buffers, an API change. **Not proposed.** |
| Base64 decode ×3 | 0.44–0.67× | Two table loads per quartet against one, plus `buffer.fromstring` on the input. A 64 KiB pair-table variant reached only 0.70×. | 64 KiB retained and a 5.6× slower first call. **Not worth it.** Interpreted decode ties. |
| BLAKE3 64 KiB | 0.95× | The reference hashes two chunks in lockstep. Munire's two-lane attempt was slower natively. | Further unrolling at a cost in code size, without a measured win. |
| HKDF 32 B | 0.97× | 3.05% behind, just outside the tie band. The remaining gap is per-call setup. | Three cycles spent (Pass 10 G6, P11-G1, P11-G8). Stopped under the anti-spinning rule. |

Interpreted, the six losses are Base64 encode (0.77–0.81×) and the three fixed-base curve
operations (0.57–0.75×), for the same reasons.

## First use, memory and code size

Cold first calls (six launches per mode, medians) moved within noise. Munire's first AES-GCM
seal takes 11.8 µs against the reference's 137 µs, and Ed25519 key generation 782 µs against
1,167 µs. Retained heap after load rose from 1,443 to 1,490 KiB: the quartic module accounts
for about 16 KiB and the larger Xoodyak and SPARKLE functions for about 30 KiB. Native code
grew 3.1% on x64 (1,600,420 → 1,650,425 bytes) and 3.8% on ARM64. There are no skipped
functions or lowering errors on either target, and no hot-loop VM exits. The release gate
runs 208 checks in about 42 s.

## Reproduction in PowerShell

```powershell
python benchmarks/prepare.py
lune run tools/verify.luau
git worktree add --detach build/pass11/bench-final overnight/pass-11
# Copy build/compat, build/original and the start snapshot (src at 353251f) as
# build/pass11/start into that worktree, then from it, for each mode and process:
$pin = @('-NoProfile','-ExecutionPolicy','Bypass','-File','benchmarks/pinned.ps1')
foreach ($group in 'hash','mac','aead','envelope','encoding','curve') {
    powershell @pin luau --codegen -O2 benchmarks/compare.luau -a $group 15 100 primary pass11/start
    powershell @pin luau -O2 benchmarks/compare.luau -a $group 15 100 primary pass11/start
}
python benchmarks/report.py <the three CSVs per mode>
```

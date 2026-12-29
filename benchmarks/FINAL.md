# Final pass: x64 qualification, a smaller import and the documentation site

29 December 2026. Branch `final-pass`, from `0d7b65d` (the Pass 14 report). Claude Opus
led, wrote the canonical docs, the AES-GCM cleanup tests and the benchmark data, ran every
measurement, reviewed and integrated the work. GPT Sol built `Munire.Lite`, its
compatibility tests and the startup harness. Gemini Helium built the documentation site and
its workflow. Each then reviewed the other's work against the integrated commit. This is
engineering verification by the maintainers and their tools. **No independent expert has
audited Munire.**

All timings here are standalone Luau 0.748.0 at `-O2` on the Windows x64 machine (Core
i7-12700F, Windows 11 build 26300, High performance plan), pinned to its performance cores
with `benchmarks/pinned.ps1`, one runner at a time with nothing else heavy running. They do
not measure Roblox, and they must not be compared with the Apple Silicon results of Passes 13
and 14.

## Summary

| Result | Evidence |
| --- | --- |
| The Pass 13 and 14 x64 checklists are closed except the engine-only items, which need Roblox Studio | [Checklists](#x64-qualification-of-passes-13-and-14) |
| The accepted x64 run of `0d7b65d` agrees with an independent run on an idle machine: within 0.02× on the native headline leads and 0.06× on any row timed in both, with no win turning into a loss | [Cross-check](#cross-check-of-the-accepted-run) |
| PBKDF2 on x64: 0.32 ms and 1.67 ms per 1,000 iterations natively, 17.4 ms and 67.2 ms interpreted | [PBKDF2](#pbkdf2) |
| `Munire.Lite` loads 3.4 times as fast and retains a third of the heap; the full import is unchanged except 2–3% slower loading | [Smaller import](#the-smaller-import) |
| AES-GCM's 17 wipes are each shown to be tested | [Cleanup tests](#aes-gcm-cleanup-tests) |
| Two defects in the benchmark tooling and one in the release gate are fixed | [Defects](#defects-fixed) |

## x64 qualification of Passes 13 and 14

The accepted run is `results/pass14-x64-final-*`: three processes per mode, 15 rotated rounds
of at least 100 ms, every shared group, on `0d7b65d`. Its snapshot, `build/pass14x/start`, is
byte for byte the `src` of `93c2df0`, the end of Pass 12, not `df812d6` as the Pass 14
checklist assumed. So the run compares the end of Pass 12 with the end of Pass 14 and covers
both passes' lists in one go. The run started with the processor 36% busy and ended at 8%.
Every lead is the ratio of two libraries timed in the same process with rotated order, and
the [cross-check](#cross-check-of-the-accepted-run) on an idle machine reproduced them.

Of the 37 rows that both trees share, all 37 tie natively and 36 tie interpreted, at a
geometric mean of 1.00× in both modes. The one exception is kept as recorded below. Module
statistics come from `luau-compile --record-stats=function` for `x64_ms`
(`results/pass14-x64-final-compiler.csv`).

| File | Checklist item | Result on x64 |
| --- | --- | --- |
| `Csprng` (Pass 13) | Record the `random` group | Recorded. 23 functions, 14 spills and 134 restores after Pass 14's change. The reference leads natively, 0.72–0.90× for Munire. |
| `Native` (Pass 13) | No change in engine rows | Not measurable outside Roblox. Open until a Studio run. |
| `init` (Passes 13 and 14) | Load time and retained heap | Measured with ten launches per mode; see [the smaller import](#the-smaller-import). |
| `Encoding` (Pass 13) | Interpreted encoding 3–4% faster, native unchanged, spills 21/157 | Spills 21/157 confirmed. Interpreted encoding is 1.01–1.03× the start, within noise, so the gain is not confirmed on x64. Native ties. |
| `Edwards25519` (Pass 13) | Native bytes 233,587 to 233,248, spills 13/53 to 13/52, rows unchanged | Confirmed exactly. All five curve rows tie. |
| `Blake3` (Pass 14) | Plain rows unchanged; `compress` unchanged; module 124/26; record keyed and derive-key rows | Plain rows tie (0.99–1.02×). `compress` is 2,005 instructions against 2,001 at the start. Module 124/26 confirmed. Keyed BLAKE3 leads 1.32–2.22× up to 1 KiB and trails 0.96× at 64 KiB; derive-key leads 1.11×. |
| `Hmac` (Pass 14) | HMAC and HKDF unchanged; module 1/14; record PBKDF2 | Rows tie, module 1/14 confirmed. PBKDF2 was not in the shared run, so it was [timed separately](#pbkdf2). |
| `Csprng` (Pass 14) | Bytes rows a few percent faster at 1 KiB and above | Against `df812d6`, natively 1.02× at 1 KiB (a tie) and 1.05× at 64 KiB. Interpreted unchanged. Confirmed at 64 KiB only. |
| `Sha3` (Pass 14) | Record the rows; spills 0/12; does the extra `vcvttsd2si` cost more than the 23 instructions removed? | Spills 0/12. Munire trails natively, 0.71–0.87×, and ties or leads interpreted, 1.02–1.04×. Against `8139139`, before the tuning, the tuned code is 1.06–1.12× faster natively in all nine rows and 1.02–1.07× interpreted (`results/final-x64-sha3-*`). The tuning is a net gain on x64 too. |

**Kept as recorded.** Interpreted `unbase64` at 64 KiB came out 0.97× against the start, a
loss under the noise rule. Pass 13 changed only the encoder, so the decoder is the same
code on both sides. The same-day [cross-check](#cross-check-of-the-accepted-run) ties at
1.00×. It is reported as a measurement artefact, not a regression, and the row stays in
the data as it was measured.

## Cross-check of the accepted run

After integration, an idle-machine session timed the final tree against `0d7b65d`
(`results/final-x64-{mac,hash,encoding,envelope,random}-*`, three processes per mode). It
answers two questions.

**Do the accepted leads hold?** Yes. Native leads at 64 KiB came out within 0.02× of the
accepted run: SHA-256 1.20× (accepted 1.19×), SHA-512 1.11× (1.11×), BLAKE3 0.95× (0.96×),
SHA3-256 0.86× (0.86×), HMAC-SHA256 1.20× (1.19×), HKDF to 32 bytes 1.21× (1.20×), Base64
encoding 0.67× (0.68×) and decoding 0.53× (0.52×). Across the 43 rows per mode timed in both
sessions, no lead moved by more than 0.06×, for example interpreted HKDF to 32 bytes from
1.39× to 1.42× and SHA-512 at 64 bytes from 1.43× to 1.49×. No row turned from a win into a
loss or back. Four interpreted SHA-3 and SHAKE rows lie on the 3% boundary (1.025–1.044×) and
moved between win and tie. Absolute speeds were 3–8% higher than in the accepted run, which
started on a busier machine. That is why the published data keeps both libraries from the same
processes, and never mixes absolute numbers between sessions.

### The full import after the refactor

`init.luau` now re-exports the wrappers that `Lite.luau` defines. Against `0d7b65d`, every
HMAC, HKDF and Base64 row ties in both modes, and so does every SHA-256, SHA-512 and BLAKE3
row against `8139139`, which differs from `0d7b65d` only in `Sha3.luau`. The geometric means
are 1.00×. Native `encrypt` came out 1.06× at 64 bytes and 1.05× at 1 KiB,
and `decrypt` tied. Neither function's code changed, so that is not counted as an
improvement. An early three-launch smoke run had shown full-import Base64 10% slower
interpreted. Ten pinned launches (0.6% slower) and the paired runs (1.00×) do not reproduce
it.

## PBKDF2

PBKDF2 has no counterpart in rbx-cryptography, so the shared run left it out. The `mac` group
of the cross-check timed it (`results/final-x64-mac-*`, PBKDF2 rows only in the published
data). One call with 1,000 iterations and a 32-byte output:

| Function | Native | Interpreted |
| --- | ---: | ---: |
| `pbkdf2Sha256` | 315 µs | 17.4 ms |
| `pbkdf2Sha512` | 1.67 ms | 67.2 ms |

At OWASP's 600,000 and 210,000 iterations, that is about 190 and 350 ms natively, and 10 and
14 seconds interpreted, for one call that cannot yield.
[Safe usage](../docs/SAFE_USAGE.md#password-based-key-derivation-is-synchronous) carries the
guidance.

## The smaller import

`src/Lite.luau` exports `VERSION`, `encrypt`, `decrypt`, `equal`, `sha256`, `sha512`,
`newSha256`, `newSha512`, `hmacSha256`, `hmacSha512`, `verifyHmacSha256`, `verifyHmacSha512`,
`hkdfSha256`, `encoding` and `checksum`, with the types `Bytes`, `Hasher`, `Encoding` and
`Checksum`. It defines those wrappers once. `init.luau` re-exports the same closures and frozen
tables, so the two cannot drift. `Input.matches` replaces the private comparison in
`init.luau`, and a one-line `NativeSha256` module keeps the original order of the engine probes
(SHA-256, BLAKE3, then Base64) when the full import loads first.

Proof, all in the release gate:

- `tests/Spec/lite-import.spec.luau` loads `Lite` through a tracking loader and requires
  exactly 11 modules, on the source and on the minified source.
- `tests/Spec/lite.spec.luau` checks the export list, function identity, outputs and every
  error message and caller line against the full import for strings, buffers, `nil`, wrong
  types and wrong sizes. It also opens each entry's `encrypt` output with the other's
  `decrypt`. It runs in Lune and in Luau, interpreted and native, on both builds.
- `tests/Spec/native.spec.luau` covers the fake engine in both import orders.
- Both Argon models contain `Munire.Lite`. The type fixtures use it, the package check
  requires it, and `tools/studio/verify_studio.luau` checks it next to the root.

Startup, from `benchmarks/startup.py` with ten launches per configuration and mode
(`results/final-x64-startup.csv`):

| Measurement | Original | Full | Lite |
| --- | ---: | ---: | ---: |
| Load, native | 247 ms | 255 ms | **71.8 ms** |
| Load, interpreted | 84.6 ms | 86.5 ms | **25.7 ms** |
| Heap after load | 1,694 KiB | 1,694 KiB | **570 KiB** |
| Heap after the first workload | 1,703 KiB | 1,703 KiB | **580 KiB** |
| First workload, native | 60.9 µs | 59.8 µs | 58.1 µs |
| First workload, interpreted | 640 µs | 626 µs | 646 µs |

First use agrees within 5% natively and 3% interpreted, and warm calls within 4.3% for
`encrypt` and `decrypt` natively and 2.5% for the rest. The benefit is large and repeatable, nothing
is duplicated, compatibility is tested, and the full import costs 8 ms more to load natively
and 2 ms interpreted. **Lite is kept.** The prototype that motivated it reported 265.5 and
74.5 ms natively and 87.9 and 25.4 ms interpreted. These measurements are of the same order.

## AES-GCM cleanup tests

Pass 12 left the wiping of AES-GCM's scratch without a test. `tests/Harness/AesScratch.luau`
now loads `src/AesGcm.luau` under Lune with a `buffer.create` that records the 18 buffers the
module makes while it loads. Nothing in `src` changed, and the shipped API exposes nothing new.
`tests/Spec/aesgcm-cleanup.spec.luau` then runs 580 interleaved seals, opens and rejected opens,
for all three key sizes. Combined AAD and payload lengths of 0, 1, 15, 16, 17 and 31 bytes and
either side of the 128- and 4,096-byte GHASH thresholds are split four ways. After every call,
each buffer must match its state after load, and the call may have made only its output
buffer. Outputs must match `Munire.aesgcm` and three known answers from Node's OpenSSL. It
runs on the source and on the minified source.

`tools/tests/aesgcm-cleanup.spec.luau` pins both thresholds to the source and requires every
`buffer.fill` in the module to be one of 17 listed wipes. It then removes each wipe in turn
from a copy held in memory, and the check must fail. All 17 are caught by the buffer they leave
dirty: the round state in each of the three key-size kernels, the block, tag and key-schedule
scratch, the four short GHASH planes, the wide table and the 32 KiB byte table. Gemini Helium's
review tried 20 more mutations. The two it found missed, a wipe moved before the state is read
and a new scratch buffer made during a call, are now caught by the known answers and the
allocation count.

## Documentation site

`tools/site` is an Astro Starlight site in the Struere pattern. It is built only from the
canonical Markdown (README, `docs/API.md`, `docs/SAFE_USAGE.md`, `docs/DESIGN.md`,
`benchmarks/README.md`, `CHANGELOG.md`) and `results/published.csv`. Missing inputs,
headings, anchors and repository files fail the build. The homepage example shows the
`encrypt` envelope and four `decrypt` outcomes from fixtures that Munire recorded with public
test keys. The release gate checks them with `lune run tools/site/fixtures/record.luau --check`.
No cryptography runs in JavaScript. The benchmark explorer reads only `published.csv` and its
metadata, and keeps the two platforms apart. `.github/workflows/docs.yml` builds on pull
requests without any write permission, and deploys only builds of `main`.

## Defects fixed

- `compare.luau` named two rows `PBKDF2-HMAC-SHA256, 1000 iterations` without quoting, so
  `report.py` could not read any file that held them. The names lose the comma, and
  `report.py` repairs older files as it reads them.
- `compare.luau` could not time SHA-3 against a snapshot. The three SHA-3 rows now add the
  snapshot when it has the function.
- `tools/verify.luau` copied all of `tools/` to check the generators, which would have copied
  the site's `node_modules`. It now copies only the generators, and `.styluaignore` keeps
  `stylua` out of `node_modules`.
- Public metadata named the benchmark machine and its power-plan GUID. Both are removed.

## Not done

- **Roblox Studio.** No isolated Studio session was available, so neither model was run in
  Studio and the engine paths (`EncodingService` for SHA-256, BLAKE3 and Base64) were not
  measured. `tools/studio/verify_studio.luau` is ready for that run. Standalone timings do
  not predict Studio.
- **Per-function spills.** `luau-compile` statistics give spills per module only, so the
  `compress` check uses instruction counts instead.
- **New algorithms and kernel rewrites** were out of scope. Native SHA-3, AES-GCM from 1 KiB,
  Base64, the CSPRNG and Ed25519 still trail the reference on x64.

## Reproduction

```powershell
python benchmarks/prepare.py
# Snapshots under build/final: start = src at 0d7b65d, sha3pre = 8139139, p13end = df812d6
$pin = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'benchmarks/pinned.ps1'
# For each of 3 processes, native (--codegen -O2) and interpreted (-O2), alternating order:
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a mac 15 100 primary final/start
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a hash 15 100 primary final/sha3pre shared
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a encoding 15 100 primary final/start shared
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a envelope 15 100 primary final/start
powershell @pin luau --codegen -O2 benchmarks/compare.luau -a random 15 100 primary final/p13end shared
powershell @pin python benchmarks/startup.py --launches 10 --output final-x64-startup.csv
python benchmarks/report.py benchmarks/results/final-x64-mac-native-*.csv
python benchmarks/publish.py
```

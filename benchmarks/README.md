# Munire performance

The paired comparisons measure standalone Luau 0.748.0 at `-O2` on a Core
i7-12700F under Windows, with [native code generation](comparison.csv) and
[interpreted](comparison-interpreted.csv). Each result is throughput in MiB/s.
Higher is faster. This does not measure Roblox EncodingService.

Medians at 65,536 bytes, against Munire's previous version
[f8c8a88](https://github.com/struere/munire/commit/f8c8a886aee20116f11dfdb04f0cabb6deeabb1f) and
[rbx-cryptography v6.1.0](https://github.com/daily3014/rbx-cryptography/tree/ed9e39370bbe58413f7ed8cf1d0957f66cd6f937):

| Mode | Operation | Previous | Munire | rbx-cryptography |
| --- | --- | ---: | ---: | ---: |
| Native | SHA-256 | 58.8 | 135.7 | 364.1 |
| Native | SHA-512 | 44.0 | 76.2 | 142.5 |
| Native | BLAKE3 | 95.6 | 187.6 | 938.5 |
| Native | AES-256-GCM seal | 24.0 | 33.1 | 150.9 |
| Interpreted | SHA-256 | 7.5 | 9.6 | 5.0 |
| Interpreted | SHA-512 | 3.9 | 4.5 | 2.5 |
| Interpreted | BLAKE3 | 9.4 | 16.8 | 7.1 |
| Interpreted | AES-256-GCM seal | 3.5 | 3.4 | 2.9 |

At all three sizes, rbx-cryptography is faster in every operation with native
code generation, and Munire is faster in every operation when interpreted.
These results apply to the tested APIs, inputs, runtime and machine. They do
not evaluate security.

The hash results reflect a design choice. Wrapping every 32-bit addition in
`bit32.bor` lets native code use integer arithmetic, but costs the interpreter
an extra call each time. Munire's hashes sum several words before truncating.

## Reproduce

Use a full Git checkout with the baseline commit, Python 3.10+, Git and Rokit.
From the Munire root, run the [verification commands](../README.md#verification)
first, then run each benchmark separately on an idle machine.

```powershell
python benchmarks/prepare.py
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau --codegen -O2 benchmarks/compare.luau
powershell -NoProfile -ExecutionPolicy Bypass -File benchmarks/pinned.ps1 luau -O2 benchmarks/compare.luau
```

The preparation script checks out the pinned reference under ignored `build/`
and extracts Munire's earlier modules from Git. Luau 0.748 rejects
`@noinline`. The script removes this attribute from three error-formatting
helpers in a separate compatibility copy. No measured algorithm is replaced.
The reference library is only needed for this benchmark.

Each operation uses the same deterministic input bytes and checks the full
result against Munire before timing. The runner warms each implementation
five times and rotates the starting implementation across six rounds of at
least 80 ms per implementation. The median averages the middle two rates.
AES-256-GCM includes key setup on each call, a 12-byte counter nonce and empty
associated data. The reference returns separate ciphertext and tag buffers,
so its adapter includes the copy needed to produce Munire's combined output.
Only synthetic benchmark keys are used. No reusable-key API was timed.

## Standalone suite

[Interpreted](interpreted.csv) and [native](results.csv) runs cover more
operations, using a separate seven-sample protocol described in the
[main README](../README.md#benchmarks). Compare implementations within the
paired run, since timing varies with CPU frequency and background activity.

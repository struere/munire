# Changelog

All notable changes to Munire are documented here.

## Unreleased

Nothing yet.

## 0.5.0 - 1 January 2027

Every output is unchanged, as are the public API, wire formats and seeded random stream.
Speeds are on Windows x64 with Luau 0.751.0, against 0.4.0 or, for BLAKE3 and prepared
ML-KEM and ML-DSA keys, against the code just before that change; see
[Pass 16](benchmarks/PASS16.md). Interpreted, Munire now leads rbx-cryptography 6.1.0 in
56 of the 57 shared rows and ties the last (1.42 times on geometric mean); in native code it
leads 30, ties 10 and loses 17 (0.99 times).

- Robustness: a call that a script timeout stops no longer corrupts later ones. In 0.4.0, a
  stopped SHA-2 call could make every later SHA-224, SHA-256, SHA-384, SHA-512 and Ed25519
  result wrong until the module reloaded. A stopped ChaCha20-Poly1305 or XChaCha20-Poly1305
  call could make the next one seal under a wrong one-time key or subkey, or refuse an
  authentic message; a stopped HMAC, HKDF, PBKDF2 or Chaskey-12 call could make the next
  result wrong; and a stopped CSPRNG draw, wipe or reseed could return zeros or block the
  system generator.
- Robustness: a failed memory allocation no longer leaves key material in module scratch.
  Ed25519 key generation and signing, X25519 key generation, AES-GCM and ChaCha20-Poly1305
  opening, KMAC, keyed BLAKE3 and the interpreted Keccak kernel under ML-KEM and ML-DSA now
  allocate before they stage a secret, or keep it in a buffer of their own.
- Interpreted Ed25519 public keys and signatures are 1.72 and 1.62 times as fast, and X25519
  public keys 1.84 times, from a shorter signed comb and a register-based kernel in the new
  non-native module `Curve25519Interpreted`, picked once. Native code gains 3 to 4%.
- Preparing an Ed25519 key now only decodes and checks it: 19 µs instead of 804 µs in native
  code, and 0.21 ms instead of 7.9 ms interpreted. The verifier builds its table on the call
  after its first valid signature, which therefore takes about 0.7 ms natively and 9 ms
  interpreted longer.
- AES-GCM is 1.22 times as fast at 1 KiB and 1.11 times at 64 KiB in native code, and 1.17
  times at 64 KiB interpreted, with an interpreter kernel in the new module
  `AesGcmInterpreted`.
- ML-KEM is 1.02 to 1.04 times as fast in native code. In native code, ML-DSA key generation
  is 1.12 to 1.23 times as fast, signing 1.05 to 1.09 times and verification 1.07 times;
  interpreted key generation is 1.07 to 1.20 times as fast.
- ML-DSA private sampling squeezes less and, with probability at most about 2^-154 per
  polynomial, squeezes again. This is the one deliberate branch on a secret; see
  [the design](docs/DESIGN.md#sampling-and-cleanup).
- Prepared ML-DSA keys verify 1.13 to 1.24 times as fast in native code and 1.06 to 1.15
  times interpreted, and prepare 1.15 to 1.16 times as fast in native code. Prepared ML-KEM
  keys encapsulate 1.02 to 1.07 times as fast in native code and 1.07 to 1.16 times
  interpreted.
- SHA-3 is 1.07 to 1.09 times and SHAKE 1.05 to 1.08 times as fast in native code for
  messages of 64 bytes or more.
- BLAKE3 sizes its stack to the message: a message just over 1 KiB hashes about 1.4 times as
  fast in native code, and 4 KiB 1.1 times. Keyed BLAKE3 of 64 bytes is about 1.08 times as
  fast.
- Native CSPRNG draws of 32 bytes are 1.23 times as fast, and of 64 bytes 1.13 times.
- SHA-256 of a 64-byte message is about 6% slower in native code. The one change to its code
  writes the padding in full.
- The full import now has 35 modules, keeps about 170 KiB (7%) more heap and loads 14% more
  slowly in native code and 11% interpreted. Lite still loads 12.
- The documentation site's benchmark explorer charts the lead over the reference for every row
  that the filters select, on a log scale, and can sort rows by lead. Its table no longer loses
  its styles after a filter change.

## 0.4.0 - 31 December 2026

Every output is unchanged. Measured on Windows x64 (Core i7-12700F, Luau 0.751.0, pinned);
see [Pass 15](benchmarks/PASS15.md).

- ML-DSA is faster: in native code, key generation 2.1 to 2.5 times, signing 1.7 times and
  verification 1.4 times; interpreted, 1.05 to 1.31 times. Private sampling still does fixed
  work, now compacting inside registers. Native verification now leads rbx-cryptography
  (1.04 to 1.06 times); key generation and signing still trail it (0.75 to 0.95 times).
- ML-KEM is 1.34 to 1.48 times as fast in native code and 1.08 to 1.10 times interpreted.
  Native encapsulation, decapsulation and the exchange now lead rbx-cryptography (1.02 to
  1.18 times); key generation trails it slightly (0.91 to 0.94 times).
- SHA-3, SHAKE and KMAC are 1.10 to 1.28 times as fast in native code, with a new buffer
  kernel and unrolled absorption and output. ML-KEM and ML-DSA hash from seeded Keccak states
  and reuse one workspace each, which is always cleared and held only weakly.
- Interpreted Base64 is 1.31 to 1.50 times as fast to encode and 1.82 to 2.56 times to decode,
  through a second kernel in the new non-native module `EncodingInterpreted`, picked once on
  first use. Native Base64 is unchanged. It now leads rbx-cryptography interpreted.
- CSPRNG draws are 1.64 to 1.68 times as fast interpreted and 1.08 to 1.16 times in native
  code. Refills write straight into the output, and an interpreter kernel is picked once by
  timing a public zero-key block. The byte stream for a seed is unchanged.
- Interpreted, Munire now leads rbx-cryptography in 54 of the 57 shared rows (1.37 times on
  geometric mean); the three losses are Ed25519 key generation and signing and X25519 key
  generation, which keep constant-time table scans. In native code it leads 26, ties 6 and
  loses 25 (0.96 times).
- Robustness: every one-shot hash initializes all of its state, so a call that a script
  timeout stops cannot corrupt the next; ML-KEM and ML-DSA pick the Keccak kernel and make every
  allocation before they stage a secret.
- The full import loads 12 to 13% more slowly and keeps 11% more heap, from larger generated
  kernels. Lite adds only the non-native `EncodingInterpreted`.

## 0.3.0 - 30 December 2026

- Added `prepare(publicKey)` to the [ML-KEM](docs/API.md#ml-kem) and [ML-DSA](docs/API.md#ml-dsa)
  tables. It expands a public key once and returns an encapsulator or a verifier for repeated
  use, or `nil` for a key that `encapsulate` or `verify` would refuse on its form. Results are
  identical to the plain calls. A prepared key keeps 3 to 10 KiB for ML-KEM and 20 to 64 KiB
  for ML-DSA, all of it public. Interpreted, each prepared ML-KEM encapsulation takes 0.28 to
  0.45 times as long as a plain one, and each prepared ML-DSA verification 0.12 to 0.24 times,
  on an Apple M1 and on Windows x64. Decapsulation and signing have no prepared form, since those objects would
  hold a secret key. Munire still keeps no key material between calls that you do not prepare.
- SHA-3, SHAKE, KMAC, ML-KEM and ML-DSA are faster in the interpreter, which most Roblox
  clients use. A second Keccak kernel keeps the state in locals. On first use, SHA-3 times
  both kernels on a zero state and keeps the faster. Interpreted, hashing is about 1.5 times
  as fast, ML-KEM 1.33 to 1.39 times and ML-DSA 1.27 to 1.40 times. Native code keeps its
  kernel and speed, and results are unchanged.
- ML-KEM and ML-DSA sample their public matrix faster in the interpreter. With the
  interpreter's Keccak kernel, the SHAKE128 output for the matrix goes back to bytes through a
  lookup table, which takes about a quarter of the time. The table is indexed only by output
  derived from the public seed, and every other squeeze is unchanged. Interpreted,
  ML-KEM is 1.06 to 1.12 times as fast and ML-DSA 1.05 to 1.16 times on an Apple M1, and 1.05
  to 1.10 and 1.04 to 1.13 times on Windows x64. Native code is unchanged and results are
  identical.
- Added pure [ML-DSA](docs/API.md#ml-dsa) with hedged signing, contexts and strict
  verification for `mldsa44`, `mldsa65` and `mldsa87`. Tested against NIST ACVP,
  Wycheproof, RustCrypto `ml-dsa` and rbx-cryptography. Private sampling and the signing
  challenge do fixed work, with no branch or offset chosen by a secret.
- Added the frozen [`Munire.v1` namespace](docs/API.md#api-versions). Existing calls
  still work. Ed25519 and X25519 are now documented as legacy for sensitive applications.
  Lite retains its existing API and dependency set.

- Added ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) as
  [`mlkem512`, `mlkem768` and `mlkem1024`](docs/API.md#ml-kem), each with `generateKeyPair`,
  `keyPairFromSeed`, `encapsulate` and `decapsulate`, in a new module that needs only `Input`
  and `Sha3`. Keys and ciphertexts use the standard encodings. A public key or ciphertext of
  the wrong length, or a public key that fails the modulus check, gives `nil`. A secret key of
  the wrong length or that fails the hash check raises. An altered ciphertext gives the
  implicit-rejection secret. Tested against NIST ACVP, Wycheproof and RustCrypto `ml-kem`,
  every byte of a ciphertext altered in turn, and a cleanup check of every buffer it makes.
  See [key encapsulation](docs/SAFE_USAGE.md#key-encapsulation) before using it: an
  unauthenticated exchange does not stop someone who can change messages in transit.
- Added [SHA-224 and SHA-384](docs/API.md#hashes) (`sha224`, `sha384`, `newSha384`),
  [HMAC-SHA384](docs/API.md#hmac) (`hmacSha384`, `verifyHmacSha384`),
  [HKDF-SHA512](docs/API.md#hkdf) (`hkdfSha512`), [BLAKE2b](docs/API.md#hashes) with output
  lengths from 1 to 64 bytes and an optional key (`blake2b`, `newBlake2b`, `blake2bKeyed`,
  `verifyBlake2bKeyed`), and [KMAC128 and KMAC256](docs/API.md#kmac) (`kmac128`,
  `verifyKmac128`, `kmac256`, `verifyKmac256`) with an optional customization string. A KMAC
  or BLAKE2b of a different length is unrelated, not a truncation, so their verifiers take the
  length from the tag and refuse tags outside 16 to 64 bytes. SHA-224 and SHA-384 reuse the
  SHA-256 and SHA-512 compression functions, and KMAC reuses the Keccak sponge. Tested against
  FIPS 180-4 examples, RFC 4231, RFC 7693, the official BLAKE2 test vectors, NIST SP 800-185
  samples, Wycheproof, Python's `hashlib` and `hmac`, and an independent Python KMAC.
- `Sha3` gained incremental SHAKE squeezing for ML-KEM. The shared Keccak round
  now groups parity XORs. ML-KEM samples eight public candidates at a time and
  saves 1,522 bytes of workspace per operation. SHA-3 and SHAKE outputs are unchanged. `Lite` exports the same functions. The full import loads 31
  modules.

## 0.2.1 - 29 December 2026

- Fixed a slowdown in native CRC-32 on x64. The change to it in 0.2.0, a gain on an Apple M1, made
  it take 1.9 times as long there. Each lookup table now has its own buffer, so offsets stay
  integers: 64 KiB is 2.9 times as fast as in 0.2.0, and 1.5 times as fast as before that change.
  Interpreted, it is 1.17 times as fast as before that change and 4% slower than in 0.2.0. Results
  are identical (Core i7-12700F, Luau 0.751). Not yet timed on Apple Silicon.

## 0.2.0 - 29 December 2026

Existing functions give the same results as in 0.1.0. Munire is still experimental and unaudited.

- Added [`Munire.Lite`](docs/API.md#smaller-import), a smaller import with `encrypt` and
  `decrypt`, `equal`, SHA-256 and SHA-512, HMAC, HKDF-SHA256, encoding and checksums. It
  loads 11 of Munire's 28 modules. In standalone Luau on Windows x64 it loads in 74 ms
  instead of 256 ms as native code, and retains 571 KiB of heap instead of 1,695 KiB. The
  full import re-exports the same functions and tables, so results, errors and engine paths
  are identical. It now loads 1–2% more slowly and keeps the same heap.

- Measured the published Windows x64 [benchmarks](benchmarks/README.md) again on Luau 0.751.0,
  with the reference library unmodified. The leads hardly changed. The Apple Silicon results
  are still from Luau 0.748.0.

- Added [Safe usage and limitations](docs/SAFE_USAGE.md), which gathers the rules for keys,
  entropy, nonces, replay, prepared verifiers and synchronous PBKDF2, and a
  [documentation site](https://struere.github.io/munire/) built from these guides in
  `tools/site`.

- AES-GCM's cleanup is now under test. After every seal and open, for all key sizes and on
  both sides of the GHASH thresholds, the key schedule, state and GHASH tables must be zero
  again. A mutation check shows that the test catches each of the 17 wipes if it is left out.
  No behaviour changed.

- Added [SHA-3 and SHAKE](docs/API.md#hashes) from FIPS 202. SHA3-256 and SHA3-512
  also support streaming updates and repeatable digests.

- Added [keyed BLAKE3 and key derivation](docs/API.md#keyed-blake3-and-key-derivation),
  with streaming hashers, MAC verification and extendable output for all three BLAKE3 modes.

- Added [`pbkdf2Sha256` and `pbkdf2Sha512`](docs/API.md#password-based-key-derivation)
  (RFC 8018). The password's HMAC states are computed once, so each iteration after the
  first, which also hashes the salt, costs two compressions and allocates nothing. Calls are synchronous; see the guidance on
  iteration counts. Memory-hard password hashing is still not included.

- Made BLAKE3 output beyond 32 bytes up to 1.39× faster in native code and 1.08× faster in the
  interpreter, for all three modes: the place of each mix in the state is read from a small public
  table instead of being computed. Made CRC-32 1.15× and 1.44× faster on 64 KiB. Results are identical
  (Apple M1, Luau 0.751, median of 3 processes).

- `csprng.shuffle` names itself in the error for a table whose `__len` is not a whole number.

- Made `csprng.nextBytes` about 4% faster in native code for large draws. Whole refills
  go straight from the ChaCha20 block into the output instead of through the pool. The
  output and the erasure guarantees are unchanged. See [Pass 14](benchmarks/PASS14.md)
  for this release's new rows on Apple Silicon.

- Added [`csprng`](docs/API.md#random-numbers) for random bytes, integers, numbers and
  shuffling, with deterministic generators and entropy providers. For secret keys,
  supply a secret seed or provider. The Roblox default seed is best effort.

- Made interpreted Base64 encoding 3–4% faster by folding constant offsets in the
  generated loop. Base64 still trails rbx-cryptography in native code because Munire
  returns strings and keeps smaller decode tables. Both reject the same inputs.

- Qualified Munire on Apple Silicon (arm64). No fused multiply-add is emitted, all
  interop vectors pass, and SHA-256's lead over rbx-cryptography on x64 does not carry over.
  See [Pass 13](benchmarks/PASS13.md).

- Made AES-GCM 1.16–1.34× faster in native code. At 64 bytes it now beats rbx-cryptography.
  Each AES round writes its state into a small scratch and the next reads it back byte by
  byte. The four 1 KiB T-tables, key schedule and state are little-endian, so no byteswaps
  remain, and x64 spills in the CTR kernels fall from 157 to 0. GHASH has a new short-input
  kernel with 512 bytes of nibble product planes and a faster large-input kernel. Both come
  from the new `tools/gen_ghash.py`. Interpreted, AES-GCM is at most 8% slower and still
  1.36–1.76× faster than rbx-cryptography. See [Pass 12](benchmarks/PASS12.md).

- Made HKDF-SHA256 1.23–1.26× faster in native code, now 1.20× faster than rbx-cryptography.
  It runs on the shared SHA-256 compression with word-order key and padding inputs and
  writes full output blocks in place. Every hashed input is exactly its intended length, and
  all scratch is wiped once before return.

- Made strict Base64 decoding 1.10–1.21× faster and encoding 1.04–1.08× faster in native
  code. Decoding folds each quartet as soon as it is read, and buffer arguments skip a
  conversion step. Tables, strictness and error messages are unchanged.

- Made HKDF-SHA256 up to 10% faster in native code and cut its allocation per call from 224
  to 80 bytes: extraction now runs in wiped module scratch, and expansion reuses an exact-length
  input. `sha256`, `sha512`, `blake3` and `hkdfSha256` skip argument conversion for buffer inputs,
  which makes 64-byte SHA-256 and BLAKE3 2–7% faster natively.

- Made one-shot Ed25519 verification 4.1% faster in native code and 3.5% faster in the
  interpreter, where it now beats rbx-cryptography. The strict subgroup check decides its
  fourth-power test with an exact Gaussian-integer quartic residue symbol (new
  `Quartic25519`, generated with a mechanised 2^53 bound) in place of an exponentiation, and
  falls back to the exponentiation whenever a guard trips. Acceptance is unchanged.

- Made one-shot Ed25519 verification 3.6% faster in native code, and key generation, signing
  and X25519 public keys 1 to 3% faster, with a shorter point-decoding root, branch-free
  one-hot table selection and paired-limb canonical encoding. Acceptance, outputs and the
  2^52.54 precision peak are unchanged.

- Made HKDF-SHA256 up to 5% faster in native code and cut its allocation per call from 512 to
  224 bytes by keeping the expansion key states in module scratch that is wiped before returning.

- Made AES-GCM 6.5% faster in native code on messages of 4 KiB or more: GHASH builds a 32 KiB
  byte table per call from its nibble tables and wipes it before returning. Smaller messages are
  unchanged. See [side channels](docs/DESIGN.md#side-channels) for the timing trade-off.

- Made Base64 and Base64url encoding up to 2.1× faster in native code and 1.3× faster in the
  interpreter, and strict decoding up to 1.6× faster native and 1.08× faster interpreted, with
  unrolled loops from `tools/gen_base64.py` and no new tables. Decoding rejects exactly the
  same inputs with the same messages. See the [Pass 10 measurements](benchmarks/PASS10.md).

- Added `chacha8poly1305` and `chacha12poly1305` AEADs (RFC 8439 section 2.8
  construction with 8- or 12-round ChaCha) and raw `chacha8`, `chacha12` and
  `chacha20` stream ciphers (`StreamCipher.xor`), sharing the existing
  Poly1305, AEAD composition and `tools/gen_arx.py` kernel template. `encrypt`
  and `chacha20poly1305` remain the recommended defaults. See the
  [API guide](docs/API.md#ciphers-with-your-own-nonces) for security margins.

- Added `chaskey12` (ISO/IEC 29192-6:2019), a 128-bit-key, 128-bit-tag message
  authentication code for short messages, with one-shot `.mac` / `.verify` and
  `.prepare(key)` for repeated calls without per-call subkey derivation.
  Exported the `Mac` and `Chaskey` types.

- Added Xoodyak (`xoodyak`, `xoodyakHash`, `newXoodyakHash`) and SPARKLE
  (`schwaemm256128`, `esch256`, `newEsch256`) from the NIST Lightweight Cryptography
  final-round submissions, verified against their official Round 3 KAT files and
  independent Python implementations. See [docs/API.md](docs/API.md#xoodyak-and-sparkle).

- Added the final NIST SP 800-232 (August 2025) Ascon suite: `asconAead128`
  (16-byte key, nonce and full tag), `asconHash256`, `newAsconHash256`,
  `asconXof128` and `asconCxof128` (output up to 2^30 bytes, customization up to
  256 bytes). Uses the bit-interleaved `bi32` representation with generated unrolled
  `p12` and `p8` permutations, verified against official `ascon-c` KATs and the
  vendored `pyascon` reference.

- Made one-shot Ed25519 verification 1.19× faster in native code and 1.29×
  faster in the interpreter by checking d S B = d R + c A, with k = c / d modulo L and
  d odd, which halves the doublings. Acceptance is unchanged: the key and
  commitment must still be canonical points of order exactly L, and odd d
  keeps every torsion component of R. See the [verification measurements](benchmarks/PASS9.md).

- Reduced first-use latency for Ed25519 and X25519 key derivation and
  Ed25519 verifier preparation by reusing doubled points and normalizing
  all tables together. See the [setup measurements](benchmarks/PASS7.md).

- Reduced Ed25519 signing work by sharing one inversion between the public
  key and commitment and reusing a cleared per-call workspace. See the
  [signing measurements](benchmarks/PASS6.md).

- Switched fixed-base multiplication to two rounds, widened the public
  verification window and kept successive squarings in locals. The larger
  public tables trade first-call latency and retained memory for warm speed.
  See the [paired results](benchmarks/PASS5.md).

- Added `ed25519.prepare(publicKey)` for repeated verification. Each returned
  function owns its public key and a 72 KiB table. One-shot and prepared
  verification share the new subgroup check and strict signature checks.

- Reduced native Ed25519 verification time and generated code size by sharing
  final field products and reading cached coordinates directly. Verification
  keeps its strict subgroup and canonical encoding checks.

- Reduced Ed25519 and X25519 latency with signed fixed-base tables, generated field
  and scalar arithmetic, a fixed-step inverse and a per-call X25519 ladder workspace.
  See the [curve measurements](benchmarks/CURVES.md) for costs and tradeoffs.
- Added inversion regression tests against independent exponentiation, including
  noncanonical inputs, overlapping input and output, and limb bounds. Added
  scalar differential tests and fixed-base comparisons with the Montgomery ladder.

## 0.1.0 - 27 December 2026

First versioned release of Munire, part of [Struere](https://github.com/struere).

### Added
- **`encrypt` and `decrypt`:** authenticated encryption with no nonce to manage. The nonce is derived from the message, so it does not depend on randomness.
- **`xchacha20poly1305`:** 24-byte nonces.
- **`equal`:** compares byte strings without an early exit.
- **`VERSION`**, and exported types `Aead`, `Ed25519`, `X25519`, `Encoding` and `Checksum`.
- Every byte input takes a string or a buffer, including keys, nonces, tags and `Hasher:update`. `aad`, `salt` and `info` may be left out.

### Changed
- **Faster native code.** On 64 KiB inputs, against the last unversioned commit: SHA-256 2.5×, SHA-512 1.1×, BLAKE2s 13×, BLAKE3 3.1×, ChaCha20-Poly1305 2.4×, AES-256-GCM 2.4× and Base64 22×. Ed25519 signs 3.9× and verifies 3.7× faster, and X25519 agrees on a secret 2.8× faster.
- **Slower interpreted hashes.** In the interpreter, SHA-256 (and HMAC and HKDF with it) lost 23%, SHA-512 8% and BLAKE3 43%. Curves, BLAKE2s and Base64 got faster there too. [The design notes](docs/DESIGN.md#native-code-and-the-interpreter) explain the choice.
- Buffers that Munire fills with keys or values derived from them are overwritten before it returns. Scratch space no longer keeps parts of the last message or signature.
- An `EncodingService` call is used only if it matches the portable result at load, and falls back to portable code if it fails later.
- The release model is minified. `Munire-source.rbxm` holds the readable source.

### Migrating from an unversioned build
Results are identical for every existing function. Two things can break:
- **Error messages** now start with `Munire.` and the function's name, for example `Munire.encoding.unhex: odd length` instead of `invalid hex: odd length`. Change code that matches the old text.
- **Wrong argument types always raise an error.** `ed25519.verify`, `open` and the HMAC verifiers used to return `false` or `nil` for some of them, depending on the other arguments.

The types `Sha512Hasher`, `Blake2sHasher` and `Blake3Hasher` are gone. Every constructor returns `Hasher`.

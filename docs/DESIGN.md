# Munire design

`src/init.luau` and `src/Lite.luau` are the public modules. They check arguments before
calling the implementations. Generators and hashers check their own arguments. `Lite` holds
the wrappers for its subset, and `init` re-exports those same functions, so the two entries
cannot drift apart. The full entry loads 35 modules including itself. `Lite` loads only
the 12 modules on its branch below.

```text
init ── Lite ── Envelope ── ChaCha20Poly1305
  │      │         └─────── Hmac ── Sha256, Sha512
  │      ├── Encoding ── EncodingInterpreted
  │      └── Checksum, Native, NativeSha256, Input
  ├── Ed25519 ──┬── Sha512, Split25519
  │             └── Edwards25519 ── Field25519 ── Invert25519 ── Curve25519Interpreted
  │                    └── Encoding, Quartic25519, Invert25519, Curve25519Interpreted
  ├── X25519 ── Edwards25519, Field25519
  ├── Csprng ── Blake3, Native, Input
  ├── MlKem, MlDsa ─── Sha3, Input (init passes Csprng in)
  │                     └── KeccakInterpreted
  ├── AesGcm ── AesGcmInterpreted
  ├── Ascon, Blake2b, Blake2s, Blake3, Chaskey, Sha3, Sparkle, Xoodyak
  ├── Sha256, Sha512 (also through Lite, for SHA-224 and SHA-384)
  └── Native, Input
```

## Encrypt

The usual way to misuse a cipher is to repeat a nonce. To avoid relying on the caller
or on the quality of the system seed, `encrypt` derives its own nonce.

```text
sealed  = 1 || nonce (24 bytes) || ciphertext || tag (16 bytes)
K1 || K2 = HMAC-SHA512(key, "munire encrypt v1" || 1)
nonce   = HMAC-SHA256(K2, len(aad) || len(plaintext) || aad || plaintext || salt)[0..24]
ciphertext || tag = XChaCha20-Poly1305(K1, nonce, plaintext, aad)
```

Lengths are 64-bit little-endian. The first line of keys is HKDF-Expand with SHA-512.

- **Different messages get different nonces.** HMAC is a pseudorandom function, and the
  lengths make its input unambiguous. Two of 2^64 messages share a 192-bit nonce with a
  probability of about 2^-65.
- **The salt is not a security requirement.** It holds the time, a counter and, in Roblox, a
  GUID. If all of it repeated, equal messages would give equal output and nothing else would
  be lost. The salt need not be unpredictable.
- **The parts are standard.** Only the nonce derivation is Munire's own, and it follows
  [PASETO v2.local](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version2.md),
  which also hashes the message into an XChaCha20 nonce.
- **The cost** is one extra HMAC pass over the message.
- **The version byte** selects the format. Another version would use another label, so the
  two could never share keys.

ChaCha-Poly1305 opens clear the shared Poly1305 work buffer after checking the tag,
before allocating any plaintext. A partial last block is copied again for decryption.
XChaCha20-Poly1305 and `decrypt` keep the 32-byte subkey in a private buffer during
that allocation and wipe it on return. A failed allocation can leave private buffers
for garbage collection, but no key in the shared cipher scratch. Invalid tags require
no plaintext buffer.

## Random numbers

`csprng` is a deterministic random bit generator with fast key erasure. The 32-byte key
`K` starts at zero. Seeding and reseeding use the same rule for one or more byte strings.

```text
part(x) = LE32(len(x)) || x
K = BLAKE3("munire csprng v1" || K || part(x1) || ... || part(xn))
```

Lengths count bytes. The label is ASCII with no trailing zero. Reseeding overwrites the old
key and clears the message, digest and unread pool. `fromSeed` takes a single part. Only the
system generator reseeds automatically, before the first refill and again when it needs
another pool after 4,096 refills.

The first system part mixes four Roblox GUIDs, clocks, the job ID, 64 timing samples around
small allocations and the string representations of two fresh tables. Missing Roblox inputs
contribute empty strings or a zero timestamp. Provider outputs follow in registration order, then any
explicit extra bytes. BLAKE3 cannot supply missing entropy. Roblox promises no randomness
for GUIDs. See [Random numbers](API.md#random-numbers) for seeding advice.

Each refill generates 1,024 bytes of RFC 8439 ChaCha20 under `K` with an all-zero nonce and
counter zero. The first 32 bytes replace `K`.
Byte requests consume the remaining 992 bytes in order, across refills as needed. Consumed
bytes are zeroed. A 4- or 8-byte word first discards any tail too short to hold it. Words
are little-endian. For `nextNumber`, the two halves of an 8-byte word give
`((hi >> 11) * 2^32 + lo) * 2^-53`.

The first refill times two ChaCha20 kernels on a public zero-key block and keeps the faster
one. The unrolled kernel wraps every addition for native code. The interpreter kernel
loops over double rounds, letting XOR and the final stores take the low 32 bits of the
sums. `tools/gen_arx.py` bounds each sum, including feedforward, by `42 × (2^32 − 1)`, below
the exact integer limit of a double. The block holding the next key goes into the 64-byte
`FIRST` scratch. The other fifteen blocks go straight into the pool or caller's output.
Each refill copies the new key and the first block's 32 output bytes from `FIRST`. A bulk
draw clears `FIRST` once per batch, before any interval reseed. Each attempted refill counts
individually, even when a draw stops mid-batch. On native draws of 8 to 192
bytes, `nextBytes` copies with 32-bit loads/stores, retires the pool cursor, and zeroes with
64-bit stores to avoid `buffer.copy`/`buffer.fill` call overhead. `reseedSystem` discards
unread pool bytes before running entropy providers so an active guard (`blocked ~= nil`)
always implies an empty pool (`position == POOL`).
An interrupted erase can leave retired bytes behind the cursor, and a stopped refill
can leave a key copy in `FIRST`. A complete `wipe` clears both the entire pool and `FIRST`.

For `nextInteger`, let `r = max - min + 1`. Add `min` to the following unbiased offset.

- For `r = 1`, use zero without a draw.
- Through `2^21`, multiply a 32-bit word by `r` (Lemire's method). The product is exact in
  a double. Retry if the low 32 bits are below `2^32 mod r`, then use the high bits.
- For larger ranges, keep the low `bitlength(r - 1)` bits of a 4-byte word through `2^32`
  or an 8-byte word above it. Retry if the result is at least `r`.

`shuffle` uses Fisher–Yates, swapping each position `i` from the end down to 2 with
`nextInteger(1, i)`.

## BLAKE3 modes

All modes share the chunk tree and compression kernel. Each chunk and parent starts
with the mode's key (the IV for plain hashing), and every block retains the mode
bits. Key derivation hashes the context under the IV, then uses that digest as the
key for the material, with a separate flag for each phase. For outputs longer than
32 bytes a small loop compresses the root again for each output block, starting at
counter zero and emitting both halves of the state. Only plain one-shot `blake3`
can use Roblox's EncodingService.

For a one-shot hash, let `n` be the number of complete chunks before the last chunk.
The stack needs one chaining value per bit of `n` and none for `n = 0`. Just before
pushing chunk `i` (counting from one), it holds one value per set bit of `i − 1`.
Even the push before merging fits in the bit length of `i`. The streaming hasher
reserves the maximum depth because it does not know the total length.

One-shot hashing allocates the stack, last block and any extra output state before
the first compression. Compression reads its whole input before writing the result,
so the last block can hold parent nodes and the full digest for a truncated output.
The root step clears this block. A streaming digest uses a separate parent block
to leave the hasher unchanged.

## Exact floating point

Luau numbers are doubles, exact for integers up to 2^53. Curve25519 and Poly1305 keep large
numbers as limbs that are multiples of growing powers of two, so a limb carries its own
weight and reducing modulo the prime is one multiplication by `19 * 2^-255` or `5 * 2^-130`.
Adding and subtracting `1.5 * 2^(w + 52)` rounds a limb to a multiple of `2^w`, which is
several times cheaper than dividing and flooring.

None of this may ever round by accident. `tools/gen_field25519.py` follows the largest
possible limbs through every formula in `X25519` and `Edwards25519` and refuses to write the
module if a sum could pass 2^53. The current worst case is 2^52.54. The bound for Poly1305
is derived in a comment in its module. `tools/gen_mlkem.py` does the same for ML-KEM's
transforms; see [ML-KEM](#ml-kem).

Darklua folds these constants into decimals. The minified build runs every spec again,
which would fail if one lost a digit.

## Native code and the interpreter

The best code for one is not the best for the other. Native code keeps `bit32` results in
integer registers, but a plain `+` moves them to floating point and back. Wrapping every
addition as `bit32.bor(a + b, 0)` avoids that, and costs the interpreter one more call.

Munire is tuned for native code, because secret keys belong on servers and that is where
Roblox runs it. Compared with unwrapped additions, SHA-256 and BLAKE3 became 2.5 and 3.1
times as fast in native code and 23% and 43% slower in the interpreter. The one-shot versions
of both use the engine in Roblox anyway. A second set of kernels for the interpreter would
double the code to audit.

Keccak, Base64, AES-GCM and the curve fixed-base path have a separate interpreter-only
companion each (`src/KeccakInterpreted.luau`, `src/EncodingInterpreted.luau`,
`src/AesGcmInterpreted.luau` and `src/Curve25519Interpreted.luau`, none marked `--!native` so
they take none of Roblox's native code memory); the CSPRNG refill also keeps an interpreter
kernel in `src/Csprng.luau`. ML-KEM and ML-DSA run on players' devices, most of which run Luau
interpreted, and there Keccak takes over 80% of the time. Its second kernel comes from the same
generator as the first, and SHA-3 measures which one to use. See [SHA-3](#sha-3). Base64 and
AES-GCM follow the same measurement pattern. The curves time a field inversion and
the CSPRNG times a refill block. Each choice uses only public data. A tie keeps the
buffer kernel for Keccak and the native kernel for the other four. A backwards clock
or jitter can change the choice without changing any result. A provider may trigger
these choices through other operations before the system generator starts its refill.

Other results worth keeping:

- Loops are unrolled wherever their variables would not fit in registers, since native code
  writes them all back at the end of each pass. ChaCha20-Poly1305 nearly doubled.
- `ChaCha20Poly1305.luau` keeps its 8-, 12- and 20-round block kernels in one module,
  emitted from the same template in `tools/gen_arx.py` into named generated regions. The
  private `authenticate`, `sealToWith`, `openFromWith` and `xorStream` helpers take the
  block function as a parameter, so Poly1305 and the AEAD composition have a single source.
- A function can also be too large. All 80 rounds of SHA-512 in one body exceed the
  compiler's limits, and it then runs interpreted, 20 times slower, without a warning. The
  release gate times each hot function both ways to catch this.
- Copying module-level tables to locals before a loop made AES 10% faster.
- A loop over a polynomial should take several coefficients a pass from one base address. Native
  code then computes one address and one bounds check per operand and pass. Multiplying two
  ML-DSA polynomials went from 0.64 to 0.18 µs with eight a pass, and the interpreter gained 13%.
- Native code stores a local that lives across loop passes, or that two branches assign, as a
  double, and converts it back on the next use. State that stays in integers belongs inside one
  pass: unrolling ML-DSA's gathering loop made it about 25% faster.
- Let memory extract bytes. Each AES round writes its four state words into one half of a
  32-byte scratch, and the next round reads them back with `readu8`. That is one load per
  byte instead of a shift and a mask, and it frees enough registers that x64 stops
  spilling (157 spills to 0). AES-GCM became 1.16–1.34× faster natively. Interpreted it is
  at most 8% slower, so it still wins there. See [Pass 12](../benchmarks/PASS12.md).
- AES-GCM keeps two kernel sets from `tools/gen_aes.py` and `tools/gen_ghash.py`: nested
  two-argument `bxor` kernels in `src/AesGcm.luau` for native code (which stay inline with
  low register pressure on x64, holding the six page-context words in `W_SCRATCH[272..295]`)
  and multi-argument `bxor` kernels in `src/AesGcmInterpreted.luau` (not marked `--!native`)
  for the interpreter (which cut VM dispatches and hold page context in locals). All three
  key sizes (128, 192 and 256 bits) share one unified CTR function per module because rounds
  10, 12 and 14 are all even, so the state always sits in `W_SCRATCH[16..31]` entering the
  tail; the native kernel tail-duplicates the final round per key size so every round-key
  offset remains constant. GHASH stores its 8 KiB 32-group nibble table (`128..4,095 B`) and
  its 32 KiB 8-group Half-Shoup byte table (`>= 4,096 B`) in wire byte order (interleaved LE
  `u32` entries). Both kernels read the input directly into a 16-byte `GHASH_ST` scratch.
  Half-Shoup cuts native GHASH table loads from 96 to 64 per block. Its `x^64` reduction
  in `GF(2^128)` between the two 8-byte halves uses shifts, XORs and byte swaps, with the native
  Half-Shoup loop peeled once to fold the next block's XOR into the last store. On load,
  `AesGcm` times both Half-Shoup kernels on the all-zero `BYTE_SCRATCH` buffer (zero
  allocations, no secrets) and keeps the faster. `tests/Spec/aesgcm-kernels.spec.luau` checks
  both kernels against OpenSSL vectors and each other across all key sizes and tier
  boundaries.
- Keep table offsets in integers. `a + 4` on a `bit32` result goes through floating point
  in native code. `bit32.bor(a + 4, 0)` stays an integer and is cheaper in the interpreter
  than the one-argument `bit32.bor(a + 4)`.
- A specialised unrolled copy of a compression function can lose to the general one. HKDF
  first used two extra unrolled SHA-256 kernels. They spilled heavily and added 124 KiB of
  retained heap. Feeding word-order inputs to the existing `Sha256.compress` was faster.
- Precomputing all 80 SHA-512 schedule words before the rounds was slower than a rolling
  window of sixteen, which `compress` keeps in its scratch buffer.
- Fold constant offsets in generated code. `outAt + 4 + 2` costs the interpreter two
  additions where `outAt + 6` costs one. Folding them in `tools/gen_base64.py` made
  interpreted Base64 encoding 2.5–4.5% faster and left native code almost unchanged.
- Base64 keeps two kernels: the buffer kernels in `src/Encoding.luau` for native code, and
  `src/EncodingInterpreted.luau` (not marked `--!native`, generated by `tools/gen_base64.py`)
  for the interpreter. On first use, `Encoding` times two 384-byte encodes with each kernel,
  three times and interleaved, and keeps the faster (ties keep native); both kernels produce
  identical outputs and errors, and only the chosen kernel builds its decode tables (the
  first-use pick builds the existing 8 KiB standard encode pair table even for decode-only
  callers). The
  interpreter encoder converts the buffer once with `buffer.tostring`, reads 48- and 12-byte
  batches through multi-return `string.byte`, reuses the existing 8 KiB 12-bit pair table with
  arithmetic indexing (`q = b1 // 16`), and stores four characters per `buffer.writeu32`. The
  interpreter decoder skips `buffer.fromstring`, reads 64- and 16-character batches with
  `string.byte`, and sums four 122-entry array-only tables (8 KiB per alphabet, 16 KiB total;
  no hash part) with `FLAG_INVALID_INTERP = 0x20000000` in bit 29. Bytes `0` and `123..255`
  return `nil`, caught by `pcall` around the batch body (`length >= 17`). On failure it checks
  whether `text` has a byte in `[%z\123-\255]` within the batch range `(length - 1) // 16 * 16`,
  returning `findInvalid` from byte 1 if so and rethrowing any unrelated error unchanged. On Windows x64 (Luau 0.751.0,
  pinned, 15 paired rounds), interpreted speed vs v0.3.0 is 1.31× / 1.47× / 1.48× for `base64`
  and 1.88× / 2.57× / 2.62× for `unbase64` at 64 B / 1 KiB / 64 KiB (1.31–1.50× and 1.92–2.61×
  for `base64url` / `unbase64url`, 1.53–1.56× on all-zero buffers). Against rbx-cryptography
  6.1.0, interpreted `base64` now leads 1.03× / 1.25× / 1.24× and `unbase64` leads
  1.66× / 2.19× / 2.26×. Native code uses direct static branches (indirect function-upvalue
  dispatch cost 5–9% on small `unbase64`) and ties v0.3.0 at 0.99–1.01× on `base64` and
  0.97–1.01× on `unbase64`; native still trails rbx-cryptography by choice (0.63–0.69× encode,
  0.52–0.69× decode) because of the string API boundary and the reference's 64 KiB pair table.
  `EncodingInterpreted` is tested by `tests/Spec/base64-kernels.spec.luau` and adds 16 KiB of
  lazy retained tables (+8 KiB net over v0.3.0 in the interpreter, +0 KiB natively). Rejected
  alternatives: `Q0`/`R0` encode tables with `[0]` in the hash part (1.72–1.74× on non-zero
  data, but 1.24–1.27× on zeros), `Q1`/`R1` 1-based tables (within 2% of arithmetic with 8 KiB
  more), `pairs16Hi` pre-shifted `u32` tables (+32 KiB for 0.4–1.8%), 256-entry decode arrays
  (34 KiB total, tied 122-entry arrays with `pcall`), `string.find` range guards (0.83–0.91×),
  and `96/48/12` + `128/64/16` batches (2–5% faster at 64 KiB for ~2× code size). Earlier
  Pass 13 measurements showed strictness is not the native gap (`readu32` decode gained 7%
  natively and lost 16% interpreted). See [Pass 13](../benchmarks/PASS13.md).

## SHA-224, SHA-384, HMAC-SHA384 and HKDF-SHA512

SHA-224 and SHA-384 are the SHA-256 and SHA-512 compression functions from other initial
values, truncated. They share the existing kernels: `Sha256.reset224` and `Sha512.reset384`
set the state, and the one-shot functions copy out the first 28 or 48 bytes and clear the
rest of the final state, since HMAC hashes long keys with them. The SHA-384 hasher is a second
class whose `update` shares SHA-512's absorption. Neither touches the compression functions,
so SHA-256 and SHA-512 run the same code as before.

HMAC-SHA384 uses the shared HMAC setup with a SHA-384 table, then truncates both the inner
digest it feeds to the outer hash and the tag, as RFC 2104 requires. HKDF-SHA512 sets up the
inner and outer HMAC states of the pseudorandom key once and reuses them for every output
block. All of these live in `Hmac`, `Sha256` and `Sha512`, which `Lite` also loads, but
`Lite` exports none of them.

## KMAC

KMAC128 and KMAC256 (SP 800-185) are cSHAKE128 and cSHAKE256 with the name `"KMAC"`. `Sha3`
builds one buffer holding `bytepad(encode_string("KMAC") || encode_string(S), rate)`,
`bytepad(encode_string(K), rate)`, the message and `right_encode(L)`, then hashes it with the
existing sponge and the cSHAKE domain bits, suffix 0x04. That copies the message once, which
keeps a single code path and reuses the generated permutation as it is. KMAC allocates the
result before copying the key into the message buffer and clears that buffer before returning.
Because `L` is hashed, a tag of each length is a
different function, which is why the verifiers derive the length from the tag and refuse
lengths outside 16 to 64 bytes.

## BLAKE2b

`src/Blake2b.luau` implements RFC 7693 with 64-bit words held as 32-bit halves, low half
first. `tools/gen_blake2b.py` writes the twelve rounds unrolled across three functions of four
rounds each, so that each stays small enough to compile as native code. The block, the
sixteen work words and an exact-sum slot live in one module scratch buffer. A 64-bit addition
adds the low halves exactly as doubles, with 2^52 added, and reads the carry back from the
stored double, as SHA-512 does. A byte written between rounds keeps native code from holding
message halves live. The 128-bit counter is four 32-bit limbs. The digest and key lengths go
into the parameter block, so each output length is its own function. The scratch is cleared
after every compression, and one-shot keyed hashing clears its padded key block.

## SHA-3

SHA-3 and SHAKE share one Keccak-f[1600] permutation. Each lane holds its even bits
in one 32-bit word and its odd bits in another. A state is 200 bytes: the even words of all
25 lanes, then the odd words. Native hashes took 1 to 2% less time with that order than with the
two words of each lane side by side. Every user of a state shares it, so there is one copy of
each kernel. A rotation takes at most two
`bit32.lrotate` calls. Only absorption and squeezing convert between this layout and
little-endian bytes. Six lanes stay inverted to save `bit32.bnot` calls in chi. The
state starts as inverted zeros and absorbing by XOR keeps the inversion, so only
squeezing undoes it. The final padding bit goes straight into the high bit of the last
lane's odd word, and only the lanes up to the suffix byte are converted.

**Converting lanes.** A bit's place in a lane is six index bits, one of which picks the word.
Going from an even and an odd word to a low and a high one rotates those six. A rotation of
six is five exchanges that all involve the same bit, here the one that picks the word, and
each exchange is one swap of masked bits between the two words. So five swaps convert a
whole lane, where shuffling each word on its own took eight: about 40 instructions a lane
instead of 84 in native code, and 34 library calls instead of 50 in the interpreter. One
unrolled function absorbs and one extracts, for every rate, length and kernel. The first also
loops over whole blocks itself, which was 1 to 3% faster natively from 1 KiB up than a call for
each block. The lanes are unrolled because a loop makes native code prove for every access that
its offset is a whole number and in range: 21 lanes took 61 ns unrolled and 143 ns in a loop on an i7-12700F.

**Seeded states.** ML-KEM and ML-DSA hash one seed with many short public suffixes, a nonce or
a pair of indices. `xofSeed` absorbs the seed and the final padding bit once, and `xofFork`
copies that 200-byte state, adds the suffix and permutes. Nothing allocates, pads or converts
the seed again. `spongeInto` hashes a range of one buffer into another, which may be the same
one, so digests of secrets need no buffer of their own. Every call sets the whole state
first, so one that a script timeout stopped cannot affect the next.

The buffer kernel runs two rounds per loop iteration, from the state into scratch in RC and
back, so no swap of the two is needed. In the 624-byte RC buffer, bytes 0–39 hold theta's
corrections, 40–239 hold the intermediate state, 240–431 take only zero stores and
432–623 hold the round constants. Cleanup clears the first 240 bytes. Nested two-input XORs
compute each theta column parity; in native code they measured about 12% faster than
one five-input XOR. All ten corrections go to scratch at the start of RC, which needs fewer
registers than keeping some in locals. That and one store instead of two for each row of chi
made a permutation about 4% faster. Each row of chi starts with a one-byte store to RC at an
offset the compiler cannot predict, which makes it forget buffer values it would otherwise
keep live, and so limits register pressure. Absorbing a full block and extracting the
output are unrolled for every SHA-3 rate. On a Core i7-12700F a permutation takes about
0.50 µs natively, against 0.53 µs for the earlier kernel.
Removing the one-byte stores, unrolling four or six rounds, fusing theta into chi, or
keeping the parity in locals across a round all measured slower; see
[Pass 15](../benchmarks/PASS15.md).

**Two kernels.** That buffer kernel suits native code, where a buffer access costs next to
nothing. The interpreter pays a dispatch and a C call for each one, and the buffer kernel
makes about 150 a round. `src/KeccakInterpreted.luau`, from the same generator, keeps all 50
state words in locals for the 24 rounds and writes them back once. On a Core i7-12700F with
Luau 0.751 at `-O2`, pinned, one permutation took 23.1 µs with it against 38.0 µs with the
buffer kernel interpreted. Native code took 1.9 µs against 0.71 µs, because 50 live words do
not fit in machine registers. The module is not marked `--!native`, so it takes none of
Roblox's native code memory (`src/EncodingInterpreted.luau` follows the same pattern for Base64).

The kernel is measured, not assumed. Roblox compiles natively only on servers and Android
clients, and code past the native memory limit runs interpreted without warning, so no fixed
choice suits every device. On first use, SHA-3 times two permutations of a zero probe state
with each kernel, three times and interleaved, and keeps the faster. A tie keeps the buffer
kernel. The probe holds no secret, both kernels run the same fixed steps for every state,
and both give the same result, so a wrong pick would only cost speed.
`tests/Spec/keccak.spec.luau` checks both kernels against FIPS 202 and against each other,
through every SHA-3 entry point, under Lune and standalone, interpreted and native. The
cleanup specs run with each kernel forced and with the pick.

The locals kernel never copies the state into that scratch. Its locals remain on the
interpreter's stack after a call, like every other Luau value. See
[Safe usage](SAFE_USAGE.md#side-channels-and-memory).

**Squeezing public output.** Turning a lane back into bytes takes 34 library calls with the
swaps above, the reads and the writes. With the locals kernel picked, matrix sampling in
ML-KEM and ML-DSA squeezes through `xofSqueezePublic` instead. Byte k of a lane interleaves
nibble k of its even word with nibble k of its odd word, so `unpackPublic` in
`src/KeccakInterpreted.luau` builds each output halfword from two entries of a 512-entry table
that spreads a byte to the even bits. That takes 10 calls a lane. On an i7-12700F with
Luau 0.751 at `-O2`, converting one 168-byte block took 1.8 µs this way against 4.6 µs with
the swaps, interpreted. Native code takes 0.06 µs with the swaps, so it keeps them. The
table is indexed by the output, so only public matrix samples and the public challenge in
ML-DSA verification go through it. Every other squeeze, and every absorb, uses the swaps.
With the locals kernel, `Sha3.ready` builds the table before ML-KEM or ML-DSA stages secrets,
even when an earlier hash already chose the kernel. Public-only calls can build it on the
first public squeeze. Ordinary hashes and the buffer kernel never need it.
`tests/Spec/keccak.spec.luau` checks
both squeezes against each other under each kernel, for every byte value at every position of a lane.

For SHA3-256 on 64 KiB, interleaved lanes took 369 µs against 486 µs for low and
high halves natively, and 24.94 ms against 34.00 ms interpreted. These are medians
of 11 alternating rounds per mode on an Apple M1 with Luau 0.748.0 at `-O2`.
The middle halves of the samples were 361–371 and 475–493 µs natively, and
24.82–25.01 and 33.60–34.11 ms interpreted.

## Ascon

`src/Ascon.luau` implements the final NIST SP 800-232 (August 2025) variants:
Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128. Because SP 800-232 is
little-endian and Luau's `bit32` library is 32-bit, each 64-bit state lane uses the
bit-interleaved `bi32` representation (even bits in word 0, odd bits in word 1).
Every 64-bit rotation becomes two 32-bit rotations, and the 5-bit S-box runs bitsliced
across both halves. Branch-free helpers convert on absorb and squeeze.
`tools/gen_ascon.py` emits the unrolled 12-round (`p12`) and 8-round (`p8`)
permutations with all ten 32-bit state halves in locals. Decryption verifies the full
16-byte tag before allocating or writing plaintext, reusing a saved post-AD state in
the module-level scratch buffer, which is wiped before every return.

## Curve implementation

The field generator interleaves four output limbs at a time. Squaring doubles each
off-diagonal product once. The X25519 ladder inlines the same arithmetic into a
per-call workspace of 17 field elements and one extra byte. Stores to that byte at
a dynamic offset limit the native compiler's tracking of intermediate buffer values.
Removing the stores caused interpreter fallback on Luau 0.748. The workspace is
cleared before returning. Swapping the differential-addition inputs only exchanges
the two cross products, so their sum and squared difference are unchanged. Only the
doubling inputs need selection. Clamping makes the final swap zero.

Ed25519 and X25519 public-key generation use a signed comb: three initial signs
and 25 tables of sixteen affine points. For a scalar s, let h be its top two
bits and r = (s + 2) mod 4, and set y = s − (4h + r)L. Because L ≡ 1 mod 4,
y ≡ 2 mod 4 and −2^254 < y < 2^254, even for a full-width s, and y B = s B. Bits
2 to 254 of y + 2^254 form m, whose 253 bits read as signs give
2m − (2^253 − 1) = y / 2, so the signs are applied to 2B. The recoding uses
only word arithmetic and `math.floor`, with no branch, index or division on the
scalar. The first three signs pick one of ±B, ±3B, ±5B, ±7B, held in extended
coordinates, as the starting point, which the one doubling later turns into the
multiple of 2B they stand for. A fixed scan reads all four and applies the sign to
X and T. Each of the 25 tables then groups five signs spaced 50 bits apart.
The highest sign determines whether to negate the whole entry. A scan reads all
sixteen entries, then applies the sign through arithmetic on the selected
coordinates. The scan shifts 1 left by the digit and extracts each bit, giving
one 0 or 1 flag per entry. It multiplies every entry by its flag and adds the
products, so it never branches or indexes on the digit. Two rounds take 50
additions and one doubling, down from 52 additions with 26 tables. The 400
entries use 57,600 bytes of packed coordinates.

The interpreter runs the same schedule from `src/Curve25519Interpreted.luau`:
the additions keep field elements in locals, each comb coordinate is four Luau
`vector`s holding twelve 21- or 22-bit limbs, and the field inverse takes a fixed
590 divsteps. Every vector component is an integer below 2^24, and the scan only
multiplies by 0, 1 or −1, adds and subtracts, so float32 arithmetic stays
exact; `tools/gen_field25519.py` and `tools/gen_invert25519.py` check the
bounds. `Invert25519` times one inversion of the public value 9 with each
kernel, three times, on first use, and keeps native code on a tie. Both kernels
give identical results with identical scan orders
(`tests/Spec/curve-kernels.spec.luau` forces each, and
`tests/Spec/curve-scan.spec.luau` traces every comb read), so a wrong pick costs
only speed. A changed pick rebuilds the comb in the other layout.
The fixed-base and prepared tables share a builder. For each table it subtracts
the sum of the lower teeth from the highest tooth to make entry zero. Changing
one sign from negative to positive adds twice that tooth. The builder saves
these doubled points while computing the powers. Each expansion keeps the old
entries and appends their sums with the doubled point, in the same order.
This takes one addition per new entry. All 400 fixed-base points or all 512
prepared points are normalized in one batch before packing. Only public points
enter this builder. Secret operations keep the same full scan.

Each pair of weighted limbs occupies one double. Scaling the higher limb by
eight leaves room to recover it by rounding. The generator checks the bounds
for packing and signed selection. The point operations use the existing
extended-coordinate formulas in a private 1,153-byte workspace. Addition reads
the second operand directly from its buffers. Addition inlines the final X and Y products.
The other final products, including all four for doubling, share one generated
routine with the optional projective Z multiplication. The fixed-base scan overwrites the three
selected-coordinate buffers with X, Y and Z before returning them to the caller,
which wipes them after encoding. T stays in the wiped workspace.

One-shot verification writes the challenge k as c / d modulo L, with c and d near
2^127 and d odd, and checks d S B = d R + c A. That needs about 127 doublings
instead of 253. `Split25519.luau` runs the extended Euclidean algorithm on L and k
and stops once the remainder falls below 2^126 (Pornin, ePrint 2020/454). Lehmer's
method batches the leading quotients in double precision. Every update is an
integer combination of the two lattice vectors, so the relation c = d k modulo L
holds whatever the quotients, and only the lengths depend on them. When the last
cofactor is even, the shorter of its two neighbours is used. Both are odd because
the two basis vectors have determinant L. Over 20,000 uniform challenges and edge
cases, the longer half had at most 126 bits in 71% of cases and at most 129 bits in
99.3%.

The product d S modulo L splits at bit 127 into halves for B and 2^127 B. Each
uses 64 cached odd multiples with width eight. A and R use width five over
their first eight odd multiples, built in the private workspace into reused
tables. 2^127 B is an embedded constant from `tests/Spec/split.py`. Consecutive
doublings are grouped, and T is computed only before an addition. Only public values use this variable-time path and its module-level
scratch, which verification fills afresh on every call and never yields across.
During table initialization, batch inversion reuses the discarded T coordinates
for prefix products. It consumes its private inputs and retains no secret values.

The Ed25519 scalar generator uses 21-bit limbs with fixed offsets. Its bounds
checks cover reduction of 64-byte digests and the product plus nonce used for
signing. The scalar spec compares both with the previous bytewise arithmetic,
including cases around multiples of the order.

Field inversion uses a fixed 590-step safegcd schedule. The inversion generator
checks the conversion and accumulator bounds. The field generator checks the
returned limbs at their consumers. Inversion uses 344 bytes of private scratch,
cleared on return. Point decompression keeps the existing exponentiation chain,
applied to a shorter candidate. With e = (p − 5) / 8, it takes x = u (u v)^e
in place of RFC 8032's u v^3 (u v^7)^e, saving two squarings and two
multiplications. The two differ by a factor v^(3(p − 1) / 4) whose square is the
Legendre symbol of v. So v x² changes only in sign, and the existing checks
against +u and −u accept the same inputs and recover the same root. The subgroup
spec includes cases where the shorter candidate needs the other sign, on every
torsion coset. Canonical encoding computes the limb quotient in pairs, with a
generator-checked bound.
The generated squaring loop loads its input once, carries after every square
and stores only the final result. It supports aliased input and output.
The inversion spec also uses that chain as an independent reference.

## Chaskey-12

`src/Chaskey.luau` implements the 12-round Chaskey MAC (ISO/IEC 29192-6:2019) with a
shared kernel that serves both one-shot and prepared calls. The 12-round ARX permutation
is fully unrolled by `tools/gen_chaskey.py` so native code keeps all four 32-bit state
words in registers without loop spills, wrapping additions as `bit32.bor(a + b, 0)`.

The kernel returns the four tag words directly so `verify` allocates nothing and compares
all four words without an early exit. Partial final blocks (including empty messages) are
copied into a cleared 16-byte module-level scratch buffer, padded with `0x01`, loaded as four
little-endian words, and immediately zeroed before returning. On the one-shot path,
derived subkeys live only in local numbers. `prepare` copies the key words and derives
`K1` and `K2` once into a frozen record, leaving no reference to the caller's key buffer.

## Stopped calls

A Roblox script timeout, a failed allocation or a coroutine closed from a debug hook can stop a
call anywhere, and the modules keep their scratch between calls. So:

- Module scratch may hold anything when a call starts. Each call writes what it reads, and never
  relies on the zeros that earlier calls leave. Erasing scratch limits how long secrets stay in
  memory; no result depends on it.
- State that lasts between calls changes in an order that leaves it usable after a stop at any
  point. Lazy tables and prepared keys are stored only once complete. The random generator moves
  past bytes before it erases them, so it cannot return them again or return the zeros, and
  `wipe` retires a generator before it erases anything. While the system generator runs an
  entropy provider it refuses calls by checking that the provider's coroutine is active, so a
  reseed that is stopped there does not block it for good.

An object the caller holds is the exception: a hasher whose `update` was stopped has absorbed an
unknown part of the data, so discard it. A stopped `digest` leaves its hasher unchanged.

`tests/Harness/InterruptSweep.luau` checks this for every public function except AES-GCM's, which
has its own checks: it stops calls at chosen buffer operations, and also runs every operation with
each byte of scratch that calls write set to junk.

## Side channels

Luau promises nothing about timing, so neither does Munire. Within that limit:

- Operations on secret scalars run a fixed sequence of steps. Table entries are chosen by
  reading all of them in a fixed order.
- Only public verification data selects curve table entries directly.
- Tags are compared without an early exit.
- SHA-3 times its two Keccak kernels once, on a zero state, and keeps the faster. No secret
  enters that timing, and both kernels run the same steps for every state.
- ML-KEM never divides, takes a remainder of, branches on or indexes by a secret value.
  Matrix sampling, which sees only public data, is the one loop whose length varies.
- ML-DSA key generation branches on whether a private polynomial needs the
  [512-byte retry](#sampling-and-cleanup). Each scan has fixed steps and addresses.
  Signing time varies with the number of attempts.
- With the locals kernel, ML-KEM and ML-DSA read public SHAKE128 matrix samples and ML-DSA
  verification reads public SHAKE256 challenge samples through a table indexed by that output.
  Every other squeeze and every absorb uses fixed shifts and masks.
- AES uses lookup tables indexed by secret data. Avoiding them would make it many times
  slower. Use ChaCha20-Poly1305 instead. GHASH reads an 8 KiB interleaved nibble table
  derived from the hash key (`128..4,095` bytes). Inputs under 128 bytes instead use four
  128-byte Shoup product planes and a fixed 64-byte reduction table, all indexed by
  nibbles. From 4 KiB of combined AAD and payload, GHASH builds only a 32 KiB, eight-group
  Half-Shoup byte table. It reads both halves through that table. The key-derived tables
  are built per call and wiped before return. Table sizes and maximum index widths stay
  within v0.4.0's bounds. The lookup pattern changes, so this gives no timing guarantee. The AES rounds
  index four 1 KiB tables and a 256-byte S-box with 8-bit values, as before. Both `seal` and
  `open` allocate their output buffer before staging any key material, so an out-of-memory
  error leaves all scratch untouched; on tag rejection `open` drops its unwritten all-zero
  buffer unreturned.
- Buffers holding keys or values derived from them are overwritten before a function
  returns. This is best effort; see [Safe usage](SAFE_USAGE.md#side-channels-and-memory).
  `tests/Spec/aesgcm-cleanup.spec.luau` checks AES-GCM's 16 module buffers after every seal
  and open under both kernels, verifies resilience to junk left in scratch after an
  interrupted call, and fails each allocation of `seal` and `open` in turn to confirm OOM
  cleanup. `tools/tests/aesgcm-cleanup.spec.luau` checks all 24 per-call wipes and both
  clears of the probe inputs on a test reset.

## ML-KEM

`src/MlKem.luau` implements FIPS 203 from the standard. It requires only `Input` and
`Sha3`, so a project can copy it with those two and one AEAD. `MlKem.create(random)` builds
the three public tables around a function that returns fresh bytes. `init` passes
`Csprng.system.nextBytes`, so the kernel never requires the generator. The module also
exports the deterministic algorithms (`keyPair`, `encapsulate` with a given message,
`decapsulate`) for the specs. The public tables offer no encapsulation that takes the
caller's randomness.

**Representation.** Arithmetic uses doubles holding exact integers. A transformed
polynomial occupies 2,048 bytes. Sampled matrix entries and decoded key coefficients
fit in unsigned 16-bit slots. Multiplication reads those slots as exact numbers. Products of two coefficients stay far below 2^53, so plain `*`
and `+` are exact, and reduction can wait. Reduction modulo q = 3,329 is

```text
r = x - round(x * QINV) * q,   QINV = fl(1 / q),   round(y) = (y + 1.5 * 2^52) - 1.5 * 2^52
```

`fl(x * QINV)` differs from `x / q` by less than `|x / q| * 2^-52`. An integer `x / q` is
never a half-integer, since `2x = (2k + 1) q` has an even left side and an odd right side,
so it lies at least `1 / (2q)` from one. For `|x| < 2^50` the error is smaller, the rounding
is exact and `r` is the centered residue in [-1664, 1664]. `Compress_d(x) = round(2^d x / q)
mod 2^d` uses the same argument with `2^d * QINV`, exact because it is a power-of-two
multiple, for `|x| < 2^(50 - d)`, followed by a mask. The result does not depend on which
representative of `x` modulo q it is given, so compression takes unreduced values. Nothing
divides or takes a remainder of a secret, which avoids the KyberSlash class of timing leak.
`tests/Spec/mlkem-arith.spec.luau` runs these exact expressions over all of [-2^21, 2^21],
every residue class near its boundaries at 2,000 magnitudes up to 2^50 and every input the
kernels can give compression, interpreted and native, and
`tools/tests/mlkem-source.spec.luau` checks that the module uses no other form and divides
nothing but constants. Beyond the exhaustive ranges, exactness rests on the proof.

FIPS 203, section 3.3, says that implementations shall not use floating-point arithmetic,
because rounding errors can give wrong results. Luau has no integer type, so no Luau
implementation can follow that wording. Here every value is an exact integer, products and
sums are exact, and the only rounding steps are the two above, whose results the proof and
tests show equal the integer definitions. The vectors agree, but this is not a validated
implementation.

**Transforms.** `tools/gen_mlkem.py` writes the forward and inverse NTT as two passes of
16 coefficients held in locals. The first pass of the forward transform covers the four
layers whose pairs lie 16 apart, with their constants in the code. It fuses the last two of
those layers: expanding their products lets the generator reduce each combined twiddle, a
product of two zetas, modulo q when it writes the code, so no product in the first two layers
needs a reduction. The second pass covers the three layers inside each run of 16, reading 7
constants per run from an 896-byte table of doubles. Each pass ends with a reduction, and nothing else
reduces. The inverse runs the same passes in reverse and folds the final scaling by 128^-1
into its last layer. There only the butterfly whose inputs come through three consecutive
products could pass the reduction limit once scaled, so its two inputs, and no others, are
reduced first. The generator picks that butterfly from its bounds; nothing is decided at run time. The
generator follows the largest magnitude of every value
through every step, using the actual constants, and refuses to write the module if one
could reach 2^53 or a reduction could see 2^50 or more. Transform outputs are reduced, so
the base-case products, at most 4,095 by 1,664 by 1,664, can be summed over a whole vector
and reduced once, by the inverse transform as it loads them.

**Sampling.** Each matrix entry forks the state that absorbed the public seed, with its two
indices (see [SHA-3](#sha-3)). Each `xofSqueezePublic` gives 168 bytes, exactly 14 groups of
eight 12-bit candidates.
Two overlapping 16-bit reads decode each three-byte pair. The output advances by
two bytes for values below 3,329 and by zero otherwise. Only public data controls
the offset and number of blocks.

Noise never becomes bytes. SamplePolyCBD adds up pairs or triples of neighbouring bits, and the
Keccak state already keeps the even and odd bits of a lane in two words. For eta = 2,
coefficient i is E[2i] + O[2i] - E[2i + 1] - O[2i + 1]. Adding the two words in 2-bit fields,
spreading those to 4-bit fields and subtracting with 2 added to each gives 16 coefficients a
lane, from 0 to 4, without a carry between fields. For eta = 3, three lanes give 32
coefficients in 3-bit fields from 0 to 6. The masks and shifts are the same for every seed,
and so are the offsets. The polynomials written this way replace what was in the workspace,
so nothing is cleared for them first.
The noise of e1 and e2 never becomes a polynomial either: the packing kernels add it, and for v
the message bit, to each coefficient as they compress it.
`tools/tests/mlkem-sampling.spec.luau` checks every noise and packing kernel against Algorithm 8
on the bytes that `sponge` gives.

The matrix sampler checks for completion after each group. A group starts with at most
255 accepted values, so its final write can reach slot 262. Reserving 263 slots
(526 bytes) at the end of the workspace covers that case. Multiplication reads
only the first 256. The next entry overwrites them, and the entire allocation,
including padding, is cleared before return. No expanded matrix survives a call, except in
a prepared key (below).
This saves 1,522 bytes per workspace compared with a 2,048-byte temporary.

**Workspace.** As in [ML-DSA](#signing-workspace-and-hints), the polynomials of an operation
share one buffer of 6.5 to 10.5 KiB, or up to 18.5 KiB with a prepared key, that only a weak table holds between calls. The rules are the
same: allocate and check first, never rely on zeros, clear it before returning. Reusing it
made native operations 2.5 to 4% faster than making one for each call.

**Decapsulation.** The re-encrypted ciphertext is compared word by word, OR-ing the
differences without an early exit. The result becomes a 0 or all-ones mask by arithmetic,
which selects between K' and J(z || c) by XOR. A ciphertext of the right length that does
not match gives J(z || c), as the standard requires.

**Checks.** A public key or ciphertext comes from the other side, so a wrong length or a
failed modulus check gives `nil`, in line with the rest of Munire. A secret key and a seed
are the caller's own, so a wrong length raises. So does a failed hash check (FIPS 203,
section 7.3): it means the caller's key is damaged, which is not something the other side
can cause.

**Cleanup.** Every buffer the module makes during a call, other than its results, is
cleared before it returns, including those that held only public data, so the rule is easy
to test. The public functions check every argument's type and length before they copy a
string, and draw their randomness before copying anything, so an argument error or a random
source that fails leaves nothing behind either. Its scratch, and the shared scratch of `Sha3`, is zero after every call that
returns or raises. A call that a script timeout stops can leave data there until the next call clears it, as a buffer
made for that call would have stayed until it was collected.
G, H and J write their output where it is used, so key material makes no extra copies.
`tests/Spec/mlkem-cleanup.spec.luau` loads the modules with a recording `buffer` library and
checks both after every operation, on every parameter set, interleaved, with each Keccak
kernel. It also makes each allocation of an operation fail in turn, after which nothing may be
left either, and runs each operation with junk in all scratch, as a script timeout could leave
it, after which the results must be right. Its mutation check blanks each of the 33 wipes in
turn and requires the check to fail. `tools/tests/sha3-cleanup.spec.luau` does the same for the
64 wipes inside `Sha3`.

**Speed.** Keccak dominates. Interpreted, one permutation takes about 23 µs on a Core
i7-12700F with the locals kernel. An ML-KEM-768 exchange runs 131 of them, about two thirds of
its time interpreted and half of it in native code, where one takes about 0.6 µs. Reading the matrix's SHAKE128 output through a table in the
interpreter (see [SHA-3](#sha-3)) made interpreted ML-KEM 1.06 to 1.12 times as fast on an
Apple M1 and 1.05 to 1.10 times on the i7-12700F, and left native code unchanged.
rbx-cryptography's ML-KEM keeps the expanded matrix in its key objects between calls.
Munire expands the matrix in every operation unless the caller prepares the public key.

**Prepared public keys.** Expanding the matrix is about half of an encapsulation. `prepare`
checks the key and does that work once, into one buffer of (k² + k) · 512 + 32 bytes. It holds
the transpose of A by coefficient, then the k decoded polynomials of t, all in 16-bit slots,
then H(ek). Up to seven extra coefficient planes from the sampler fit in the region where
t is written afterwards. Prepared encapsulation loads each pair of transformed r coefficients
once and uses it across every matrix row and in the dot product with t. It sums the two
even terms separately so that the root multiplies the second sum once per pair. Each product
is written in full before its inverse transform. The rest is the code of plain
encapsulation. The buffer of (2k + 1) double polynomials and its
sampling scratch are cleared before return. The cleanup harness accepts
exactly one kept buffer of that size from `prepare`, and the vector specs run every
deterministic encapsulation through a prepared key as well. Decapsulation has no prepared
form: its matrix comes from the public key inside the secret key, and a prepared object would
then hold the secret key.

## Ed25519 verification

RFC 8032 leaves room for implementations to disagree about odd inputs. Munire accepts only
what is valid under every reading of it: canonical encodings, `S` below the group
order, and a public key and `R` of exactly prime order. The public key check excludes the identity and points outside the prime-order subgroup.

Both paths share the same decoder and subgroup predicate. The predicate uses one
field power chain to lift the affine point through the 2-isogeny, and then tests
the fourth-power condition `Z != 0` and `Z^((p − 1) / 4) = 1` using the exact
Gaussian-integer quartic residue symbol `[Z / π]_4` in `Quartic25519.luau`
(Ireland & Rosen, ch. 9). Because `p = 2^255 − 19 ≡ 5 (mod 8)`, `p` splits in
`Z[i]` as `p = π π̄` with primary Gaussian prime `π = π_A + π_B i` satisfying
`π_A + π_B · SQRT_MINUS_ONE ≡ 0 (mod p)`. The ring homomorphism
`Z[i] → Z[i]/(π) ≅ F_p` sends `i` to `SQRT_MINUS_ONE`, so `π | Z` iff `p | Z`
(returning `−1`, matching `isZero`), and for `Z ≢ 0 (mod p)` the symbol satisfies
`[Z / π]_4 ≡ Z^((p − 1) / 4) (mod π)`. Both sides lie in `{1, i, −1, −i}`, which
injects into `F_p^*`. Replacing `SQRT_MINUS_ONE` with its negative replaces `π`
with `π̄`, which conjugates `[Z / π]_4` to `[Z / π]_4^(-1)` and leaves the
`== 1` test unchanged. `tools/gen_quartic25519.py` generates the module and
mechanically proves every IEEE-754 operation exact (peak `2^52.00` of `2^53`);
if any in-loop range or step guard triggers (return value `−2`),
`inPrimeOrderSubgroup` falls back to `isQuarticResidueByPow`, the original
exponentiation, on the value it already computed. `inPrimeOrderSubgroupRef` keeps the
whole original predicate as the reference. The norm comparison that orders each
reciprocity step is approximate, but it only affects the step count, never the result. The subgroup and quartic specs compare
both against independent multiplication by the order and `Field.powRoot`.
Testing does not prove equivalence of the 2-isogeny criterion for all inputs.

A prepared verifier closes over an owned copy of the encoded key and its decoded point,
checked as `verify` checks a key. Until a signature verifies, each call runs the one-shot
check below on that point, so a key used once costs one verification and failures leave
the key's comb unbuilt. After a success, the next 64-byte signature with a reduced S
triggers the build, even if its equation fails. Four tables of 128 packed affine points
each replace the point (72 KiB in all). The module builds the matching base comb on
first use. Each comb is published only once complete. If the base build stops, the
verifier can reuse its finished key comb and retry the base build. Each comb call
uses a private workspace and eight rounds. Only the public response
and the challenge index these tables. Signing and key generation scan all entries.
Reduced scalars are below L, so adding L to an even scalar cannot overflow 256 bits.

Both paths require a reduced response. The comb path compares the canonical
encoding of S B - k A with the entire supplied commitment. That point belongs to
the prime-order subgroup by construction. Rejecting the identity then enforces
exact prime order for the commitment without decoding it separately.

One-shot verification, and a prepared key before its tables exist, decode R instead,
rejecting non-canonical and off-curve encodings and the identity encoding, as the
comparison would. With A of order L,
write R = R' + τ, where R' has order dividing L and τ order dividing 8. Then
d (S B - k A - R) is the identity exactly when d (S B - k A - R') and d τ both are.
The first holds exactly when S B - k A = R', because d is a unit modulo L. The
second holds exactly when τ is the identity, because d is odd and the order of τ
is a power of two. So the check accepts exactly the signatures the comparison
accepts. The split spec tests this on all eight torsion cosets of R and against
the direct comparison, which `Edwards25519` keeps as the reference. A projective
result (X : Y : Z) is the identity when X = 0 and Y = Z.

Signing derives the public key again each time. An API that took it as an argument would
leak the secret key when given the wrong one.

The nonce depends only on the expanded seed prefix and the message. Signing can
therefore compute both fixed-base products before encoding either one. Each
multiplication clears the private workspace and scalar bits. The second starts
from the identity in the same workspace. The two resulting points own separate
coordinate buffers.

Both projective Z coordinates are nonzero, including for the identity. To
encode both points, signing inverts their product once. Multiplying by the
other Z gives each reciprocal. This replaces one inversion with three field
multiplications. The generator checks bounds for the product, both reciprocals
and their use in encoding. The encoder clears the product, reciprocal, temporary
coordinate and both projective points before returning the two encodings.
The challenge still hashes the commitment, public key and message in that order.

## Xoodyak and SPARKLE

`src/Xoodyak.luau` implements the Xoodoo[12] permutation and the Cyclist mode from the
NIST Lightweight Cryptography final-round submission (`xoodyak.zip`). All twelve rounds
are emitted unrolled by `tools/gen_xoodoo.py` with the twelve 32-bit state words in locals
and the plane permutations tracked in the generator. Xoodoo uses no additions, so no
wrapping `bor(a + b, 0)` is needed. Keyed operations hold the 48-byte state in a single
module-level buffer wiped before return; `open` verifies all four tag words without an
early exit and wipes its output buffer on failure. `newXoodyakHash()` holds back up to one
full 16-byte block so `digest` never finalizes the hasher and `update` may follow.

`src/Sparkle.luau` implements the SPARKLE384 permutation, Esch256 hash and Schwaemm256-128
AEAD from the NIST Lightweight Cryptography final-round submission (`sparkle.zip`).
`tools/gen_sparkle.py` emits the 7-step permutation as `sparkle7` and the 11-step one as
`sparkle11`. Each loads the state into locals once and stores it once, and the generator
tracks the branch swap across steps. Keeping all twelve words live raises x64 spills
(107 to 156) but was 3–6% faster natively than storing between steps 6 and 7. Every 32-bit addition
wraps with `bor(a + b, 0)`. An 80-byte module-level buffer holds the 48-byte state and a
32-byte padding block, wiped before return. `schwaemmOpen` checks all four tag words
without an early exit and wipes its output buffer on failure. `newEsch256()` holds back
up to one full 16-byte block because full and padded final blocks use different domain
separation constants (`M2` and `M1`).


## ML-DSA

`MlDsa` implements pure FIPS 204. The full entry point supplies the system generator.
The 32-byte seed expands to a public matrix seed, a private sampling seed and a signing
secret. Public signing hedges this secret with a fresh 32-byte draw and the message
representative. The signed message starts with a zero byte, the one-byte context length
and the context. Only the internal vector interface accepts caller-supplied randomness.

### Exact arithmetic

For q = 8,380,417, canonical coefficients are below 2^23 in magnitude. Products are
below 2^46 and a dot product with at most seven terms stays below 2^49. Coefficients
occupy 64-bit floating-point slots. `tools/gen_mldsa.py` propagates bounds through
every butterfly, including the inverse scale, and requires every intermediate below
2^53 and every reduction input below 2^50. With x below that latter bound in magnitude,
each relative error in the reciprocal and multiplication is at most 2^-53.
The absolute error is at most (2^-52 + 2^-106) times 2^50 / q, below 1/(2q). An integer divided by odd q stays
at least 1/(2q) from a half-integer. Adding and subtracting 1.5 times 2^52 therefore
rounds the quotient to the correct nearest integer. Subtracting its exact multiple
of q gives the centered residue.

**Rounding.** `decompose` works on the centered residue x that the transforms leave, not on
the canonical one. It multiplies x by a factor 2^-30 below 1 / (2 gamma2) and rounds as above,
which gives x / (2 gamma2) to the nearest integer k with halves towards zero. The high part is
k modulo m. The low part is x - 2 gamma2 k, plus 1 when k is negative, because the canonical
residue is then x + q and q - 1 = 2 gamma2 m. One pass packs the high parts for the hash and
leaves 4 r0 - (r1 ~= 0) in place of each coefficient. The arithmetic spec checks this for every
residue and both parameter choices, and Power2Round for every residue.

**Transforms.** Each pass of the forward NTT holds 16 coefficients in locals and applies
four layers. One layer of butterflies comes first. The other three act on each half of
eight as one linear map, a sum of the eight inputs times products of zetas modulo q, with
shared partial sums and one reduction per output. The generator asserts the map's shape,
and the bound checks cover the merged sums. The twiddle tables are stored as doubles.
Reading them as 32-bit integers made the native transforms 1.5 to 1.75 times as slow. Signing
computes each of cs1, cs2 and ct0 with `inttProduct`, which loads the coefficient-wise
product into the inverse transform's first pass. Each inverse pass groups two layers at
a time into radix-4 butterflies. With H = (q − 1) / 2, the first pass leaves a sum of
magnitude at most 16H at position zero of each group of 16, at most 4H at positions
1 through 3, and at most H elsewhere. The next pass combines corresponding positions.
Its final butterfly can combine four unreduced sums of magnitude 64H each. It centers
their signed sum before multiplying by 3,389,843 to keep both odd outputs below the
reduction limit. Since q is odd,
the centered residue is unique, so these changes produce bit-identical outputs. The ML-DSA
spec compares all three transforms with Algorithms 41 and 42 using exact remainders.

### Sampling and cleanup

Matrix rejection sampling uses public bytes, so in the interpreter it squeezes them through
the table described under [SHA-3](#sha-3). Each 24-byte group yields eight 23-bit
candidates from six words. Every candidate is written, and the output advances only past
one below q. The count is tested once per group, so up to seven values land past the
polynomial. Contiguous callers leave 56 extra bytes. Signing stores the matrix by
coefficient, with a stride of 8kl bytes. Up to seven extra planes fit in the following
secret vector space (7 · 8kl ≤ 2,048k), which signing overwrites before reading it.
For private sampling we use the bounded
option in [FIPS 204 Appendix C](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=62).
Munire allows 512 bytes for RejBoundedPoly, above Appendix C's minimum limit of 481.
SampleInBall takes eight sign bytes and 256 candidates. RejBoundedPoly first squeezes
two SHAKE256 blocks (272 bytes) for eta = 2 or three blocks (408 bytes) for eta = 4.
If fewer than 256 nibbles are accepted, it re-forks the XOF from `PRIVATE_SEEDED` with
the same index and retries that polynomial with all 512 bytes. This branch can change
timing. Under the uniform XOF model the per-polynomial probabilities are
Pr[Binomial(544, 15/16) ≤ 255] ≈ 2^-642.06 and Pr[Binomial(816, 9/16) ≤ 255] ≈ 2^-154.00.
This retry is the one deliberate exception to the rule against branching on secrets: it
runs only in key generation, the rate is far below any observable level, and it keeps
every key byte-identical to FIPS 204 for every seed. Signing and verification never take it.
Both reads have the same prefix, and both take the first 256 accepted nibbles in order.
If even 512 bytes fall short, internal `keyPair` wipes its work and returns empty buffers.
The public API raises an error. Each scan compacts the accepted nibbles in two stages.

`gather` handles 32 bits of input at a time inside registers. It counts, in each nibble, the
rejected nibbles below it, and moves the accepted ones down by that count, lowest bit first.
It appends the result to a pending word with shifts, and writes one word per input word
whether or not the pending one filled up. A flag bit records that, written at `base + 512`
with any partial final word shifted down and unused words zeroed. Challenge positions are
bytes and go through the same append. Their pending word starts part full, so that the last of
the tau positions completes a word.

`settle` then moves the filled words (68, 102 or 128 for RejBoundedPoly, or 64 for
SampleInBall) to the front. The flags fit in four words at `base + flagsOff`, so the control
of the network is worked out on whole words of bits: a parallel suffix parity gives the words
whose number of gaps below is odd, those move by the current stride, and the stride doubles.
This is the `compress` of Hacker's Delight, section 7-4, on up to `cap` bits (128 or 64).
Each stage reads two words at public offsets and picks one with a mask made from one flag bit.
With n words and a needed prefix, the stage with stride d skips positions from
`min(n - d, cap - 2d + needed)`, which can no longer reach it. The generator checks that no
offset leaves the `cap` words and their flags.

The network moves at most 128 words instead of the 1,024 candidates it moved before Pass 15, and
nothing but data goes through memory. On an i7-12700F the private sampler's own work, without
Keccak, went from about 18 µs to 2.5 µs a polynomial in native code. The two values of eta have
a gathering function each because a value set in two branches costs native code a trip through
memory as a double: one shared function took more than twice as long.

For eta = 4 the settled nibbles are BitPack of the polynomial already, and for eta = 2 they
are once reduced modulo 5, so key generation writes the secret key straight from them.

The signing challenge is held as two bits a coefficient, set and negative, in 16 local words
rather than a buffer. Each swap reads and updates all 16 through masks, which come from
shifting bit q of a one-hot word to bit 31 and back. The displaced coefficient goes to the
public loop index, whose word a branch on that index chooses. It is still zero then, so adding
to it is enough, and nothing is added when a position swaps with itself. Verification has only
public data, so it stops hashing at the last position it needs and indexes directly.
Verification validates all hint delimiters, positions and padding before reading
the sparse list directly. Only hinted positions need the low part, so verification packs the
high parts alone and works out the low part where there is a hint. `tools/tests/mldsa-hints.spec.luau`
compares the hinted high parts it hashes with Algorithms 36 and 40 on both sides of every
rounding boundary, since a wrong one would only ever show as a rejected signature.

### Prepared public keys

`prepare` expands a public key once for repeated verification: the k · l matrix entries, the
k rows of NTT(t1 · 2^d) and tr = H(pk, 64). Matrix entries come from rejection sampling and
lie in [0, q), with q = 8,380,417 < 2^23. Transform outputs lie in [-4,190,208, 4,190,208].
A 32-bit float holds every integer up to 2^24 in magnitude exactly, so the buffer stores each
value as one, 1,024 bytes a polynomial, (k · l + k) · 1,024 + 64 bytes in all: 20,544,
36,928 and 65,600 bytes. In `f64` it would take about twice as much. `readf32` returns the
same double that was stored. The ML-DSA spec reads every stored value back and checks that it
is an integer in its range.

The sampler writes the matrix straight into the prepared buffer, in coefficient order.
Up to seven extra coefficient planes fit in the region overwritten by t1. Each
`preparedMatrix` step loads one coefficient of the transformed challenge and of each z
polynomial, then computes that coefficient of A · NTT(z) − NTT(c) · NTT(t1 · 2^d) in every
row. Each matrix product is below 2^23 · 2^22 = 2^45, so seven of them and the challenge term
stay below 2^48. All sums are exact. The rows go to `intt` before verification packs the
high parts. It computes the sign of the low part only for the coefficients named by the
signature's validated hints. The prepared buffer holds only data from the public key, so it
is kept, not wiped. Signing has no prepared form, since its object would hold the secret key.

### Signing workspace and hints

Once the matrix product is complete, the transform of y can hold z. The low parts replace w,
and hints take one bit each. The z, low-part and ct0 norm flags accumulate during the existing
full scans.

c s1 and c s2 have integer coefficients of magnitude at most beta = tau eta, at most 196. So
c (s1 + 1024 s2) has coefficients below q / 2, and one transform gives both products. Rounding
to a multiple of 1024 takes them apart exactly. Signing transforms k secret polynomials
instead of k + l, once for the key and once per attempt, always the same number. The generator
asserts the bounds and the arithmetic spec takes apart every pair of values.

Signing computes LowBits(w) - c s2 instead of LowBits(w - c s2). If either is below
gamma2 - beta in magnitude, then adding or subtracting c s2 cannot leave the rounding interval,
so the high parts of w and w - c s2 are the same and the two values are equal. The norm check
therefore decides the same way on every attempt.

The polynomials an ML-DSA operation works on share one buffer of 2 to 193 KiB. Making and collecting a
new one for each call cost 10 to 57 µs in native code, more than the transforms of a key. The
module holds the last one through a weak table and uses it again if it is large enough. The
garbage collector frees it like any other garbage, so nothing is kept for long, and every
operation clears all it used before returning. No operation yields or calls back while it
works. The cleanup spec checks after every call that the buffers of earlier calls are still zero.

Because the buffer outlives the call, an error part way would leave what it held. So the order
is fixed: an operation first makes every buffer it needs, reads every argument that could
raise and hashes what it can, and only then puts a secret in the workspace. Nothing after
that allocates or can raise. The 512-entry table of [SHA-3](#sha-3) is ready before the
first private sample. In `sign`, mu and the mask seed come before the secret key is
unpacked, and the challenge goes to one buffer made at the start, not one for each attempt. An
operation also never relies on finding zeros, because a script timeout can stop a call
anywhere. The cleanup spec calls `sign` with a short `rnd`, makes each allocation of `keyPair`
and `sign` fail in turn, and requires the workspace and all other scratch to be zero after
each. It then runs every operation with junk in all of them and compares the results.

On an accepted attempt, r0 = LowBits(w - cs2) has absolute value strictly below
gamma2 - beta. Each coefficient of cs2 has magnitude at most tau times eta = beta,
so adding cs2 stays strictly inside the same rounding interval. Thus the stored
HighBits(w) equals HighBits(w - cs2). Adding ct0 changes the high part exactly when
r0 + ct0 falls outside (-gamma2, gamma2], except that the interval for high part
zero also includes -gamma2 at the modulus wrap. Since |ct0| < gamma2, this sum
cannot skip an interval. With s = 4 r0 - (r1 ~= 0), which is what `decompose` leaves, both cases
are one comparison: the high part changes exactly when |s + 4 ct0| is above 4 gamma2. Every
attempt evaluates it for every coefficient. Hints from rejected attempts are never serialized.

Insufficient samples cause an error after cleanup in key generation or signing, and
`false` in verification. Each signing attempt evaluates all norm and hint checks before
the retry decision. Only accepted hints are serialized. Signing time varies with the
number of attempts. The secret-key range check reports one aggregate result. Neither
these source precautions nor the cleanup harness prove runtime timing or erasure.

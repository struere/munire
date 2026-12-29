# Munire design

`src/init.luau` and `src/Lite.luau` are the public modules. They check arguments before
calling the implementations. Generators and hashers check their own arguments. `Lite` holds
the wrappers for its subset, and `init` re-exports those same functions, so the two entries
cannot drift apart. `Lite` loads only the 11 modules on its branch below.

```text
init ── Lite ── Envelope ── ChaCha20Poly1305
  │      │         └─────── Hmac ── Sha256, Sha512
  │      ├── Encoding, Checksum, Native, NativeSha256, Input
  ├── Ed25519 ───── Edwards25519 ── Field25519 ── Invert25519
  │                       └──────── Quartic25519
  ├── X25519 ──────── ┘
  ├── Csprng ── ChaCha20Poly1305, Blake3, Native, Input
  ├── AesGcm, Ascon, Blake2s, Blake3, Chaskey, Sha3, Sparkle, Xoodyak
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
counter zero. The first 32 bytes replace `K` and are cleared from the pool before any draw.
Byte requests consume the remaining 992 bytes in order, across refills as needed. Consumed
bytes are zeroed. A 4- or 8-byte word first discards any tail too short to hold it. Words
are little-endian. For `nextNumber`, the two halves of an 8-byte word give
`((hi >> 11) * 2^32 + lo) * 2^-53`.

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

## Exact floating point

Luau numbers are doubles, exact for integers up to 2^53. Curve25519 and Poly1305 keep large
numbers as limbs that are multiples of growing powers of two, so a limb carries its own
weight and reducing modulo the prime is one multiplication by `19 * 2^-255` or `5 * 2^-130`.
Adding and subtracting `1.5 * 2^(w + 52)` rounds a limb to a multiple of `2^w`, which is
several times cheaper than dividing and flooring.

None of this may ever round by accident. `tools/gen_field25519.py` follows the largest
possible limbs through every formula in `X25519` and `Edwards25519` and refuses to write the
module if a sum could pass 2^53. The current worst case is 2^52.54. The bound for Poly1305
is derived in a comment in its module.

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
- Let memory extract bytes. Each AES round writes its four state words into one half of a
  32-byte scratch, and the next round reads them back with `readu8`. That is one load per
  byte instead of a shift and a mask, and it frees enough registers that x64 stops
  spilling (157 spills to 0). AES-GCM became 1.16–1.34× faster natively. Interpreted it is
  at most 8% slower, so it still wins there. See [Pass 12](../benchmarks/PASS12.md).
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
- Base64 trails rbx-cryptography in native code by choice, not because it is strict. The
  two libraries reject exactly the same inputs: a sweep of 3,072 single-byte changes plus
  padding, trailing-bit and whitespace cases found no disagreement. Munire's encoders
  return strings and its decoders take them. Interning the encoded string is 90–100% of
  the native encoding gap; the buffer kernel itself runs at 0.94–1.00× the reference's
  speed. Decoding loses `buffer.fromstring` at small sizes. At 1 KiB and above it loses
  to the reference's 64 KiB pair table, against Munire's 4 KiB of tables. Munire keeps
  the smaller tables for heap and first-call cost. Reading the input with one `readu32`
  instead of four `readu8` gained 7% natively and lost 16% interpreted, so it was not
  taken. See [Pass 13](../benchmarks/PASS13.md).

## SHA-3

SHA-3 and SHAKE share one Keccak-f[1600] permutation. Each lane holds its even bits
in one 32-bit word and its odd bits in another. A rotation takes at most two
`bit32.lrotate` calls. Only absorption and squeezing convert between this layout and
little-endian bytes. Six lanes stay inverted to save `bit32.bnot` calls in chi. The
state starts as inverted zeros and absorbing by XOR keeps the inversion, so only
squeezing undoes it. The final padding bit goes straight into the high bit of the last
lane's odd word, and only the lanes up to the suffix byte are converted.

The 24 rounds alternate between two 200-byte buffers. Writing theta's ten corrections
to scratch and discarding cached loads between rows lets the permutation compile with
zero stack slot spills on both a64 and x64_ms. Keeping the corrections in locals cost
79 slot spills on x64_ms.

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

Ed25519 and X25519 public-key generation use a signed comb with 26
tables of sixteen affine points. Adding the order to an even scalar makes it odd
without changing the result. For the resulting k, take m = floor(k / 2) + 2^259.
Reading each of its 260 bits as a sign gives 2m − (2^260 − 1) = k. Each table
groups five signs spaced 52 bits apart. The highest sign determines whether to
negate the whole entry. A scan reads all sixteen entries, then applies the sign
through arithmetic on the selected coordinates. The scan shifts 1 left by the
digit and extracts each bit, giving one 0 or 1 flag per entry. It multiplies
every entry by its flag and adds the products, so it never branches or indexes
on the digit. Two rounds take 52 additions
and one doubling. The 416 entries use 59,904 bytes of packed coordinates.
The fixed-base and prepared tables share a builder. For each table it subtracts
the sum of the lower teeth from the highest tooth to make entry zero. Changing
one sign from negative to positive adds twice that tooth. The builder saves
these doubled points while computing the powers. Each expansion keeps the old
entries and appends their sums with the doubled point, in the same order.
This takes one addition per new entry. All 416 fixed-base points or all 512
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
copied into a 16-byte module-level scratch buffer, padded with `0x01`, loaded as four
little-endian words, and immediately zeroed before returning. On the one-shot path,
derived subkeys live only in local numbers. `prepare` copies the key words and derives
`K1` and `K2` once into a frozen record, leaving no reference to the caller's key buffer.

## Side channels

Luau promises nothing about timing, so neither does Munire. Within that limit:

- Operations on secret scalars run a fixed sequence of steps. Table entries are chosen by
  reading all of them in a fixed order.
- Only public verification data selects curve table entries directly.
- Tags are compared without an early exit.
- AES uses lookup tables indexed by secret data. Avoiding them would make it many times
  slower. Use ChaCha20-Poly1305 instead. GHASH reads 8 KiB of nibble tables derived from
  the hash key. Inputs under 128 bytes instead use four 128-byte product planes indexed by
  nibbles. From 4 KiB of input, GHASH also builds a 32 KiB byte table for the first eight
  bytes of each block. That table is built on every such call and wiped before return.
  Its larger working set also widens the cache-timing surface. The AES rounds index four
  1 KiB tables and a 256-byte S-box with 8-bit values, as before.
- Buffers holding keys or values derived from them are overwritten before a function
  returns. This is best effort; see [Safe usage](SAFE_USAGE.md#side-channels-and-memory).
  `tests/Spec/aesgcm-cleanup.spec.luau` checks AES-GCM's scratch after every seal and open,
  and `tools/tests/aesgcm-cleanup.spec.luau` shows that it catches each omitted wipe.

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

A prepared verifier closes over an owned copy of the encoded key and four tables of
128 packed affine points each. The module builds the matching base table on first
use. Each call uses a private workspace and eight rounds. Only the public response
and the challenge index these tables. Signing and key generation scan all entries.
Reduced scalars are below L, so adding L to an even scalar cannot overflow 256 bits.

Both paths require a reduced response. The prepared path compares the canonical
encoding of S B - k A with the entire supplied commitment. That point belongs to
the prime-order subgroup by construction. Rejecting the identity then enforces
exact prime order for the commitment without decoding it separately.

One-shot verification decodes R instead, rejecting non-canonical and off-curve
encodings and the identity encoding, as the comparison would. With A of order L,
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

# Munire design

`src/init.luau` is the only public module. It checks arguments and hands buffers of the
right size to the modules behind it, which do not check again.

```text
init ── Envelope ── ChaCha20Poly1305
  │        └─────── Hmac ── Sha256, Sha512
  ├── Ed25519 ───── Edwards25519 ── Field25519
  ├── X25519 ──────── ┘
  ├── AesGcm, Blake2s, Blake3
  └── Encoding, Checksum, Native, Input
```

## Encrypt

The usual way to misuse a cipher is to repeat a nonce. Asking for one invites that, and
Roblox documents no secure random source to generate one from. `encrypt` therefore derives
it:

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
  be lost. This is why it does not matter that none of those are random.
- **The parts are standard.** Only the nonce derivation is Munire's own, and it follows
  [PASETO v2.local](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version2.md),
  which also hashes the message into an XChaCha20 nonce.
- **The cost** is one extra HMAC pass over the message.
- **The version byte** selects the format. Another version would use another label, so the
  two could never share keys.

There is no "secure random" function. A generator seeded from clocks and GUIDs would look
like one without being one.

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
- A function can also be too large. All 80 rounds of SHA-512 in one body exceed the
  compiler's limits, and it then runs interpreted, 20 times slower, without a warning. The
  release gate times each hot function both ways to catch this.
- Copying module-level tables to locals before a loop made AES 10% faster.
- Precomputing the SHA-512 schedule in a buffer was slower than sixteen rolling locals.
- A loop over twelve limbs costs more than adding them. Unrolling addition, subtraction and
  the conditional swap made X25519 29% faster.
- `rbx-cryptography` signs about 6 times faster because it looks up secret-dependent entries
  of a table of 1,024 points. Munire's holds 32, and it reads a whole row of them each time so
  that the memory access pattern does not depend on the key.

## Side channels

Luau promises nothing about timing, so neither does Munire. Within that limit:

- Operations on secret scalars run a fixed sequence of steps. Table entries are chosen by
  reading all of them, which costs about 8% of signing time.
- Only `verify` takes shortcuts, on public values.
- Tags are compared without an early exit.
- AES uses lookup tables indexed by secret data. Avoiding them would make it many times
  slower. Use ChaCha20-Poly1305 instead.
- Buffers holding keys or values derived from them are overwritten before a function
  returns. This is best effort; see the limitations in the [API guide](API.md#limitations).

## Ed25519 verification

RFC 8032 leaves room for implementations to disagree about odd inputs. Munire accepts only
what is valid under every reading of it: canonical encodings, `S` below the group
order, and a public key and `R` of exactly prime order. Checking the order of the key takes
about a third of the time. It prevents keys under which one signature fits several messages.

Signing derives the public key again each time. An API that took it as an argument would
leak the secret key when given the wrong one.

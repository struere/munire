# Safe usage and limitations

Munire is experimental and unaudited. It is tested against published vectors, Wycheproof,
independent Python and Node implementations, adversarial specs and its own minified build.
Its maintainers review every change. That is engineering verification, not an audit: no
independent cryptography expert has reviewed it. Luau cannot guarantee constant-time
execution or erase memory for certain. Where you have audited platform cryptography for
high-value secrets, use it.

This page collects the rules that keep Munire's guarantees intact. The [API guide](API.md)
documents each function, and the [design notes](DESIGN.md) explain the constructions.

## Keep secret keys on the server

- Use secret keys only in server code. A client can read anything sent to it or built into
  it: scripts, `ReplicatedStorage`, `RemoteEvent` arguments and attributes.
- In Roblox, keep Munire and your key-handling code in `ServerStorage` or
  `ServerScriptService`, and require it from server `Script`s.
- Do not log, print or store keys, seeds or derived secrets in DataStores in the clear.
- Use separate keys for encryption, HMAC, signing and key agreement, or derive separate
  subkeys with distinct HKDF `info` values.
- Plan a key identifier and key rotation into your data format from the start.

Public keys can go anywhere. For example, a client can hold an Ed25519 public key to check
messages that the server signed.

## Entropy

**A key is only as secret as the randomness it came from.** Never derive keys or seeds from
`math.random`, Roblox's `Random`, timestamps, user IDs, `JobId`, GUIDs or passwords.

- `Munire.csprng` is a ChaCha20 generator with fast key erasure. Its output is only as
  unpredictable as its seed. In Roblox, its default seed mixes GUIDs, clocks, the job ID and
  timing jitter. Roblox promises no randomness for `HttpService:GenerateGUID`, so this is
  best effort. Outside Roblox the default inputs are weak.
- For long-term keys, register an entropy provider before the first draw, for example bytes
  that the server fetched in advance from your own backend. Or create the keys outside
  Roblox and have the server fetch them. A Roblox
  [secret](https://create.roblox.com/docs/cloud-services/secrets) can authenticate that
  request, but cannot be the key itself, because scripts cannot read its value.
- Outside Roblox, always supply a provider, or use `csprng.fromSeed` with 32 bytes from the
  operating system's CSPRNG.
- `fromSeed` is deterministic. The same seed always gives the same output, so use a fixed
  seed only in tests.

See [Random numbers](API.md#random-numbers) and the [generator design](DESIGN.md#random-numbers).

## Nonces

`Munire.encrypt` derives its own nonce from the key, the message, the associated data and a
salt, so there is no nonce to get wrong. That makes it the right default.

Every other cipher (`chacha20poly1305`, `xchacha20poly1305`, `aesgcm`, `asconAead128`,
`xoodyak`, `schwaemm256128`, the reduced-round ChaCha variants and the raw stream ciphers)
takes its nonce from you. **Never use the same nonce twice with the same key.** Reuse can
expose the relationship between plaintexts and allow forgeries. Keep it unique across
server restarts, several servers, data rollbacks, and both directions of a session that
share a key.

- Give each writer a unique identifier and a counter that never repeats. Durably reserve
  counter values before you use them, so a crash skips values instead of reusing them. The
  [nonce example](API.md#keys-and-nonces) shows one layout.
- XChaCha20-Poly1305's 24-byte nonce is long enough to choose at random, but only from a
  well-seeded generator.
- Do not choose 12-byte nonces at random for many messages under one key.

## Associated data, replay and freshness

- Associated data (`aad`) is authenticated but neither encrypted nor stored in the output.
  Put the context in it, such as the player, the purpose and a format version, so that
  sealed data cannot be moved from one place to another. The receiver must supply the same
  bytes.
- **Nothing detects replay or old data on its own.** A valid `decrypt`, HMAC, Chaskey-12,
  keyed BLAKE3 or Ed25519 result shows only who produced the bytes, not that they are new.
  Put a version, sequence number, timestamp or request ID in the authenticated bytes, check
  it, and remember what you have accepted.
- If replacing a stored value with an earlier copy matters, for example a balance, keep a
  version number in `aad` and track the latest one yourself.
- X25519 does not authenticate the peer. Without signatures or pinned keys inside a reviewed
  protocol, an attacker can sit between the two sides. Never use a raw shared secret as a
  cipher key. Run it through a KDF that binds both public keys, as in the
  [X25519 example](API.md#x25519).

## Prepared verification

`ed25519.prepare(publicKey)` validates a public key once and returns a verifier for many
signatures from it. It accepts exactly what `ed25519.verify` accepts. It returns `nil` for
an invalid key, so check the result before you call it.

- Each live verifier keeps a 72 KiB table and its own copy of the key. The first prepared
  verification also builds a 72 KiB table that the module shares. Preparation costs much
  more than one verification.
- Prepare only keys you expect to use many times, and bound any cache of verifiers yourself.
  Release a verifier to let the collector reclaim its table.
- For occasional messages, call `ed25519.verify`.

`chaskey12.prepare(key)` and the keyed or key-derivation BLAKE3 hashers keep their key
material in memory for as long as you hold them. Drop them when you are done.

## Password-based key derivation is synchronous

`pbkdf2Sha256` and `pbkdf2Sha512` run on the calling thread and never yield. Their cost
grows linearly with the iteration count, and for each output block beyond the digest size.

Measured with standalone Luau (0.751.0 on Windows, 0.748.0 on the Mac) for one call with
1,000 iterations and a 32-byte output. The two machines are measured separately and are not comparable with each other:

| Function | Windows x64, native | Windows x64, interpreted | Apple M1, native | Apple M1, interpreted |
| --- | ---: | ---: | ---: | ---: |
| `pbkdf2Sha256` | 0.31 ms | 17.2 ms | 0.37 ms | 24.8 ms |
| `pbkdf2Sha512` | 1.67 ms | 64.9 ms | 2.13 ms | 67.5 ms |

The OWASP password-storage baselines (600,000 iterations for PBKDF2-HMAC-SHA256 and 210,000
for PBKDF2-HMAC-SHA512) therefore take roughly 190 to 450 ms per call in native code, and 10
to 15 seconds interpreted. One 60 Hz frame is about 16.6 ms.

- Measure on your target before you choose an iteration count. Roblox and standalone Luau
  differ.
- One call cannot be split: it runs to completion on the calling thread. You can stagger separate
  requests across frames, but a count that is too slow for one call belongs on a backend outside
  Roblox.
- Derive one block (32 or 64 bytes) and expand further subkeys with `hkdfSha256`.
- PBKDF2 slows down guessing with CPU work only. Munire does not include memory-hard
  password hashing such as scrypt or Argon2.

## Trust boundaries and errors

- At trust boundaries such as `RemoteEvent` handlers, check types and sizes with `typeof`
  before you call Munire. Wrong argument types and sizes raise errors.
- Data that is merely not authentic gives `nil` or `false`. Always check the result: a
  `pcall` that succeeds does not mean verification succeeded.
- Decoders raise errors on malformed text. Limit the size of untrusted text first, and call
  them through `pcall`.
- Calls do not yield. Large inputs and public-key operations can stall a frame or hit script
  time limits, so bound the size and rate of untrusted work.

## Side channels and memory

- **Timing.** No operation is guaranteed to run in constant time. Secret curve scalars run a
  fixed sequence of steps, and tags are compared without an early exit. AES-GCM looks up
  tables with secret indices; prefer ChaCha20-Poly1305 where timing matters. See
  [side channels](DESIGN.md#side-channels).
- **Memory.** Erasure is best effort. Buffers that hold keys or values derived from them
  are overwritten before a function returns, and regression tests check this for AES-GCM's
  key schedule, state and GHASH tables. Luau numbers, strings, registers and memory freed by
  the garbage collector cannot be erased. Random generators keep their current key and
  unread bytes until they are used or wiped. Overwrite your own key buffers with
  `buffer.fill(key, 0, 0)` when you are done.
- **Engine calls.** In Roblox, one-shot `sha256`, `blake3` and `encoding.base64` use
  `EncodingService` when it agrees with the portable code at load. After that, Munire trusts
  the engine. See [Setup](API.md#roblox).

## Key commitment

As with most authenticated ciphers, someone who knows two keys can craft data that decrypts
under both. Do not use a successful `decrypt` to work out which of several keys a stranger
holds.

## Size limits

AEADs, checksums, HMAC, HKDF and the codecs have no streaming interface. Inputs and outputs
are limited by Luau's buffer and string limits and by available memory. Extendable outputs
and PBKDF2 outputs stop at 2^30 bytes, and HKDF at 8,160.

## What Munire does not do

- Memory-hard password hashing (scrypt, Argon2).
- Key storage or serialization (PEM, DER, JWK), certificates or a public-key infrastructure.
- Secure channels, handshakes or session management. The X25519 and Ed25519 primitives are
  building blocks, not a protocol.
- Keyed BLAKE2s, Ed25519ph or Ed25519ctx.
- Protection against code that runs inside the same Luau VM.

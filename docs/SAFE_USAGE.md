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
- **Nothing detects replay or old data on its own.** A valid `decrypt`, HMAC, KMAC,
  Chaskey-12, keyed BLAKE2b, keyed BLAKE3 or Ed25519 result shows only who produced the
  bytes, not that they are new.
  Put a version, sequence number, timestamp or request ID in the authenticated bytes, check
  it, and remember what you have accepted.
- If replacing a stored value with an earlier copy matters, for example a balance, keep a
  version number in `aad` and track the latest one yourself.
- X25519 does not authenticate the peer. Without signatures or pinned keys inside a reviewed
  protocol, an attacker can sit between the two sides. Never use a raw shared secret as a
  cipher key. Run it through a KDF that binds both public keys, as in the
  [X25519 example](API.md#x25519).

## Algorithm migration

For sensitive applications, treat Ed25519 and X25519 as legacy when planning for
quantum threats. Existing classical integrations remain supported. For new designs,
consider ML-DSA-65 for signatures and ML-KEM-768 for key establishment. Provision
trusted verification keys independently. Keep signing keys on the server and use
separate keys for each algorithm. Include a protocol-specific context in signatures.

The legacy designation and parameter choices are Munire guidance. Plan migrations
using [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and
[NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
[Revision 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) is a draft.
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) specifies SLH-DSA, a distinct
hash-based signature algorithm outside Munire's current API.

Pin the API with `Munire.v1`. Define the protocol version and algorithm identifiers
separately and authenticate them along with the transcript. Reject unsupported versions
and never retry failed verification under a weaker algorithm. A KEM exchange changes
the message flow compared with X25519. Plan a coordinated migration on both peers.

ML-DSA signing retries a variable number of times. Budget CPU time for synchronous
calls and rate-limit requests. Neither fixed sampling budgets nor explicit buffer
wipes guarantee constant time or complete erasure in Luau. Munire remains unaudited.

## Key encapsulation

ML-KEM gives two sides a shared secret that a future quantum computer should not recover from
what they sent. Like the rest of Munire it is experimental and **unaudited**: it passes NIST's
ACVP and Wycheproof vectors and matches two other implementations, but no expert has
reviewed it.

- **An unauthenticated exchange does not stop someone who can change messages in transit.**
  ML-KEM proves nothing about who sent a public key or a ciphertext. An attacker on the path
  can give each side its own public key or ciphertext and read everything. Authenticate the
  exchange: pin the server's long-term public key in the client, or sign the public key or
  the transcript, within a reviewed protocol. Nothing protects a secret from the client that
  holds it, or from code running in the same Luau VM.
- **Derive keys, do not reuse the secret.** The 32-byte secret may key one AEAD directly.
  When it feeds more than one key, such as one per direction or a cipher and a MAC, pass it
  through `hkdfSha256` with an `info` that names your protocol and its version and includes
  the public key and ciphertext, as in the [ML-KEM example](API.md#ml-kem). Never use the same
  derived key and nonce for both directions.
- **An altered ciphertext is not an error.** `decapsulate` returns an unrelated secret for a
  ciphertext of the right length that does not re-encrypt to itself, such as one that was
  changed or made for another key. That is what the standard requires, and it keeps the
  secret key safe from probing. You find out only when the first message under the derived
  key fails to authenticate, so treat that as a failed exchange and start again. Do not
  compare shared secrets yourself. A ciphertext that an attacker made for your public key is
  not altered: it is valid and gives the attacker's secret, which is why the exchange needs
  authentication.
- **Randomness.** `generateKeyPair` and `encapsulate` draw from `Munire.csprng`. On a client,
  its default seed is best effort, as on a server; see [entropy](#entropy).
- **Keys.** The secret key, and a seed for `keyPairFromSeed`, recover every secret
  encapsulated to that public key. Keep them on the server. A key pair for each exchange,
  discarded afterwards, means one leaked secret key exposes only that exchange.
- **Interpreted cost.** One operation took 1.0 to 2.9 ms of Keccak-heavy work interpreted in
  standalone Luau on a desktop processor. Most Roblox clients interpret, and phones are slower.
  Do not start exchanges at a rate an untrusted client controls.
- **Not a validated module.** FIPS 203 forbids floating-point arithmetic, and Luau has only
  doubles. Munire's arithmetic is exact, as [the design](DESIGN.md#ml-kem) shows, but it is not a
  FIPS 140-3 validated implementation, and its random generator is not an approved one.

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

The ML-KEM and ML-DSA tables also have `prepare(publicKey)`, which returns an encapsulator or
a verifier for one public key, or `nil` for a key that `encapsulate` or `verify` would refuse
on its form. Check the result before you call it.

- A prepared ML-KEM key keeps 3 to 10 KiB, and a prepared ML-DSA key 20 to 64 KiB, depending
  on the parameter set. All of it comes from the public key, so it holds no secret, but it
  stays in memory until the function is released.
- Preparing a key costs half to nine tenths of one plain call, so prepare only keys you will
  use more than once, such as a pinned server key that a client encapsulates to on every
  session, or a publisher key whose signatures you check often. Bound any cache of them
  yourself. A public key made for a single exchange gains nothing from it.
- A prepared encapsulator still draws fresh randomness for every call. It does not make the
  exchange authenticated: pin or sign the public key, as above.
- There is no prepared decapsulation or signing, because those objects would hold a secret
  key.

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
  fixed sequence of steps, and tags are compared without an early exit. ML-KEM never divides,
  takes a remainder of, branches on or indexes by a secret value, and selects the
  implicit-rejection secret without a branch. In the interpreter, ML-KEM and ML-DSA read
  matrix samples, which come only from the public key's seed, through a lookup table. AES-GCM looks up
  tables with secret indices; prefer ChaCha20-Poly1305 where timing matters. See
  [side channels](DESIGN.md#side-channels).
- **Memory.** Erasure is best effort. Buffers that hold keys or values derived from them
  are overwritten before a function returns, and regression tests check this for AES-GCM's
  key schedule, state and GHASH tables, for SHA-3's scratch and the CSPRNG's refill scratch, and for temporary buffers and the
  reused workspaces in ML-KEM and ML-DSA. Luau numbers, strings, registers and memory freed by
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
and PBKDF2 outputs stop at 2^30 bytes, HKDF-SHA256 at 8,160 and HKDF-SHA512 at 16,320.

## What Munire does not do

- Memory-hard password hashing (scrypt, Argon2).
- Key storage or serialization (PEM, DER, JWK), certificates or a public-key infrastructure.
- Secure channels, handshakes or session management. The X25519, ML-KEM, ML-DSA and Ed25519
  primitives are building blocks, not a protocol.
- HPKE or hybrid key exchange that combines X25519 with ML-KEM.
- Keyed BLAKE2s, Ed25519ph or Ed25519ctx.
- Protection against code that runs inside the same Luau VM.

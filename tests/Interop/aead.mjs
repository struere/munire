// Checks the ciphers against Node's OpenSSL, which also stands in for XChaCha20-Poly1305 and
// the encrypt envelope through independent versions below. Run from the repository root.
import { createCipheriv, createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (length, seed) => Buffer.from(Array.from({ length }, (_, i) => (seed + 173 * i) % 256))

function seal(algorithm, key, nonce, data, aad) {
  const cipher = createCipheriv(algorithm, key, nonce, { authTagLength: 16 })
  cipher.setAAD(aad)
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()])
}

const rotate = (x, n) => (x << n) | (x >>> (32 - n))
// HChaCha20 written out from draft-irtf-cfrg-xchacha-03, section 2.2.
function hchacha(key, nonce) {
  const s = new Uint32Array(16)
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574])
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(4 * i)
  for (let i = 0; i < 4; i++) s[12 + i] = nonce.readUInt32LE(4 * i)
  const quarter = (a, b, c, d) => {
    s[a] += s[b]; s[d] = rotate(s[d] ^ s[a], 16)
    s[c] += s[d]; s[b] = rotate(s[b] ^ s[c], 12)
    s[a] += s[b]; s[d] = rotate(s[d] ^ s[a], 8)
    s[c] += s[d]; s[b] = rotate(s[b] ^ s[c], 7)
  }
  for (let i = 0; i < 10; i++) {
    quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
    quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)
  }
  const out = Buffer.alloc(32)
  ;[0, 1, 2, 3, 12, 13, 14, 15].forEach((word, i) => out.writeUInt32LE(s[word], 4 * i))
  return out
}
const xseal = (key, nonce, data, aad) => seal('chacha20-poly1305', hchacha(key, nonce),
  Buffer.concat([Buffer.alloc(4), nonce.subarray(16)]), data, aad)

// The format described in src/Envelope.luau.
function envelope(key, data, aad, salt) {
  const keys = createHmac('sha512', key).update('munire encrypt v1\x01', 'latin1').digest()
  const lengths = Buffer.alloc(16)
  lengths.writeBigUInt64LE(BigInt(aad.length), 0)
  lengths.writeBigUInt64LE(BigInt(data.length), 8)
  const nonce = createHmac('sha256', keys.subarray(32)).update(lengths).update(aad).update(data)
    .update(salt).digest().subarray(0, 24)
  return Buffer.concat([Buffer.from([1]), nonce, xseal(keys.subarray(0, 32), nonce, data, aad)])
}

const sizes = [...Array(257).keys(), 1023, 1024, 1025, 65537].map(n => [n, n % 67])
for (const total of [1023, 1024, 1025]) {
  for (const n of [0, 1, 511, 1008, 1023]) sizes.push([n, total - n])
}
const lines = execFileSync('lune', ['run', 'tests/Interop/aead.luau'], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 })
  .trim().split(/\r?\n/)
const nonceFor = (length, n, extra) => {
  const nonce = pattern(length, 2)
  nonce.writeUInt32LE(n)
  nonce.writeUInt32LE(extra, 4)
  return nonce
}
const modes = [['chacha20-poly1305', 32], ['aes-128-gcm', 16], ['aes-192-gcm', 24], ['aes-256-gcm', 32]]
let at = 0
for (const [n, extra] of sizes) {
  const data = pattern(n, 13), aad = pattern(extra, 45)
  for (const [algorithm, length] of modes) {
    const expected = seal(algorithm, pattern(length, 27), nonceFor(12, n, extra), data, aad)
    assert.equal(lines[at++], expected.toString('hex'), `${algorithm} mismatch at ${n}, ${extra}`)
  }
  const extended = xseal(pattern(32, 27), nonceFor(24, n, extra), data, aad)
  assert.equal(lines[at++], extended.toString('hex'), `xchacha20-poly1305 mismatch at ${n}, ${extra}`)
  const enveloped = envelope(pattern(32, 27), data, aad, pattern(9, 200))
  assert.equal(lines[at++], enveloped.toString('hex'), `encrypt mismatch at ${n}, ${extra}`)
}
assert.equal(at, lines.length)
console.log(at + ' AEAD and encrypt cases matched Node crypto')

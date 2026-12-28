// Edge-length AEAD interoperability check against Node's OpenSSL (and independent HChaCha20).
// Covers ChaCha20-Poly1305, XChaCha20-Poly1305, AES-128/192/256-GCM at 26 plaintext lengths
// crossed with AAD lengths 0, 1, 16, 17.
import { createCipheriv } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const SIZES = [
  0, 1, 2, 3, 15, 16, 31, 32, 33, 55, 56, 63, 64, 65,
  111, 112, 127, 128, 255, 1000, 1024, 1025, 2048, 4097, 65535, 65536,
]
const AAD_SIZES = [0, 1, 16, 17]

const pattern = (length, seed) => Buffer.from(Array.from({ length }, (_, i) => (seed + 173 * i) % 256))

function seal(algorithm, key, nonce, data, aad) {
  const cipher = createCipheriv(algorithm, key, nonce, { authTagLength: 16 })
  cipher.setAAD(aad)
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()])
}

const rotate = (x, n) => (x << n) | (x >>> (32 - n))
// HChaCha20 per draft-irtf-cfrg-xchacha-03, section 2.2.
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
const xseal = (key, nonce, data, aad) => seal(
  'chacha20-poly1305',
  hchacha(key, nonce),
  Buffer.concat([Buffer.alloc(4), nonce.subarray(16)]),
  data,
  aad,
)

const nonceFor = (length, n, aadLen) => {
  const nonce = pattern(length, 2)
  nonce.writeUInt32LE(n)
  nonce.writeUInt32LE(aadLen, 4)
  return nonce
}

const lines = execFileSync('lune', ['run', 'tests/Interop/edge_aead.luau'], {
  encoding: 'utf8',
  maxBuffer: 32 * 1024 * 1024,
}).trim().split(/\r?\n/)

let at = 0
for (const n of SIZES) {
  const data = pattern(n, 13)
  for (const aadLen of AAD_SIZES) {
    const aad = pattern(aadLen, 45)
    const n12 = nonceFor(12, n, aadLen)
    const n24 = nonceFor(24, n, aadLen)
    assert.equal(lines[at++], seal('chacha20-poly1305', pattern(32, 27), n12, data, aad).toString('hex'),
      `chacha20-poly1305 mismatch at pt=${n} aad=${aadLen}`)
    assert.equal(lines[at++], xseal(pattern(32, 27), n24, data, aad).toString('hex'),
      `xchacha20-poly1305 mismatch at pt=${n} aad=${aadLen}`)
    assert.equal(lines[at++], seal('aes-128-gcm', pattern(16, 27), n12, data, aad).toString('hex'),
      `aes-128-gcm mismatch at pt=${n} aad=${aadLen}`)
    assert.equal(lines[at++], seal('aes-192-gcm', pattern(24, 27), n12, data, aad).toString('hex'),
      `aes-192-gcm mismatch at pt=${n} aad=${aadLen}`)
    assert.equal(lines[at++], seal('aes-256-gcm', pattern(32, 27), n12, data, aad).toString('hex'),
      `aes-256-gcm mismatch at pt=${n} aad=${aadLen}`)
  }
}
assert.equal(at, lines.length)
console.log(`${at} edge-length AEAD cases matched Node crypto`)

import {createCipheriv} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (n, seed) => Buffer.from(Array.from({length:n}, (_, i) => (seed + 173*i) % 256))
const sizes = [...Array(257).keys(), 1023, 1024, 1025, 65537]
const lines = execFileSync('lune', ['run', 'tests/cipher.luau'], {encoding:'utf8'}).trim().split(/\r?\n/)
assert.equal(lines.length, sizes.length)
for (const [i,n] of sizes.entries()) {
  const nonce = pattern(12,2)
  nonce.writeUInt32LE(n)
  const cipher = createCipheriv('chacha20-poly1305', pattern(32,27), nonce, {authTagLength:16})
  cipher.setAAD(pattern(n%67,45))
  const sealed = Buffer.concat([cipher.update(pattern(n,13)), cipher.final(), cipher.getAuthTag()])
  assert.equal(lines[i], sealed.toString('hex'), 'AEAD mismatch at ' + n)
}
console.log(sizes.length + ' ChaCha20-Poly1305 cases matched Node crypto')

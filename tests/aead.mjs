import {createCipheriv} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (n, seed) => Buffer.from(Array.from({length:n}, (_, i) => (seed + 173*i) % 256))
const sizes = [...Array(257).keys(), 1023, 1024, 1025, 65537].map(n => [n,n%67])
for (const total of [1023,1024,1025]) {
  for (const n of [0,1,511,1008,1023]) sizes.push([n,total-n])
}
const lines = execFileSync('lune', ['run', 'tests/cipher.luau'], {encoding:'utf8', maxBuffer: 4*1024*1024}).trim().split(/\r?\n/)
const modes = [["chacha20-poly1305",32], ["aes-128-gcm",16], ["aes-192-gcm",24], ["aes-256-gcm",32]]
assert.equal(lines.length, sizes.length * modes.length)
for (const [i,[n,aad]] of sizes.entries()) {
  const nonce = pattern(12,2)
  nonce.writeUInt32LE(n)
  nonce.writeUInt32LE(aad,4)
  for (const [j,[algorithm,length]] of modes.entries()) {
    const cipher = createCipheriv(algorithm, pattern(length,27), nonce, {authTagLength:16})
    cipher.setAAD(pattern(aad,45))
    const sealed = Buffer.concat([cipher.update(pattern(n,13)), cipher.final(), cipher.getAuthTag()])
    assert.equal(lines[i*modes.length+j], sealed.toString('hex'), algorithm + ' mismatch at ' + n)
  }
}
console.log(lines.length + ' AEAD cases matched Node crypto')

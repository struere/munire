import { createPrivateKey, createPublicKey, diffieHellman, sign } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (length, seed) => Buffer.from(Array.from({length}, (_, i) => (seed + 173*i) % 256))
// RFC 8410 PKCS#8 wrappers for deterministic test seeds.
function key(seed, oid) {
  const prefix = Buffer.from('302e020100300506032b65' + oid + '04220420', 'hex')
  return createPrivateKey({ key: Buffer.concat([prefix, pattern(32, seed)]), format: 'der', type: 'pkcs8' })
}
const pub = k => createPublicKey(k).export({format: 'der', type: 'spki'}).subarray(-32)
const sizes = [0,1,31,32,63,64,111,112,127,128,129,255,1024,4097]
const lines = execFileSync('lune', ['run','tests/curves.luau'], {encoding:'utf8'}).trim().split(/\r?\n/)
assert.equal(lines.length, sizes.length)
for (const [index,n] of sizes.entries()) {
  const i = index + 1
  const ed = key(i,'70'), a = key(i+40,'6e'), b = key(i+80,'6e')
  const expected = [pub(ed), sign(null, pattern(n,45), ed), pub(a), pub(b),
    diffieHellman({privateKey:a, publicKey:createPublicKey(b)})]
  assert.equal(lines[index], [n, ...expected.map(x => x.toString('hex'))].join('|'))
}
console.log(lines.length + ' Ed25519 and X25519 cases matched Node crypto')

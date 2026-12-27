// Checks Ed25519 and X25519 against Node's OpenSSL. Run from the repository root.
import { createPrivateKey, createPublicKey, diffieHellman, sign } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (length, seed) => Buffer.from(Array.from({ length }, (_, i) => (seed + 173 * i) % 256))
// RFC 8410 PKCS#8 wrappers for raw keys.
function key(raw, oid) {
  const prefix = Buffer.from('302e020100300506032b65' + oid + '04220420', 'hex')
  return createPrivateKey({ key: Buffer.concat([prefix, Buffer.from(raw, 'hex')]), format: 'der', type: 'pkcs8' })
}
const pub = k => createPublicKey(k).export({ format: 'der', type: 'spki' }).subarray(-32)

const lines = execFileSync('lune', ['run', 'tests/Interop/curves.luau'], { encoding: 'utf8' }).trim().split(/\r?\n/)
assert.equal(lines.length, 14 + 6 + 52)
for (const line of lines) {
  const [length, seed, aRaw, bRaw, ...actual] = line.split('|')
  const ed = key(seed, '70'), a = key(aRaw, '6e'), b = key(bRaw, '6e')
  const expected = [pub(ed), sign(null, pattern(Number(length), 45), ed), pub(a), pub(b),
    diffieHellman({ privateKey: a, publicKey: createPublicKey(b) })]
  assert.deepEqual(actual, expected.map(x => x.toString('hex')))
}
console.log(lines.length + ' Ed25519 and X25519 cases matched Node crypto')

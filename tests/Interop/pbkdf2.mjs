// PBKDF2-HMAC-SHA256 / SHA-512 interoperability check against Node's crypto.pbkdf2Sync.
// Shares tests/Interop/pbkdf2.luau with tests/Interop/pbkdf2.py.
// Optional flag: --self-check (computes reference digests without launching Luau).
// Optional args: runner command (defaults to `lune run`).
import { pbkdf2Sync } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const pattern = (length, seed) => Buffer.from(Array.from({ length }, (_, i) => (seed + 173 * i) % 256))
const nonAscii = (length, step) => Buffer.from(Array.from({ length }, (_, i) => (0x80 + i * step) % 256))

const INPUTS = [
  ['empty', Buffer.alloc(0)],
  ['len1', pattern(1, 7)],
  ['len63', pattern(63, 11)],
  ['len64', pattern(64, 13)],
  ['len65', pattern(65, 17)],
  ['len127', pattern(127, 19)],
  ['len128', pattern(128, 23)],
  ['len129', pattern(129, 29)],
  ['na_short', nonAscii(12, 11)],
  ['na_long', nonAscii(140, 17)],
]

function buildCases() {
  const cases = []
  // 1. All 10x10 password x salt combinations at iterations=1, length=33.
  for (const [pwName, pw] of INPUTS) {
    for (const [saltName, salt] of INPUTS) {
      cases.push({ pwName, pw, saltName, salt, iterations: 1, length: 33 })
    }
  }
  // 2. All lengths x iterations (1, 2, 3) on representative pairs.
  const pairs = [[0, 0], [3, 3], [4, 6], [7, 7], [8, 9]]
  for (const [pi, si] of pairs) {
    const [pwName, pw] = INPUTS[pi]
    const [saltName, salt] = INPUTS[si]
    for (const iterations of [1, 2, 3]) {
      for (const length of [1, 31, 32, 33, 64, 65, 100]) {
        cases.push({ pwName, pw, saltName, salt, iterations, length })
      }
    }
  }
  // 3. High iteration count (1000) across every password class plus multi-block outputs.
  for (let i = 0; i < INPUTS.length; i++) {
    const [pwName, pw] = INPUTS[i]
    const [saltName, salt] = INPUTS[(i + 4) % INPUTS.length]
    cases.push({ pwName, pw, saltName, salt, iterations: 1000, length: 32 })
  }
  cases.push({
    pwName: INPUTS[4][0], pw: INPUTS[4][1],
    saltName: INPUTS[3][0], salt: INPUTS[3][1],
    iterations: 1000, length: 65,
  })
  cases.push({
    pwName: INPUTS[9][0], pw: INPUTS[9][1],
    saltName: INPUTS[7][0], salt: INPUTS[7][1],
    iterations: 1000, length: 100,
  })
  return cases
}

const cases = buildCases()
const expected = []
for (let idx = 0; idx < cases.length; idx++) {
  const c = cases[idx]
  expected.push([`sha256|${idx}`, pbkdf2Sync(c.pw, c.salt, c.iterations, c.length, 'sha256').toString('hex')])
  expected.push([`sha512|${idx}`, pbkdf2Sync(c.pw, c.salt, c.iterations, c.length, 'sha512').toString('hex')])
}

const args = process.argv.slice(2)
if (args.length === 1 && args[0] === '--self-check') {
  console.log(`PBKDF2 Node reference ok: ${cases.length} cases (${expected.length} checks)`)
  process.exit(0)
}

const runner = args.length > 0 ? args : ['lune', 'run']
const output = execFileSync(runner[0], [...runner.slice(1), 'tests/Interop/pbkdf2.luau'], {
  encoding: 'utf8',
  maxBuffer: 16 * 1024 * 1024,
}).trim()
const lines = output.split(/\r?\n/)
assert.equal(lines.length, expected.length, `pbkdf2.luau returned ${lines.length} lines, expected ${expected.length}`)

for (let i = 0; i < expected.length; i++) {
  const [label, exp] = expected[i]
  const parts = lines[i].split('|')
  assert.equal(parts.length, 3, `Malformed line at ${label}: ${lines[i]}`)
  assert.equal(`${parts[0]}|${parts[1]}`, label, `Label mismatch at ${label}`)
  assert.equal(parts[2], exp, `PBKDF2 mismatch at ${label}`)
}
console.log(`PBKDF2: ${expected.length} checks (${cases.length} cases x 2) matched Node crypto`)

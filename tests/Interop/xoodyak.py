"""Independent Xoodyak (NIST LWC final round) reference and Luau cross-check.

Checks the Python implementation against the official NIST LWC Round 3 KAT files:
- tests/Spec/vectors/xoodyak_LWC_AEAD_KAT_128_128.txt
  source: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/xoodyak.zip
          (xoodyak/Implementations/crypto_aead/xoodyakround3/LWC_AEAD_KAT_128_128.txt)
  sha256: 6064e17e8ecba23bea6419d2e1da5004241c8cf1436be82be6fef4847e838666
- tests/Spec/vectors/xoodyak_LWC_HASH_KAT_256.txt
  source: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/xoodyak.zip
          (xoodyak/Implementations/crypto_hash/xoodyakround3/LWC_HASH_KAT_256.txt)
  sha256: dc12875027d8d2145a6b58c2ffe78a9ff395e8953d6259328d6e66da8ccd44fb

Then cross-checks Munire's src/Xoodyak.luau on 600 deterministic random inputs per function.
"""

from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MASK32 = 0xFFFFFFFF

RC = (
    0x00000058,
    0x00000038,
    0x000003C0,
    0x000000D0,
    0x00000120,
    0x00000014,
    0x00000060,
    0x0000002C,
    0x00000380,
    0x000000F0,
    0x000001A0,
    0x00000012,
)

R_HASH = 16
R_KIN = 44
R_KOUT = 24
STATE_BYTES = 48
TAG_BYTES = 16


def rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def xoodoo12(state: bytearray) -> None:
    a = list(struct.unpack("<12I", state))
    for rc in RC:
        # Theta
        p0 = a[0] ^ a[4] ^ a[8]
        p1 = a[1] ^ a[5] ^ a[9]
        p2 = a[2] ^ a[6] ^ a[10]
        p3 = a[3] ^ a[7] ^ a[11]
        e0 = rotl(p3, 5) ^ rotl(p3, 14)
        e1 = rotl(p0, 5) ^ rotl(p0, 14)
        e2 = rotl(p1, 5) ^ rotl(p1, 14)
        e3 = rotl(p2, 5) ^ rotl(p2, 14)
        t0, t1, t2, t3 = a[0] ^ e0, a[1] ^ e1, a[2] ^ e2, a[3] ^ e3
        t4, t5, t6, t7 = a[4] ^ e0, a[5] ^ e1, a[6] ^ e2, a[7] ^ e3
        t8, t9, t10, t11 = a[8] ^ e0, a[9] ^ e1, a[10] ^ e2, a[11] ^ e3

        # Rho-west + Iota
        b0 = t0 ^ rc
        b1, b2, b3 = t1, t2, t3
        b4, b5, b6, b7 = t7, t4, t5, t6
        b8 = rotl(t8, 11)
        b9 = rotl(t9, 11)
        b10 = rotl(t10, 11)
        b11 = rotl(t11, 11)

        # Chi
        c0 = b0 ^ (~b4 & b8)
        c1 = b1 ^ (~b5 & b9)
        c2 = b2 ^ (~b6 & b10)
        c3 = b3 ^ (~b7 & b11)
        c4 = b4 ^ (~b8 & b0)
        c5 = b5 ^ (~b9 & b1)
        c6 = b6 ^ (~b10 & b2)
        c7 = b7 ^ (~b11 & b3)
        c8 = b8 ^ (~b0 & b4)
        c9 = b9 ^ (~b1 & b5)
        c10 = b10 ^ (~b2 & b6)
        c11 = b11 ^ (~b3 & b7)

        # Rho-east
        a[0], a[1], a[2], a[3] = c0, c1, c2, c3
        a[4] = rotl(c4, 1)
        a[5] = rotl(c5, 1)
        a[6] = rotl(c6, 1)
        a[7] = rotl(c7, 1)
        a[8] = rotl(c10, 8)
        a[9] = rotl(c11, 8)
        a[10] = rotl(c8, 8)
        a[11] = rotl(c9, 8)
    state[:] = struct.pack("<12I", *a)


class _Cyclist:
    def __init__(self, key: bytes = b"", nonce: bytes = b"") -> None:
        self.state = bytearray(STATE_BYTES)
        self.phase_up = True
        if key:
            self.keyed = True
            self.r_absorb = R_KIN
            kid = key + nonce + bytes([len(nonce)])
            self._absorb_any(kid, R_KIN, 0x02)
        else:
            self.keyed = False
            self.r_absorb = R_HASH

    def _down(self, data: bytes, cd: int) -> None:
        for i, b in enumerate(data):
            self.state[i] ^= b
        self.state[len(data)] ^= 0x01
        self.state[STATE_BYTES - 1] ^= cd if self.keyed else (cd & 0x01)
        self.phase_up = False

    def _up(self, cu: int) -> None:
        if self.keyed:
            self.state[STATE_BYTES - 1] ^= cu
        xoodoo12(self.state)
        self.phase_up = True

    def _absorb_any(self, data: bytes, rate: int, cd: int) -> None:
        offset = 0
        while True:
            if not self.phase_up:
                self._up(0x00)
            chunk = data[offset : offset + rate]
            self._down(chunk, cd)
            cd = 0x00
            offset += len(chunk)
            if offset >= len(data):
                break

    def absorb(self, data: bytes) -> None:
        self._absorb_any(data, self.r_absorb, 0x03)

    def squeeze(self, length: int, cu: int = 0x40) -> bytes:
        rate = R_KOUT if self.keyed else R_HASH
        out = bytearray()
        take = min(length, rate)
        self._up(cu)
        out.extend(self.state[:take])
        while len(out) < length:
            self._down(b"", 0x00)
            take = min(length - len(out), rate)
            self._up(0x00)
            out.extend(self.state[:take])
        return bytes(out)

    def encrypt(self, plaintext: bytes) -> bytes:
        out = bytearray()
        cu = 0x80
        offset = 0
        while True:
            chunk = plaintext[offset : offset + R_KOUT]
            self._up(cu)
            cu = 0x00
            out.extend(b ^ s for b, s in zip(chunk, self.state))
            self._down(chunk, 0x00)
            offset += len(chunk)
            if offset >= len(plaintext):
                break
        return bytes(out)

    def decrypt(self, ciphertext: bytes) -> bytes:
        out = bytearray()
        cu = 0x80
        offset = 0
        while True:
            chunk = ciphertext[offset : offset + R_KOUT]
            self._up(cu)
            cu = 0x00
            pt = bytes(b ^ s for b, s in zip(chunk, self.state))
            out.extend(pt)
            self._down(pt, 0x00)
            offset += len(chunk)
            if offset >= len(ciphertext):
                break
        return bytes(out)


def xoodyak_hash(message: bytes) -> bytes:
    c = _Cyclist()
    c.absorb(message)
    return c.squeeze(32)


def xoodyak_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    c = _Cyclist(key, nonce)
    c.absorb(aad)
    ct = c.encrypt(plaintext)
    tag = c.squeeze(TAG_BYTES)
    return ct + tag


def xoodyak_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes | None:
    if len(sealed) < TAG_BYTES:
        return None
    ct, tag = sealed[:-TAG_BYTES], sealed[-TAG_BYTES:]
    c = _Cyclist(key, nonce)
    c.absorb(aad)
    pt = c.decrypt(ct)
    expected = c.squeeze(TAG_BYTES)
    if expected != tag:
        return None
    return pt


def parse_kat(path: Path) -> list[dict[str, bytes]]:
    cases = []
    current: dict[str, bytes] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            if current:
                cases.append(current)
                current = {}
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "Count":
            current[k] = v.encode()
        else:
            current[k] = bytes.fromhex(v)
    if current:
        cases.append(current)
    return cases


def verify_kats() -> tuple[int, int]:
    aead_cases = parse_kat(ROOT / "tests/Spec/vectors/xoodyak_LWC_AEAD_KAT_128_128.txt")
    for c in aead_cases:
        sealed = xoodyak_seal(c["Key"], c["Nonce"], c["PT"], c["AD"])
        if sealed != c["CT"]:
            raise AssertionError(f"Xoodyak AEAD KAT {c['Count'].decode()} seal mismatch")
        opened = xoodyak_open(c["Key"], c["Nonce"], c["CT"], c["AD"])
        if opened != c["PT"]:
            raise AssertionError(f"Xoodyak AEAD KAT {c['Count'].decode()} open mismatch")
    hash_cases = parse_kat(ROOT / "tests/Spec/vectors/xoodyak_LWC_HASH_KAT_256.txt")
    for c in hash_cases:
        digest = xoodyak_hash(c["Msg"])
        if digest != c["MD"]:
            raise AssertionError(f"Xoodyak Hash KAT {c['Count'].decode()} mismatch")
    return len(aead_cases), len(hash_cases)


class _Rng:
    def __init__(self, seed: int) -> None:
        self.state = seed & MASK32

    def next_u32(self) -> int:
        x = self.state
        x ^= (x << 13) & MASK32
        x ^= x >> 17
        x ^= (x << 5) & MASK32
        self.state = x & MASK32
        return self.state

    def next_bytes(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            w = self.next_u32()
            out.append(w & 0xFF)
            if len(out) < n:
                out.append((w >> 8) & 0xFF)
            if len(out) < n:
                out.append((w >> 16) & 0xFF)
            if len(out) < n:
                out.append((w >> 24) & 0xFF)
        return bytes(out)


def main() -> None:
    aead_n, hash_n = verify_kats()
    if sys.argv[1:] == ["--kat-only"]:
        print(f"Xoodyak Python KATs ok: {aead_n} AEAD, {hash_n} hash")
        return

    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output([*runner, "tests/Interop/xoodyak.luau"], cwd=ROOT, text=True)
    rng = _Rng(0x584F4F44)
    cases = 600
    lines = output.splitlines()
    if len(lines) != cases:
        raise AssertionError(f"Expected {cases} lines, got {len(lines)}")
    for i, line in enumerate(lines):
        msg_len = rng.next_u32() % 301
        aad_len = rng.next_u32() % 65
        key = rng.next_bytes(16)
        nonce = rng.next_bytes(16)
        msg = rng.next_bytes(msg_len)
        aad = rng.next_bytes(aad_len)
        expected_hash = xoodyak_hash(msg).hex()
        expected_seal = xoodyak_seal(key, nonce, msg, aad).hex()
        expected_open = "ok"
        got = line.split("|")
        if got != [str(i), expected_hash, expected_seal, expected_open]:
            raise AssertionError(f"Xoodyak interop mismatch at case {i} (msg={msg_len}, aad={aad_len})")
    print(f"Xoodyak: {aead_n} AEAD KATs, {hash_n} hash KATs, {cases} interop cases matched Python")


if __name__ == "__main__":
    main()

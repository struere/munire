"""Independent Sparkle (Schwaemm256-128 and Esch256, NIST LWC final round) reference and Luau cross-check.

Checks the Python implementation against the official NIST LWC Round 3 KAT files:
- tests/Spec/vectors/schwaemm256128_LWC_AEAD_KAT_128_256.txt
  source: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/sparkle.zip
          (sparkle/Implementations/crypto_aead/schwaemm256128v2/LWC_AEAD_KAT_128_256.txt)
  sha256: 1bfdd3439c0b89441d77149d28e5c13d54ddd8ca5671a5247d2d2923eae23851
- tests/Spec/vectors/esch256_LWC_HASH_KAT_256.txt
  source: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/sparkle.zip
          (sparkle/Implementations/crypto_hash/esch256v2/LWC_HASH_KAT_256.txt)
  sha256: db8aba0a6291884313c6cde340faecf49f971198205a663e34e99bbef2cad862

Then cross-checks Munire's src/Sparkle.luau on 600 deterministic random inputs per function.
"""

from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MASK32 = 0xFFFFFFFF

RCON = (
    0xB7E15162,
    0xBF715880,
    0x38B4DA56,
    0x324E7738,
    0xBB1185EB,
    0x4F7C7B57,
    0xCFBFA1C8,
    0xC2B3293D,
)

STEPS_SLIM = 7
STEPS_BIG = 11
TAG_BYTES = 16

ESCH_M1 = 0x01000000
ESCH_M2 = 0x02000000

SCHWAEMM_A0 = 0x04000000
SCHWAEMM_A1 = 0x05000000
SCHWAEMM_M2 = 0x06000000
SCHWAEMM_M3 = 0x07000000


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def ell(x: int) -> int:
    return rotr(x ^ ((x << 16) & MASK32), 16)


def arxbox(x: int, y: int, c: int) -> tuple[int, int]:
    x = (x + rotr(y, 31)) & MASK32
    y ^= rotr(x, 24)
    x ^= c
    x = (x + rotr(y, 17)) & MASK32
    y ^= rotr(x, 17)
    x ^= c
    x = (x + y) & MASK32
    y ^= rotr(x, 31)
    x ^= c
    x = (x + rotr(y, 24)) & MASK32
    y ^= rotr(x, 16)
    x ^= c
    return x, y


def sparkle384(s: list[int], steps: int) -> None:
    # s = [x0, y0, x1, y1, x2, y2, x3, y3, x4, y4, x5, y5]
    x0, y0, x1, y1, x2, y2, x3, y3, x4, y4, x5, y5 = s
    for i in range(steps):
        y0 ^= RCON[i & 7]
        y1 ^= i
        x0, y0 = arxbox(x0, y0, RCON[0])
        x1, y1 = arxbox(x1, y1, RCON[1])
        x2, y2 = arxbox(x2, y2, RCON[2])
        x3, y3 = arxbox(x3, y3, RCON[3])
        x4, y4 = arxbox(x4, y4, RCON[4])
        x5, y5 = arxbox(x5, y5, RCON[5])
        tx = ell(x0 ^ x1 ^ x2)
        y3 ^= tx ^ y0
        y4 ^= tx ^ y1
        y5 ^= tx ^ y2
        ty = ell(y0 ^ y1 ^ y2)
        x3 ^= ty ^ x0
        x4 ^= ty ^ x1
        x5 ^= ty ^ x2
        x0, x1, x2, x3, x4, x5 = x4, x5, x3, x0, x1, x2
        y0, y1, y2, y3, y4, y5 = y4, y5, y3, y0, y1, y2
    s[:] = [x0, y0, x1, y1, x2, y2, x3, y3, x4, y4, x5, y5]


def esch256_add_block(s: list[int], block: bytes) -> None:
    if len(block) < 16:
        block = block + b"\x80" + b"\x00" * (15 - len(block))
    m0, m1, m2, m3 = struct.unpack("<4I", block)
    tmpx = ell(m0 ^ m2)
    tmpy = ell(m1 ^ m3)
    s[0] ^= m0 ^ tmpy
    s[1] ^= m1 ^ tmpx
    s[2] ^= m2 ^ tmpy
    s[3] ^= m3 ^ tmpx
    s[4] ^= tmpy
    s[5] ^= tmpx


def esch256(message: bytes) -> bytes:
    s = [0] * 12
    offset = 0
    remaining = len(message)
    while remaining > 16:
        esch256_add_block(s, message[offset : offset + 16])
        sparkle384(s, STEPS_SLIM)
        offset += 16
        remaining -= 16
    s[5] ^= ESCH_M1 if remaining < 16 else ESCH_M2
    esch256_add_block(s, message[offset:])
    sparkle384(s, STEPS_BIG)
    first = struct.pack("<4I", s[0], s[1], s[2], s[3])
    sparkle384(s, STEPS_SLIM)
    second = struct.pack("<4I", s[0], s[1], s[2], s[3])
    return first + second


def _schwaemm_rho_whi(s: list[int], words: tuple[int, ...]) -> None:
    # Feistel swap of rate part: words (0..3) and (4..7)
    for i in range(4):
        s[i], s[i + 4] = s[i + 4], s[i + 4] ^ s[i]
    # Absorb block words into rate
    for i in range(8):
        s[i] ^= words[i]
    # Rate whitening: capacity (s[8..11]) XORed into rate (s[0..7])
    for i in range(4):
        s[i] ^= s[8 + i]
        s[4 + i] ^= s[8 + i]


def _pad32(data: bytes) -> tuple[int, ...]:
    if len(data) < 32:
        data = data + b"\x80" + b"\x00" * (31 - len(data))
    return struct.unpack("<8I", data)


def schwaemm_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    s = list(struct.unpack("<8I", nonce)) + list(struct.unpack("<4I", key))
    sparkle384(s, STEPS_BIG)

    if aad:
        offset = 0
        rem = len(aad)
        while rem > 32:
            _schwaemm_rho_whi(s, struct.unpack("<8I", aad[offset : offset + 32]))
            sparkle384(s, STEPS_SLIM)
            offset += 32
            rem -= 32
        s[11] ^= SCHWAEMM_A0 if rem < 32 else SCHWAEMM_A1
        _schwaemm_rho_whi(s, _pad32(aad[offset:]))
        sparkle384(s, STEPS_BIG)

    out = bytearray()
    if plaintext:
        offset = 0
        rem = len(plaintext)
        while rem > 32:
            mw = struct.unpack("<8I", plaintext[offset : offset + 32])
            out.extend(struct.pack("<8I", *(mw[i] ^ s[i] for i in range(8))))
            _schwaemm_rho_whi(s, mw)
            sparkle384(s, STEPS_SLIM)
            offset += 32
            rem -= 32
        s[11] ^= SCHWAEMM_M2 if rem < 32 else SCHWAEMM_M3
        mw = _pad32(plaintext[offset:])
        ct_block = struct.pack("<8I", *(mw[i] ^ s[i] for i in range(8)))
        out.extend(ct_block[:rem])
        _schwaemm_rho_whi(s, mw)
        sparkle384(s, STEPS_BIG)

    kw = struct.unpack("<4I", key)
    tag = struct.pack("<4I", *(s[8 + i] ^ kw[i] for i in range(4)))
    out.extend(tag)
    return bytes(out)


def schwaemm_open(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes | None:
    if len(sealed) < TAG_BYTES:
        return None
    ct, tag = sealed[:-TAG_BYTES], sealed[-TAG_BYTES:]
    s = list(struct.unpack("<8I", nonce)) + list(struct.unpack("<4I", key))
    sparkle384(s, STEPS_BIG)

    if aad:
        offset = 0
        rem = len(aad)
        while rem > 32:
            _schwaemm_rho_whi(s, struct.unpack("<8I", aad[offset : offset + 32]))
            sparkle384(s, STEPS_SLIM)
            offset += 32
            rem -= 32
        s[11] ^= SCHWAEMM_A0 if rem < 32 else SCHWAEMM_A1
        _schwaemm_rho_whi(s, _pad32(aad[offset:]))
        sparkle384(s, STEPS_BIG)

    out = bytearray()
    if ct:
        offset = 0
        rem = len(ct)
        while rem > 32:
            cw = struct.unpack("<8I", ct[offset : offset + 32])
            mw = tuple(cw[i] ^ s[i] for i in range(8))
            out.extend(struct.pack("<8I", *mw))
            _schwaemm_rho_whi(s, mw)
            sparkle384(s, STEPS_SLIM)
            offset += 32
            rem -= 32
        s[11] ^= SCHWAEMM_M2 if rem < 32 else SCHWAEMM_M3
        cw = struct.unpack("<8I", ct[offset:].ljust(32, b"\x00"))
        pt_bytes = bytearray(struct.pack("<8I", *(cw[i] ^ s[i] for i in range(8))))
        out.extend(pt_bytes[:rem])
        if rem < 32:
            pt_bytes[rem:] = b"\x80" + b"\x00" * (31 - rem)
        mw = struct.unpack("<8I", pt_bytes)
        _schwaemm_rho_whi(s, mw)
        sparkle384(s, STEPS_BIG)

    kw = struct.unpack("<4I", key)
    expected = struct.pack("<4I", *(s[8 + i] ^ kw[i] for i in range(4)))
    if expected != tag:
        return None
    return bytes(out)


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
    aead_cases = parse_kat(ROOT / "tests/Spec/vectors/schwaemm256128_LWC_AEAD_KAT_128_256.txt")
    for c in aead_cases:
        sealed = schwaemm_seal(c["Key"], c["Nonce"], c["PT"], c["AD"])
        if sealed != c["CT"]:
            raise AssertionError(f"Schwaemm256-128 AEAD KAT {c['Count'].decode()} seal mismatch")
        opened = schwaemm_open(c["Key"], c["Nonce"], c["CT"], c["AD"])
        if opened != c["PT"]:
            raise AssertionError(f"Schwaemm256-128 AEAD KAT {c['Count'].decode()} open mismatch")
    hash_cases = parse_kat(ROOT / "tests/Spec/vectors/esch256_LWC_HASH_KAT_256.txt")
    for c in hash_cases:
        digest = esch256(c["Msg"])
        if digest != c["MD"]:
            raise AssertionError(f"Esch256 Hash KAT {c['Count'].decode()} mismatch")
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
        print(f"Sparkle Python KATs ok: {aead_n} AEAD, {hash_n} hash")
        return

    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output([*runner, "tests/Interop/sparkle.luau"], cwd=ROOT, text=True)
    rng = _Rng(0x53504B4C)
    cases = 600
    lines = output.splitlines()
    if len(lines) != cases:
        raise AssertionError(f"Expected {cases} lines, got {len(lines)}")
    for i, line in enumerate(lines):
        msg_len = rng.next_u32() % 301
        aad_len = rng.next_u32() % 65
        key = rng.next_bytes(16)
        nonce = rng.next_bytes(32)
        msg = rng.next_bytes(msg_len)
        aad = rng.next_bytes(aad_len)
        expected_hash = esch256(msg).hex()
        expected_seal = schwaemm_seal(key, nonce, msg, aad).hex()
        expected_open = "ok"
        got = line.split("|")
        if got != [str(i), expected_hash, expected_seal, expected_open]:
            raise AssertionError(f"Sparkle interop mismatch at case {i} (msg={msg_len}, aad={aad_len})")
    print(f"Sparkle: {aead_n} AEAD KATs, {hash_n} hash KATs, {cases} interop cases matched Python")


if __name__ == "__main__":
    main()

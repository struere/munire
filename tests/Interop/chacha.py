"""Checks ChaCha8/12/20-Poly1305 and raw ChaCha8/12/20 against an independent
RFC 8439 reference in pure Python, and cross-checks the reference against the
committed RustCrypto chacha20poly1305 =0.11.0 vectors. Run from the repo root.
"""

import json
import pathlib
import struct
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
VECTORS = ROOT / "tests" / "Interop" / "chacha_reduced_vectors.json"
M = 0xFFFFFFFF
P = (1 << 130) - 5


def rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M


def quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & M
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M
    s[b] = rotl(s[b] ^ s[c], 7)


def chacha_block(key: bytes, counter: int, nonce: bytes, rounds: int) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    assert 0 <= counter <= M
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<3I", nonce))
    init = constants + key_words + [counter] + nonce_words
    s = list(init)
    for _ in range(rounds // 2):
        quarter_round(s, 0, 4, 8, 12)
        quarter_round(s, 1, 5, 9, 13)
        quarter_round(s, 2, 6, 10, 14)
        quarter_round(s, 3, 7, 11, 15)
        quarter_round(s, 0, 5, 10, 15)
        quarter_round(s, 1, 6, 11, 12)
        quarter_round(s, 2, 7, 8, 13)
        quarter_round(s, 3, 4, 9, 14)
    return struct.pack("<16I", *(((s[i] + init[i]) & M) for i in range(16)))


def chacha_xor(key: bytes, nonce: bytes, data: bytes, counter: int, rounds: int) -> bytes:
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = chacha_block(key, counter, nonce, rounds)
        counter += 1
        chunk = data[off : off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
    return bytes(out)


def poly1305(msg: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off : off + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % P
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_seal(key: bytes, nonce: bytes, pt: bytes, aad: bytes, rounds: int) -> bytes:
    otk = chacha_block(key, 0, nonce, rounds)[:32]
    ct = chacha_xor(key, nonce, pt, 1, rounds)
    mac_data = aad + pad16(aad) + ct + pad16(ct) + struct.pack("<QQ", len(aad), len(pt))
    return ct + poly1305(mac_data, otk)


def pattern(length: int, seed: int) -> bytes:
    return bytes((seed + 173 * i) % 256 for i in range(length))


def main() -> None:
    # 1. Cross-check the Python reference against every committed RustCrypto vector.
    data = json.loads(VECTORS.read_text(encoding="utf-8"))
    for v in data["vectors"]:
        key = bytes.fromhex(v["key"])
        nonce = bytes.fromhex(v["nonce"])
        aad = bytes.fromhex(v["aad"])
        pt = bytes.fromhex(v["pt"])
        for rounds, field in ((8, "sealed8"), (12, "sealed12"), (20, "sealed20")):
            got = aead_seal(key, nonce, pt, aad, rounds).hex()
            assert got == v[field], f"Python ref != RustCrypto for {v['label']} r{rounds}"

    # 2. Check Munire output against the Python reference.
    out = subprocess.check_output(["lune", "run", "tests/Interop/chacha.luau"], cwd=ROOT, text=True)
    lines = out.strip().splitlines()
    at = 0

    aead_lengths = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025, 4096]
    aad_lengths = [0, 1, 15, 16, 17, 64]
    for length in aead_lengths:
        for extra in aad_lengths:
            key = pattern(32, 27)
            nonce = bytearray(pattern(12, 2))
            struct.pack_into("<II", nonce, 0, length, extra)
            pt = pattern(length, 13)
            aad = pattern(extra, 45)
            for rounds in (8, 12, 20):
                expected = aead_seal(key, bytes(nonce), pt, aad, rounds).hex()
                assert lines[at] == expected, f"AEAD r{rounds} mismatch at pt={length} aad={extra}"
                at += 1

    stream_cases = [
        (0, 0),
        (1, 0),
        (63, 0),
        (64, 0),
        (65, 0),
        (127, 1),
        (128, 42),
        (129, 42),
        (255, 7),
        (256, 7),
        (257, 7),
        (1024, 100),
        (128, 0xFFFFFFFE),
        (64, 0xFFFFFFFF),
        (1, 0xFFFFFFFF),
    ]
    for length, counter in stream_cases:
        key = pattern(32, 91)
        nonce = bytearray(pattern(12, 19))
        struct.pack_into("<II", nonce, 0, length, counter)
        pt = pattern(length, 77)
        for rounds in (8, 12, 20):
            expected = chacha_xor(key, bytes(nonce), pt, counter, rounds).hex()
            assert lines[at] == expected, f"stream r{rounds} mismatch at len={length} counter={counter}"
            at += 1

    assert at == len(lines), f"expected {at} lines, got {len(lines)}"
    rc_count = len(data["vectors"]) * 3
    print(f"{rc_count} RustCrypto + {at} Munire ChaCha8/12/20 AEAD and stream cases matched")


if __name__ == "__main__":
    main()

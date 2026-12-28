"""Edge-length interoperability check against Python stdlib and pure-Python BLAKE3.

Covers SHA-256, SHA-512, BLAKE2s, BLAKE3, HMAC-SHA256, HMAC-SHA512, HKDF-SHA256
(lengths 0, 1, 32, 33, 64, 255*32), Base64, and Base64url across 26 boundary lengths.

Because Python's standard library does not include BLAKE3 and the third-party `blake3`
package is not installed in this environment, this script implements unkeyed BLAKE3
directly from the BLAKE3 specification (https://github.com/BLAKE3-team/BLAKE3-specs)
and self-checks it against official BLAKE3 test vectors before comparing against Munire.
"""

import base64
import hashlib
import hmac
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]

SIZES = [
    0, 1, 2, 3, 15, 16, 31, 32, 33, 55, 56, 63, 64, 65,
    111, 112, 127, 128, 255, 1000, 1024, 1025, 2048, 2049, 3072, 4097, 65535, 65536,
]
HKDF_LENGTHS = [0, 1, 32, 33, 64, 255 * 32]

# Pure-Python BLAKE3 reference (default hash mode) per BLAKE3 specification.
_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_M = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M


def _g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _M
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _M
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M
    s[b] = _rotr(s[b] ^ s[c], 7)


def _round(s: list[int], m: list[int]) -> None:
    _g(s, 0, 4, 8, 12, m[0], m[1])
    _g(s, 1, 5, 9, 13, m[2], m[3])
    _g(s, 2, 6, 10, 14, m[4], m[5])
    _g(s, 3, 7, 11, 15, m[6], m[7])
    _g(s, 0, 5, 10, 15, m[8], m[9])
    _g(s, 1, 6, 11, 12, m[10], m[11])
    _g(s, 2, 7, 8, 13, m[12], m[13])
    _g(s, 3, 4, 9, 14, m[14], m[15])


def _compress(cv: tuple[int, ...], block: bytes, counter: int, block_len: int, flags: int) -> list[int]:
    m = list(struct.unpack("<16I", block))
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & _M, (counter >> 32) & _M, block_len, flags,
    ]
    for r in range(7):
        _round(s, m)
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _blake3(data: bytes) -> bytes:
    if len(data) == 0:
        out = _compress(_IV, b"\x00" * 64, 0, 0, _CHUNK_START | _CHUNK_END | _ROOT)
        return struct.pack("<8I", *out[:8])

    cv_stack: list[tuple[int, ...]] = []
    num_chunks = (len(data) + 1023) // 1024

    for chunk_idx in range(num_chunks):
        chunk = data[chunk_idx * 1024 : (chunk_idx + 1) * 1024]
        cv = _IV
        num_blocks = (len(chunk) + 63) // 64
        for block_idx in range(num_blocks):
            block = chunk[block_idx * 64 : (block_idx + 1) * 64]
            blen = len(block)
            if blen < 64:
                block = block + b"\x00" * (64 - blen)
            flags = 0
            if block_idx == 0:
                flags |= _CHUNK_START
            if block_idx == num_blocks - 1:
                flags |= _CHUNK_END
            is_last_chunk = chunk_idx == num_chunks - 1
            if is_last_chunk and num_chunks == 1 and block_idx == num_blocks - 1:
                flags |= _ROOT
                out = _compress(cv, block, chunk_idx, blen, flags)
                return struct.pack("<8I", *out[:8])
            out = _compress(cv, block, chunk_idx, blen, flags)
            cv = tuple(out[:8])

        total_chunks = chunk_idx + 1
        if chunk_idx == num_chunks - 1:
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                block = struct.pack("<16I", *left, *cv)
                cv = tuple(_compress(_IV, block, 0, 64, _PARENT)[:8])
            left = cv_stack.pop()
            block = struct.pack("<16I", *left, *cv)
            out = _compress(_IV, block, 0, 64, _PARENT | _ROOT)
            return struct.pack("<8I", *out[:8])

        while total_chunks & 1 == 0:
            left = cv_stack.pop()
            block = struct.pack("<16I", *left, *cv)
            cv = tuple(_compress(_IV, block, 0, 64, _PARENT)[:8])
            total_chunks >>= 1
        cv_stack.append(cv)

    raise AssertionError("unreachable")


# Self-check BLAKE3 reference against official test vectors (first 32 bytes).
# Source: https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
_BLAKE3_VECTORS = {
    0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
    1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
    1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
    4097: "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995",
}


def _pattern(size: int, seed: int) -> bytes:
    return bytes((i * 173 + seed) % 256 for i in range(size))


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.digest(salt, ikm, "sha256")
    block = b""
    out = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha256")
        out += block
    return out[:length]


def main() -> None:
    for vlen, vhex in _BLAKE3_VECTORS.items():
        vdata = bytes(i % 251 for i in range(vlen))
        assert _blake3(vdata).hex() == vhex, f"BLAKE3 self-check failed at {vlen}"

    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output(
        [*runner, "tests/Interop/edge_hashes.luau"], cwd=ROOT, text=True
    )
    lines = output.splitlines()
    assert len(lines) == len(SIZES), f"expected {len(SIZES)} lines, got {len(lines)}"

    for size, line in zip(SIZES, lines, strict=True):
        data = _pattern(size, 19)
        key = _pattern(32 if size % 133 == 0 else size % 133, 243)
        salt = _pattern(size % 71, 97)
        expected = [
            str(size),
            hashlib.sha256(data).hexdigest(),
            hashlib.sha512(data).hexdigest(),
            hashlib.blake2s(data).hexdigest(),
            _blake3(data).hex(),
            hmac.digest(key, data, "sha256").hex(),
            hmac.digest(key, data, "sha512").hex(),
        ]
        for out_len in HKDF_LENGTHS:
            expected.append(_hkdf_sha256(data, salt, b"edge-context", out_len).hex())
        expected.append(base64.b64encode(data).decode())
        expected.append(base64.urlsafe_b64encode(data).decode().rstrip("="))
        got = line.split("|")
        if got != expected:
            names = [
                "size", "sha256", "sha512", "blake2s", "blake3", "hmacSha256", "hmacSha512",
                *[f"hkdf({n})" for n in HKDF_LENGTHS], "base64", "base64url",
            ]
            for name, g, e in zip(names, got, expected, strict=True):
                if g != e:
                    raise AssertionError(f"edge_hashes mismatch at size={size} field={name}")
            raise AssertionError(f"edge_hashes mismatch at size={size}")

    print(f"{len(SIZES)} edge-length hash/MAC/HKDF/base64 cases matched Python")


if __name__ == "__main__":
    main()

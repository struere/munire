"""Cross-check deterministic binary cases with Python's standard library."""
import base64
import hashlib
import hmac
from pathlib import Path
import subprocess
import sys
import zlib


def pattern(size, seed):
    return bytes((i * 173 + seed) % 256 for i in range(size))


def derive(data, salt, length):
    prk = hmac.digest(salt, data, "sha256")
    block = output = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac.digest(prk, block + b"context" + bytes([i]), "sha256")
        output += block
    return output[:length]


runner = sys.argv[1:] or ["lune", "run"]
output = subprocess.check_output(
    [*runner, "tests/Interop/hashes.luau"], cwd=Path(__file__).resolve().parents[2], text=True
)
sizes = [*range(301), 1000, 1024, 1025, 2048, 4095, 4096, 4097, 65535, 65536, 65537]
for size, line in zip(sizes, output.splitlines(), strict=True):
    data = pattern(size, 19)
    key = pattern(size % 133, 243)
    expected = [
        str(size),
        hashlib.sha256(data).hexdigest(),
        hmac.digest(key, data, "sha256").hex(),
        hmac.digest(key, data, "sha512").hex(),
        hashlib.sha512(data).hexdigest(),
        hashlib.blake2s(data).hexdigest(),
        derive(data, key, size % 98).hex(),
        str(zlib.crc32(data)),
        str(zlib.adler32(data)),
        base64.b64encode(data).decode(),
        base64.urlsafe_b64encode(data).decode().rstrip("="),
    ]
    if line.split("|") != expected:
        raise ValueError(f"Interoperability mismatch at {size} bytes")
print(f"{len(sizes)} binary cases matched Python")

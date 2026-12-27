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


runner = sys.argv[1:] or ["lune", "run"]
output = subprocess.check_output(
    [*runner, "tests/interop.luau"], cwd=Path(__file__).resolve().parents[1], text=True
)
sizes = [*range(301), 4095, 4096, 4097, 65537]
for size, line in zip(sizes, output.splitlines(), strict=True):
    data = pattern(size, 19)
    key = pattern(size % 133, 243)
    expected = [
        str(size),
        hashlib.sha256(data).hexdigest(),
        hmac.digest(key, data, "sha256").hex(),
        str(zlib.crc32(data)),
        str(zlib.adler32(data)),
        base64.b64encode(data).decode(),
        base64.urlsafe_b64encode(data).decode().rstrip("="),
    ]
    if line.split("|") != expected:
        raise ValueError(f"Interoperability mismatch at {size} bytes")
print(f"{len(sizes)} binary cases matched Python")

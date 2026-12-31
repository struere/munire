"""Cross-check SHA-224, SHA-384, HMAC-SHA384, HKDF-SHA512 and BLAKE2b with Python's standard
library, through Munire's public API. Runs tests/Interop/hashes2.luau under Lune, or under the
runner given on the command line, such as `luau --codegen -O2`."""
import hashlib
import hmac
from pathlib import Path
import subprocess
import sys


def pattern(size, seed):
    return bytes((i * 173 + seed) % 256 for i in range(size))


def hkdf_sha512(ikm, salt, info, length):
    prk = hmac.digest(salt or bytes(64), ikm, "sha512")
    block = output = b""
    i = 1
    while len(output) < length:
        block = hmac.digest(prk, block + info + bytes([i]), "sha512")
        output += block
        i += 1
    return output[:length]


runner = sys.argv[1:] or ["lune", "run"]
output = subprocess.check_output(
    [*runner, "tests/Interop/hashes2.luau"], cwd=Path(__file__).resolve().parents[2], text=True
)
sizes = [*range(301), 1000, 1024, 1025, 2048, 4095, 4096, 4097, 65535, 65536, 65537]
for size, line in zip(sizes, output.splitlines(), strict=True):
    data = pattern(size, 19)
    key = pattern(size % 133, 243)
    blake_key = pattern(size % 64 + 1, 7)
    blake_length = size % 64 + 1
    expected = [
        str(size),
        hashlib.sha224(data).hexdigest(),
        hashlib.sha384(data).hexdigest(),
        hmac.digest(key, data, "sha384").hex(),
        hkdf_sha512(data, key, b"context", size % 200).hex(),
        hashlib.blake2b(data).hexdigest(),
        hashlib.blake2b(data, digest_size=blake_length).hexdigest(),
        hashlib.blake2b(data, digest_size=blake_length, key=blake_key).hexdigest(),
    ]
    if line.split("|") != expected:
        raise ValueError(f"Interoperability mismatch at {size} bytes")
print(f"{len(sizes)} binary cases matched Python (SHA-224, SHA-384, HMAC-SHA384, HKDF-SHA512, BLAKE2b)")

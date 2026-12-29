"""Compare every SHA-3 and SHAKE entry point with hashlib on binary inputs."""
import hashlib
from pathlib import Path
import subprocess
import sys


def lengths(rate):
    return (0, 1, 31, 32, rate - 1, rate, rate + 1, 2 * rate + 5, 1000)


sizes = set(range(301)) | {1000, 4096, 65536}
for rate in (72, 104, 136, 144, 168):
    for blocks in range(1, 5):
        sizes.update(rate * blocks + delta for delta in (-1, 0, 1))

runner = sys.argv[1:] or ["lune", "run"]
output = subprocess.check_output(
    [*runner, "tests/Interop/sha3.luau"], cwd=Path(__file__).resolve().parents[2], text=True
)
for size, line in zip(sorted(sizes), output.splitlines(), strict=True):
    data = bytes((i * 173 + 19) % 256 for i in range(size))
    expected = {"size": str(size)}
    for bits in (224, 256, 384, 512):
        name = f"sha3_{bits}"
        expected[name] = hashlib.new(name, data).hexdigest()
    for bits in (256, 512):
        expected[f"stream {bits}"] = expected[f"sha3_{bits}"]
    for shake, rate in ((hashlib.shake_128, 168), (hashlib.shake_256, 136)):
        xof = shake(data)
        for length in lengths(rate):
            expected[f"{xof.name}({length})"] = xof.hexdigest(length)
    for (name, digest), actual in zip(expected.items(), line.split("|"), strict=True):
        if digest != actual:
            raise ValueError(f"{name} mismatch at {size} bytes")
print(f"SHA-3 and SHAKE matched hashlib for {len(sizes)} binary messages")

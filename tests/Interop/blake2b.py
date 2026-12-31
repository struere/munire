"""Compare one-shot and incremental BLAKE2b with Python's hashlib."""

import hashlib
from pathlib import Path
import subprocess
import sys


def cases():
    for size in range(301):
        yield size, (size * 17) % 65, 1 + (size * 29) % 64
    for size in (0, 127, 128, 129, 255, 256, 257, 383, 384, 385, 511, 512, 513, 1000, 4096, 65536):
        for key_length in (0, 1, 32, 63, 64):
            for digest_length in (1, 16, 32, 63, 64):
                yield size, key_length, digest_length


def main():
    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output(
        [*runner, "tests/Interop/blake2b.luau"], cwd=Path(__file__).resolve().parents[2], text=True
    )
    count = 0
    for (size, key_length, digest_length), line in zip(cases(), output.splitlines(), strict=True):
        info = f"{size} message bytes, {key_length} key bytes, {digest_length} digest bytes"
        actual_size, actual_key_length, actual_digest_length, one_shot, incremental = line.split("|")
        if (int(actual_size), int(actual_key_length), int(actual_digest_length)) != (size, key_length, digest_length):
            raise ValueError(f"Unexpected BLAKE2b case for {info}: {line}")
        data = bytes((i * 173 + 19) % 256 for i in range(size))
        key = bytes((i * 79 + 231) % 256 for i in range(key_length))
        expected = hashlib.blake2b(data, digest_size=digest_length, key=key).hexdigest()
        for mode, digest in (("one-shot", one_shot), ("incremental", incremental)):
            if digest != expected:
                raise ValueError(f"BLAKE2b {mode} mismatch for {info}: expected {expected}, got {digest}")
        count += 1
    print(f"BLAKE2b matched hashlib for {count} cases ({2 * count} digests)")


if __name__ == "__main__":
    main()

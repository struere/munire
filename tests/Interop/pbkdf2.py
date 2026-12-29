"""PBKDF2-HMAC-SHA256 / SHA-512 interoperability check against Python hashlib.pbkdf2_hmac.

Runs tests/Interop/pbkdf2.luau under Lune by default, or any runner passed on argv
(e.g. `python3 tests/Interop/pbkdf2.py luau --codegen -O2`).

Optional flag:
  --self-check   Build and print summary of the case matrix without running Luau.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def _pattern(length: int, seed: int) -> bytes:
    return bytes((i * 173 + seed) % 256 for i in range(length))


def _non_ascii(length: int, step: int) -> bytes:
    return bytes((0x80 + i * step) % 256 for i in range(length))


INPUTS: list[tuple[str, bytes]] = [
    ("empty", b""),
    ("len1", _pattern(1, 7)),
    ("len63", _pattern(63, 11)),
    ("len64", _pattern(64, 13)),
    ("len65", _pattern(65, 17)),
    ("len127", _pattern(127, 19)),
    ("len128", _pattern(128, 23)),
    ("len129", _pattern(129, 29)),
    ("na_short", _non_ascii(12, 11)),
    ("na_long", _non_ascii(140, 17)),
]


def build_cases() -> list[tuple[str, bytes, str, bytes, int, int]]:
    cases: list[tuple[str, bytes, str, bytes, int, int]] = []
    # 1. All 10x10 password x salt combinations at iterations=1, length=33.
    for pw_name, pw in INPUTS:
        for salt_name, salt in INPUTS:
            cases.append((pw_name, pw, salt_name, salt, 1, 33))

    # 2. All lengths x iterations (1, 2, 3) on representative pairs (1-based indices in Lua).
    pairs = [(0, 0), (3, 3), (4, 6), (7, 7), (8, 9)]
    for pi, si in pairs:
        pw_name, pw = INPUTS[pi]
        salt_name, salt = INPUTS[si]
        for iterations in (1, 2, 3):
            for length in (1, 31, 32, 33, 64, 65, 100):
                cases.append((pw_name, pw, salt_name, salt, iterations, length))

    # 3. High iteration count (1000) across every password class plus multi-block outputs.
    for i, (pw_name, pw) in enumerate(INPUTS):
        salt_idx = (i + 4) % len(INPUTS)
        salt_name, salt = INPUTS[salt_idx]
        cases.append((pw_name, pw, salt_name, salt, 1000, 32))
    cases.append((INPUTS[4][0], INPUTS[4][1], INPUTS[3][0], INPUTS[3][1], 1000, 65))
    cases.append((INPUTS[9][0], INPUTS[9][1], INPUTS[7][0], INPUTS[7][1], 1000, 100))
    return cases


def compute_expected(
    cases: list[tuple[str, bytes, str, bytes, int, int]],
) -> list[tuple[str, str]]:
    expected: list[tuple[str, str]] = []
    for idx, (_, pw, _, salt, iterations, length) in enumerate(cases):
        d256 = hashlib.pbkdf2_hmac("sha256", pw, salt, iterations, dklen=length).hex()
        d512 = hashlib.pbkdf2_hmac("sha512", pw, salt, iterations, dklen=length).hex()
        expected.append((f"sha256|{idx}", d256))
        expected.append((f"sha512|{idx}", d512))
    return expected


def main() -> None:
    cases = build_cases()
    expected = compute_expected(cases)
    args = sys.argv[1:]
    if args == ["--self-check"]:
        total_blocks_256 = sum(c[4] * ((c[5] + 31) // 32) for c in cases)
        total_blocks_512 = sum(c[4] * ((c[5] + 63) // 64) for c in cases)
        print(
            f"PBKDF2 Python reference ok: {len(cases)} cases ({len(expected)} checks, "
            f"{total_blocks_256} sha256 + {total_blocks_512} sha512 HMAC-iters)"
        )
        return

    runner = args or ["lune", "run"]
    output = subprocess.check_output(
        [*runner, "tests/Interop/pbkdf2.luau"], cwd=ROOT, text=True
    )
    lines = output.splitlines()
    if len(lines) != len(expected):
        raise AssertionError(
            f"pbkdf2.luau returned {len(lines)} lines, expected {len(expected)}"
        )
    for line, (label, exp) in zip(lines, expected, strict=True):
        parts = line.split("|", 2)
        if len(parts) != 3:
            raise AssertionError(f"Malformed line at {label}: {line!r}")
        got_label = f"{parts[0]}|{parts[1]}"
        got_val = parts[2]
        if got_label != label:
            raise AssertionError(f"Label mismatch: expected {label!r}, got {got_label!r}")
        if got_val != exp:
            raise AssertionError(
                f"PBKDF2 mismatch at {label}: expected {exp!r}, got {got_val!r}"
            )
    print(f"PBKDF2: {len(expected)} checks ({len(cases)} cases x 2) matched hashlib")


if __name__ == "__main__":
    main()

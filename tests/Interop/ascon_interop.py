"""Differential check of Munire's Ascon suite against the vendored pyascon reference.

Vendored oracle: tests/Interop/ascon.py from https://github.com/meichlseder/pyascon
at commit ed24e54abf9507d26fa49b46a56091570c7e743e (CC0 1.0, see pyascon_LICENSE).
Before trusting the oracle, this script checks it against the committed SP 800-232 KATs
in tests/Spec/vectors/ascon.luau.
"""

from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import ascon  # noqa: E402


def seq(length: int, start: int) -> bytes:
    return bytes((start + i) % 256 for i in range(length))


def verify_oracle_against_kats() -> int:
    text = (ROOT / "tests/Spec/vectors/ascon.luau").read_text(encoding="utf-8")
    sections = {}
    for name in ("aead128", "hash256", "xof128", "cxof128"):
        m = re.search(rf"local {name}:.*?=\s*\{{(.*?)\n\}}", text, re.S)
        assert m, f"missing KAT section {name}"
        sections[name] = m.group(1)

    counts = {"aead128": 0, "hash256": 0, "xof128": 0, "cxof128": 0}
    key, nonce = seq(16, 0x00), seq(16, 0x10)
    for pt_len, ad_len, ct_hex in re.findall(
        r'pt\s*=\s*(\d+),\s*ad\s*=\s*(\d+),\s*ct\s*=\s*"([0-9a-f]*)"',
        sections["aead128"],
    ):
        got = ascon.ascon_encrypt(
            key, nonce, seq(int(ad_len), 0x30), seq(int(pt_len), 0x20), "Ascon-AEAD128"
        )
        assert got.hex() == ct_hex, f"oracle AEAD128 KAT mismatch ({pt_len},{ad_len})"
        counts["aead128"] += 1

    for msg_len, md_hex in re.findall(
        r'len\s*=\s*(\d+),\s*md\s*=\s*"([0-9a-f]*)"', sections["hash256"]
    ):
        got = ascon.ascon_hash(seq(int(msg_len), 0x00), "Ascon-Hash256", 32)
        assert got.hex() == md_hex, f"oracle Hash256 KAT mismatch ({msg_len})"
        counts["hash256"] += 1

    for msg_len, md_hex in re.findall(
        r'len\s*=\s*(\d+),\s*md\s*=\s*"([0-9a-f]*)"', sections["xof128"]
    ):
        got = ascon.ascon_hash(seq(int(msg_len), 0x00), "Ascon-XOF128", 64)
        assert got.hex() == md_hex, f"oracle XOF128 KAT mismatch ({msg_len})"
        counts["xof128"] += 1

    for msg_len, z_len, md_hex in re.findall(
        r'len\s*=\s*(\d+),\s*z\s*=\s*(\d+),\s*md\s*=\s*"([0-9a-f]*)"',
        sections["cxof128"],
    ):
        got = ascon.ascon_hash(
            seq(int(msg_len), 0x00), "Ascon-CXOF128", 64, seq(int(z_len), 0x10)
        )
        assert got.hex() == md_hex, f"oracle CXOF128 KAT mismatch ({msg_len},{z_len})"
        counts["cxof128"] += 1

    assert all(c >= 150 for c in counts.values()), f"incomplete KAT parse: {counts}"
    return sum(counts.values())


def main() -> None:
    kat_count = verify_oracle_against_kats()
    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output(
        [*runner, "tests/Interop/ascon.luau"], cwd=ROOT, text=True
    )
    lines = output.splitlines()
    counts = {"A": 0, "H": 0, "X": 0, "C": 0}
    for index, line in enumerate(lines):
        parts = line.split("|")
        tag = parts[0]
        if tag == "A":
            _, key_h, nonce_h, ad_h, pt_h, sealed_h = parts
            key, nonce = bytes.fromhex(key_h), bytes.fromhex(nonce_h)
            ad, pt = bytes.fromhex(ad_h), bytes.fromhex(pt_h)
            expected = ascon.ascon_encrypt(key, nonce, ad, pt, "Ascon-AEAD128")
            assert expected.hex() == sealed_h, f"AEAD128 mismatch at case {index}"
            assert ascon.ascon_decrypt(key, nonce, ad, expected, "Ascon-AEAD128") == pt
        elif tag == "H":
            _, msg_h, md_h = parts
            expected = ascon.ascon_hash(bytes.fromhex(msg_h), "Ascon-Hash256", 32)
            assert expected.hex() == md_h, f"Hash256 mismatch at case {index}"
        elif tag == "X":
            _, msg_h, out_len_s, md_h = parts
            expected = ascon.ascon_hash(
                bytes.fromhex(msg_h), "Ascon-XOF128", int(out_len_s)
            )
            assert expected.hex() == md_h, f"XOF128 mismatch at case {index}"
        elif tag == "C":
            _, msg_h, z_h, out_len_s, md_h = parts
            expected = ascon.ascon_hash(
                bytes.fromhex(msg_h),
                "Ascon-CXOF128",
                int(out_len_s),
                bytes.fromhex(z_h),
            )
            assert expected.hex() == md_h, f"CXOF128 mismatch at case {index}"
        else:
            raise ValueError(f"Unknown record tag {tag!r} at line {index}")
        counts[tag] += 1

    assert all(c >= 1000 for c in counts.values()), f"Too few cases: {counts}"
    print(
        f"{sum(counts.values())} Ascon cases matched pyascon "
        f"(KAT oracle check: {kat_count})"
    )


if __name__ == "__main__":
    main()

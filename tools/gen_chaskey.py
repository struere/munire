"""Regenerates the unrolled 12-round permutation in src/Chaskey.luau.

Every round is unrolled so native code keeps all four 32-bit state words in registers
without loop-back spills, and every addition wraps on its own. Run from the repository root:

    python tools/gen_chaskey.py
    stylua src
"""

import pathlib

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
BEGIN = "-- BEGIN GENERATED: tools/gen_chaskey.py\n"
END = "-- END GENERATED\n"

ROUNDS = 12


def unroll(rounds: int) -> str:
    lines = []
    for _ in range(rounds):
        lines += [
            "v0 = bor(v0 + v1, 0)",
            "v1 = bxor(lrotate(v1, 5), v0)",
            "v0 = lrotate(v0, 16)",
            "v2 = bor(v2 + v3, 0)",
            "v3 = bxor(lrotate(v3, 8), v2)",
            "v0 = bor(v0 + v3, 0)",
            "v3 = bxor(lrotate(v3, 13), v0)",
            "v2 = bor(v2 + v1, 0)",
            "v1 = bxor(lrotate(v1, 7), v2)",
            "v2 = lrotate(v2, 16)",
            "",
        ]
    return "\n".join(lines[:-1]) + "\n"


def main():
    source = SOURCES / "Chaskey.luau"
    head, rest = source.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    source.write_text(head + BEGIN + unroll(ROUNDS) + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

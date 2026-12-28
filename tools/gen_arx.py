"""Regenerates the unrolled rounds in Blake2s, Blake3 and ChaCha20Poly1305.

All three mix sixteen words with the same add, rotate and XOR function. Every round is
unrolled, because native code spills all of its registers at the end of a loop body, and
every addition wraps on its own.

The compiler remembers what it read from a buffer at a constant offset. That would keep all
sixteen message words alive through every round, beyond what it can spill. A write at an
offset that it cannot know makes it forget them. Run from the repository root:

    python tools/gen_arx.py
    stylua src
"""

import pathlib

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
BEGIN = "-- BEGIN GENERATED: tools/gen_arx.py\n"
END = "-- END GENERATED\n"

# Columns, then diagonals.
MIXES = [
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
]  # fmt: skip

# RFC 7693, section 2.7.
BLAKE2S_ROUNDS = [
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
]


def blake3_rounds():
    permutation = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
    words = tuple(range(16))
    for _ in range(7):
        yield words
        words = tuple(words[i] for i in permutation)


def unroll(rounds, rotations, rotate):
    """`rounds` holds the message words of each round, or None for ChaCha20."""
    lines = []
    for number, words in enumerate(rounds):
        if words and number:
            lines.append("writeu8(m, barrier, 0)")
        for i, names in enumerate(MIXES):
            a, b, c, d = (f"v{n}" for n in names)
            for half in range(2):
                # Adding b last shortens the chain that every step waits for.
                total = f"bor({a} + readu32(m, {4 * words[2 * i + half]}), 0)" if words else a
                first, second = rotations[2 * half : 2 * half + 2]
                lines += [
                    f"{a} = bor({total} + {b}, 0)",
                    f"{d} = {rotate}(bxor({d}, {a}), {first})",
                    f"{c} = bor({c} + {d}, 0)",
                    f"{b} = {rotate}(bxor({b}, {c}), {second})",
                ]
        lines.append("")
    return "\n".join(lines[:-1]) + "\n"


def replace_region(path, begin, code):
    head, rest = path.read_text(encoding="utf-8").split(begin)
    _, tail = rest.split(END, 1)
    path.write_text(head + begin + code + END + tail, encoding="utf-8", newline="\n")


def main():
    replace_region(SOURCES / "Blake2s.luau", BEGIN, unroll(BLAKE2S_ROUNDS, (16, 12, 8, 7), "rrotate"))
    replace_region(SOURCES / "Blake3.luau", BEGIN, unroll(blake3_rounds(), (16, 12, 8, 7), "rrotate"))
    chacha = SOURCES / "ChaCha20Poly1305.luau"
    # Ten, four, and six double rounds (each a column round and a diagonal round).
    replace_region(chacha, BEGIN, unroll([None] * 10, (16, 12, 8, 7), "lrotate"))
    replace_region(chacha, "-- BEGIN GENERATED: tools/gen_arx.py chacha8\n", unroll([None] * 4, (16, 12, 8, 7), "lrotate"))
    replace_region(chacha, "-- BEGIN GENERATED: tools/gen_arx.py chacha12\n", unroll([None] * 6, (16, 12, 8, 7), "lrotate"))


if __name__ == "__main__":
    main()

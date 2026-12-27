"""Regenerates the unrolled AES rounds in src/AesGcm.luau.

Each round looks up one table per state byte. Rounds after the ninth are skipped for the
key sizes that do not have them. Run from the repository root:

    python tools/gen_aes.py
    stylua src/AesGcm.luau
"""

import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "AesGcm.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_aes.py\n"
END = "-- END GENERATED\n"


def byte(word, position, scale):
    """Byte `position` of a big-endian word, times `scale` (1 or 4)."""
    shift = 24 - 8 * position - (2 if scale == 4 else 0)
    shifted = f"rshift({word}, {shift})" if shift > 0 else f"lshift({word}, {-shift})" if shift else word
    if scale == 1 and position == 0:
        return shifted
    return f"band({shifted}, {'0x3fc' if scale == 4 else '0xff'})"


def round_(number):
    lines = []
    for column in range(4):
        # ShiftRows takes byte r of an output column from the column r places on.
        lookups = [f"readu32(t{r}, {byte(f's{(column + r) % 4}', r, 4)})" for r in range(4)]
        target = f"local r{column}" if column < 3 else "s3"
        lines.append(f"{target} = bxor({', '.join(lookups)}, readu32(rk, {16 * number + 4 * column}))")
    return ["do", *lines, "s0, s1, s2 = r0, r1, r2", "end"]


def main():
    lines = [line for number in range(1, 10) for line in round_(number)]
    for size, rounds in ((160, (10, 11)), (192, (12, 13))):
        lines += [f"if last > {size} then", *(line for n in rounds for line in round_(n)), "end"]
    # The final round has no MixColumns. Its words are assembled in byte order.
    for column in range(4):
        parts = [f"readu8(sbox, {byte(f's{(column + r) % 4}', r, 1)})" for r in range(4)]
        shifted = [parts[0], *(f"lshift({part}, {8 * r})" for r, part in enumerate(parts) if r)]
        lines.append(f"local e{column} = bor({', '.join(shifted)})")

    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(lines) + "\n" + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

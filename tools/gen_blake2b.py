"""Emit the twelve BLAKE2b rounds from RFC 7693. Run StyLua after regeneration."""

from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/Blake2b.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_blake2b.py\n"
END = "-- END GENERATED\n"

# RFC 7693 §2.7 and §3.2.
SIGMA = [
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
MIXES = [
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
]


def add(a, b, word=None):
    """Emit a wrapping 64-bit addition; optionally include one message word."""
    message_low = f" + readu32(s, {word * 8})" if word is not None else ""
    if word is None:
        high = f"{a}h + {b}h"
    else:
        high = f"bor({a}h + readu32(s, {word * 8 + 4}), 0) + {b}h"
    return [
        f"writef64(s, SUM, BIAS + {a}l{message_low} + {b}l)",
        f"{a}h = bor(bor({high}, 0) + band(readu32(s, SUM + 4), 3), 0)",
        f"{a}l = readu32(s, SUM)",
    ]


def xor_rotate(a, b, amount):
    """XOR then rotate right. Rotation by 32 swaps the two halves."""
    low, high = f"bxor({a}l, {b}l)", f"bxor({a}h, {b}h)"
    if amount == 32:
        return [f"{a}l, {a}h = {high}, {low}"]
    # Rotating each uint32 separately exchanges the bits that crossed the wrong
    # boundary. The same XOR correction swaps those bits back in both halves.
    if amount == 63:
        correction = f"rshift(bxor({a}l, {a}h), 31)"
        rotate = "lrotate"
        amount = 1
    else:
        correction = f"lshift(bxor({a}l, {a}h), {32 - amount})"
        rotate = "rrotate"
    return [
        f"{a}l, {a}h = {low}, {high}",
        f"correction = {correction}",
        f"{a}l = bxor({rotate}({a}l, {amount}), correction)",
        f"{a}h = bxor({rotate}({a}h, {amount}), correction)",
    ]


def mix(a, b, c, d, x, y):
    """The G function from RFC 7693 §3.1."""
    return (
        add(a, b, x) + xor_rotate(d, a, 32)
        + add(c, d) + xor_rotate(b, c, 24)
        + add(a, b, y) + xor_rotate(d, a, 16)
        + add(c, d) + xor_rotate(b, c, 63)
    )


def load(name, word):
    return f"local {name}l, {name}h = readu32(s, WORK + {8 * word}), readu32(s, WORK + {8 * word + 4})"


def store(name, word):
    return [f"writeu32(s, WORK + {8 * word}, {name}l)", f"writeu32(s, WORK + {8 * word + 4}, {name}h)"]


def generate():
    lines = []
    for start in range(0, 12, 4):
        lines.append(f"local function rounds{start}(s: buffer, barrier: number)")
        for word in range(16):
            lines.append(load(f"v{word}", word))
        lines.append("local correction")
        for round_number in range(start, start + 4):
            lines += ["", f"-- Round {round_number + 1}", "writeu8(s, barrier, 0)"]
            sigma = SIGMA[round_number % len(SIGMA)]
            for i, words in enumerate(MIXES):
                lines += mix(*(f"v{word}" for word in words), sigma[2 * i], sigma[2 * i + 1])
        lines.append("")
        for word in range(16):
            lines += store(f"v{word}", word)
        lines += ["end", ""]
    return "\n".join(lines) + "\n"


def main():
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + generate() + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

"""Regenerates the unrolled SPARKLE384 permutation in src/Sparkle.luau.

SPARKLE384 uses 7 steps (slim) and 11 steps (big). Steps 0..6 are emitted as `sparkle7`
and steps 7..10 as `sparkleTail4`, with `sparkle11` calling both. This keeps each function
compact enough for Luau's native code generator while leaving the hot 7-step loop fully
unrolled. Every 32-bit addition wraps with `bor(a + b, 0)`, and the branch permutation is
tracked in the generator instead of emitting register moves. Run from the repository root:

    python tools/gen_sparkle.py
    stylua src
"""

import pathlib

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
BEGIN = "-- BEGIN GENERATED: tools/gen_sparkle.py\n"
END = "-- END GENERATED\n"

# SPARKLE round constants (NIST LWC Round 3 specification / sparkle_ref.c).
RCON = (
    0xB7E15162,
    0xBF715880,
    0x38B4DA56,
    0x324E7738,
    0xBB1185EB,
    0x4F7C7B57,
    0xCFBFA1C8,
    0xC2B3293D,
)


def emit_steps(name: str, start: int, stop: int) -> str:
    lines = [
        f"local function {name}(state: buffer)",
        "\tlocal x0, y0 = readu32(state, 0), readu32(state, 4)",
        "\tlocal x1, y1 = readu32(state, 8), readu32(state, 12)",
        "\tlocal x2, y2 = readu32(state, 16), readu32(state, 20)",
        "\tlocal x3, y3 = readu32(state, 24), readu32(state, 28)",
        "\tlocal x4, y4 = readu32(state, 32), readu32(state, 36)",
        "\tlocal x5, y5 = readu32(state, 40), readu32(state, 44)",
        "\tlocal tx, ty",
    ]
    x = [f"x{i}" for i in range(6)]
    y = [f"y{i}" for i in range(6)]
    for step in range(start, stop):
        lines.append(f"\t-- Step {step}")
        lines.append(f"\t{y[0]} = bxor({y[0]}, 0x{RCON[step & 7]:08x})")
        if step != 0:
            lines.append(f"\t{y[1]} = bxor({y[1]}, {step})")
        for j in range(6):
            xj, yj, c = x[j], y[j], f"0x{RCON[j]:08x}"
            lines += [
                f"\t{xj} = bor({xj} + rrotate({yj}, 31), 0)",
                f"\t{yj} = bxor({yj}, rrotate({xj}, 24))",
                f"\t{xj} = bxor({xj}, {c})",
                f"\t{xj} = bor({xj} + rrotate({yj}, 17), 0)",
                f"\t{yj} = bxor({yj}, rrotate({xj}, 17))",
                f"\t{xj} = bxor({xj}, {c})",
                f"\t{xj} = bor({xj} + {yj}, 0)",
                f"\t{yj} = bxor({yj}, rrotate({xj}, 31))",
                f"\t{xj} = bxor({xj}, {c})",
                f"\t{xj} = bor({xj} + rrotate({yj}, 24), 0)",
                f"\t{yj} = bxor({yj}, rrotate({xj}, 16))",
                f"\t{xj} = bxor({xj}, {c})",
            ]
        # Linear layer: Feistel cross-add, then branch swap.
        lines.append(f"\ttx = bxor({x[0]}, {x[1]}, {x[2]})")
        lines.append("\ttx = rrotate(bxor(tx, lshift(tx, 16)), 16)")
        lines.append(f"\t{y[3]} = bxor({y[3]}, tx, {y[0]})")
        lines.append(f"\t{y[4]} = bxor({y[4]}, tx, {y[1]})")
        lines.append(f"\t{y[5]} = bxor({y[5]}, tx, {y[2]})")
        lines.append(f"\tty = bxor({y[0]}, {y[1]}, {y[2]})")
        lines.append("\tty = rrotate(bxor(ty, lshift(ty, 16)), 16)")
        lines.append(f"\t{x[3]} = bxor({x[3]}, ty, {x[0]})")
        lines.append(f"\t{x[4]} = bxor({x[4]}, ty, {x[1]})")
        lines.append(f"\t{x[5]} = bxor({x[5]}, ty, {x[2]})")
        # Branch swap with 1-branch left rotation of the right side:
        # (0, 1, 2, 3, 4, 5) -> (4, 5, 3, 0, 1, 2)
        x = [x[4], x[5], x[3], x[0], x[1], x[2]]
        y = [y[4], y[5], y[3], y[0], y[1], y[2]]
    for j in range(6):
        lines.append(f"\twriteu32(state, {8 * j}, {x[j]})")
        lines.append(f"\twriteu32(state, {8 * j + 4}, {y[j]})")
    lines.append("end")
    return "\n".join(lines)


def emit_sparkle384() -> str:
    return (
        emit_steps("sparkle7", 0, 7)
        + "\n\n"
        + emit_steps("sparkleTail4", 7, 11)
        + "\n\n"
        + "local function sparkle11(state: buffer)\n"
        + "\tsparkle7(state)\n"
        + "\tsparkleTail4(state)\n"
        + "end\n"
    )


def main() -> None:
    source = SOURCES / "Sparkle.luau"
    head, rest = source.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    source.write_text(head + BEGIN + emit_sparkle384() + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

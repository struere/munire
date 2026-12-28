"""Regenerates the unrolled Xoodoo[12] permutation in src/Xoodyak.luau.

All twelve rounds are unrolled with the state kept in twelve locals so native code keeps
them in integer registers. Rho-west and Rho-east index permutations are tracked in the
generator rather than emitting register copies. Xoodoo uses no additions, so no wrapping
`bor(a + b, 0)` is needed. Run from the repository root:

    python tools/gen_xoodoo.py
    stylua src
"""

import pathlib

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
BEGIN = "-- BEGIN GENERATED: tools/gen_xoodoo.py\n"
END = "-- END GENERATED\n"

# Xoodoo[12] round constants (NIST LWC final-round specification / Xoodoo.h).
ROUND_CONSTANTS = (
    0x00000058,
    0x00000038,
    0x000003C0,
    0x000000D0,
    0x00000120,
    0x00000014,
    0x00000060,
    0x0000002C,
    0x00000380,
    0x000000F0,
    0x000001A0,
    0x00000012,
)


def emit_xoodoo12() -> str:
    lines = [
        "local function permute(state: buffer)",
        "\tlocal a0, a1, a2, a3 = readu32(state, 0), readu32(state, 4), readu32(state, 8), readu32(state, 12)",
        "\tlocal a4, a5, a6, a7 = readu32(state, 16), readu32(state, 20), readu32(state, 24), readu32(state, 28)",
        "\tlocal a8, a9, a10, a11 = readu32(state, 32), readu32(state, 36), readu32(state, 40), readu32(state, 44)",
        "\tlocal p0, p1, p2, p3, e0, e1, e2, e3",
        "\tlocal t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11",
    ]
    # Track which local holds logical lane i.
    a = [f"a{i}" for i in range(12)]
    for round_index, rc in enumerate(ROUND_CONSTANTS):
        lines.append(f"\t-- Round {round_index + 1}")
        # Theta: column parity mixer.
        for x in range(4):
            lines.append(f"\tp{x} = bxor({a[x]}, {a[x + 4]}, {a[x + 8]})")
        for x in range(4):
            px = f"p{(x - 1) % 4}"
            lines.append(f"\te{x} = bxor(lrotate({px}, 5), lrotate({px}, 14))")
        # Apply Theta into a[0..11].
        for i in range(12):
            lines.append(f"\t{a[i]} = bxor({a[i]}, e{i % 4})")
        # Rho-west: plane 1 shifted right by 1, plane 2 rotated left by 11.
        b = [
            a[0], a[1], a[2], a[3],
            a[7], a[4], a[5], a[6],
            a[8], a[9], a[10], a[11],
        ]
        # Iota: add round constant to lane (0, 0).
        lines.append(f"\t{b[0]} = bxor({b[0]}, 0x{rc:08x})")
        # Rotate plane 2 in place before Chi.
        for x in range(4):
            lines.append(f"\t{b[8 + x]} = lrotate({b[8 + x]}, 11)")
        # Chi: non-linear layer written into t0..t11.
        for x in range(4):
            lines.append(f"\tt{x} = bxor({b[x]}, band(bnot({b[x + 4]}), {b[x + 8]}))")
            lines.append(f"\tt{x + 4} = bxor({b[x + 4]}, band(bnot({b[x + 8]}), {b[x]}))")
            lines.append(f"\tt{x + 8} = bxor({b[x + 8]}, band(bnot({b[x]}), {b[x + 4]}))")
        # Rho-east: plane 1 rotated left by 1, plane 2 shifted by 2 and rotated left by 8.
        for x in range(4):
            lines.append(f"\t{a[x]} = t{x}")
        for x in range(4):
            lines.append(f"\t{a[4 + x]} = lrotate(t{4 + x}, 1)")
        for x in range(4):
            lines.append(f"\t{a[8 + x]} = lrotate(t{8 + ((x + 2) % 4)}, 8)")
    for i in range(12):
        lines.append(f"\twriteu32(state, {4 * i}, {a[i]})")
    lines.append("end")
    return "\n".join(lines) + "\n"


def main() -> None:
    source = SOURCES / "Xoodyak.luau"
    head, rest = source.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    source.write_text(head + BEGIN + emit_xoodoo12() + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

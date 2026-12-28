"""Regenerates the unrolled 12-round and 8-round Ascon permutations in src/Ascon.luau.

Ascon operates on five 64-bit lanes. Because Luau's bit32 library is 32-bit, each lane is
stored in the bit-interleaved representation (ascon-c's bi32 variants): even bits in one
32-bit word and odd bits in another. Each 64-bit rotation becomes two 32-bit rotations,
and the 5-bit S-box runs bitsliced across both halves.

The constants follow NIST SP 800-232 (final, August 2025): round constants
0xf0 - r*0x10 + r for r = 0..11, and rotations (19, 28), (61, 39), (1, 6), (10, 17),
(7, 41). Run from the repository root:

    python tools/gen_ascon.py
    stylua src
"""

import pathlib

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
TARGET = SOURCES / "Ascon.luau"

# (r1, r2) right-rotation amounts for lanes x0..x4 in the linear diffusion layer.
ROTATIONS = (
    (19, 28),
    (61, 39),
    (1, 6),
    (10, 17),
    (7, 41),
)


def to_bi(val: int) -> tuple[int, int]:
    """Split a 64-bit unsigned integer into (even_bits, odd_bits)."""
    even = 0
    odd = 0
    for i in range(32):
        even |= ((val >> (2 * i)) & 1) << i
        odd |= ((val >> (2 * i + 1)) & 1) << i
    return even, odd


def rot_expr(var_e: str, var_o: str, amount: int) -> tuple[str, str]:
    """Return (even_expr, odd_expr) for ROR64((var_e, var_o), amount)."""
    amount %= 64
    if amount % 2 == 0:
        shift = amount // 2
        return (
            f"rrotate({var_e}, {shift})" if shift else var_e,
            f"rrotate({var_o}, {shift})" if shift else var_o,
        )
    shift_e = (amount - 1) // 2
    shift_o = (amount + 1) // 2
    return (
        f"rrotate({var_o}, {shift_e})" if shift_e else var_o,
        f"rrotate({var_e}, {shift_o})" if shift_o else var_e,
    )


def emit_round(r: int) -> list[str]:
    rc = 0xF0 - r * 0x10 + r
    rc_e, rc_o = to_bi(rc)
    lines = [
        f"\t-- round {r} (rc = 0x{rc:02x})",
        f"\tx2e = bxor(x2e, 0x{rc_e:02x})",
        f"\tx2o = bxor(x2o, 0x{rc_o:02x})",
        # Affine pre-S-box
        "\tx0e = bxor(x0e, x4e)",
        "\tx0o = bxor(x0o, x4o)",
        "\tx4e = bxor(x4e, x3e)",
        "\tx4o = bxor(x4o, x3o)",
        "\tx2e = bxor(x2e, x1e)",
        "\tx2o = bxor(x2o, x1o)",
        # Chi S-box (bitsliced across even and odd halves)
        "\tt0e = bxor(x0e, band(bnot(x1e), x2e))",
        "\tt0o = bxor(x0o, band(bnot(x1o), x2o))",
        "\tt2e = bxor(x2e, band(bnot(x3e), x4e))",
        "\tt2o = bxor(x2o, band(bnot(x3o), x4o))",
        "\tt4e = bxor(x4e, band(bnot(x0e), x1e))",
        "\tt4o = bxor(x4o, band(bnot(x0o), x1o))",
        "\tt1e = bxor(x1e, band(bnot(x2e), x3e))",
        "\tt1o = bxor(x1o, band(bnot(x2o), x3o))",
        "\tt3e = bxor(x3e, band(bnot(x4e), x0e))",
        "\tt3o = bxor(x3o, band(bnot(x4o), x0o))",
        # Affine post-S-box (inversion of lane 2 deferred across linear layer)
        "\tt1e = bxor(t1e, t0e)",
        "\tt1o = bxor(t1o, t0o)",
        "\tt3e = bxor(t3e, t2e)",
        "\tt3o = bxor(t3o, t2o)",
        "\tt0e = bxor(t0e, t4e)",
        "\tt0o = bxor(t0o, t4o)",
    ]
    # Linear diffusion layer
    for lane, (r1, r2) in enumerate(ROTATIONS):
        te, to = f"t{lane}e", f"t{lane}o"
        a1e, a1o = rot_expr(te, to, r1)
        a2e, a2o = rot_expr(te, to, r2)
        if lane == 2:
            lines.append(f"\tx2e = bnot(bxor({te}, {a1e}, {a2e}))")
            lines.append(f"\tx2o = bnot(bxor({to}, {a1o}, {a2o}))")
        else:
            lines.append(f"\tx{lane}e = bxor({te}, {a1e}, {a2e})")
            lines.append(f"\tx{lane}o = bxor({to}, {a1o}, {a2o})")
    return lines


def emit_permutation(name: str, rounds: int) -> str:
    start = 12 - rounds
    lines = [
        f"local function {name}(state: buffer)",
        "\tlocal x0e, x0o = readu32(state, 0), readu32(state, 4)",
        "\tlocal x1e, x1o = readu32(state, 8), readu32(state, 12)",
        "\tlocal x2e, x2o = readu32(state, 16), readu32(state, 20)",
        "\tlocal x3e, x3o = readu32(state, 24), readu32(state, 28)",
        "\tlocal x4e, x4o = readu32(state, 32), readu32(state, 36)",
        "\tlocal t0e, t0o, t1e, t1o, t2e, t2o, t3e, t3o, t4e, t4o",
    ]
    for r in range(start, 12):
        lines.extend(emit_round(r))
    lines += [
        "\twriteu32(state, 0, x0e)",
        "\twriteu32(state, 4, x0o)",
        "\twriteu32(state, 8, x1e)",
        "\twriteu32(state, 12, x1o)",
        "\twriteu32(state, 16, x2e)",
        "\twriteu32(state, 20, x2o)",
        "\twriteu32(state, 24, x3e)",
        "\twriteu32(state, 28, x3o)",
        "\twriteu32(state, 32, x4e)",
        "\twriteu32(state, 36, x4o)",
        "end",
    ]
    return "\n".join(lines) + "\n"


def replace_region(text: str, name: str, body: str) -> str:
    begin = f"-- BEGIN GENERATED: tools/gen_ascon.py {name}\n"
    end = "-- END GENERATED\n"
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return head + begin + body + end + tail


def main() -> None:
    text = TARGET.read_text(encoding="utf-8")
    text = replace_region(text, "p12", emit_permutation("p12", 12))
    text = replace_region(text, "p8", emit_permutation("p8", 8))
    TARGET.write_text(text, encoding="utf-8", newline="\n")
    print("p12 (12 rounds), p8 (8 rounds)")


if __name__ == "__main__":
    main()

"""Regenerate the unrolled AES CTR kernels in src/AesGcm.luau.

The first two rounds share the counter-invariant work across a 256-counter page.
Subsequent rounds alternate between two halves of the state buffer, so ShiftRows
can read bytes directly while MixColumns writes little-endian words.

    python tools/gen_aes.py
    stylua src/AesGcm.luau
"""

import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "AesGcm.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_aes.py\n"
END = "-- END GENERATED\n"
ROUND_COUNTS = {"xorBlocks128": 10, "xorBlocks192": 12, "xorBlocks256": 14}


def lookup(word: str, row: int) -> str:
    """Load a T-table entry using a byte taken from a little-endian word."""
    shift = 8 * row - 2
    shifted = f"rshift({word}, {shift})" if shift > 0 else f"lshift({word}, {-shift})"
    return f"readu32(t{row}, band({shifted}, 0x3fc))"


def state_byte(base: int, column: int, row: int) -> str:
    # ShiftRows reads row r from the column r places to the right.
    return f"readu8(state, {base + 4 * ((column + row) % 4) + row})"


def round_lines(number: int, source: int, target: int) -> list[str]:
    lines = ["\t\t\twriteu8(state, barrier, 0)"]
    for column in range(4):
        terms = [f"readu32(t{row}, lshift({state_byte(source, column, row)}, 2))" for row in range(4)]
        terms.append(f"readu32(rk, {16 * number + 4 * column})")
        lines.append(f"\t\t\twriteu32(state, {target + 4 * column}, bxor({', '.join(terms)}))")
    return lines


def final_lines(source: int) -> list[str]:
    lines = []
    for column in range(4):
        parts = [f"readu8(sbox, {state_byte(source, column, row)})" for row in range(4)]
        shifted = [parts[0], *(f"lshift({part}, {8 * row})" for row, part in enumerate(parts) if row)]
        lines.append(f"\t\t\tlocal e{column} = bor({', '.join(shifted)})")
    for column in range(4):
        offset = 4 * column
        origin = f"bor(inOffset + {offset}, 0)" if offset else "inOffset"
        lines.append(f"\t\t\tlocal c{column} = bxor(readu32(input, {origin}), e{column}, l{column})")
    for column in range(4):
        offset = 4 * column
        target = f"bor(outOffset + {offset}, 0)" if offset else "outOffset"
        lines.append(f"\t\t\twriteu32(output, {target}, c{column})")
    return lines


def ctr_function(name: str, rounds: int) -> list[str]:
    last = rounds * 16
    lines = [
        f"local function {name}(",
        "\trk: buffer,",
        "\tnonce: buffer,",
        "\tcounter: number,",
        "\tinput: buffer,",
        "\tinOffset: number,",
        "\toutput: buffer,",
        "\toutOffset: number,",
        "\tblocks: number",
        ")",
        "\tlocal t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX",
        "\tlocal state = STATE_SCRATCH",
        "\t-- A write beyond both round states limits live loads in Luau's native compiler.",
        "\tlocal barrier = 32 + readu8(BAR_ZERO, 0)",
        f"\tlocal l0, l1 = readu32(rk, {last}), readu32(rk, {last + 4})",
        f"\tlocal l2, l3 = readu32(rk, {last + 8}), readu32(rk, {last + 12})",
        "\tlocal n0 = bxor(readu32(nonce, 0), readu32(rk, 0))",
        "\tlocal n1 = bxor(readu32(nonce, 4), readu32(rk, 4))",
        "\tlocal n2 = bxor(readu32(nonce, 8), readu32(rk, 8))",
        "\tlocal k3 = readu32(rk, 12)",
        "\tlocal k3top = rshift(k3, 24)",
        "\tlocal block = counter",
        "\tlocal stop = counter + blocks",
        "\twhile block < stop do",
        "\t\tlocal pageTop = bor(block, 0xff) + 1",
        "\t\tlocal pageEnd = if pageTop < stop then pageTop else stop",
        "\t\t-- The low counter byte is the high byte of the little-endian word.",
        "\t\t-- Only p0 and one term in each q column depend on that byte.",
        "\t\tlocal s3p = bxor(k3, byteswap(band(block, 0xffffff00)))",
        f"\t\tlocal p0base = bxor({lookup('n0', 0)}, {lookup('n1', 1)}, {lookup('n2', 2)}, readu32(rk, 16))",
        f"\t\tlocal p1 = bxor({lookup('n1', 0)}, {lookup('n2', 1)}, {lookup('s3p', 2)}, {lookup('n0', 3)}, readu32(rk, 20))",
        f"\t\tlocal p2 = bxor({lookup('n2', 0)}, {lookup('s3p', 1)}, {lookup('n0', 2)}, {lookup('n1', 3)}, readu32(rk, 24))",
        f"\t\tlocal p3 = bxor({lookup('s3p', 0)}, {lookup('n0', 1)}, {lookup('n1', 2)}, {lookup('n2', 3)}, readu32(rk, 28))",
        f"\t\tlocal q0base = bxor({lookup('p1', 1)}, {lookup('p2', 2)}, {lookup('p3', 3)}, readu32(rk, 32))",
        f"\t\tlocal q1base = bxor({lookup('p1', 0)}, {lookup('p2', 1)}, {lookup('p3', 2)}, readu32(rk, 36))",
        f"\t\tlocal q2base = bxor({lookup('p2', 0)}, {lookup('p3', 1)}, {lookup('p1', 3)}, readu32(rk, 40))",
        f"\t\tlocal q3base = bxor({lookup('p3', 0)}, {lookup('p1', 2)}, {lookup('p2', 3)}, readu32(rk, 44))",
        "\t\tfor ctr = block, pageEnd - 1 do",
        "\t\t\tlocal lo = lshift(bxor(k3top, band(ctr, 0xff)), 2)",
        "\t\t\tlocal r0 = bxor(p0base, readu32(t3, lo))",
        f"\t\t\twriteu32(state, 0, bxor(q0base, {lookup('r0', 0)}))",
        f"\t\t\twriteu32(state, 4, bxor(q1base, {lookup('r0', 3)}))",
        f"\t\t\twriteu32(state, 8, bxor(q2base, {lookup('r0', 2)}))",
        f"\t\t\twriteu32(state, 12, bxor(q3base, {lookup('r0', 1)}))",
    ]
    source, target = 0, 16
    for number in range(3, rounds):
        lines.extend(round_lines(number, source, target))
        source, target = target, source
    lines.extend(final_lines(source))
    lines += [
        "\t\t\tinOffset = bor(inOffset + 16, 0)",
        "\t\t\toutOffset = bor(outOffset + 16, 0)",
        "\t\tend",
        "\t\tblock = pageEnd",
        "\tend",
        "\tbuffer.fill(state, 0, 0)",
        "end",
    ]
    return lines


def main() -> None:
    kernels = "\n\n".join("\n".join(ctr_function(name, rounds)) for name, rounds in ROUND_COUNTS.items())
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + kernels + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"Generated {len(kernels.splitlines())} lines in src/AesGcm.luau")


if __name__ == "__main__":
    main()

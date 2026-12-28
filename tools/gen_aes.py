"""Regenerates the unrolled AES CTR kernels in src/AesGcm.luau.

Produces specialized 10-, 12- and 14-round functions (AES-128, AES-192, AES-256) that
cache the counter-invariant parts of rounds 1 and 2 per 256-block page, leaving only
5 T-table lookups for those two rounds. All T-table and S-box indices remain 8 bits.
Run from the repository root:

    python tools/gen_aes.py
    stylua src/AesGcm.luau
"""

import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "AesGcm.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_aes.py\n"
END = "-- END GENERATED\n"


def byte(word: str, position: int, scale: int) -> str:
    """Byte `position` of a big-endian word, times `scale` (1 or 4)."""
    shift = 24 - 8 * position - (2 if scale == 4 else 0)
    shifted = f"rshift({word}, {shift})" if shift > 0 else f"lshift({word}, {-shift})" if shift < 0 else word
    if scale == 1 and position == 0:
        return shifted
    return f"band({shifted}, {'0x3fc' if scale == 4 else '0xff'})"


def round_lines(number: int, indent: str = "\t\t\t") -> list[str]:
    lines = [f"{indent}do"]
    for column in range(4):
        # ShiftRows takes byte r of an output column from the column r places on.
        lookups = [f"readu32(t{r}, {byte(f's{(column + r) % 4}', r, 4)})" for r in range(4)]
        target = f"local r{column}" if column < 3 else "s3"
        lines.append(f"{indent}\t{target} = bxor({', '.join(lookups)}, readu32(rk, {16 * number + 4 * column}))")
    lines.append(f"{indent}\ts0, s1, s2 = r0, r1, r2")
    lines.append(f"{indent}end")
    return lines


def final_lines(indent: str = "\t\t\t") -> list[str]:
    lines = []
    for column in range(4):
        parts = [f"readu8(sbox, {byte(f's{(column + r) % 4}', r, 1)})" for r in range(4)]
        shifted = [parts[0], *(f"lshift({part}, {8 * r})" for r, part in enumerate(parts) if r)]
        lines.append(f"{indent}local e{column} = bor({', '.join(shifted)})")
    return lines


def ctr_function(name: str, rounds: int, bar_every: int = 3) -> list[str]:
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
        f"\tlocal l0, l1 = byteswap(readu32(rk, {last})), byteswap(readu32(rk, {last + 4}))",
        f"\tlocal l2, l3 = byteswap(readu32(rk, {last + 8})), byteswap(readu32(rk, {last + 12}))",
        "\tlocal n0 = bxor(byteswap(readu32(nonce, 0)), readu32(rk, 0))",
        "\tlocal n1 = bxor(byteswap(readu32(nonce, 4)), readu32(rk, 4))",
        "\tlocal n2 = bxor(byteswap(readu32(nonce, 8)), readu32(rk, 8))",
        "\tlocal k3 = readu32(rk, 12)",
        "\tlocal k3low = band(k3, 0xff)",
        # Writing to this dynamic offset (always byte 240, past all round keys) keeps Luau's
        # register allocator from holding repeated round-key reads live across the block.
        "\tlocal bar = 240 + readu8(BAR_ZERO, 0)",
        "\tlocal block = counter",
        "\tlocal stop = counter + blocks",
        "\twhile block < stop do",
        "\t\tlocal pageTop = bor(block, 0xff) + 1",
        "\t\tlocal pageEnd = if pageTop < stop then pageTop else stop",
        "\t\t-- Within a 256-block page only the low byte of s3 changes, so round 1 columns",
        "\t\t-- p1..p3 and 12 of the 16 round 2 lookups stay constant for the whole page.",
        "\t\tlocal s3p = bxor(k3, band(block, 0xffffff00))",
        f"\t\tlocal p0base = bxor(readu32(t0, {byte('n0', 0, 4)}), readu32(t1, {byte('n1', 1, 4)}), readu32(t2, {byte('n2', 2, 4)}), readu32(rk, 16))",
        f"\t\tlocal p1 = bxor(readu32(t0, {byte('n1', 0, 4)}), readu32(t1, {byte('n2', 1, 4)}), readu32(t2, {byte('s3p', 2, 4)}), readu32(t3, {byte('n0', 3, 4)}), readu32(rk, 20))",
        f"\t\tlocal p2 = bxor(readu32(t0, {byte('n2', 0, 4)}), readu32(t1, {byte('s3p', 1, 4)}), readu32(t2, {byte('n0', 2, 4)}), readu32(t3, {byte('n1', 3, 4)}), readu32(rk, 24))",
        f"\t\tlocal p3 = bxor(readu32(t0, {byte('s3p', 0, 4)}), readu32(t1, {byte('n0', 1, 4)}), readu32(t2, {byte('n1', 2, 4)}), readu32(t3, {byte('n2', 3, 4)}), readu32(rk, 28))",
        f"\t\tlocal q0base = bxor(readu32(t1, {byte('p1', 1, 4)}), readu32(t2, {byte('p2', 2, 4)}), readu32(t3, {byte('p3', 3, 4)}), readu32(rk, 32))",
        f"\t\tlocal q1base = bxor(readu32(t0, {byte('p1', 0, 4)}), readu32(t1, {byte('p2', 1, 4)}), readu32(t2, {byte('p3', 2, 4)}), readu32(rk, 36))",
        f"\t\tlocal q2base = bxor(readu32(t0, {byte('p2', 0, 4)}), readu32(t1, {byte('p3', 1, 4)}), readu32(t3, {byte('p1', 3, 4)}), readu32(rk, 40))",
        f"\t\tlocal q3base = bxor(readu32(t0, {byte('p3', 0, 4)}), readu32(t2, {byte('p1', 2, 4)}), readu32(t3, {byte('p2', 3, 4)}), readu32(rk, 44))",
        "\t\tfor ctr = block, pageEnd - 1 do",
        "\t\t\tlocal lo = lshift(bxor(k3low, band(ctr, 0xff)), 2)",
        "\t\t\tlocal r0 = bxor(p0base, readu32(t3, lo))",
        f"\t\t\tlocal s0 = bxor(q0base, readu32(t0, {byte('r0', 0, 4)}))",
        f"\t\t\tlocal s1 = bxor(q1base, readu32(t3, {byte('r0', 3, 4)}))",
        f"\t\t\tlocal s2 = bxor(q2base, readu32(t2, {byte('r0', 2, 4)}))",
        f"\t\t\tlocal s3 = bxor(q3base, readu32(t1, {byte('r0', 1, 4)}))",
    ]
    for rnd in range(3, rounds):
        if bar_every > 0 and (rnd - 3) % bar_every == 0:
            lines.append("\t\t\twriteu8(rk, bar, 0)")
        lines.extend(round_lines(rnd))
    lines.extend(final_lines())
    lines += [
        "\t\t\twriteu32(output, outOffset, bxor(readu32(input, inOffset), e0, l0))",
        "\t\t\twriteu32(output, outOffset + 4, bxor(readu32(input, inOffset + 4), e1, l1))",
        "\t\t\twriteu32(output, outOffset + 8, bxor(readu32(input, inOffset + 8), e2, l2))",
        "\t\t\twriteu32(output, outOffset + 12, bxor(readu32(input, inOffset + 12), e3, l3))",
        "\t\t\tinOffset += 16",
        "\t\t\toutOffset += 16",
        "\t\tend",
        "\t\tblock = pageEnd",
        "\tend",
        "end",
    ]
    return lines


def main() -> None:
    lines: list[str] = []
    for name, rounds in (("xorBlocks128", 10), ("xorBlocks192", 12), ("xorBlocks256", 14)):
        if lines:
            lines.append("")
        lines.extend(ctr_function(name, rounds))

    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(lines) + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"Generated {len(lines)} lines in src/AesGcm.luau")


if __name__ == "__main__":
    main()

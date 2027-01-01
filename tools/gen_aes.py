"""Regenerate the unified unrolled AES CTR kernels in src/AesGcm.luau and src/AesGcmInterpreted.luau.

The first two rounds share the counter-invariant work across a 256-counter page.
Subsequent rounds alternate between two halves of W_SCRATCH (bytes 0..31), so ShiftRows
can read bytes directly while MixColumns writes little-endian words. Round keys live in
W_SCRATCH[32..271], and the native kernel also holds the six page-context words in
W_SCRATCH[272..295] so register pressure stays low.

All three key sizes (AES-128, AES-192, AES-256) share rounds 1..9 in one function per
module because rounds 10, 12 and 14 are all even, so the state is always in W_SCRATCH[16..31]
entering the tail. The native kernel tail-duplicates the final round per key size so every
round-key offset stays constant and AES-256 has no branch merge before the final round.

    python tools/gen_aes.py
    stylua src/AesGcm.luau src/AesGcmInterpreted.luau
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
NATIVE_SOURCE = ROOT / "src" / "AesGcm.luau"
INTERP_SOURCE = ROOT / "src" / "AesGcmInterpreted.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_aes.py\n"
END = "-- END GENERATED\n"


def lookup(word: str, row: int) -> str:
    """Load a T-table entry using a byte taken from a little-endian word."""
    shift = 8 * row - 2
    shifted = f"rshift({word}, {shift})" if shift > 0 else f"lshift({word}, {-shift})"
    return f"readu32(t{row}, band({shifted}, 0x3fc))"


def state_byte(base: int, column: int, row: int) -> str:
    # ShiftRows reads row r from the column r places to the right.
    return f"readu8(w, {base + 4 * ((column + row) % 4) + row})"


def bxor_left(terms: list[str]) -> str:
    """Left-associative nested 2-arg bxor keeps Luau x64 native codegen inline and low-spill."""
    expr = terms[0]
    for term in terms[1:]:
        expr = f"bxor({expr}, {term})"
    return expr


def bor_left(terms: list[str]) -> str:
    expr = terms[0]
    for term in terms[1:]:
        expr = f"bor({expr}, {term})"
    return expr


def native_round_lines(number: int, source: int, target: int, indent: str = "\t\t\t") -> list[str]:
    lines = []
    rk_base = 32 + 16 * number
    for column in range(4):
        terms = [f"readu32(w, {rk_base + 4 * column})"]
        terms.extend(f"readu32(t{row}, lshift({state_byte(source, column, row)}, 2))" for row in range(4))
        lines.append(f"{indent}writeu32(w, {target + 4 * column}, {bxor_left(terms)})")
    return lines


def native_final_lines(rounds: int, source: int, indent: str = "\t\t\t\t") -> list[str]:
    lines = []
    rk_last = 32 + 16 * rounds
    for column in range(4):
        parts = [f"readu8(sbox, {state_byte(source, column, row)})" for row in range(4)]
        shifted = [parts[0], *(f"lshift({part}, {8 * row})" for row, part in enumerate(parts) if row)]
        e = bor_left(shifted)
        k = f"readu32(w, {rk_last + 4 * column})"
        off = f"bor(offset + {4 * column}, 0)" if column else "offset"
        lines.append(f"{indent}writeu32(output, {off}, bxor(bxor(readu32(input, {off}), {k}), {e}))")
    return lines


def native_ctr_function() -> list[str]:
    lines = [
        "local function xorBlocksNative(",
        "\tw: buffer,",
        "\tlast: number,",
        "\tnonce: buffer,",
        "\tcounter: number,",
        "\tinput: buffer,",
        "\toutput: buffer,",
        "\tblocks: number",
        ")",
        "\tlocal t0, t1, t2, t3, sbox = T0, T1, T2, T3, SBOX",
        "\tlocal n0 = bxor(readu32(nonce, 0), readu32(w, 32))",
        "\tlocal n1 = bxor(readu32(nonce, 4), readu32(w, 36))",
        "\tlocal n2 = bxor(readu32(nonce, 8), readu32(w, 40))",
        "\tlocal k3 = readu32(w, 44)",
        "\twriteu32(w, 292, rshift(k3, 24))",
        "\tlocal offset = 0",
        "\tlocal block = counter",
        "\tlocal stop = counter + blocks",
        "\twhile block < stop do",
        "\t\t-- Keep the loop position exact past 2^32. Only the AES input wraps.",
        "\t\tlocal lowStart = band(block, 0xff)",
        "\t\tlocal pageTop = block + 256 - lowStart",
        "\t\tlocal pageEnd = if pageTop < stop then pageTop else stop",
        "\t\t-- The low counter byte is the high byte of the little-endian word.",
        "\t\t-- Only p0 and one term in each q column depend on that byte.",
        "\t\tlocal s3p = bxor(k3, byteswap(band(block, 0xffffff00)))",
        f"\t\tlocal p0base = {bxor_left(['readu32(w, 48)', lookup('n0', 0), lookup('n1', 1), lookup('n2', 2)])}",
        f"\t\tlocal p1 = {bxor_left(['readu32(w, 52)', lookup('n1', 0), lookup('n2', 1), lookup('s3p', 2), lookup('n0', 3)])}",
        f"\t\tlocal p2 = {bxor_left(['readu32(w, 56)', lookup('n2', 0), lookup('s3p', 1), lookup('n0', 2), lookup('n1', 3)])}",
        f"\t\tlocal p3 = {bxor_left(['readu32(w, 60)', lookup('s3p', 0), lookup('n0', 1), lookup('n1', 2), lookup('n2', 3)])}",
        "\t\twriteu32(w, 272, p0base)",
        f"\t\twriteu32(w, 276, {bxor_left(['readu32(w, 64)', lookup('p1', 1), lookup('p2', 2), lookup('p3', 3)])})",
        f"\t\twriteu32(w, 280, {bxor_left(['readu32(w, 68)', lookup('p1', 0), lookup('p2', 1), lookup('p3', 2)])})",
        f"\t\twriteu32(w, 284, {bxor_left(['readu32(w, 72)', lookup('p2', 0), lookup('p3', 1), lookup('p1', 3)])})",
        f"\t\twriteu32(w, 288, {bxor_left(['readu32(w, 76)', lookup('p3', 0), lookup('p1', 2), lookup('p2', 3)])})",
        "\t\tlocal lowEnd = lowStart + (pageEnd - block) - 1",
        "\t\tfor low = lowStart, lowEnd do",
        "\t\t\tlocal lo = lshift(bxor(readu32(w, 292), low), 2)",
        "\t\t\tlocal r0 = bxor(readu32(w, 272), readu32(t3, lo))",
        f"\t\t\twriteu32(w, 0, bxor(readu32(w, 276), {lookup('r0', 0)}))",
        f"\t\t\twriteu32(w, 4, bxor(readu32(w, 280), {lookup('r0', 3)}))",
        f"\t\t\twriteu32(w, 8, bxor(readu32(w, 284), {lookup('r0', 2)}))",
        f"\t\t\twriteu32(w, 12, bxor(readu32(w, 288), {lookup('r0', 1)}))",
    ]
    source, target = 0, 16
    for number in range(3, 10):
        lines.extend(native_round_lines(number, source, target))
        source, target = target, source
    assert source == 16
    lines.append("\t\t\tif last == 224 then")
    lines.extend(native_round_lines(10, 16, 0, "\t\t\t\t"))
    lines.extend(native_round_lines(11, 0, 16, "\t\t\t\t"))
    lines.extend(native_round_lines(12, 16, 0, "\t\t\t\t"))
    lines.extend(native_round_lines(13, 0, 16, "\t\t\t\t"))
    lines.extend(native_final_lines(14, 16, "\t\t\t\t"))
    lines.append("\t\t\telseif last == 160 then")
    lines.extend(native_final_lines(10, 16, "\t\t\t\t"))
    lines.append("\t\t\telse")
    lines.extend(native_round_lines(10, 16, 0, "\t\t\t\t"))
    lines.extend(native_round_lines(11, 0, 16, "\t\t\t\t"))
    lines.extend(native_final_lines(12, 16, "\t\t\t\t"))
    lines.append("\t\t\tend")
    lines += [
        "\t\t\toffset = bor(offset + 16, 0)",
        "\t\tend",
        "\t\tblock = pageEnd",
        "\tend",
        "\twritef64(w, 0, 0)",
        "\twritef64(w, 8, 0)",
        "\twritef64(w, 16, 0)",
        "\twritef64(w, 24, 0)",
        "\twritef64(w, 272, 0)",
        "\twritef64(w, 280, 0)",
        "\twritef64(w, 288, 0)",
        "end",
    ]
    return lines


def interp_round_lines(number: int, source: int, target: int, indent: str = "\t\t\t") -> list[str]:
    lines = []
    rk_base = 32 + 16 * number
    for column in range(4):
        terms = [f"readu32(t{row}, lshift({state_byte(source, column, row)}, 2))" for row in range(4)]
        terms.append(f"readu32(w, {rk_base + 4 * column})")
        lines.append(f"{indent}writeu32(w, {target + 4 * column}, bxor({', '.join(terms)}))")
    return lines


def interp_final_lines(source: int) -> list[str]:
    lines = []
    for column in range(4):
        parts = [f"readu8(sbox, {state_byte(source, column, row)})" for row in range(4)]
        shifted = [parts[0], *(f"lshift({part}, {8 * row})" for row, part in enumerate(parts) if row)]
        lines.append(f"\t\t\tlocal e{column} = bor({', '.join(shifted)})")
    for column in range(4):
        off = f"offset + {4 * column}" if column else "offset"
        lines.append(f"\t\t\twriteu32(output, {off}, bxor(readu32(input, {off}), e{column}, l{column}))")
    return lines


def interp_ctr_function() -> list[str]:
    lines = [
        "local function xorBlocks(",
        "\tw: buffer,",
        "\tlast: number,",
        "\tt0: buffer,",
        "\tt1: buffer,",
        "\tt2: buffer,",
        "\tt3: buffer,",
        "\tsbox: buffer,",
        "\tnonce: buffer,",
        "\tcounter: number,",
        "\tinput: buffer,",
        "\toutput: buffer,",
        "\tblocks: number",
        ")",
        "\tlocal rkLast = last + 32",
        "\tlocal l0, l1 = readu32(w, rkLast), readu32(w, rkLast + 4)",
        "\tlocal l2, l3 = readu32(w, rkLast + 8), readu32(w, rkLast + 12)",
        "\tlocal n0 = bxor(readu32(nonce, 0), readu32(w, 32))",
        "\tlocal n1 = bxor(readu32(nonce, 4), readu32(w, 36))",
        "\tlocal n2 = bxor(readu32(nonce, 8), readu32(w, 40))",
        "\tlocal k3 = readu32(w, 44)",
        "\tlocal k3top = rshift(k3, 24)",
        "\tlocal offset = 0",
        "\tlocal block = counter",
        "\tlocal stop = counter + blocks",
        "\twhile block < stop do",
        "\t\t-- Keep the loop position exact past 2^32. Only the AES input wraps.",
        "\t\tlocal lowStart = band(block, 0xff)",
        "\t\tlocal pageTop = block + 256 - lowStart",
        "\t\tlocal pageEnd = if pageTop < stop then pageTop else stop",
        "\t\tlocal s3p = bxor(k3, byteswap(band(block, 0xffffff00)))",
        f"\t\tlocal p0base = bxor({lookup('n0', 0)}, {lookup('n1', 1)}, {lookup('n2', 2)}, readu32(w, 48))",
        f"\t\tlocal p1 = bxor({lookup('n1', 0)}, {lookup('n2', 1)}, {lookup('s3p', 2)}, {lookup('n0', 3)}, readu32(w, 52))",
        f"\t\tlocal p2 = bxor({lookup('n2', 0)}, {lookup('s3p', 1)}, {lookup('n0', 2)}, {lookup('n1', 3)}, readu32(w, 56))",
        f"\t\tlocal p3 = bxor({lookup('s3p', 0)}, {lookup('n0', 1)}, {lookup('n1', 2)}, {lookup('n2', 3)}, readu32(w, 60))",
        f"\t\tlocal q0base = bxor({lookup('p1', 1)}, {lookup('p2', 2)}, {lookup('p3', 3)}, readu32(w, 64))",
        f"\t\tlocal q1base = bxor({lookup('p1', 0)}, {lookup('p2', 1)}, {lookup('p3', 2)}, readu32(w, 68))",
        f"\t\tlocal q2base = bxor({lookup('p2', 0)}, {lookup('p3', 1)}, {lookup('p1', 3)}, readu32(w, 72))",
        f"\t\tlocal q3base = bxor({lookup('p3', 0)}, {lookup('p1', 2)}, {lookup('p2', 3)}, readu32(w, 76))",
        "\t\tlocal lowEnd = lowStart + (pageEnd - block) - 1",
        "\t\tfor low = lowStart, lowEnd do",
        "\t\t\tlocal lo = lshift(bxor(k3top, low), 2)",
        "\t\t\tlocal r0 = bxor(p0base, readu32(t3, lo))",
        f"\t\t\twriteu32(w, 0, bxor(q0base, {lookup('r0', 0)}))",
        f"\t\t\twriteu32(w, 4, bxor(q1base, {lookup('r0', 3)}))",
        f"\t\t\twriteu32(w, 8, bxor(q2base, {lookup('r0', 2)}))",
        f"\t\t\twriteu32(w, 12, bxor(q3base, {lookup('r0', 1)}))",
    ]
    source, target = 0, 16
    for number in range(3, 10):
        lines.extend(interp_round_lines(number, source, target))
        source, target = target, source
    assert source == 16
    lines.append("\t\t\tif last > 160 then")
    lines.extend(interp_round_lines(10, 16, 0, "\t\t\t\t"))
    lines.extend(interp_round_lines(11, 0, 16, "\t\t\t\t"))
    lines.append("\t\t\t\tif last == 224 then")
    lines.extend(interp_round_lines(12, 16, 0, "\t\t\t\t\t"))
    lines.extend(interp_round_lines(13, 0, 16, "\t\t\t\t\t"))
    lines.append("\t\t\t\tend")
    lines.append("\t\t\tend")
    lines.extend(interp_final_lines(16))
    lines += [
        "\t\t\toffset += 16",
        "\t\tend",
        "\t\tblock = pageEnd",
        "\tend",
        "\tbuffer.fill(w, 0, 0, 32)",
        "end",
    ]
    return lines


def replace_region(path: pathlib.Path, kernels: str) -> None:
    head, rest = path.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    path.write_text(head + BEGIN + kernels + "\n" + END + tail, encoding="utf-8", newline="\n")


def main() -> None:
    native_kernels = "\n".join(native_ctr_function())
    interp_kernels = "\n".join(interp_ctr_function())
    replace_region(NATIVE_SOURCE, native_kernels)
    replace_region(INTERP_SOURCE, interp_kernels)
    print(
        f"Generated {len(native_kernels.splitlines())} lines in src/AesGcm.luau "
        f"and {len(interp_kernels.splitlines())} lines in src/AesGcmInterpreted.luau"
    )


if __name__ == "__main__":
    main()

"""Generate the unrolled GHASH routines in src/AesGcm.luau and src/AesGcmInterpreted.luau.

Run python tools/gen_ghash.py and stylua src/AesGcm.luau src/AesGcmInterpreted.luau after changes.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "src" / "AesGcm.luau"
INTERP_SOURCE = ROOT / "src" / "AesGcmInterpreted.luau"
PLANES = range(4)
PLANE_TYPES = ", ".join(f"p{lane}: buffer" for lane in PLANES)
ACCUMULATORS = "y0: number, y1: number, y2: number, y3: number"
RESULT_TYPES = "(number, number, number, number)"


def short_products() -> str:
    lines = [
        f"local function buildShortMultiples({PLANE_TYPES}, h0: number, h1: number, h2: number, h3: number, groups: number)",
        "\tlocal v0, v1, v2, v3 = h0, h1, h2, h3",
        "\tfor group = 0, (groups - 1) * 64, 64 do",
    ]
    for bit in (8, 4, 2, 1):
        basis = ", ".join(f"b{bit}_{lane}" for lane in PLANES)
        lines.append(f"\t\tlocal {basis} = v0, v1, v2, v3")
        lines.append("\t\tv0, v1, v2, v3 = mulX(v0, v1, v2, v3)")
    for lane in PLANES:
        lines.append(f"\t\twriteu32(p{lane}, group, 0)")
        for nibble in range(1, 16):
            terms = [f"b{bit}_{lane}" for bit in (8, 4, 2, 1) if nibble & bit]
            value = terms[0] if len(terms) == 1 else f"bxor({', '.join(terms)})"
            lines.append(f"\t\twriteu32(p{lane}, group + {nibble * 4}, {value})")
    lines.extend(("\tend", "end"))
    return "\n".join(lines)


def short_blocks() -> str:
    lines = [
        f"local function absorbShoup({PLANE_TYPES}, {ACCUMULATORS}, data: buffer, offset: number, blocks: number): {RESULT_TYPES}",
        "\tlocal reduce = REDUCE",
        "\tfor at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do",
        "\t\tlocal z0, z1, z2, z3 = 0, 0, 0, 0",
    ]
    for lane in reversed(PLANES):
        at = f"at + {lane * 4}" if lane else "at"
        decl = "local w" if lane == 3 else "w"
        lines.extend((
            f"\t\t{decl} = bxor(y{lane}, byteswap(readu32(data, {at})))",
            "\t\tfor shift = 0, 24, 8 do",
            "\t\t\tlocal byte = rshift(w, shift)",
            "\t\t\tlocal hi = band(rshift(byte, 2), 0x3c)",
            "\t\t\tlocal lo = band(lshift(byte, 2), 0x3c) + 64",
            "\t\t\tlocal highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))",
            "\t\t\tlocal lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))",
        ))
        for j in range(3, 0, -1):
            lines.append(f"\t\t\tz{j} = bxor(rshift(z{j}, 8), lshift(z{j - 1}, 24), readu32(p{j}, hi), readu32(p{j}, lo))")
        lines.extend((
            "\t\t\tz0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))",
            "\t\tend",
        ))
    lines.extend(("\t\ty0, y1, y2, y3 = z0, z1, z2, z3", "\tend", "\treturn y0, y1, y2, y3", "end"))
    return "\n".join(lines)


def nibbles_native() -> str:
    """32-group 4-bit LE nibble table (8 KiB) with peeled last block and 2-arg bxor for native x64."""
    def body(fuse_next: bool) -> list[str]:
        ls = []
        for i in range(16):
            ls.append(f"\t\t{'local b' if i == 0 else 'b'} = readu8(st, {i})")
            base = i * 512
            ehi = "band(b, 0xf0)" if base == 0 else f"bor(band(b, 0xf0), {base})"
            elo = f"bor(lshift(band(b, 0x0f), 4), {base + 256})"
            if i == 0:
                ls += [
                    f"\t\tlocal e = {ehi}",
                    "\t\tlocal z0 = readu32(p, e)",
                    "\t\tlocal z1 = readu32(p, bor(e + 4, 0))",
                    "\t\tlocal z2 = readu32(p, bor(e + 8, 0))",
                    "\t\tlocal z3 = readu32(p, bor(e + 12, 0))",
                ]
            else:
                ls += [
                    f"\t\te = {ehi}",
                    "\t\tz0 = bxor(z0, readu32(p, e))",
                    "\t\tz1 = bxor(z1, readu32(p, bor(e + 4, 0)))",
                    "\t\tz2 = bxor(z2, readu32(p, bor(e + 8, 0)))",
                    "\t\tz3 = bxor(z3, readu32(p, bor(e + 12, 0)))",
                ]
            ls.append(f"\t\te = {elo}")
            if i == 15:
                if fuse_next:
                    ls += [
                        "\t\twriteu32(st, 0, bxor(bxor(z0, readu32(p, e)), readu32(data, at)))",
                        "\t\twriteu32(st, 4, bxor(bxor(z1, readu32(p, bor(e + 4, 0))), readu32(data, at + 4)))",
                        "\t\twriteu32(st, 8, bxor(bxor(z2, readu32(p, bor(e + 8, 0))), readu32(data, at + 8)))",
                        "\t\twriteu32(st, 12, bxor(bxor(z3, readu32(p, bor(e + 12, 0))), readu32(data, at + 12)))",
                    ]
                else:
                    ls += [
                        "\t\twriteu32(st, 0, bxor(z0, readu32(p, e)))",
                        "\t\twriteu32(st, 4, bxor(z1, readu32(p, bor(e + 4, 0))))",
                        "\t\twriteu32(st, 8, bxor(z2, readu32(p, bor(e + 8, 0))))",
                        "\t\twriteu32(st, 12, bxor(z3, readu32(p, bor(e + 12, 0))))",
                    ]
            else:
                ls += [
                    "\t\tz0 = bxor(z0, readu32(p, e))",
                    "\t\tz1 = bxor(z1, readu32(p, bor(e + 4, 0)))",
                    "\t\tz2 = bxor(z2, readu32(p, bor(e + 8, 0)))",
                    "\t\tz3 = bxor(z3, readu32(p, bor(e + 12, 0)))",
                ]
        return ls

    lines = [
        "local function absorbNibbles(p: buffer, data: buffer, offset: number, blocks: number)",
        "\tlocal st = GHASH_ST",
        "\twriteu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))",
        "\twriteu32(st, 4, bxor(readu32(st, 4), readu32(data, bor(offset + 4, 0))))",
        "\twriteu32(st, 8, bxor(readu32(st, 8), readu32(data, bor(offset + 8, 0))))",
        "\twriteu32(st, 12, bxor(readu32(st, 12), readu32(data, bor(offset + 12, 0))))",
        "\tfor at = offset + BLOCK_SIZE, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do",
    ] + body(True) + ["\tend"] + [line[1:] for line in body(False)] + ["end"]
    return "\n".join(lines)


def half_shoup_native() -> str:
    """8-group 8-bit Half-Shoup LE byte table (32 KiB): 64 loads + one zero-table 64-bit reduction/block."""
    def step(byte_idx: int, base: int, first: bool) -> list[str]:
        idx = f"lshift(readu8(st, {byte_idx}), 4)" if base == 0 else f"bor(lshift(readu8(st, {byte_idx}), 4), {base})"
        e = f"local e = {idx}" if first else f"e = {idx}"
        if first:
            return [
                f"\t\t{e}",
                "\t\tlocal z0 = readu32(bytes, e)",
                "\t\tlocal z1 = readu32(bytes, bor(e + 4, 0))",
                "\t\tlocal z2 = readu32(bytes, bor(e + 8, 0))",
                "\t\tlocal z3 = readu32(bytes, bor(e + 12, 0))",
            ]
        return [
            f"\t\t{e}",
            "\t\tz0 = bxor(z0, readu32(bytes, e))",
            "\t\tz1 = bxor(z1, readu32(bytes, bor(e + 4, 0)))",
            "\t\tz2 = bxor(z2, readu32(bytes, bor(e + 8, 0)))",
            "\t\tz3 = bxor(z3, readu32(bytes, bor(e + 12, 0)))",
        ]

    def body(fuse_next: bool) -> list[str]:
        ls = []
        for i in range(8):
            ls.extend(step(8 + i, i * 4096, i == 0))
        # Multiply the lower-half product by x^64 in GF(2^128) (polynomial x^128 + x^7 + x^2 + x + 1).
        ls += [
            "\t\tlocal r2, r3 = byteswap(z2), byteswap(z3)",
            "\t\tz3 = z1",
            "\t\tz2 = bxor(z0, byteswap(bxor(bxor(lshift(r3, 31), lshift(r3, 30)), lshift(r3, 25))))",
            "\t\tz1 = byteswap(bxor(bxor(bxor(r3, rshift(r3, 1)), bxor(rshift(r3, 2), rshift(r3, 7))), bxor(bxor(lshift(r2, 31), lshift(r2, 30)), lshift(r2, 25))))",
            "\t\tz0 = byteswap(bxor(bxor(r2, rshift(r2, 1)), bxor(rshift(r2, 2), rshift(r2, 7))))",
        ]
        for i in range(7):
            ls.extend(step(i, i * 4096, False))
        ls.append("\t\te = bor(lshift(readu8(st, 7), 4), 28672)")
        if fuse_next:
            ls += [
                "\t\twriteu32(st, 0, bxor(bxor(z0, readu32(bytes, e)), readu32(data, at)))",
                "\t\twriteu32(st, 4, bxor(bxor(z1, readu32(bytes, bor(e + 4, 0))), readu32(data, at + 4)))",
                "\t\twriteu32(st, 8, bxor(bxor(z2, readu32(bytes, bor(e + 8, 0))), readu32(data, at + 8)))",
                "\t\twriteu32(st, 12, bxor(bxor(z3, readu32(bytes, bor(e + 12, 0))), readu32(data, at + 12)))",
            ]
        else:
            ls += [
                "\t\twriteu32(st, 0, bxor(z0, readu32(bytes, e)))",
                "\t\twriteu32(st, 4, bxor(z1, readu32(bytes, bor(e + 4, 0))))",
                "\t\twriteu32(st, 8, bxor(z2, readu32(bytes, bor(e + 8, 0))))",
                "\t\twriteu32(st, 12, bxor(z3, readu32(bytes, bor(e + 12, 0))))",
            ]
        return ls

    lines = [
        "local function absorbHalfShoup(bytes: buffer, data: buffer, offset: number, blocks: number)",
        "\tlocal st = GHASH_ST",
        "\twriteu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))",
        "\twriteu32(st, 4, bxor(readu32(st, 4), readu32(data, bor(offset + 4, 0))))",
        "\twriteu32(st, 8, bxor(readu32(st, 8), readu32(data, bor(offset + 8, 0))))",
        "\twriteu32(st, 12, bxor(readu32(st, 12), readu32(data, bor(offset + 12, 0))))",
        "\tfor at = offset + BLOCK_SIZE, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do",
    ] + body(True) + ["\tend"] + [line[1:] for line in body(False)] + ["end"]
    return "\n".join(lines)


def nibbles_interp() -> str:
    """32-group 4-bit LE nibble table with 5-arg bxor to minimize VM dispatches in the interpreter."""
    def body(fuse_next: bool) -> list[str]:
        ls = []
        for pair in range(0, 16, 2):
            b0 = f"readu8(st, {pair})"
            b1 = f"readu8(st, {pair + 1})"
            base0, base1 = pair * 512, (pair + 1) * 512
            e0 = f"band({b0}, 0xf0)" if base0 == 0 else f"bor(band({b0}, 0xf0), {base0})"
            e1 = f"bor(lshift(band({b0}, 0x0f), 4), {base0 + 256})"
            e2 = f"bor(band({b1}, 0xf0), {base1})"
            e3 = f"bor(lshift(band({b1}, 0x0f), 4), {base1 + 256})"
            decl = "local " if pair == 0 else ""
            ls.append(f"\t\t{decl}e0, e1, e2, e3 = {e0}, {e1}, {e2}, {e3}")
            for lane in range(4):
                off = lambda e: f"{e} + {lane * 4}" if lane else e
                ts = [f"readu32(p, {off(f'e{k}')})" for k in range(4)]
                if pair == 0:
                    ls.append(f"\t\tlocal z{lane} = bxor({', '.join(ts)})")
                elif pair == 14:
                    if fuse_next:
                        at_expr = f"at + {lane * 4}" if lane else "at"
                        ls.append(f"\t\twriteu32(st, {lane * 4}, bxor(z{lane}, {', '.join(ts)}, readu32(data, {at_expr})))")
                    else:
                        ls.append(f"\t\twriteu32(st, {lane * 4}, bxor(z{lane}, {', '.join(ts)}))")
                else:
                    ls.append(f"\t\tz{lane} = bxor(z{lane}, {', '.join(ts)})")
        return ls

    lines = [
        "local function absorbNibbles(st: buffer, p: buffer, data: buffer, offset: number, blocks: number)",
        "\twriteu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))",
        "\twriteu32(st, 4, bxor(readu32(st, 4), readu32(data, offset + 4)))",
        "\twriteu32(st, 8, bxor(readu32(st, 8), readu32(data, offset + 8)))",
        "\twriteu32(st, 12, bxor(readu32(st, 12), readu32(data, offset + 12)))",
        "\tfor at = offset + 16, offset + (blocks - 1) * 16, 16 do",
    ] + body(True) + ["\tend"] + [line[1:] for line in body(False)] + ["end"]
    return "\n".join(lines)


def half_shoup_interp() -> str:
    """8-group 8-bit Half-Shoup LE byte table with 5-arg bxor for the interpreter."""
    def body(fuse_next: bool) -> list[str]:
        ls = []
        for half_i, start_byte in enumerate((8, 0)):
            if half_i == 1:
                ls += [
                    "\t\tlocal r2, r3 = byteswap(z2), byteswap(z3)",
                    "\t\tz3 = z1",
                    "\t\tz2 = bxor(z0, byteswap(bxor(lshift(r3, 31), lshift(r3, 30), lshift(r3, 25))))",
                    "\t\tz1 = byteswap(bxor(r3, rshift(r3, 1), rshift(r3, 2), rshift(r3, 7), lshift(r2, 31), lshift(r2, 30), lshift(r2, 25)))",
                    "\t\tz0 = byteswap(bxor(r2, rshift(r2, 1), rshift(r2, 2), rshift(r2, 7)))",
                ]
            for chunk in (0, 4):
                decl = "local " if (half_i == 0 and chunk == 0) else ""
                es = []
                for j in range(4):
                    pos = chunk + j
                    base = pos * 4096
                    b = f"readu8(st, {start_byte + pos})"
                    es.append(f"lshift({b}, 4)" if base == 0 else f"bor(lshift({b}, 4), {base})")
                ls.append(f"\t\t{decl}e0, e1, e2, e3 = {', '.join(es)}")
                for lane in range(4):
                    off = lambda e: f"{e} + {lane * 4}" if lane else e
                    ts = [f"readu32(bytes, {off(f'e{k}')})" for k in range(4)]
                    if half_i == 0 and chunk == 0:
                        ls.append(f"\t\tlocal z{lane} = bxor({', '.join(ts)})")
                    elif half_i == 1 and chunk == 4:
                        if fuse_next:
                            at_expr = f"at + {lane * 4}" if lane else "at"
                            ls.append(f"\t\twriteu32(st, {lane * 4}, bxor(z{lane}, {', '.join(ts)}, readu32(data, {at_expr})))")
                        else:
                            ls.append(f"\t\twriteu32(st, {lane * 4}, bxor(z{lane}, {', '.join(ts)}))")
                    else:
                        ls.append(f"\t\tz{lane} = bxor(z{lane}, {', '.join(ts)})")
        return ls

    lines = [
        "local function absorbHalfShoup(st: buffer, bytes: buffer, data: buffer, offset: number, blocks: number)",
        "\twriteu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))",
        "\twriteu32(st, 4, bxor(readu32(st, 4), readu32(data, offset + 4)))",
        "\twriteu32(st, 8, bxor(readu32(st, 8), readu32(data, offset + 8)))",
        "\twriteu32(st, 12, bxor(readu32(st, 12), readu32(data, offset + 12)))",
        "\tfor at = offset + 16, offset + (blocks - 1) * 16, 16 do",
    ] + body(True) + ["\tend"] + [line[1:] for line in body(False)] + ["end"]
    return "\n".join(lines)


def generated_region(src: str, label: str, generated: str) -> str:
    marker = f"-- BEGIN GENERATED: tools/gen_ghash.py ({label})"
    start = src.index(marker) + len(marker)
    end = src.index(f"-- END GENERATED: tools/gen_ghash.py ({label})", start)
    return f"{src[:start]}\n{generated.rstrip()}\n{src[end:]}"


def main() -> None:
    native_src = NATIVE_SOURCE.read_text(encoding="utf-8")
    native_src = generated_region(native_src, "short", f"{short_products()}\n\n{short_blocks()}")
    native_src = generated_region(native_src, "nibbles", nibbles_native())
    native_src = generated_region(native_src, "half", half_shoup_native())
    NATIVE_SOURCE.write_text(native_src, encoding="utf-8", newline="\n")

    interp_src = INTERP_SOURCE.read_text(encoding="utf-8")
    interp_src = generated_region(interp_src, "nibbles", nibbles_interp())
    interp_src = generated_region(interp_src, "half", half_shoup_interp())
    INTERP_SOURCE.write_text(interp_src, encoding="utf-8", newline="\n")
    print("Generated GHASH kernels in src/AesGcm.luau and src/AesGcmInterpreted.luau")


if __name__ == "__main__":
    main()

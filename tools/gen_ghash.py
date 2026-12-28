"""Generate the unrolled GHASH routines in src/AesGcm.luau.

Run python tools/gen_ghash.py and stylua src/AesGcm.luau after changes.
"""
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "src" / "AesGcm.luau"
PLANES = range(4)
PLANE_TYPES = ", ".join(f"p{lane}: buffer" for lane in PLANES)
ACCUMULATORS = "y0: number, y1: number, y2: number, y3: number"
RESULT_TYPES = "(number, number, number, number)"


def short_products() -> str:
    lines = [
        f"local function buildShortMultiples({PLANE_TYPES}, h0: number, h1: number, h2: number, h3: number, groups: number)",
        "local v0, v1, v2, v3 = h0, h1, h2, h3",
        "for group = 0, (groups - 1) * 64, 64 do",
    ]
    for bit in (8, 4, 2, 1):
        basis = ", ".join(f"b{bit}_{lane}" for lane in PLANES)
        lines.append(f"local {basis} = v0, v1, v2, v3")
        lines.append("v0, v1, v2, v3 = mulX(v0, v1, v2, v3)")
    for lane in PLANES:
        for nibble in range(1, 16):
            terms = [f"b{bit}_{lane}" for bit in (8, 4, 2, 1) if nibble & bit]
            value = terms[0] if len(terms) == 1 else f"bxor({', '.join(terms)})"
            lines.append(f"writeu32(p{lane}, group + {nibble * 4}, {value})")
    lines.extend(("end", "end"))
    return "\n".join(lines)


def short_blocks() -> str:
    lines = [
        f"local function absorbShoup({PLANE_TYPES}, {ACCUMULATORS}, data: buffer, offset: number, blocks: number): {RESULT_TYPES}",
        "local reduce = REDUCE",
        "for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do",
        "local z0, z1, z2, z3 = 0, 0, 0, 0",
    ]
    for lane in reversed(PLANES):
        at = f"at + {lane * 4}" if lane else "at"
        lines.extend((
            f"local w = bxor(y{lane}, byteswap(readu32(data, {at})))",
            "for shift = 0, 24, 8 do",
            "local byte = rshift(w, shift)",
            "local hi = band(rshift(byte, 2), 0x3c)",
            "local lo = band(lshift(byte, 2), 0x3c) + 64",
            "local highReduce = readu32(reduce, band(rshift(z3, 2), 0x3c))",
            "local lowReduce = readu32(reduce, band(lshift(z3, 2), 0x3c))",
        ))
        for j in range(3, 0, -1):
            lines.append(f"z{j} = bxor(rshift(z{j}, 8), lshift(z{j - 1}, 24), readu32(p{j}, hi), readu32(p{j}, lo))")
        lines.extend((
            "z0 = bxor(rshift(z0, 8), highReduce, rshift(lowReduce, 4), readu32(p0, hi), readu32(p0, lo))",
            "end",
        ))
    lines.extend(("y0, y1, y2, y3 = z0, z1, z2, z3", "end", "return y0, y1, y2, y3", "end"))
    return "\n".join(lines)


def hybrid_blocks() -> str:
    lines = [
        f"local function absorbHybrid({ACCUMULATORS}, p: buffer, bytes: buffer, data: buffer, offset: number, blocks: number): {RESULT_TYPES}",
        "for at = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do",
    ]
    for word in PLANES:
        at = f"at + {word * 4}" if word else "at"
        lines.append(f"local w = bxor(y{word}, byteswap(readu32(data, {at})))")
        byte_lookup = word < 2
        bits, count = (8, 4) if byte_lookup else (4, 8)
        mask = ((1 << bits) - 1) << 4
        table = "bytes" if byte_lookup else "p"
        for start in range(0, count, 4):
            for index in range(4):
                position = start + index
                shift = 32 - (position + 1) * bits
                value = f"rshift(w, {shift - 4})" if shift > 4 else "w" if shift == 4 else "lshift(w, 4)"
                address = f"band({value}, {mask:#x})"
                base = (word * count + position) * (mask + 16)
                if base:
                    address = f"bor({address}, {base})"
                lines.append(f"local e{index} = {address}")
            for lane in PLANES:
                first = word == 0 and start == 0
                declaration = "local " if first else ""
                terms = [] if first else [f"z{lane}"]
                for index in range(4):
                    entry = f"e{index}"
                    address = f"bor({entry} + {lane * 4}, 0)" if lane else entry
                    terms.append(f"readu32({table}, {address})")
                lines.append(f"{declaration}z{lane} = bxor({', '.join(terms)})")
    lines.extend(("y0, y1, y2, y3 = z0, z1, z2, z3", "end", "return y0, y1, y2, y3", "end"))
    return "\n".join(lines)


def generated_region(src: str, label: str, generated: str) -> str:
    marker = f"-- BEGIN GENERATED: tools/gen_ghash.py ({label})"
    start = src.index(marker) + len(marker)
    end = src.index(f"-- END GENERATED: tools/gen_ghash.py ({label})", start)
    return f"{src[:start]}\n{generated.rstrip()}\n{src[end:]}"


def main() -> None:
    src = SOURCE.read_text(encoding="utf-8")
    src = generated_region(src, "short", f"{short_products()}\n\n{short_blocks()}")
    src = generated_region(src, "hybrid", hybrid_blocks())
    SOURCE.write_text(src, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

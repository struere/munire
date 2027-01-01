"""Regenerates ARX rounds in Blake2s, Blake3, ChaCha20Poly1305 and Csprng.

All three mix sixteen words with the same add, rotate and XOR function. Native kernels
unroll the rounds to avoid loop spills and wrap each addition immediately. The CSPRNG's
interpreted kernel unrolls one double round and delays wrapping until the next bit32 use.

The compiler remembers what it read from a buffer at a constant offset. That would keep all
sixteen message words alive through every round, beyond what it can spill. A write at an
offset that it cannot know makes it forget them. Run from the repository root:

    python tools/gen_arx.py
    stylua src
"""

import pathlib
from textwrap import indent

SOURCES = pathlib.Path(__file__).resolve().parent.parent / "src"
BEGIN = "-- BEGIN GENERATED: tools/gen_arx.py\n"
END = "-- END GENERATED\n"

# Columns, then diagonals.
MIXES = [
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
]  # fmt: skip

# RFC 7693, section 2.7.
BLAKE2S_ROUNDS = [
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


def blake3_rounds():
    permutation = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
    words = tuple(range(16))
    for _ in range(7):
        yield words
        words = tuple(words[i] for i in permutation)


def unroll(rounds, rotations, rotate, *, wrap=True):
    """`rounds` holds the message words of each round, or None for ChaCha20."""
    lines = []
    for number, words in enumerate(rounds):
        if words and number:
            lines.append("writeu8(m, barrier, 0)")
        for i, names in enumerate(MIXES):
            a, b, c, d = (f"v{n}" for n in names)
            for half in range(2):
                # Adding b last shortens the chain that every step waits for.
                total = f"bor({a} + readu32(m, {4 * words[2 * i + half]}), 0)" if words else a
                first, second = rotations[2 * half : 2 * half + 2]
                lines += [
                    f"{a} = " + (f"bor({total} + {b}, 0)" if wrap else f"{total} + {b}"),
                    f"{d} = {rotate}(bxor({d}, {a}), {first})",
                    f"{c} = " + (f"bor({c} + {d}, 0)" if wrap else f"{c} + {d}"),
                    f"{b} = {rotate}(bxor({b}, {c}), {second})",
                ]
        lines.append("")
    return "\n".join(lines[:-1]) + "\n"


def csprng_kernels():
    cols = MIXES[:4]
    diags = MIXES[4:]

    # Prove exact float64 bounds for the unwrapped interpreted kernel (including Round 1-2 precomp).
    word = (1 << 32) - 1
    bounds = [word] * 16
    for a, b, c, d in cols[1:]:
        for _ in range(2):
            bounds[a] += bounds[b]
            bounds[d] = word
            bounds[c] += bounds[d]
            bounds[b] = word
    # Round 1 Col 0 + algebraic Round 2 hoists (p1 += p6, p2 += p7, p13 = rot(p13^p2, 16))
    for _ in range(2):
        bounds[0] += bounds[4]
        bounds[12] = word
        bounds[8] += bounds[12]
        bounds[4] = word
    for a, b, c, d in diags:
        for _ in range(2):
            bounds[a] += bounds[b]
            bounds[d] = word  # rotate(xor(d, a)) uses the low 32 bits of a.
            bounds[c] += bounds[d]
            bounds[b] = word
            assert max(bounds) + word <= 42 * word
    for _ in range(9):
        for a, b, c, d in MIXES:
            for _ in range(2):
                bounds[a] += bounds[b]
                bounds[d] = word
                bounds[c] += bounds[d]
                bounds[b] = word
                assert max(bounds) + word <= 42 * word  # Include feedforward, below 2^38.

    def qr(a, b, c, d, *, wrap=True, direct=False, zero_d=False, skip1=False, skip12=False):
        bor_fn = "bit32.bor" if direct else "bor"
        bxor_fn = "bit32.bxor" if direct else "bxor"
        rot_fn = "bit32.lrotate" if direct else "lrotate"

        def add(x, y):
            if not wrap:
                return f"{x} + {y}"
            return f"{bor_fn}({x} + {y})" if direct else f"{bor_fn}({x} + {y}, 0)"

        lines = []
        if not skip1 and not skip12:
            lines.append(f"{a} = {add(a, b)}")
        if not skip12:
            lines.append(
                f"{d} = {rot_fn}({a}, 16)" if zero_d else f"{d} = {rot_fn}({bxor_fn}({d}, {a}), 16)"
            )
        lines.append(f"{c} = {add(c, d)}")
        lines.append(f"{b} = {rot_fn}({bxor_fn}({b}, {c}), 12)")
        lines.append(f"{a} = {add(a, b)}")
        lines.append(f"{d} = {rot_fn}({bxor_fn}({d}, {a}), 8)")
        lines.append(f"{c} = {add(c, d)}")
        lines.append(f"{b} = {rot_fn}({bxor_fn}({b}, {c}), 7)")
        return lines

    def native_stores(is_block0):
        def st(idx, expr):
            if is_block0:
                if idx < 8:
                    return f"buffer.writeu32(first, {idx * 4}, {expr})"
                off = f"offset + {(idx - 8) * 4}" if idx > 8 else "offset"
                return f"buffer.writeu32(output, {off}, {expr})"
            off = f"to + {idx * 4}" if idx else "to"
            return f"buffer.writeu32(output, {off}, {expr})"

        def k(i):
            return f"buffer.readu32(key, {i * 4})"

        # Write endpoints (to, to + 60) first in D0 so bounds checks on output collapse.
        d0 = (
            [
                st(0, "bit32.bor(v0 + C0)"),
                st(15, "v15"),
                st(10, f"bit32.bor(v10 + {k(6)})"),
                st(5, f"bit32.bor(v5 + {k(1)})"),
            ]
            if is_block0
            else [
                st(0, "bit32.bor(v0 + C0)"),
                st(15, "v15"),
                st(5, f"bit32.bor(v5 + {k(1)})"),
                st(10, f"bit32.bor(v10 + {k(6)})"),
            ]
        )
        d1 = [
            st(1, "bit32.bor(v1 + C1)"),
            st(6, f"bit32.bor(v6 + {k(2)})"),
            st(11, f"bit32.bor(v11 + {k(7)})"),
            st(12, "v12" if is_block0 else "bit32.bor(v12 + ctr)"),
        ]
        d2 = [
            st(2, "bit32.bor(v2 + C2)"),
            st(7, f"bit32.bor(v7 + {k(3)})"),
            st(8, f"bit32.bor(v8 + {k(4)})"),
            st(13, "v13"),
        ]
        d3 = [
            st(3, "bit32.bor(v3 + C3)"),
            st(4, f"bit32.bor(v4 + {k(0)})"),
            st(9, f"bit32.bor(v9 + {k(5)})"),
            st(14, "v14"),
        ]
        return [d0, d1, d2, d3]

    def native_block(is_block0):
        lines = [
            "local v0 = buffer.readu32(first, 48)",
            "local v4, v8 = buffer.readu32(key, 0), buffer.readu32(key, 16)",
        ]
        if is_block0:
            lines.append("local v12 = 0")
            lines.extend(qr("v0", "v4", "v8", "v12", direct=True, skip1=True, zero_d=True))
        else:
            lines.append("local ctr = bit32.bor(counter)")
            lines.append("local v12 = ctr")
            lines.extend(qr("v0", "v4", "v8", "v12", direct=True, skip1=True))
        lines.append("local v5, v10, v15 = buffer.readu32(first, 0), buffer.readu32(first, 4), buffer.readu32(first, 8)")
        lines.extend(qr("v0", "v5", "v10", "v15", direct=True))
        lines.append("local v1, v6, v11 = buffer.readu32(first, 12), buffer.readu32(first, 16), buffer.readu32(first, 20)")
        lines.extend(qr("v1", "v6", "v11", "v12", direct=True, skip1=True))
        lines.append("local v2, v7, v13 = buffer.readu32(first, 24), buffer.readu32(first, 28), buffer.readu32(first, 32)")
        lines.extend(qr("v2", "v7", "v8", "v13", direct=True, skip12=True))
        lines.append("local v3, v9, v14 = buffer.readu32(first, 36), buffer.readu32(first, 40), buffer.readu32(first, 44)")
        lines.extend(qr("v3", "v4", "v9", "v14", direct=True))
        for _ in range(8):
            lines.append("")
            for names in MIXES:
                a, b, c, d = (f"v{n}" for n in names)
                lines.extend(qr(a, b, c, d, direct=True))
        lines.append("")
        for names in cols:
            a, b, c, d = (f"v{n}" for n in names)
            lines.extend(qr(a, b, c, d, direct=True))
        dstores = native_stores(is_block0)
        for di, names in enumerate(diags):
            a, b, c, d = (f"v{n}" for n in names)
            lines.extend(qr(a, b, c, d, direct=True))
            lines.extend(dstores[di])
        return "\n".join(lines)

    native_precomp = [
        "local k7 = buffer.readu32(key, 28)",
        "local k0, k1, k2, k3 = buffer.readu32(key, 0), buffer.readu32(key, 4), buffer.readu32(key, 8), buffer.readu32(key, 12)",
        "local k5, k6 = buffer.readu32(key, 20), buffer.readu32(key, 24)",
        "local p0 = bit32.bor(C0 + k0)",
        "local p1, p5, p9, p13 = C1, k1, k5, 0",
        *qr("p1", "p5", "p9", "p13", direct=True, zero_d=True),
        "local p2, p6, p10, p14 = C2, k2, k6, 0",
        *qr("p2", "p6", "p10", "p14", direct=True, zero_d=True),
        "local p3, p7, p11, p15 = C3, k3, k7, 0",
        *qr("p3", "p7", "p11", "p15", direct=True, zero_d=True),
        "p1 = bit32.bor(p1 + p6)",
        "p2 = bit32.bor(p2 + p7)",
        "p13 = bit32.lrotate(bit32.bxor(p13, p2), 16)",
        "buffer.writeu32(first, 48, p0)",
        "buffer.writeu32(first, 0, p5)",
        "buffer.writeu32(first, 4, p10)",
        "buffer.writeu32(first, 8, p15)",
        "buffer.writeu32(first, 12, p1)",
        "buffer.writeu32(first, 16, p6)",
        "buffer.writeu32(first, 20, p11)",
        "buffer.writeu32(first, 24, p2)",
        "buffer.writeu32(first, 28, p7)",
        "buffer.writeu32(first, 32, p13)",
        "buffer.writeu32(first, 36, p3)",
        "buffer.writeu32(first, 40, p9)",
        "buffer.writeu32(first, 44, p14)",
    ]

    native_fn = (
        "local function randomBlocksNative(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)\n"
        + indent("\n".join(native_precomp), "    ")
        + "\n    local to = offset + KEY\n"
        + "    for counter = 1, blocks - 1 do\n"
        + indent(native_block(False), "        ")
        + "\n        to += BLOCK_SIZE\n"
        + "    end\n"
        + indent(native_block(True), "    ")
        + "\nend\n"
    )

    interp_dr = unroll([None], (16, 12, 8, 7), "lrotate", wrap=False)
    interp_precomp = [
        "local k0, k1, k2, k3 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)",
        "local k4, k5, k6, k7 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)",
        "local p0 = C0 + k0",
        "local p1, p5, p9, p13 = C1, k1, k5, 0",
        *qr("p1", "p5", "p9", "p13", wrap=False, zero_d=True),
        "local p2, p6, p10, p14 = C2, k2, k6, 0",
        *qr("p2", "p6", "p10", "p14", wrap=False, zero_d=True),
        "local p3, p7, p11, p15 = C3, k3, k7, 0",
        *qr("p3", "p7", "p11", "p15", wrap=False, zero_d=True),
        "p1 = p1 + p6",
        "p2 = p2 + p7",
        "p13 = lrotate(bxor(p13, p2), 16)",
    ]
    interp_r12 = [
        "local v0, v4, v8, v12 = p0, k0, k4, counter",
        *qr("v0", "v4", "v8", "v12", wrap=False, skip1=True),
        "local v1, v2, v3 = p1, p2, p3",
        "local v5, v6, v7 = p5, p6, p7",
        "local v9, v10, v11 = p9, p10, p11",
        "local v13, v14, v15 = p13, p14, p15",
        *qr("v0", "v5", "v10", "v15", wrap=False),
        *qr("v1", "v6", "v11", "v12", wrap=False, skip1=True),
        *qr("v2", "v7", "v8", "v13", wrap=False, skip12=True),
        *qr("v3", "v4", "v9", "v14", wrap=False),
    ]
    interp_b0_stores = [
        "writeu32(first, 0, bor(v0 + C0, 0))",
        "writeu32(first, 4, bor(v1 + C1, 0))",
        "writeu32(first, 8, bor(v2 + C2, 0))",
        "writeu32(first, 12, bor(v3 + C3, 0))",
        "writeu32(first, 16, bor(v4 + k0, 0))",
        "writeu32(first, 20, bor(v5 + k1, 0))",
        "writeu32(first, 24, bor(v6 + k2, 0))",
        "writeu32(first, 28, bor(v7 + k3, 0))",
        "writeu32(output, offset, bor(v8 + k4, 0))",
        "writeu32(output, offset + 4, bor(v9 + k5, 0))",
        "writeu32(output, offset + 8, bor(v10 + k6, 0))",
        "writeu32(output, offset + 12, bor(v11 + k7, 0))",
        "writeu32(output, offset + 16, bor(v12, 0))",
        "writeu32(output, offset + 20, v13)",
        "writeu32(output, offset + 24, v14)",
        "writeu32(output, offset + 28, v15)",
    ]
    interp_bn_stores = [
        "writeu32(output, to, bor(v0 + C0, 0))",
        "writeu32(output, to + 4, bor(v1 + C1, 0))",
        "writeu32(output, to + 8, bor(v2 + C2, 0))",
        "writeu32(output, to + 12, bor(v3 + C3, 0))",
        "writeu32(output, to + 16, bor(v4 + k0, 0))",
        "writeu32(output, to + 20, bor(v5 + k1, 0))",
        "writeu32(output, to + 24, bor(v6 + k2, 0))",
        "writeu32(output, to + 28, bor(v7 + k3, 0))",
        "writeu32(output, to + 32, bor(v8 + k4, 0))",
        "writeu32(output, to + 36, bor(v9 + k5, 0))",
        "writeu32(output, to + 40, bor(v10 + k6, 0))",
        "writeu32(output, to + 44, bor(v11 + k7, 0))",
        "writeu32(output, to + 48, bor(v12 + counter, 0))",
        "writeu32(output, to + 52, v13)",
        "writeu32(output, to + 56, v14)",
        "writeu32(output, to + 60, v15)",
    ]
    interp_fn = (
        "local function randomBlocksInterpreted(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)\n"
        + indent("\n".join(interp_precomp), "    ")
        + "\n    local to = offset - KEY\n"
        + "    for counter = 0, blocks - 1 do\n"
        + indent("\n".join(interp_r12), "        ")
        + "\n        for _ = 1, 9 do\n"
        + indent(interp_dr, "            ")
        + "        end\n"
        + "        if counter == 0 then\n"
        + indent("\n".join(interp_b0_stores), "            ")
        + "\n        else\n"
        + indent("\n".join(interp_bn_stores), "            ")
        + "\n        end\n"
        + "        to += BLOCK_SIZE\n"
        + "    end\n"
        + "end\n"
    )
    return native_fn + "\n" + interp_fn


def replace_region(path, begin, code):
    head, rest = path.read_text(encoding="utf-8").split(begin)
    _, tail = rest.split(END, 1)
    path.write_text(head + begin + code + END + tail, encoding="utf-8", newline="\n")


def main():
    replace_region(SOURCES / "Blake2s.luau", BEGIN, unroll(BLAKE2S_ROUNDS, (16, 12, 8, 7), "rrotate"))
    replace_region(SOURCES / "Blake3.luau", BEGIN, unroll(blake3_rounds(), (16, 12, 8, 7), "rrotate"))
    chacha = SOURCES / "ChaCha20Poly1305.luau"
    # Ten, four, and six double rounds (each a column round and a diagonal round).
    replace_region(chacha, BEGIN, unroll([None] * 10, (16, 12, 8, 7), "lrotate"))
    replace_region(chacha, "-- BEGIN GENERATED: tools/gen_arx.py chacha8\n", unroll([None] * 4, (16, 12, 8, 7), "lrotate"))
    replace_region(chacha, "-- BEGIN GENERATED: tools/gen_arx.py chacha12\n", unroll([None] * 6, (16, 12, 8, 7), "lrotate"))
    replace_region(SOURCES / "Csprng.luau", "-- BEGIN GENERATED: tools/gen_arx.py csprng\n", csprng_kernels())


if __name__ == "__main__":
    main()

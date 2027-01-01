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
    word = (1 << 32) - 1
    bounds = [word] * 16
    for _ in range(10):
        for a, b, c, d in MIXES:
            for _ in range(2):
                bounds[a] += bounds[b]
                bounds[d] = word  # rotate(xor(d, a)) uses the low 32 bits of a.
                bounds[c] += bounds[d]
                bounds[b] = word
                assert max(bounds) + word <= 42 * word  # Include feedforward, below 2^38.

    template = """local function {name}(key: buffer, first: buffer, output: buffer, offset: number, blocks: number)
    local destination = first
    local to = 0
    for counter = 0, blocks - 1 do
        local v0, v1, v2, v3 = C0, C1, C2, C3
        local v4, v5, v6, v7 = readu32(key, 0), readu32(key, 4), readu32(key, 8), readu32(key, 12)
        local v8, v9, v10, v11 = readu32(key, 16), readu32(key, 20), readu32(key, 24), readu32(key, 28)
        local v12, v13, v14, v15 = counter, 0, 0, 0

{rounds}
{stores}

        destination = output
        to = offset + counter * BLOCK_SIZE
    end
end
"""
    initial = [f"C{i}" for i in range(4)] + [f"readu32(key, {i * 4})" for i in range(8)] + ["counter"]
    stores = []
    for i, value in enumerate(initial):
        offset = f"to + {i * 4}" if i else "to"
        stores.append(f"writeu32(destination, {offset}, bor(v{i} + {value}, 0))")
    stores.extend(f"writeu32(destination, to + {i * 4}, v{i})" for i in range(13, 16))
    stores = indent("\n".join(stores), " " * 8)
    native = unroll([None] * 10, (16, 12, 8, 7), "lrotate")
    interpreted = unroll([None], (16, 12, 8, 7), "lrotate", wrap=False)
    interpreted = "for _ = 1, 10 do\n" + indent(interpreted, " " * 4) + "end\n"
    return "\n".join(
        template.format(name=name, rounds=indent(rounds, " " * 8), stores=stores)
        for name, rounds in [("randomBlocksNative", native), ("randomBlocksInterpreted", interpreted)]
    )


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

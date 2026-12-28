"""Regenerates the unrolled compress function in src/Sha512.luau.

Rounds are unrolled sixteen at a time so working variables are renamed rather than
moved. Unrolling all eighty exceeds the native compiler's limits, which silently leaves
the function interpreted. Run from the repository root:

    python tools/gen_sha512.py
    stylua src/Sha512.luau

The scratch buffer holds sixteen schedule entries of 16 bytes (low half, high half, low half
as a double), then the working state (high and low halves), then one double.
"""

import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Sha512.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_sha512.py\n"
END = "-- END GENERATED\n"

STATE = 256
SUM = STATE + 64

out = []


def emit(line):
    out.append(line)


def add(*terms):
    """Sums modulo 2^32 one pair at a time, so native code can use integer additions."""
    total = terms[0]
    for term in terms[1:]:
        total = f"bor({total} + {term}, 0)"
    return total


def at(name, offset):
    return f"{name} + {offset}" if offset else name


# A 64-bit rotation by n < 32 rotates each half by n, except that the top n bits of the
# halves are exchanged. XOR with (high ~ low) << (32 - n) exchanges them, and is the same for
# both halves. A rotation by 32 + n swaps the halves first.


def rotations(x, amounts, declare):
    """Emits the shared correction, then returns the high and low halves of the XOR of three
    rotations. Nesting them saves native code 3% and costs the interpreter 8%."""
    emit(f"{declare}mixed = bxor({x}h, {x}l)")
    emit(f"mixed = bxor({', '.join(f'lshift(mixed, {32 - n % 32})' for n in amounts)})")
    halves = []
    for own, other in ("hl", "lh"):
        turned = [f"rrotate({x}{own if n < 32 else other}, {n % 32})" for n in amounts]
        halves.append(f"bxor({', '.join(turned)}, mixed)")
    return halves


def schedule(t):
    """w[t] += sigma0(w[t + 1]) + w[t + 9] + sigma1(w[t + 14]), with indexes modulo 16."""
    w, w1, w9, w14 = (16 * ((t + n) % 16) for n in (0, 1, 9, 14))
    emit("do")
    # x >>> 1 ^ x >>> 8 ^ x >> 7 is (x ^ x >>> 7) >>> 1 ^ x >> 7.
    emit(f"local xl, xh = readu32(w, {w1}), readu32(w, {w1 + 4})")
    emit("local sh = rshift(xh, 7)")
    emit("local sl = bor(rshift(xl, 7), lshift(xh, 25))")
    emit("local yh = bxor(bor(lshift(xl, 25), sh), xh)")
    emit("local yl = bxor(xl, sl)")
    emit("local mixed = rshift(bxor(yh, yl), 1)")
    emit(f"local low = readf64(w, {w + 8}) + BIAS + readf64(w, {w9 + 8}) + bxor(rrotate(yh, 1), mixed, sl)")
    emit(f"local high = {add('bxor(rrotate(yl, 1), mixed, sh)', f'readu32(w, {w + 4})', f'readu32(w, {w9 + 4})', 'UNBIAS')}")
    # x >>> 19 ^ x >>> 61 ^ x >> 6. Only the low half of the shift takes bits from the other.
    emit(f"local zl, zh = readu32(w, {w14}), readu32(w, {w14 + 4})")
    emit("mixed = bxor(zh, zl)")
    emit("local shifted = lshift(mixed, 26)")
    emit("mixed = bxor(lshift(mixed, 13), lshift(mixed, 3))")
    emit(f"writef64(w, {w}, low + bxor(rrotate(zl, 19), rrotate(zh, 29), rrotate(zl, 6), bxor(mixed, shifted)))")
    sigma1 = "bxor(rrotate(zh, 19), rrotate(zl, 29), rshift(zh, 6), mixed)"
    emit(f"writeu32(w, {w + 4}, {add('high', sigma1, f'readu32(w, {w + 4})')})")
    emit(f"writef64(w, {w + 8}, readu32(w, {w}))")
    emit("end")


def round_(t):
    a, b, c, d, e, f, g, h = ("abcdefgh"[(n - t) % 8] for n in range(8))
    choice = [f"bxor(band(bxor({f}{x}, {g}{x}), {e}{x}), {g}{x})" for x in "hl"]
    # a ~ b of this round is b ~ c of the next one, which majority also needs.
    new, old = ("x", "y") if t % 2 == 0 else ("y", "x")
    majority = [f"bxor(band({old}{x}, {new}{x}), {b}{x})" for x in "hl"]
    emit("do")
    s1h, s1l = rotations(e, (14, 18, 41), "local ")
    emit(f"local high = {add(choice[0], s1h, f'{h}h', f'readu32(w, {16 * t + 4})', f'readu32(k, {at('key', 16 * t)})')}")
    # The new e is summed directly, with what depends on the old e last, because every
    # round waits for it. Taking d out again leaves the part that the new a shares.
    emit(
        f"local low = readf64(k, key + {16 * t + 8}) + readf64(w, {16 * t + 8}) + {h}l + {d}l"
        f" + {choice[1]} + {s1l}"
    )
    emit(f"writef64(w, {SUM}, low)")
    emit(f"low -= {d}l")
    emit(f"{d}h, {d}l = {add(f'{d}h', 'high', f'readu32(w, {SUM + 4})')}, readu32(w, {SUM})")
    s0h, s0l = rotations(a, (28, 34, 39), "")
    emit(f"{new}h, {new}l = bxor({a}h, {b}h), bxor({a}l, {b}l)")
    emit(f"writef64(w, {SUM}, low + {majority[1]} + {s0l})")
    emit(f"{h}h, {h}l = {add('high', majority[0], s0h, f'readu32(w, {SUM + 4})')}, readu32(w, {SUM})")
    emit("end")


def generate():
    emit("local function compress(state: buffer, data: buffer, offset: number, blocks: number)")
    emit("local w, k = SCRATCH, K")
    emit("for from = offset, offset + (blocks - 1) * BLOCK_SIZE, BLOCK_SIZE do")
    emit("local word")
    for t in range(16):
        emit(f"word = byteswap(readu32(data, from + {t * 8 + 4}))")
        emit(f"writeu32(w, {16 * t}, word)")
        emit(f"writeu32(w, {16 * t + 4}, byteswap(readu32(data, {at('from', t * 8)})))")
        emit(f"writef64(w, {16 * t + 8}, word)")
    for i in range(0, 64, 8):
        emit(f"writef64(w, {STATE + i}, readf64(state, {i}))")
    emit("")
    emit("for key = 0, 1024, 256 do")
    emit("if key > 0 then")
    for t in range(16):
        schedule(t)
    emit("end")
    emit("")
    for i, name in enumerate("abcdefgh"):
        emit(f"local {name}h, {name}l = readu32(w, {STATE + 8 * i}), readu32(w, {STATE + 8 * i + 4})")
    emit("local xh, xl, yh, yl = 0, 0, bxor(bh, ch), bxor(bl, cl)")
    for t in range(16):
        round_(t)
    for i, name in enumerate("abcdefgh"):
        emit(f"writeu32(w, {STATE + 8 * i}, {name}h)")
        emit(f"writeu32(w, {STATE + 8 * i + 4}, {name}l)")
    emit("end")
    emit("")
    for i in range(0, 64, 8):
        emit(f"writef64(w, {SUM}, BIAS + readu32(state, {i + 4}) + readu32(w, {STATE + i + 4}))")
        high = add(f"readu32(state, {i})", f"readu32(w, {STATE + i})", f"readu32(w, {SUM + 4})", "UNBIAS")
        emit(f"writeu32(state, {i}, {high})")
        emit(f"writeu32(state, {i + 4}, readu32(w, {SUM}))")
    emit("end")
    emit("end")


def main():
    generate()
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(out) + "\n" + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

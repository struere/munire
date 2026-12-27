"""Regenerates the unrolled compress function in src/Sha512.luau.

Rounds are unrolled sixteen at a time so working variables are renamed rather than
moved. Run from the repository root:

    python tools/gen_sha512.py
    stylua src/Sha512.luau
"""

import pathlib
import re

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Sha512.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_sha512.py\n"
END = "-- END GENERATED\n"

out = []


def emit(line):
    out.append(line)


def rotate(name, amount):
    """High and low half expressions of a 64-bit right rotation."""
    high, low = name + "h", name + "l"
    if amount >= 32:
        high, low, amount = low, high, amount - 32
    return tuple(
        f"bor(rshift({x}, {amount}), lshift({y}, {32 - amount}))"
        for x, y in ((high, low), (low, high))
    )


def sigma(name, first, second, third, shift=False):
    a, b, c = (rotate(name, n) for n in (first, second, third))
    high = f"rshift({name}h, {third})" if shift else c[0]
    return f"bxor({a[0]}, {b[0]}, {high})", f"bxor({a[1]}, {b[1]}, {c[1]})"


def schedule(t):
    w, w1, w9, w14 = (f"w{(t + n) % 16}" for n in (0, 1, 9, 14))
    s0h, s0l = sigma(w1, 1, 8, 7, True)
    s1h, s1l = sigma(w14, 19, 61, 6, True)
    emit(f"low = ({w}l + {w9}l) + ({s0l} + {s1l})")
    emit(f"{w}l = bor(low, 0)")
    emit(f"{w}h = bor(({w}h + {w9}h) + ({s0h} + {s1h}) + (low - {w}l) * CARRY, 0)")


def round_(t, key):
    a, b, c, d, e, f, g, h = ("abcdefgh"[(n - t) % 8] for n in range(8))
    # new = a ~ b. old = b ~ c, which was the previous round's a ~ b.
    new, old = ("x", "y") if t % 2 == 0 else ("y", "x")
    s1h, s1l = sigma(e, 14, 18, 41)
    s0h, s0l = sigma(a, 28, 34, 39)
    kh, kl = key(t)
    for half, s1, k in (("l", s1l, kl), ("h", s1h, kh)):
        ch = f"bxor({g}{half}, band({e}{half}, bxor({f}{half}, {g}{half})))"
        emit(f"t{half} = ({h}{half} + w{t}{half} + {k}) + ({s1} + {ch})")
    emit(f"low = {d}l + tl")
    emit(f"{d}l = bor(low, 0)")
    emit(f"{d}h = bor({d}h + th + (low - {d}l) * CARRY, 0)")
    for half in "lh":
        emit(f"{new}{half} = bxor({a}{half}, {b}{half})")
    majority = [f"bxor({b}{x}, band({new}{x}, {old}{x}))" for x in "hl"]
    emit(f"low = tl + ({s0l} + {majority[1]})")
    emit(f"{h}l = bor(low, 0)")
    emit(f"{h}h = bor(th + ({s0h} + {majority[0]}) + (low - {h}l) * CARRY, 0)")


def generate(constants):
    emit("local function compress(state: buffer, data: buffer, offset: number, blocks: number)")
    emit("local k = K")
    for i, name in enumerate("abcdefgh"):
        emit(f"local {name}h, {name}l = readu32(state, {i * 8}), readu32(state, {i * 8 + 4})")
    emit("for _ = 1, blocks do")
    for t in range(16):
        emit(
            f"local w{t}h, w{t}l = byteswap(readu32(data, offset + {t * 8})), "
            f"byteswap(readu32(data, offset + {t * 8 + 4}))"
        )
    emit("local xh, xl, yh, yl = 0, 0, bxor(bh, ch), bxor(bl, cl)")
    emit("local th, tl, low = 0, 0, 0")
    emit("")
    for t in range(16):
        round_(t, lambda t: (constants[2 * t], constants[2 * t + 1]))
    emit("")
    emit("for key = 0, 768, 256 do")
    for t in range(16):
        schedule(t)
        round_(t, lambda t: (f"readf64(k, key + {t * 16})", f"readf64(k, key + {t * 16 + 8})"))
    emit("end")
    emit("")
    for i, name in enumerate("abcdefgh"):
        emit(f"low = readu32(state, {i * 8 + 4}) + {name}l")
        emit(f"{name}l = bor(low, 0)")
        emit(f"{name}h = bor(readu32(state, {i * 8}) + {name}h + (low - {name}l) * CARRY, 0)")
        emit(f"writeu32(state, {i * 8}, {name}h)")
        emit(f"writeu32(state, {i * 8 + 4}, {name}l)")
    emit("offset += BLOCK_SIZE")
    emit("end")
    emit("end")


def main():
    text = SOURCE.read_text(encoding="utf-8")
    table = re.search(r"local ROUND_CONSTANTS: \{ number \} = \{(.*?)\n\}", text, re.S)
    constants = re.findall(r"0x[0-9a-f]{8}", table.group(1))
    assert len(constants) == 160
    generate(constants)
    head, rest = text.split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(out) + "\n" + END + tail, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

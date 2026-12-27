"""Regenerates the unrolled compress function in src/Sha512.luau.

Rounds are unrolled sixteen at a time so working variables are renamed rather than
moved. Unrolling all eighty exceeds the native compiler's limits, which silently leaves
the function interpreted. Run from the repository root:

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


def add(*terms):
    """Sums modulo 2^32 one pair at a time, so native code can use integer additions."""
    total = terms[0]
    for term in terms[1:]:
        total = f"bor({total} + {term}, 0)"
    return total


def carry(low):
    """The bits of the exact sum `low` above the half it was truncated to."""
    return f"bor((low - {low}) * CARRY, 0)"


def sigma(name, *rotations, shift=None):
    """Emits the shared correction, then returns the high and low halves.

    A 64-bit rotation by n < 32 rotates each half by n, except that the top n bits of the
    halves are exchanged. XOR with (high ~ low) << (32 - n) exchanges them, and is the same
    for both halves. A rotation by 32 + n swaps the halves first.
    """
    high, low, corrections = [], [], []
    for amount in rotations:
        first, second = ("h", "l") if amount < 32 else ("l", "h")
        high.append(f"rrotate({name}{first}, {amount % 32})")
        low.append(f"rrotate({name}{second}, {amount % 32})")
        corrections.append(f"lshift(mixed, {32 - amount % 32})")
    emit(f"mixed = bxor({name}h, {name}l)")
    low_correction = "mixed"
    if shift:
        # Only the low half of a plain shift takes bits from the other one.
        emit(f"extra = lshift(mixed, {32 - shift})")
        high.append(f"rshift({name}h, {shift})")
        low.append(f"rrotate({name}l, {shift})")
        low_correction = "bxor(mixed, extra)"
    emit(f"mixed = bxor({', '.join(corrections)})")
    return f"bxor({', '.join(high)}, mixed)", f"bxor({', '.join(low)}, {low_correction})"


def schedule(t):
    w, w1, w9, w14 = (f"w{(t + n) % 16}" for n in (0, 1, 9, 14))
    s0h, s0l = sigma(w1, 1, 8, shift=7)
    emit(f"th, tl = {s0h}, {s0l}")
    s1h, s1l = sigma(w14, 19, 61, shift=6)
    emit(f"low = {w}l + {w9}l + tl + {s1l}")
    emit(f"{w}l = bor(low, 0)")
    emit(f"{w}h = {add(f'{w}h', f'{w9}h', 'th', s1h, carry(f'{w}l'))}")


def round_(t, key):
    a, b, c, d, e, f, g, h = ("abcdefgh"[(n - t) % 8] for n in range(8))
    # new = a ~ b. old = b ~ c, which was the previous round's a ~ b.
    new, old = ("x", "y") if t % 2 == 0 else ("y", "x")
    kh, kl = key(t)
    choice = [f"bxor({g}{x}, band({e}{x}, bxor({f}{x}, {g}{x})))" for x in "hl"]
    s1h, s1l = sigma(e, 14, 18, 41)
    emit(f"low = {h}l + w{t}l + {kl} + {choice[1]} + {s1l}")
    emit("tl = bor(low, 0)")
    emit(f"th = {add(f'{h}h', f'w{t}h', kh, choice[0], s1h, carry('tl'))}")
    emit(f"low = {d}l + tl")
    emit(f"{d}l = bor(low, 0)")
    emit(f"{d}h = {add(f'{d}h', 'th', carry(f'{d}l'))}")
    for half in "lh":
        emit(f"{new}{half} = bxor({a}{half}, {b}{half})")
    majority = [f"bxor({b}{x}, band({new}{x}, {old}{x}))" for x in "hl"]
    s0h, s0l = sigma(a, 28, 34, 39)
    emit(f"low = tl + {majority[1]} + {s0l}")
    emit(f"{h}l = bor(low, 0)")
    emit(f"{h}h = {add('th', majority[0], s0h, carry(f'{h}l'))}")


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
    emit("local th, tl, low, mixed, extra = 0, 0, 0, 0, 0")
    emit("")
    for t in range(16):
        round_(t, lambda t: (constants[2 * t], constants[2 * t + 1]))
    emit("")
    emit("for key = 0, 768, 256 do")
    for t in range(16):
        schedule(t)
        round_(t, lambda t: (f"readu32(k, key + {t * 16})", f"readf64(k, key + {t * 16 + 8})"))
    emit("end")
    emit("")
    for i, name in enumerate("abcdefgh"):
        emit(f"low = readu32(state, {i * 8 + 4}) + {name}l")
        emit(f"{name}l = bor(low, 0)")
        emit(f"{name}h = {add(f'readu32(state, {i * 8})', f'{name}h', carry(f'{name}l'))}")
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

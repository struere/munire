"""Regenerates the unrolled Poly1305 arithmetic in src/ChaCha20Poly1305.luau and proves it
exact.

Limb i of a number is an integer multiple of 2^WEIGHT[i], so a sum of doubles is exact while
it stays below 2^53 times the finest weight in it. `prove` follows worst-case limb magnitudes
through every formula, and this script fails before writing anything if one could round. Run
from the repository root:

    python tools/gen_poly1305.py
    stylua src/ChaCha20Poly1305.luau

One block at a time, every step waits for the last one:  h = (h + m) r.
Four at a time, most of the work does not:  h = (h + m0) r^4 + m1 r^3 + m2 r^2 + m3 r.
"""

import math
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "ChaCha20Poly1305.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_poly1305.py\n"
END = "-- END GENERATED\n"

LIMBS = 6
WEIGHT = [0, 22, 44, 65, 87, 109, 130]
BATCH = 4
# Two chains, half the limbs apart, that a processor can run side by side.
CARRIES = [2, 5, 0, 3, 1, 4, 2, 5]

# Offsets in the working space of the cipher: the accumulator, then for each power of r its
# limbs and limbs 1 to 5 times FOLD.
ACCUMULATOR = 144
POWERS = ACCUMULATOR + 8 * LIMBS
POWER_SIZE = 8 * (2 * LIMBS - 1)

out = []


def emit(line=""):
    out.append(line)


def limb(power, i):
    return POWERS + POWER_SIZE * (power - 1) + 8 * i


def folded(power, i):
    return limb(power, LIMBS - 1 + i)


def read_power(power, prefix=""):
    names = [f"r{prefix}{i}" for i in range(LIMBS)]
    emit(f"local {', '.join(names)} = {', '.join(f'readf64(work, {limb(power, i)})' for i in range(LIMBS))}")
    names = [f"s{prefix}{i}" for i in range(1, LIMBS)]
    emit(f"local {', '.join(names)} = {', '.join(f'readf64(work, {folded(power, i)})' for i in range(1, LIMBS))}")


def read_block(offset):
    """Splits a 16-byte block, with the 2^128 bit that marks a whole one, into limbs."""
    words = [f"readu32(data, at + {offset + 4 * i})" if offset + 4 * i else "readu32(data, at)" for i in range(4)]
    emit(f"w0, w1, w2, w3 = {', '.join(words)}")
    emit("m0 = band(w0, 0x3fffff)")
    emit("m1 = bor(rshift(w0, 22), lshift(band(w1, 0xfff), 10)) * 2 ^ 22")
    emit("m2 = bor(rshift(w1, 12), lshift(band(w2, 1), 20)) * 2 ^ 44")
    emit("m3 = band(rshift(w2, 1), 0x3fffff) * 2 ^ 65")
    emit("m4 = bor(rshift(w2, 23), lshift(band(w3, 0x1fff), 9)) * 2 ^ 87")
    emit("m5 = rshift(w3, 13) * 2 ^ 109 + 2 ^ 128")


def multiply(a, prefix, first):
    """d = a r, or d += a r. One limb of `a` at a time, so that few are in use at once."""
    for i in range(LIMBS):
        for c in range(LIMBS):
            factor = f"r{prefix}{c - i}" if c >= i else f"s{prefix}{c - i + LIMBS}"
            emit(f"d{c} {'=' if first and i == 0 else '+='} {a}{i} * {factor}")


def carry():
    for i in CARRIES:
        emit(f"carry = (d{i} + ROUND_{i + 1}) - ROUND_{i + 1}")
        emit(f"d{i} -= carry")
        emit("d0 += carry * FOLD" if i == LIMBS - 1 else f"d{i + 1} += carry")


def generate():
    accumulator = [ACCUMULATOR + 8 * i for i in range(LIMBS)]
    d = ", ".join(f"d{i}" for i in range(LIMBS))
    h = ", ".join(f"h{i}" for i in range(LIMBS))
    m = ", ".join(f"m{i}" for i in range(LIMBS))

    emit("-- Writes r^(power + 1) after r^power.")
    emit("local function nextPower(work: buffer, power: number)")
    read_power(1)
    emit(f"local from = {POWERS - POWER_SIZE} + power * {POWER_SIZE}")
    emit(f"local {h} = {', '.join(f'readf64(work, from + {8 * i})' if i else 'readf64(work, from)' for i in range(LIMBS))}")
    emit(f"local {d}, carry")
    multiply("h", "", True)
    carry()
    for i in range(LIMBS):
        emit(f"writef64(work, from + {POWER_SIZE + 8 * i}, d{i})")
    for i in range(1, LIMBS):
        emit(f"writef64(work, from + {POWER_SIZE + 8 * (LIMBS - 1 + i)}, d{i} * FOLD)")
    emit("end")
    emit()

    for name, comment, batch in (
        ("absorbBatches", f"-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset`, a multiple of {BATCH}.", BATCH),
        ("absorbBlocks", "-- Absorbs `blocks` whole 16-byte blocks of `data` from `offset`.", 1),
    ):
        emit(comment)
        emit(f"local function {name}(work: buffer, data: buffer, offset: number, blocks: number)")
        for power in range(batch, 0, -1):
            read_power(power, str(power) if batch > 1 else "")
        emit(f"local {h} = {', '.join(f'readf64(work, {a})' for a in accumulator)}")
        emit(f"for at = offset, offset + (blocks - {batch}) * 16, {16 * batch} do")
        emit(f"local {m}")
        emit("local w0, w1, w2, w3")
        emit(f"local {d}, carry")
        for block in range(batch):
            read_block(16 * block)
            if block == 0:
                for i in range(LIMBS):
                    emit(f"m{i} += h{i}")
            multiply("m", str(batch - block) if batch > 1 else "", block == 0)
        carry()
        emit(f"{h} = {d}")
        emit("end")
        for i, a in enumerate(accumulator):
            emit(f"writef64(work, {a}, h{i})")
        emit("end")
        emit()
    out.pop()


# --- Proof -----------------------------------------------------------------------------
# A bound is a list of limb magnitudes. Magnitudes round up, so every bound is sound.

peak = [0, ""]


def check(magnitude, weight, where):
    units = -(-magnitude >> weight) if weight >= 0 else magnitude << -weight
    assert units < 2**53, f"{where} may round: 2^{math.log2(units):.2f} units"
    if units > peak[0]:
        peak[:] = [units, where]


def product(a, b, where):
    """The magnitudes and finest weights of the six sums in one product."""
    sums = []
    for c in range(LIMBS):
        magnitude, finest = 0, WEIGHT[c]
        for i in range(LIMBS):
            j = c - i
            if j >= 0:
                assert WEIGHT[i] + WEIGHT[j] >= WEIGHT[c]
                magnitude += a[i] * b[j]
            else:
                j += LIMBS
                # A folded limb is a multiple of 2^(WEIGHT[j] - 130), and so is 5 times it.
                assert WEIGHT[i] + WEIGHT[j] - 130 >= WEIGHT[c]
                magnitude += -(-a[i] * b[j] * 5 >> 130)
        check(magnitude, finest, f"{where}: limb {c}")
        sums.append(magnitude)
    return sums


def carried(d, where):
    d = list(d)
    for i in CARRIES:
        step = 1 << WEIGHT[i + 1]
        # Keeps d + ROUND in one binade, whose spacing is exactly the next weight.
        assert d[i] < 1 << (WEIGHT[i + 1] + 51), where
        moved = d[i] + step // 2
        d[i] = min(d[i], step // 2)
        if i == LIMBS - 1:
            check(moved * 5, WEIGHT[LIMBS], f"{where}: top carry")
            d[0] += -(-moved * 5 >> 130)
        else:
            d[i + 1] += moved
        check(d[(i + 1) % LIMBS], WEIGHT[(i + 1) % LIMBS], f"{where}: carry out of limb {i}")
    return d


def add(*numbers):
    return [sum(limbs) for limbs in zip(*numbers)]


def prove():
    whole = [1 << WEIGHT[i + 1] for i in range(LIMBS)]  # a message block, or r itself
    powers = [None, whole]
    for power in range(2, BATCH + 1):
        powers.append(carried(product(powers[-1], whole, f"r^{power}"), f"r^{power}"))

    h = [0] * LIMBS
    while True:  # until the bound of the accumulator stops growing
        single = carried(product(add(h, whole), powers[1], "one block"), "one block")
        sums = [product(add(h, whole) if k == BATCH else whole, powers[k], f"r^{k} term") for k in range(BATCH, 0, -1)]
        total = add(*sums)
        for i in range(LIMBS):
            check(total[i], WEIGHT[i], f"batch: limb {i}")
        after = [max(limbs) for limbs in zip(h, single, carried(total, "batch"))]
        if after == h:
            break
        h = after
    # `finish` adds 2 p, split so that every limb of the sum is positive.
    for i in range(LIMBS):
        width = WEIGHT[i + 1] - WEIGHT[i]
        assert h[i] >> WEIGHT[i] <= 2 * (2**width - 5), "finish expects smaller limbs"


def main():
    prove()
    generate()
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    SOURCE.write_text(head + BEGIN + "\n".join(out) + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"Poly1305 is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]})")


if __name__ == "__main__":
    main()

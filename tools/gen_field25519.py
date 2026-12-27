"""Regenerates the unrolled arithmetic in src/Field25519.luau and proves it exact.

Limb i of an element is an integer multiple of 2^WEIGHT[i], so a sum of doubles is exact
while it stays below 2^53 times the finest weight in it. `prove` follows worst-case limb
magnitudes through every formula in X25519.luau and Edwards25519.luau, and this script fails
before writing anything if one of them could round. Update the formulas here when changing
them there. Run from the repository root:

    python tools/gen_field25519.py
    stylua src/Field25519.luau
"""

import math
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Field25519.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_field25519.py\n"
END = "-- END GENERATED\n"

LIMBS = 12
WEIGHT = [math.ceil(21.25 * i) for i in range(LIMBS + 1)]
# Two chains, half the limbs apart, so that a processor can run them side by side. Both start
# a limb early, which keeps what they carry into each other small.
CARRIES = [5, 11, 0, 6, 1, 7, 2, 8, 3, 9, 4, 10, 5, 11]
A24 = 121665

out = []


def emit(line=""):
    out.append(line)


def pairs(k):
    return [(i, k - i) for i in range(LIMBS) if 0 <= k - i < LIMBS]


def read(name):
    for i in range(0, LIMBS, 3):
        names = ", ".join(f"{name}{j}" for j in range(i, i + 3))
        values = ", ".join(f"readf64({name}, {8 * j})" for j in range(i, i + 3))
        emit(f"local {names} = {values}")


def carry_and_write():
    emit()
    emit("local carry")
    for i in CARRIES:
        # Adding and subtracting ROUND rounds to the nearest multiple of the next weight.
        emit(f"carry = (c{i} + ROUND_{i + 1}) - ROUND_{i + 1}")
        emit(f"c{i} -= carry")
        emit("c0 += carry * FOLD" if i == LIMBS - 1 else f"c{i + 1} += carry")
    emit()
    for i in range(LIMBS):
        emit(f"writef64(out, {8 * i}, c{i})")
    emit("end")
    emit()


def generate():
    # These are short enough that a loop around them would cost more than the work itself.
    for name, sign in (("add", "+"), ("sub", "-")):
        emit(f"-- out = a {sign} b, without carrying.")
        emit(f"local function {name}(out: buffer, a: buffer, b: buffer)")
        for offset in range(0, 8 * LIMBS, 8):
            emit(f"writef64(out, {offset}, readf64(a, {offset}) {sign} readf64(b, {offset}))")
        emit("end")
        emit()
    emit("-- Exchanges `a` and `b` when `swap` is 1 and leaves them unchanged when it is 0.")
    emit("local function conditionalSwap(swap: number, a: buffer, b: buffer)")
    emit("local x, y, delta")
    for offset in range(0, 8 * LIMBS, 8):
        emit(f"x, y = readf64(a, {offset}), readf64(b, {offset})")
        emit("delta = swap * (x - y)")
        emit(f"writef64(a, {offset}, x - delta)")
        emit(f"writef64(b, {offset}, y + delta)")
    emit("end")
    emit()

    for i in range(1, LIMBS + 1):
        emit(f"local ROUND_{i} = 1.5 * 2 ^ {WEIGHT[i] + 52}")
    emit()

    def product(k):
        return " + ".join(f"a{i} * b{j}" for i, j in pairs(k))

    def squared(k):
        cross = [f"a{i} * a{j}" for i, j in pairs(k) if i < j]
        terms = [f"({' + '.join(cross)}) * 2"] if cross else []
        return " + ".join(terms + [f"a{i} * a{i}" for i, j in pairs(k) if i == j])

    for comment, header, coefficient in (
        ("out = a b.", "mul(out: buffer, a: buffer, b: buffer)", product),
        ("out = a^2.", "square(out: buffer, a: buffer)", squared),
    ):
        emit(f"-- {comment}")
        emit(f"local function {header}")
        read("a")
        if coefficient is product:
            read("b")
        for k in range(LIMBS):
            high = f" + ({coefficient(k + LIMBS)}) * FOLD" if k < LIMBS - 1 else ""
            emit(f"local c{k} = {coefficient(k)}{high}")
        carry_and_write()

    emit("-- out = a factor, for a small integer `factor`. A factor of 1 only carries.")
    emit("local function scale(out: buffer, a: buffer, factor: number)")
    for i in range(LIMBS):
        emit(f"local c{i} = readf64(a, {8 * i}) * factor")
    carry_and_write()
    out.pop()


# --- Proof -----------------------------------------------------------------------------
# A bound is a list of limb magnitudes. Magnitudes round up, so every bound is sound.

peak = [0, ""]


def check(magnitude, weight, where):
    units = -(-magnitude >> weight)
    assert units < 2**53, f"{where} may round: 2^{math.log2(units):.2f} units"
    if units > peak[0]:
        peak[:] = [units, where]


def fold(magnitude):
    return -(-magnitude * 19 >> 255)


def carried(c, where):
    for i in CARRIES:
        step = 1 << WEIGHT[i + 1]
        # Keeps c + ROUND in one binade, whose spacing is exactly the next weight.
        assert c[i] < 1 << (WEIGHT[i + 1] + 51), where
        carry = c[i] + step // 2
        c[i] = min(c[i], step // 2)
        if i == LIMBS - 1:
            check(carry * 19, WEIGHT[LIMBS], f"{where}: top carry")
            c[0] += fold(carry)
            check(c[0], 0, f"{where}: limb 0 after the fold")
        else:
            c[i + 1] += carry
            check(c[i + 1], WEIGHT[i + 1], f"{where}: carry into limb {i + 1}")
    return c


def mul(a, b, where):
    c = []
    for k in range(LIMBS):
        low = sum(a[i] * b[j] for i, j in pairs(k))
        assert all(WEIGHT[i] + WEIGHT[j] >= WEIGHT[k] for i, j in pairs(k))
        if k < LIMBS - 1:
            high = sum(a[i] * b[j] for i, j in pairs(k + LIMBS))
            finest = min(WEIGHT[i] + WEIGHT[j] for i, j in pairs(k + LIMBS))
            assert finest - 255 >= WEIGHT[k]
            check(high * 19, finest, f"{where}: high half of limb {k}")
            low += fold(high)
        check(low, WEIGHT[k], f"{where}: limb {k}")
        c.append(low)
    return carried(c, where)


def scale(a, factor, where):
    c = [limb * factor for limb in a]
    for i in range(LIMBS):
        check(c[i], WEIGHT[i], f"{where}: limb {i}")
    return carried(c, where)


def add(*elements):
    return [sum(limbs) for limbs in zip(*elements)]


def join(*elements):
    return [max(limbs) for limbs in zip(*elements)]


def prove():
    decoded = scale([1 << WEIGHT[i + 1] for i in range(LIMBS)], 1, "decode")
    d2 = scale(decoded, 2, "D2")  # slightly larger than a decoded element

    # X25519.luau: one ladder step, repeated until the bounds stop growing.
    x2 = z2 = x3 = z3 = decoded
    while True:
        x, z = join(x2, x3), join(z2, z3)
        for swapped in (x, z):  # conditionalSwap: x - swap (x - y)
            for i, limb in enumerate(add(swapped, swapped, swapped)):
                check(limb, WEIGHT[i], f"conditionalSwap: limb {i}")
        total = add(x, z)  # also bounds the difference
        da = mul(total, total, "ladder product")
        aa = da
        e = add(aa, aa)
        both = add(da, da)
        new = (
            mul(aa, aa, "ladder x2"),
            mul(e, add(scale(e, A24, "ladder a24"), aa), "ladder z2"),
            mul(both, both, "ladder x3"),
            mul(mul(both, both, "ladder z3"), decoded, "ladder z3"),
        )
        after = [join(old, now) for old, now in zip((x2, z2, x3, z3), new)]
        if after == [x2, z2, x3, z3]:
            break
        x2, z2, x3, z3 = after
    mul(x2, z2, "ladder result")

    # Edwards25519.luau: additions of cached points and doublings, in any order.
    x = y = z = t = decoded
    while True:
        side = add(y, x)
        a = mul(side, side, "addition a, b")
        c = mul(t, join(mul(t, d2, "cache t"), t), "addition c")
        d = mul(z, add(z, z), "addition d")
        d = join(d, add(z, z))  # an affine operand has z = 1
        e, f = add(a, a), add(d, c)
        added = [mul(e, f, "addition x"), mul(f, e, "addition y"), mul(f, f, "addition z")]
        added.append(mul(e, e, "addition t"))

        a, b = mul(x, x, "doubling a"), mul(y, y, "doubling b")
        c = mul(z, z, "doubling c")
        h = add(a, b)
        e = add(h, mul(side, side, "doubling e"))
        f = add(c, c, h)
        doubled = [mul(e, f, "doubling x"), mul(h, h, "doubling y"), mul(f, h, "doubling z")]
        doubled.append(mul(e, h, "doubling t"))

        after = [join(*limbs) for limbs in zip((x, y, z, t), added, doubled)]
        if after == [x, y, z, t]:
            break
        x, y, z, t = after
    mul(add(z, y), add(z, y), "Montgomery map")

    # Edwards25519.decode: x from y.
    where = "decompression"
    yy = mul(decoded, decoded, where)
    u = add(yy, decoded)
    v = add(mul(yy, decoded, where), decoded)
    vv = mul(v, v, where)
    uv3 = mul(mul(vv, v, where), u, where)
    uv7 = mul(mul(vv, vv, where), uv3, where)
    power = mul(uv7, uv7, where)  # powRoot only multiplies products and uv7
    x = mul(power, uv3, where)
    for i, limb in enumerate(add(mul(mul(x, x, where), v, where), u)):
        check(limb, WEIGHT[i], f"{where}: root check, limb {i}")
    x = join(x, mul(x, decoded, where))  # times sqrt(-1)
    mul(x, decoded, where)

    # Edwards25519.subtractMultiple: Y - Z, and every power chain takes a product.
    for i, limb in enumerate(add(y, z)):
        check(limb, WEIGHT[i], f"identity check: limb {i}")
    mul(z, z, "inversion")


def main():
    prove()
    generate()
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(out) + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"field arithmetic is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]})")


if __name__ == "__main__":
    main()

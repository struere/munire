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


def carry():
    emit()
    emit("local carry")
    for i in CARRIES:
        # Adding and subtracting ROUND rounds to the nearest multiple of the next weight.
        emit(f"carry = (c{i} + ROUND_{i + 1}) - ROUND_{i + 1}")
        emit(f"c{i} -= carry")
        emit("c0 += carry * FOLD" if i == LIMBS - 1 else f"c{i + 1} += carry")
    emit()


def carry_and_write():
    carry()
    for i in range(LIMBS):
        emit(f"writef64(out, {8 * i}, c{i})")
    emit("end")
    emit()


def convolution(square):
    if square:
        for i in range(LIMBS - 1):
            emit(f"local d{i} = a{i} * 2")

    for start in range(0, LIMBS, 4):
        seen = set()
        for shift in (LIMBS, 0):
            for i in range(LIMBS):
                for k in range(start, start + 4):
                    j = k + shift - i
                    if not 0 <= j < LIMBS or (square and i > j):
                        continue
                    term = f"a{i} * b{j}"
                    if square:
                        term = f"a{i} * a{i}" if i == j else f"d{i} * a{j}"
                    if k not in seen:
                        emit(f"local c{k} = {term}")
                        seen.add(k)
                    elif shift == 0 and i == 0:
                        emit(f"c{k} = c{k} * FOLD + {term}")
                    else:
                        emit(f"c{k} += {term}")


def generate():
    # These are short enough that a loop around them would cost more than the work itself.
    for name, sign in (("add", "+"), ("sub", "-")):
        emit(f"-- out = a {sign} b, without carrying.")
        emit(f"local function {name}(out: buffer, a: buffer, b: buffer)")
        for offset in range(0, 8 * LIMBS, 8):
            emit(f"writef64(out, {offset}, readf64(a, {offset}) {sign} readf64(b, {offset}))")
        emit("end")
        emit()
    for i in range(1, LIMBS + 1):
        emit(f"local ROUND_{i} = 1.5 * 2 ^ {WEIGHT[i] + 52}")
    emit()

    # Interleave four independent accumulators. Fold the upper convolution once
    # before adding the lower terms. The absolute-sum proof covers either order.
    emit("local function mul(out: buffer, a: buffer, b: buffer)")
    read("a")
    read("b")
    convolution(False)
    carry_and_write()

    # Keep limbs in locals between squarings. All callers pass a positive count.
    emit("local function squareTimes(out: buffer, a: buffer, count: number)")
    read("a")
    emit("for _ = 1, count do")
    convolution(True)
    carry()
    for i in range(LIMBS):
        emit(f"a{i} = c{i}")
    emit("end")
    for i in range(LIMBS):
        emit(f"writef64(out, {8*i}, a{i})")
    emit("end")
    emit()
    emit("local function square(out: buffer, a: buffer)")
    emit("squareTimes(out, a, 1)")
    emit("end")
    emit()
    emit("-- out = a factor, for a small integer `factor`. A factor of 1 only carries.")
    emit("local function scale(out: buffer, a: buffer, factor: number)")
    for i in range(LIMBS):
        emit(f"local c{i} = readf64(a, {8 * i}) * factor")
    carry_and_write()
    ladder()
    edwards()
    codec()
    out.pop()


def get(slot, i):
    return f"readf64(w, {8 * (slot * LIMBS + i)})"

def put(slot, i, value):
    emit(f"writef64(w, {8 * (slot * LIMBS + i)}, {value})")

def load_arg(name, arg):
    for i in range(LIMBS):
        if isinstance(arg, str):
            value = f"readf64({arg}, {8*i})"
        elif isinstance(arg, tuple):
            u, op, v = arg
            value = f"{get(u, i)} {op} {get(v, i)}"
        else:
            value = get(arg, i)
        emit(f"local {name}{i} = {value}")

def product(dest, first, second=None):
    emit("buffer.writeu8(w, fence, 0)")
    emit("do")
    load_arg("a", first)
    if second is not None:
        load_arg("b", second)
    convolution(second is None)
    carry()
    for i in range(LIMBS):
        put(dest, i, f"c{i}")
    emit("end")

def codec():
    emit("-- Decode the low 255 bits, then balance the limbs around zero.")
    emit("local function decode(bytes: buffer): buffer")
    emit("local out = element()")
    for i, w in enumerate(WEIGHT[:-1]):
        at = min(w // 8, 28)
        emit(f"writef64(out, {8*i}, bit32.extract(buffer.readu32(bytes, {at}), {w-8*at}, {WEIGHT[i+1]-w}) * 2 ^ {w})")
    emit("scale(out, out, 1)")
    emit("return out")
    emit("end")
    emit()
    encode_pairs()


def encode_pairs():
    emit("-- Combine neighbouring limbs into six signed integers of 42 or 43 bits plus headroom.")
    emit("-- Estimate the quotient from the top pair, then propagate 19 times that estimate")
    emit("-- to get the exact floor(X/p). A second pass writes X - floor(X/p) p.")
    emit("local function encode(a: buffer): buffer")
    weights = WEIGHT[::2]
    for i, w in enumerate(weights[:-1]):
        emit(f"local a{i} = (readf64(a, {16*i}) + readf64(a, {16*i+8})) * 2 ^ -{w}")
    emit("local carry = 19 * math.floor(a5 * 2 ^ -42 + 0.5)")
    for i, w in enumerate(weights[:-1]):
        emit(f"carry = math.floor((a{i} + carry) * 2 ^ -{weights[i+1]-w})")
    emit("carry *= 19")
    for i, w in enumerate(weights[:-1]):
        emit(f"a{i} += carry")
        emit(f"carry = math.floor(a{i} * 2 ^ -{weights[i+1]-w})")
        emit(f"a{i} -= carry * 2 ^ {weights[i+1]-w}")
    emit("local bytes = buffer.create(KEY_SIZE)")
    for pos in range(0, 256, 32):
        terms = []
        for i, w in enumerate(weights[:-1]):
            if w >= pos + 32 or weights[i+1] <= pos:
                continue
            if w < pos:
                terms.append(f"math.floor(a{i} * 2 ^ -{pos-w})")
            elif w == pos:
                terms.append(f"a{i}")
            else:
                terms.append(f"bit32.lshift(a{i}, {w-pos})")
        emit(f"buffer.writeu32(bytes, {pos//8}, {' + '.join(terms)})")
    emit("return bytes")
    emit("end")
    emit()


def prove_encoding(bounds):
    # Allow signed inputs with up to eight times the radix in each limb.
    # This also covers sums, differences, and the raw inversion test values.
    limits = [8 << w for w in WEIGHT[1:]]
    assert all(bound <= limit for bound, limit in zip(bounds, limits))
    radix = 1 << 255
    # The five lower pairs total less than a quarter of 2^255 in magnitude.
    # Rounding the high pair gives q with |X - q*2^255| < 3*2^253.
    # Thus |X - q*p| < p. The sign of X - q*p determines whether
    # floor(X/p) is q-1 or q, exactly floor((X + 19*q) / 2^255).
    assert sum(limits[:-2]) < radix // 4
    assert sum(limits[-2:]) < 9 * radix
    assert sum(limits) < 10 * (radix - 19)
    assert 3 * radix // 4 + 19 * 9 < radix - 19
    # Each output word combines disjoint slices. At most one slice
    # starts above bit zero, and bit32.lshift truncates it to 32 bits.
    assert WEIGHT[::2] == [0, 43, 85, 128, 170, 213, 255]
    for i in range(0, LIMBS, 2):
        magnitude = limits[i] + limits[i+1]
        # q and floor(X/p) have magnitude at most 9 and 10 respectively.
        # The initial carry is at most 190. Each subsequent carry is at most 10.
        check(magnitude + (190 << WEIGHT[i]), WEIGHT[i], "encoder pair and carry")
        assert magnitude + (190 << WEIGHT[i]) < 10 << WEIGHT[i+2]
        # Adding one half before floor on the top pair is exact too.
        check(magnitude + (1 << (WEIGHT[i+2] - 1)), WEIGHT[i], "encoder estimate")


def edwards():
    # The same complete formulas as addCached and double. Slots 0..3 hold
    # the running point. Slots 4..11 hold intermediates, with the cached
    # second operand read directly from its own buffers.
    x, y, z, t, a, b, c, d, e, f, g, h = range(12)

    # Inline only X and Y for addition. Keep the other final products and
    # the public projective Z product in one shared convolution body.
    size = 8 * LIMBS
    emit("local function workspaceMul(w: buffer, dst: number, u: number, other: buffer, v: number)")
    for name, source, offset in (("a", "w", "u"), ("b", "other", "v")):
        for i in range(LIMBS):
            emit(f"local {name}{i} = readf64({source}, {offset} + {8*i})")
    convolution(False)
    carry()
    for i in range(LIMBS):
        emit(f"writef64(w, dst + {8*i}, c{i})")
    emit("end")
    emit()

    def finish(repeated=False):
        for dest, left, right in ((x, e, f), (y, g, h), (z, f, g), (t, e, h)):
            if dest == t:
                emit("if keepT and step == count then" if repeated else "if keepT then")
            if not repeated and dest in (x, y):
                product(dest, left, right)
            else:
                emit(f"workspaceMul(w, {dest*size}, {left*size}, w, {right*size})")
        emit("end")
        if repeated:
            emit("end")
        emit("end")
        emit()

    emit("local function doublePoint(w: buffer, keepT: boolean, fence: number, count: number)")
    emit("for step = 1, count do")
    product(a, x)
    product(b, y)
    product(c, z)
    product(e, (x, "+", y))
    emit("buffer.writeu8(w, fence, 0)")
    for i in range(LIMBS):
        emit("do")
        emit(f"local a, b = {get(a,i)}, {get(b,i)}")
        emit("local sum, difference = a + b, a - b")
        put(h, i, "sum")
        put(g, i, "difference")
        put(e, i, f"sum - {get(e,i)}")
        put(f, i, f"2 * {get(c,i)} + difference")
        emit("end")
    finish(True)

    emit("local function addPoint(w: buffer, minus: buffer, plus: buffer, t2d: buffer, z2: buffer?, negative: boolean, keepT: boolean, fence: number)")
    product(a, (y, "-", x), "minus")
    product(b, (y, "+", x), "plus")
    product(c, t, "t2d")
    emit("if not z2 then")
    for i in range(LIMBS):
        put(d, i, f"2 * {get(z,i)}")
    emit("else")
    emit(f"workspaceMul(w, {d*size}, {z*size}, z2, 0)")
    emit("end")
    emit("buffer.writeu8(w, fence, 0)")
    emit("local sign = if negative then -1 else 1")
    for i in range(LIMBS):
        emit("do")
        emit(f"local a, b, c, d = {get(a,i)}, {get(b,i)}, sign * {get(c,i)}, {get(d,i)}")
        for slot, value in [(e, "b - a"), (h, "b + a"), (f, "d - c"), (g, "d + c")]:
            put(slot, i, value)
        emit("end")
    finish()

    # Interleave six independent dot products. All sixteen entries are read.
    emit("-- Scan every entry, then negate by exchanging plus and minus and flipping T.")
    emit("local function choosePoint(minus: buffer, plus: buffer, t2d: buffer, comb: buffer, digit: number, negative: number)")
    emit("local mask = bit32.lshift(1, digit)")
    for i in range(16):
        emit(f"local f{i} = bit32.extract(mask, {i}, 1)")
    for coord, name in enumerate(("p", "m", "t")):
        for j in range(16):
            for k in range(6):
                lhs = f"local {name}{k} =" if j == 0 else f"{name}{k} +="
                emit(f"{lhs} f{j} * readf64(comb, {144*j + 48*coord + 8*k})")
    unpack_point()
    emit("-- Direct indexing is only for public signature verification digits.")
    emit("local function takeEntry(minus: buffer, plus: buffer, t2d: buffer, comb: buffer, at: number, negative: number)")
    for coord, name in enumerate(("p", "m", "t")):
        for k in range(6):
            emit(f"local {name}{k} = readf64(comb, at + {48*coord + 8*k})")
    unpack_point()


def unpack_point():
    emit("local sign = 1 - 2 * negative")
    for k in range(6):
        emit("do")
        emit(f"local delta = negative * (p{k} - m{k})")
        bias = f"(1.5 * 2 ^ {55 + WEIGHT[2*k+1]})"
        for buf, value in [("plus", f"p{k} - delta"), ("minus", f"m{k} + delta"), ("t2d", f"t{k} * sign")]:
            emit("do")
            emit(f"local pair = {value}")
            emit(f"local high = (pair + {bias}) - {bias}")
            emit(f"writef64({buf}, {16*k}, pair - high)")
            emit(f"writef64({buf}, {16*k+8}, high * 0.125)")
            emit("end")
        emit("end")
    emit("end")
    emit()


def ladder():
    # Fixed offsets in a private workspace. DA and CB exchange places on a swap,
    # which leaves their sum and their squared difference unchanged.
    x1, x2, z2, x3, z3, a, b, c, d, left, right, aa, bb, da, cb, temp, scaled = range(17)

    size = 8 * LIMBS
    # A dynamic store between products stops Luau from forwarding hundreds
    # of live values across them and falling back to interpreted execution.
    emit("-- fence is the dedicated byte after the 17 field elements.")
    emit("-- RFC 7748. The scalar is clamped, so its final bit and final swap are zero.")
    emit("local function ladder(scalar: buffer, peer: buffer, x: buffer, z: buffer, fence: number)")
    emit(f"local w = buffer.create({17 * size + 1})")
    emit(f"buffer.copy(w, 0, peer, 0, {size})")
    emit(f"buffer.copy(w, {x3 * size}, peer, 0, {size})")
    put(x2, 0, 1)
    put(z3, 0, 1)
    emit("local previous = 0")
    emit("for bitIndex = 254, 0, -1 do")
    emit("local bit = bit32.band(bit32.rshift(buffer.readu8(scalar, bitIndex // 8), bitIndex % 8), 1)")
    emit("local swap = bit32.bxor(previous, bit)")
    emit("previous = bit")
    for i in range(LIMBS):
        emit("do")
        emit(f"local p, q, r, s = {get(x2,i)}, {get(z2,i)}, {get(x3,i)}, {get(z3,i)}")
        emit("local a, b, c, d = p + q, p - q, r + s, r - s")
        for slot, value in [(a, "a"), (b, "b"), (c, "c"), (d, "d"),
                            (left, "a + swap * (c - a)"), (right, "b + swap * (d - b)")]:
            put(slot, i, value)
        emit("end")
    product(da, d, a)
    product(cb, c, b)
    product(aa, left)
    product(bb, right)
    product(x3, (da, "+", cb))
    product(temp, (da, "-", cb))
    product(z3, temp, x1)
    product(x2, aa, bb)
    emit("buffer.writeu8(w, fence, 0)")
    emit("do")
    for i in range(LIMBS):
        emit(f"local c{i} = ({get(aa,i)} - {get(bb,i)}) * {A24}")
    carry()
    for i in range(LIMBS):
        put(scaled, i, f"c{i} + {get(aa,i)}")
    emit("end")
    product(z2, (aa, "-", bb), scaled)
    emit("end")
    emit(f"buffer.copy(x, 0, w, {x2 * size}, {size})")
    emit(f"buffer.copy(z, 0, w, {z2 * size}, {size})")
    emit("buffer.fill(w, 0, 0)")
    emit("end")
    emit()
    emit("local function exchange(scalar: buffer, peer: buffer, x: buffer, z: buffer)")
    emit(f"ladder(scalar, peer, x, z, {17 * size})")
    emit("end")
    emit()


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
    # Invert25519's sequential output carry leaves only a final fold into limb zero.
    inverse = [1 << (w - 1) for w in WEIGHT[1:]]
    inverse[0] += 19
    decoded = join(decoded, inverse)
    d2 = scale(decoded, 2, "D2")  # slightly larger than a decoded element

    # X25519.luau: one ladder step, repeated until the bounds stop growing.
    x2 = z2 = x3 = z3 = decoded
    while True:
        x, z = join(x2, x3), join(z2, z3)
        for swapped in (x, z, add(x, z)):  # also select sums and differences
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
    mul(x2, inverse, "ladder result")
    assert all(v <= 2 << w for v, w in zip(z2, WEIGHT[1:]))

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
    assert all(v <= 2 << w for v, w in zip(add(z, y), WEIGHT[1:]))
    montgomery = mul(add(z, y), inverse, "Montgomery map")
    # Signing inverts the product of two projective Z coordinates.
    # Each reconstructed reciprocal feeds the same encoding as a single inverse.
    product_z = mul(z, z, "paired encoding denominator")
    assert all(v <= 2 << w for v, w in zip(product_z, WEIGHT[1:]))
    encoding_inverse = join(inverse, mul(inverse, z, "paired encoding reciprocal"))
    encoded_x = mul(x, encoding_inverse, "Edwards encoding x")
    encoded_y = mul(y, encoding_inverse, "Edwards encoding y")
    for i, bound in enumerate(join(montgomery, encoded_x, encoded_y, add(z, y), decoded)):
        assert bound < 1 << (WEIGHT[i] + 52), "field encoding"

    # Restart the inversion bound for each cacheAffine batch: public odd
    # multiples, the fixed base, and the prepared verifier respectively.
    affine = [0] * LIMBS
    for size in (64, 26 * 16, 4 * 128):
        prefix = [[1] + [0] * (LIMBS - 1)]
        for _ in range(size):
            prefix.append(mul(prefix[-1], z, "batch prefix"))
        assert all(v <= 2 << w for v, w in zip(prefix[-1], WEIGHT[1:]))
        running = inverse
        for prior in reversed(prefix[:-1]):
            reciprocal = mul(running, prior, "individual inverse")
            affine = join(affine, mul(join(x, y), reciprocal, "affine coordinate"))
            running = mul(running, z, "batch inversion")

    # Recoding adds at most one L using 32-bit words and a single carry.
    # The top bit of m is 259, so signed weights cover the entire input.
    assert 2 * (2**32 - 1) + 1 < 2**53
    assert 26 * 2 * 5 == 260
    # Prepared inputs are reduced. Adding L never carries into the sentinel.
    assert 2 * (2**252 + 27742317777372353535851937790883648493) < 2**256
    assert 4 * 8 * 8 == 256
    for digit in range(16):
        assert [((1 << digit) >> i) & 1 for i in range(16)] == [int(i == digit) for i in range(16)]
    # Direct public selection and the full scan feed the same unpacking step.
    packed = join(add(affine, affine), mul(mul(affine, affine, "affine t"), d2, "affine t2d"))
    for i in range(0, LIMBS, 2):
        assert packed[i] < 4 << WEIGHT[i + 1]
        check(3 * (packed[i] + 8 * packed[i + 1]), WEIGHT[i], "packed pair selection")

    # Preserve the coordinate bounds before reusing x for the decoded root.
    encode_inputs = join(montgomery, encoded_x, encoded_y, add(z, y), decoded, x)

    # Edwards25519.decode: x from y.
    where = "decompression"
    yy = mul(decoded, decoded, where)
    u = add(yy, decoded)
    v = add(mul(yy, decoded, where), decoded)
    uv = mul(u, v, where)
    # The chain multiplies carried products. The final root uses u directly.
    power = mul(uv, uv, where)
    x = mul(power, u, where)
    root_check = add(mul(mul(x, x, where), v, where), u)
    for i, limb in enumerate(root_check):
        check(limb, WEIGHT[i], f"{where}: root check, limb {i}")
    x = join(x, mul(x, decoded, where))  # times sqrt(-1)
    mul(x, decoded, where)

    # Edwards25519.inPrimeOrderSubgroup, from decoded x and y and decoded constants.
    where = "subgroup test"
    product = join(mul(decoded, decoded, where), decoded)  # any carried product or decoded value
    small = scale(decoded, 2, where)  # TWO_I and TWO_CI
    v = add(mul(mul(product, product, where), product, where), decoded)
    t = mul(mul(product, product, where), v, where)
    t = join(t, mul(t, decoded, where))  # times sqrt(-1)
    lift_check = add(mul(t, t, where), v)
    for i, limb in enumerate(lift_check):
        check(limb, WEIGHT[i], f"{where}: root check, limb {i}")
    dd = add(decoded, product)  # D = 1 - y, and 1 + y
    k = scale(dd, 486662, where)
    ct = mul(small, t, where)
    n = scale(add(dd, dd, k, ct), 1, where)
    shifted = scale(add(product, product, product, product, ct), 1, where)
    m = mul(mul(mul(product, t, where), small, where), n, where)
    square_d = mul(dd, dd, where)
    k = mul(square_d, decoded, where)
    m = add(m, k)
    k = mul(mul(add(n, mul(decoded, dd, where)), dd, where), decoded, where)
    m = add(m, k)
    m = mul(mul(m, m, where), shifted, where)
    m = mul(m, mul(square_d, dd, where), where)
    k = add(mul(mul(m, m, where), m, where), decoded)
    for i, bound in enumerate(join(m, k)):
        assert bound < 1 << (WEIGHT[i] + 52), "subgroup test encoding"

    # Edwards25519.subtractMultiple and checkSplit: Y - Z, and every power chain takes a product.
    for i, limb in enumerate(add(y, z)):
        check(limb, WEIGHT[i], f"identity check: limb {i}")
    mul(z, z, "inversion")
    prove_encoding(join(encode_inputs, root_check, x, lift_check, m, k))


def main():
    prove()
    if __import__("sys").argv[1:] == ["--prove"]:
        print(f"field arithmetic is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]})")
        return
    generate()
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(out) + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"field arithmetic is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]})")


if __name__ == "__main__":
    main()

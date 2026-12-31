"""Generate the ML-DSA transforms in src/MlDsa.luau, then run stylua src.

Emits the forward and inverse number-theoretic transforms of FIPS 204 (Algorithms 41 and 42)
and their constant tables, stored as doubles because native code reads them faster than as
32-bit integers. Coefficients are doubles holding exact integers. Every value is
tracked as an interval while the code is written, and the script refuses to write the module
if a value could reach 2^53, or a reduction could see 2^50 or more. The reduction and its
proof are the same as ML-KEM's; see tools/gen_mlkem.py.
"""

from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/MlDsa.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_mldsa.py\n"
END = "-- END GENERATED\n"

Q = 8380417
HALF = (Q - 1) // 2  # 4,190,208, the largest magnitude of a reduced coefficient
EXACT = 2**53
REDUCE_LIMIT = 2**50


def bitrev8(i: int) -> int:
    return int(f"{i:08b}"[::-1], 2)


def centered(value: int) -> int:
    value %= Q
    return value - Q if value > HALF else value


# FIPS 204, section 7.5 and Appendix B: zeta = 1753 is a primitive 512th root of unity.
ZETAS = [centered(pow(1753, bitrev8(i), Q)) for i in range(256)]
INV256 = pow(256, -1, Q)  # 8,347,681
assert pow(1753, 256, Q) == Q - 1 and INV256 == 8347681

peak = 0


def check(bound: int, limit: int, what: str) -> int:
    global peak
    assert bound < limit, f"{what}: bound {bound} reaches {limit}"
    assert bound < EXACT
    peak = max(peak, bound)
    return bound


def reduce_line(name: str, bound: int, what: str) -> tuple[str, int]:
    check(bound, REDUCE_LIMIT, what)
    return f"{name} -= ({name} * QINV + ROUND - ROUND) * Q", HALF


def f64_string(values: list[float]) -> str:
    import struct

    return '"' + "".join("".join(f"\\{b}" for b in struct.pack("<d", float(v))) for v in values) + '"'


# Callers pass coefficients of magnitude at most this.
NTT_INPUT = 2**24


# The forward transform -------------------------------------------------------------------------
#
# Each of the two passes holds 16 coefficients in registers and applies four layers. The first
# layer is ordinary butterflies with a reduced product. The other three act on each half of
# eight registers, and are applied as one linear map: every output of the three layers is
# sum(M[o][i] * x[i]) for a matrix M of products of zetas modulo q, so it needs one reduction
# instead of one per layer. The sums share terms as below, and `radix8_plan` asserts that the
# matrix has this shape before any code is written:
#   u = x4 * a                  e0, e1 = x0 + u, x0 - u
#   s0 = x2 * b0 + x6 * b1      p0, p1 = e0 + s0, e0 - s0
#   s1 = x2 * b2 + x6 * b3      p2, p3 = e1 + s1, e1 - s1
#   w_t = x1 * c_t1 + x5 * c_t5 + x3 * c_t3 + x7 * c_t7
#   out[2t], out[2t + 1] = p_t + w_t, p_t - w_t


def ct_matrix(zetas: list[list[int]]) -> list[list[int]]:
    """Three Cooley-Tukey layers (spans 4, 2, 1) on eight symbolic inputs, as centered rows."""
    rows = [[1 if i == j else 0 for j in range(8)] for i in range(8)]
    for span, layer in ((4, zetas[0]), (2, zetas[1]), (1, zetas[2])):
        for group, start in enumerate(range(0, 8, 2 * span)):
            zeta = layer[group]
            for m in range(start, start + span):
                t = [zeta * x % Q for x in rows[m + span]]
                rows[m + span] = [(a - b) % Q for a, b in zip(rows[m], t)]
                rows[m] = [(a + b) % Q for a, b in zip(rows[m], t)]
    return [[centered(x) for x in row] for row in rows]


def radix8_plan(zetas: list[list[int]]) -> list[int]:
    """The constants a, b0..b3 and each c_t (inputs 1, 5, 3, 7) for one half, in use order."""
    m = ct_matrix(zetas)
    neg = lambda x: centered(-x)
    for t in range(4):
        for j in range(8):
            assert m[2 * t + 1][j] == (m[2 * t][j] if j % 2 == 0 else neg(m[2 * t][j]))
    assert m[0][0] == m[2][0] == m[4][0] == m[6][0] == 1
    assert m[2][4] == m[0][4] and m[4][4] == m[6][4] == neg(m[0][4])
    for j in (2, 6):
        assert m[2][j] == neg(m[0][j]) and m[6][j] == neg(m[4][j])
    plan = [m[0][4], m[0][2], m[0][6], m[4][2], m[4][6]]
    for t in range(4):
        plan += [m[2 * t][1], m[2 * t][5], m[2 * t][3], m[2 * t][7]]
    return plan


def radix8(x: list[str], bound: int, constants: list[str], magnitudes: list[int]):
    """Emit the three layers over registers x, each of magnitude at most `bound`. Returns the
    bound of the unreduced outputs."""
    a, b0, b1, b2, b3 = constants[:5]
    ma, mb0, mb1, mb2, mb3 = magnitudes[:5]
    yield "do"
    yield f"local u = {x[4]} * {a}"
    eb = check(bound + bound * ma, EXACT, "ntt sum")
    yield f"local e0, e1 = {x[0]} + u, {x[0]} - u"
    yield f"local s0 = {x[2]} * {b0} + {x[6]} * {b1}"
    yield f"local s1 = {x[2]} * {b2} + {x[6]} * {b3}"
    pb = check(eb + bound * max(mb0 + mb1, mb2 + mb3), EXACT, "ntt sum")
    yield "local p0, p1 = e0 + s0, e0 - s0"
    yield "local p2, p3 = e1 + s1, e1 - s1"
    out = 0
    for t in range(4):
        c = constants[5 + 4 * t : 9 + 4 * t]
        mc = magnitudes[5 + 4 * t : 9 + 4 * t]
        yield f"local w{t} = ({x[1]} * {c[0]} + {x[5]} * {c[1]}) + ({x[3]} * {c[2]} + {x[7]} * {c[3]})"
        out = max(out, check(pb + bound * sum(mc), REDUCE_LIMIT, "ntt output"))
    for t in range(4):
        yield f"{x[2 * t]}, {x[2 * t + 1]} = p{t} + w{t}, p{t} - w{t}"
    yield "end"
    return out


def forward_halves(first: int, block: int) -> list[list[list[int]]]:
    """Zetas of the three merged layers for each half: span 4, then 2, then 1."""
    step = 2 * first  # zeta index of the span-4 layer for this pass
    return [
        [[ZETAS[step + 2 * block + h]], [ZETAS[2 * step + 4 * block + 2 * h + i] for i in range(2)],
         [ZETAS[4 * step + 8 * block + 4 * h + i] for i in range(4)]]
        for h in range(2)
    ]


def forward_table() -> list[int]:
    """Per block of the second pass: its first-layer zeta, then both halves' plans."""
    values = []
    for b in range(16):
        values.append(ZETAS[16 + b])
        for zetas in forward_halves(16, b):
            values += radix8_plan(zetas)
    return values


PER_BLOCK = 1 + 2 * 21


def ntt():
    yield "-- Algorithm 41 in two passes over registers. The first applies the four layers whose"
    yield "-- pairs are 16 coefficients apart, the second the four layers within each run of 16."
    yield "-- In each pass one layer of butterflies is followed by the other three as one linear map,"
    yield "-- with products of zetas as constants and one reduction per output (see tools/gen_mldsa.py)."
    yield f"-- Inputs at most 2^24 in magnitude, outputs reduced to [-{HALF}, {HALF}]."
    yield "local function ntt(f: buffer, base: number)"
    yield "for j = base, base + 120, 8 do"
    for m in range(16):
        yield f"local c{m} = readf64(f, j + {128 * m})"
    yield "local t"
    zeta = ZETAS[1]
    for m in range(8):
        yield f"t = c{m + 8} * {zeta}"
        line, product = reduce_line("t", check(NTT_INPUT * abs(zeta), EXACT, "ntt product"), "ntt product")
        yield line
        yield f"c{m}, c{m + 8} = c{m} + t, c{m} - t"
    bound = check(NTT_INPUT + product, EXACT, "ntt sum")
    out = 0
    for h, zetas in enumerate(forward_halves(1, 0)):
        plan = radix8_plan(zetas)
        out = max(out, (yield from radix8([f"c{8 * h + i}" for i in range(8)], bound, [str(v) for v in plan], [abs(v) for v in plan])))
    for m in range(16):
        line, _ = reduce_line(f"c{m}", out, "ntt first pass output")
        yield line
        yield f"writef64(f, j + {128 * m}, c{m})"
    yield "end"
    yield "local zetas = FORWARD_ZETAS"
    yield "for at = 0, 15 do"
    yield "local j = base + at * 128"
    yield f"local z = at * {8 * PER_BLOCK}"
    for m in range(16):
        yield f"local c{m} = readf64(f, j + {8 * m})"
    yield "local t, zeta = 0, readf64(zetas, z)"
    for m in range(8):
        yield f"t = c{m + 8} * zeta"
        line, product = reduce_line("t", check(HALF * HALF, EXACT, "ntt product"), "ntt product")
        yield line
        yield f"c{m}, c{m + 8} = c{m} + t, c{m} - t"
    bound = check(HALF + product, EXACT, "ntt sum")
    out = 0
    for h in range(2):
        constants = [f"readf64(zetas, z + {8 * (1 + 21 * h + i)})" for i in range(21)]
        out = max(out, (yield from radix8([f"c{8 * h + i}" for i in range(8)], bound, constants, [HALF] * 21)))
    for m in range(16):
        line, _ = reduce_line(f"c{m}", out, "ntt output")
        yield line
        yield f"writef64(f, j + {8 * m}, c{m})"
    yield "end"
    yield "end"


# The inverse transform -------------------------------------------------------------------------


def inverse_table() -> list[int]:
    # Algorithm 42 counts m down from 256 and uses -zetas[m].
    values = []
    for b in range(16):
        values += [-ZETAS[255 - 8 * b - v] for v in range(8)]
        values += [-ZETAS[127 - 4 * b - u] for u in range(4)]
        values += [-ZETAS[63 - 2 * b], -ZETAS[62 - 2 * b]]
        values.append(-ZETAS[31 - b])
    return values


# Callers pass sums of products. The first pass reduces as it loads.
INTT_INPUT = 2**49


def intt():
    scale = INV256
    yield "-- Algorithm 42 in the same two passes, in reverse, with the final multiplication by"
    yield f"-- 256^-1 = {scale} folded into the last layer. Every product is reduced. `inttFirstProduct`"
    yield "-- loads the coefficient-wise product of two reduced polynomials in place of its input."
    for fused in (False, True):
        if fused:
            yield "local function inttFirstProduct(f: buffer, base: number, aAt: number, bAt: number)"
        else:
            yield "local function inttFirst(f: buffer, base: number)"
        yield "local zetas = INVERSE_ZETAS"
        yield "for at = 0, 15 do"
        yield "local j = base + at * 128"
        yield "local z = at * 120"
        if fused:
            yield "local ja, jb = aAt + at * 128, bAt + at * 128"
        bounds = [check(HALF * HALF, INTT_INPUT, "intt product input") if fused else INTT_INPUT] * 16
        for m in range(16):
            if fused:
                yield f"local c{m} = readf64(f, ja + {8 * m}) * readf64(f, jb + {8 * m})"
            else:
                yield f"local c{m} = readf64(f, j + {8 * m})"
            line, bounds[m] = reduce_line(f"c{m}", bounds[m], "intt input")
            yield line
        yield "local t, zeta"
        slot = 0
        for span in (1, 2, 4, 8):
            for start in range(0, 16, 2 * span):
                yield f"zeta = readf64(zetas, z + {8 * slot})"
                slot += 1
                for m in range(start, start + span):
                    low, high = m, m + span
                    total = check(bounds[low] + bounds[high], EXACT, "intt sum")
                    yield f"t = c{low}"
                    yield f"c{low} = t + c{high}"
                    yield f"c{high} = (t - c{high}) * zeta"
                    line, bounds[high] = reduce_line(f"c{high}", total * HALF, "intt product")
                    yield line
                    bounds[low] = total
        for m in range(16):
            yield f"writef64(f, j + {8 * m}, c{m})"
        yield "end"
        yield "end"
        stored = bounds[:]
    # Position p of every run of 16 leaves the first pass with magnitude at most stored[p], and
    # the second pass reads position p of each run together. Positions 4 to 15 are small enough
    # to skip the reduction on load; the bounds below are checked without it.
    yield "local function inttSecond(f: buffer, base: number)"
    for first, last, reduce in ((0, 3, True), (4, 15, False)):
        bounds = [max(stored[first : last + 1])] * 16
        yield f"for j = base + {8 * first}, base + {8 * last}, 8 do"
        for m in range(16):
            yield f"local c{m} = readf64(f, j + {128 * m})"
            if reduce:
                line, bounds[m] = reduce_line(f"c{m}", bounds[m], "intt second pass input")
                yield line
        yield "local t"
        zeta_index = 15
        for span in (1, 2, 4):
            for start in range(0, 16, 2 * span):
                zeta = -ZETAS[zeta_index]
                zeta_index -= 1
                for m in range(start, start + span):
                    low, high = m, m + span
                    total = check(bounds[low] + bounds[high], EXACT, "intt sum")
                    yield f"t = c{low}"
                    yield f"c{low} = t + c{high}"
                    yield f"c{high} = (t - c{high}) * {zeta}"
                    line, bounds[high] = reduce_line(f"c{high}", total * abs(zeta), "intt product")
                    yield line
                    bounds[low] = total
        # Length 128 with zeta[1], then the scaling by 256^-1 folded in.
        top = centered(scale)
        bottom = centered(-ZETAS[1] * scale)
        for m in range(8):
            low, high = m, m + 8
            total = check(bounds[low] + bounds[high], EXACT, "intt sum")
            yield f"t = c{low}"
            yield f"c{low} = (t + c{high}) * {top}"
            yield f"c{high} = (t - c{high}) * {bottom}"
            for name, factor in ((f"c{low}", top), (f"c{high}", bottom)):
                line, _ = reduce_line(name, check(total * abs(factor), EXACT, "intt scale"), "intt output")
                yield line
        for m in range(16):
            yield f"writef64(f, j + {128 * m}, c{m})"
        yield "end"
    yield "end"
    yield ""
    yield f"-- Inputs below 2^49 in magnitude, outputs reduced to [-{HALF}, {HALF}]."
    yield "local function intt(f: buffer, base: number)"
    yield "inttFirst(f, base)"
    yield "inttSecond(f, base)"
    yield "end"
    yield ""
    yield "-- f[base ..] = NTT^-1(a * b) for reduced a at f[aAt ..] and b at f[bAt ..]. The output may"
    yield "-- overlap a or b exactly, but not partly."
    yield "local function inttProduct(f: buffer, base: number, aAt: number, bAt: number)"
    yield "inttFirstProduct(f, base, aAt, bAt)"
    yield "inttSecond(f, base)"
    yield "end"


# Bit packing --------------------------------------------------------------------------------

WIDTHS = (3, 4, 6, 10, 13, 18, 20)


def pieces(d: int):
    """For 8 values of d bits, the bits each output byte takes from each value."""
    for byte in range(d):
        parts = []
        for bit in range(8 * byte, 8 * byte + 8):
            value, offset = divmod(bit, d)
            if parts and parts[-1][0] == value:
                parts[-1][2] += 1
            else:
                parts.append([value, offset, 1, bit - 8 * byte])
        yield byte, parts


def pack(d: int):
    yield f"-- BitPack of 256 values offset + sign * c, {d} bits each (Algorithms 16 and 17)."
    yield f"local function pack{d}(out: buffer, at: number, f: buffer, base: number, offset: number, sign: number)"
    yield "for g = 0, 31 do"
    yield "local j = base + g * 64"
    for i in range(8):
        yield f"local v{i} = offset + sign * readf64(f, j + {8 * i})"
    yield f"local o = at + g * {d}"
    for byte, parts in pieces(d):
        terms = []
        for value, offset, length, position in parts:
            term = f"v{value}"
            if offset:
                term = f"rshift({term}, {offset})"
            if offset + length < d:
                term = f"band({term}, {(1 << length) - 1})"
            if position:
                term = f"lshift({term}, {position})"
            terms.append(term)
        joined = terms[0] if len(terms) == 1 else f"bor({', '.join(terms)})"
        yield f"writeu8(out, o + {byte}, {joined})"
    yield "end"
    yield "end"


def unpack(d: int):
    yield f"-- BitUnpack of 256 values of {d} bits into offset + sign * value (Algorithms 18 and 19)."
    yield f"local function unpack{d}(f: buffer, base: number, data: buffer, at: number, offset: number, sign: number)"
    yield "for g = 0, 31 do"
    yield f"local o = at + g * {d}"
    yield "local j = base + g * 64"
    contributions: dict[int, list[str]] = {i: [] for i in range(8)}
    for byte, parts in pieces(d):
        for value, offset, length, position in parts:
            term = f"b{byte}"
            if position:
                term = f"rshift({term}, {position})"
            if position + length < 8:
                term = f"band({term}, {(1 << length) - 1})"
            if offset:
                term = f"lshift({term}, {offset})"
            contributions[value].append(term)
    for byte in range(d):
        yield f"local b{byte} = readu8(data, o + {byte})"
    for i in range(8):
        terms = contributions[i]
        joined = terms[0] if len(terms) == 1 else f"bor({', '.join(terms)})"
        yield f"writef64(f, j + {8 * i}, offset + sign * {joined})"
    yield "end"
    yield "end"


def dispatch(kind: str, signature: str, arguments: str):
    yield f"local function {kind}(bits: number, {signature})"
    for index, d in enumerate(WIDTHS):
        keyword = "if" if index == 0 else "elseif"
        if index == len(WIDTHS) - 1:
            yield "else"
        else:
            yield f"{keyword} bits == {d} then"
        yield f"{kind}{d}({arguments})"
    yield "end"
    yield "end"


def generate():
    yield f"local FORWARD_ZETAS = buffer.fromstring({f64_string(forward_table())})"
    yield f"local INVERSE_ZETAS = buffer.fromstring({f64_string(inverse_table())})"
    yield ""
    yield from ntt()
    yield ""
    yield from intt()
    for d in WIDTHS:
        yield ""
        yield from pack(d)
        yield ""
        yield from unpack(d)
    yield ""
    yield "-- Packs with the kernel for `bits`, which is one of " + ", ".join(map(str, WIDTHS)) + "."
    yield from dispatch(
        "pack", "out: buffer, at: number, f: buffer, base: number, offset: number, sign: number", "out, at, f, base, offset, sign"
    )
    yield ""
    yield from dispatch(
        "unpack", "f: buffer, base: number, data: buffer, at: number, offset: number, sign: number", "f, base, data, at, offset, sign"
    )


if __name__ == "__main__":
    lines = list(generate())
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(lines) + "\n" + END + tail, encoding="utf-8", newline="\n")
    import math

    print(f"largest intermediate 2^{math.log2(peak):.2f} of 2^53")

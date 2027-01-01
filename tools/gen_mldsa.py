"""Generate the ML-DSA transforms in src/MlDsa.luau, then run stylua src.

Emits the forward and inverse number-theoretic transforms of FIPS 204 (Algorithms 41 and 42)
and their constant tables, stored as doubles because native code reads them faster than as
32-bit integers. Coefficients are doubles holding exact integers. Every value is
tracked as an interval while the code is written, and the script refuses to write the module
if a value could reach 2^53, or a reduction could see 2^50 or more. The reduction and its
proof are the same as ML-KEM's; see tools/gen_mlkem.py.
"""

import re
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
INV2 = pow(2, -1, Q)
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
    # Algorithm 42 counts m down from 256 and uses -zetas[m]. Each block of the first pass pairs
    # layers (1, 2) in four groups of four, then layers (4, 8) once, storing (z0, z1, z2, z0*z2, z1*z2).
    values = []
    for b in range(16):
        for g in range(4):
            z0 = -ZETAS[255 - 8 * b - 2 * g]
            z1 = -ZETAS[255 - 8 * b - 2 * g - 1]
            z2 = -ZETAS[127 - 4 * b - g]
            values += [z0, z1, z2, centered(z0 * z2), centered(z1 * z2)]
        y0 = -ZETAS[63 - 2 * b]
        y1 = -ZETAS[62 - 2 * b]
        y2 = -ZETAS[31 - b]
        values += [y0, y1, y2, centered(y0 * y2), centered(y1 * y2)]
    return values


def second_pass_constants():
    """Constants for the radix-4 second inverse pass: four inner (1, 2) groups and the outer (4, 8) pair."""
    groups = []
    for g in range(4):
        z0 = -ZETAS[15 - 2 * g]
        z1 = -ZETAS[14 - 2 * g]
        z2 = -ZETAS[7 - g]
        groups.append((z0, z1, z2, centered(z0 * z2), centered(z1 * z2)))
    z0, z1, z2 = -ZETAS[3], -ZETAS[2], -ZETAS[1]
    assert (z0 * z2) % Q == z1 % Q and (z1 * z2) % Q == (-z0) % Q
    a, b = centered(z0 * INV256), centered(z1 * INV256)
    return groups, (centered((a + b) * INV2), centered((a - b) * INV2), centered(INV256), centered(z2 * INV256))


# Callers pass sums of products. The first pass reduces as it loads.
INTT_INPUT = 2**49


def emit_intt_second(mode: str, max_in: int):
    """Emit the radix-4 second inverse pass, optionally fused with splitRow, subtractRow, or hintRow."""
    groups, (iz_sum, iz_diff, top, bot) = second_pass_constants()
    if mode == "plain":
        yield "local function inttSecond(f: buffer, base: number)"
    elif mode == "split":
        yield "-- Fuses `inttSecond` with `splitRow` for v = c * (s1 + 1024 s2) at f[base]: z = y + c * s1 at f[z],"
        yield "-- and f[w] minus 4 c * s2, without writing or re-reading `product`. Returns a negative 32-bit flag"
        yield "-- when any |z| > zTop or |w| > wTop."
        yield "local function inttSecondSplit(f: buffer, base: number, y: number, z: number, w: number, zTop: number, wTop: number): number"
        yield "local flag = 0"
    elif mode == "subtract":
        yield "-- Fuses `inttSecond` with `subtractRow` for a row without s1 (v = c * s2 at f[base])."
        yield "local function inttSecondSubtract(f: buffer, base: number, w: number, wTop: number): number"
        yield "local flag = 0"
    else:
        yield "-- Fuses `inttSecond` with `hintRow` (MakeHint) for v = c * t0 at f[base] and the values left at f[w]."
        yield "-- Writes a bit a coefficient to f[at], 32 bytes. Returns a negative 32-bit flag when any |c t0| >= gamma2."
        yield "local function inttSecondHint(f: buffer, base: number, w: number, at: number, gamma2: number): number"
        yield "local flag, htop, hlimit = 0, gamma2 - 1, 4 * gamma2"
        yield "local h0, h1, h2, h3, h4, h5, h6, h7 = 0, 0, 0, 0, 0, 0, 0, 0"
    yield "for pos = 0, 15 do"
    yield "local j = pos * 8"
    yield "local p = base + j"
    for m in range(16):
        yield f"local a{m} = readf64(f, p + {128 * m})"
    cb = [0] * 16
    for g in range(4):
        i = 4 * g
        z0, z1, z2, z0z2, z1z2 = groups[g]
        yield f"local s{g}0, d{g}0, s{g}1, d{g}1 = a{i} + a{i + 1}, a{i} - a{i + 1}, a{i + 2} + a{i + 3}, a{i + 2} - a{i + 3}"
        yield f"local c{i} = s{g}0 + s{g}1"
        cb[i] = check(4 * max_in, EXACT, "inttSecond c0")
        yield f"local c{i + 1} = d{g}0 * {z0} + d{g}1 * {z1}"
        line, cb[i + 1] = reduce_line(f"c{i + 1}", check(2 * max_in * (abs(z0) + abs(z1)), EXACT, "inttSecond c1"), "inttSecond c1")
        yield line
        yield f"local c{i + 2} = (s{g}0 - s{g}1) * {z2}"
        line, cb[i + 2] = reduce_line(f"c{i + 2}", check(4 * max_in * abs(z2), EXACT, "inttSecond c2"), "inttSecond c2")
        yield line
        yield f"local c{i + 3} = d{g}0 * {z0z2} - d{g}1 * {z1z2}"
        line, cb[i + 3] = reduce_line(f"c{i + 3}", check(2 * max_in * (abs(z0z2) + abs(z1z2)), EXACT, "inttSecond c3"), "inttSecond c3")
        yield line
    for g in range(4):
        # Only group 0 combines the four unreduced c_{4*k} entries; groups 1..3 combine reduced HALF entries.
        # In the worst case pos = 0, c0 <= 64 * HALF and c4, c8, c12 <= HALF.
        sb = check((cb[0] + 3 * HALF) if g == 0 else (4 * HALF), EXACT, "inttSecond outer sum")
        yield "do"
        yield f"local s0, d0, s1, d1 = c{g} + c{g + 4}, c{g} - c{g + 4}, c{g + 8} + c{g + 12}, c{g + 8} - c{g + 12}"
        yield f"local k1, k2 = (d0 + d1) * {iz_sum}, (d0 - d1) * {iz_diff}"
        yield f"local o0 = (s0 + s1) * {top}"
        line, _ = reduce_line("o0", check(sb * abs(top), EXACT, "inttSecond o0"), "inttSecond o0")
        yield line
        yield "local o1 = k1 + k2"
        line, _ = reduce_line("o1", check(sb * (abs(iz_sum) + abs(iz_diff)), EXACT, "inttSecond o1"), "inttSecond o1")
        yield line
        yield f"local o2 = (s0 - s1) * {bot}"
        line, _ = reduce_line("o2", check(sb * abs(bot), EXACT, "inttSecond o2"), "inttSecond o2")
        yield line
        yield "local o3 = k1 - k2"
        line, _ = reduce_line("o3", check(sb * (abs(iz_sum) + abs(iz_diff)), EXACT, "inttSecond o3"), "inttSecond o3")
        yield line
        for idx, var in ((g, "o0"), (g + 4, "o1"), (g + 8, "o2"), (g + 12, "o3")):
            off = 128 * idx
            if mode == "plain":
                yield f"writef64(f, p + {off}, {var})"
            elif mode == "split":
                yield f"local h{idx} = {var} * 0.00390625 + ROUND4 - ROUND4"
                yield f"local f{idx} = readf64(f, y + j + {off}) + ({var} - h{idx} * 256)"
                yield f"local r{idx} = readf64(f, w + j + {off}) - h{idx}"
                yield f"writef64(f, z + j + {off}, f{idx})"
                yield f"writef64(f, w + j + {off}, r{idx})"
                yield f"flag = bor(flag, zTop - math.abs(f{idx}), wTop - math.abs(r{idx}))"
            elif mode == "subtract":
                yield f"local r{idx} = readf64(f, w + j + {off}) - 4 * {var}"
                yield f"writef64(f, w + j + {off}, r{idx})"
                yield f"flag = bor(flag, wTop - math.abs(r{idx}))"
            else:
                word = idx // 2
                shift = "pos" if idx % 2 == 0 else "pos + 16"
                yield f"h{word} = bor(h{word}, lshift(rshift(hlimit - math.abs(readf64(f, w + j + {off}) + 4 * {var}), 31), {shift}))"
                yield f"flag = bor(flag, htop - math.abs({var}))"
        yield "end"
    yield "end"
    if mode == "hint":
        for m in range(8):
            yield f"writeu32(f, at + {4 * m}, h{m})"
    if mode != "plain":
        yield "return flag"
    yield "end"


def intt():
    scale = INV256
    yield "-- Algorithm 42 in two passes of radix-4 Gentleman-Sande butterflies (pairs of layers),"
    yield f"-- with the final multiplication by 256^-1 = {scale} folded into the last pair. Every group"
    yield "-- of four reduces three outputs instead of four, leaving only position 0 up to 16 * HALF;"
    yield "-- `inttSecond` needs no input reductions. `inttFirstProduct` loads a * b in place of its input."
    for fused in (False, True):
        if fused:
            yield "local function inttFirstProduct(f: buffer, base: number, aAt: number, bAt: number)"
        else:
            yield "local function inttFirst(f: buffer, base: number)"
        yield "local zetas = INVERSE_ZETAS"
        yield "for at = 0, 15 do"
        yield "local j = base + at * 128"
        yield "local z = at * 200"
        if fused:
            yield "local ja, jb = aAt + at * 128, bAt + at * 128"
        bounds = [check(HALF * HALF, INTT_INPUT, "intt product input") if fused else INTT_INPUT] * 16
        for m in range(16):
            if fused:
                yield f"local a{m} = readf64(f, ja + {8 * m}) * readf64(f, jb + {8 * m})"
            else:
                yield f"local a{m} = readf64(f, j + {8 * m})"
            line, bounds[m] = reduce_line(f"a{m}", bounds[m], "intt input")
            yield line
        cb = [0] * 16
        for g in range(4):
            i = 4 * g
            o = 40 * g
            yield f"local s{g}0, d{g}0, s{g}1, d{g}1 = a{i} + a{i + 1}, a{i} - a{i + 1}, a{i + 2} + a{i + 3}, a{i + 2} - a{i + 3}"
            yield f"local z{g}0, z{g}1, z{g}2, z{g}3, z{g}4 = readf64(zetas, z + {o}), readf64(zetas, z + {o + 8}), readf64(zetas, z + {o + 16}), readf64(zetas, z + {o + 24}), readf64(zetas, z + {o + 32})"
            yield f"local c{i} = s{g}0 + s{g}1"
            cb[i] = check(4 * HALF, EXACT, "inttFirst c0")
            yield f"local c{i + 1} = d{g}0 * z{g}0 + d{g}1 * z{g}1"
            line, cb[i + 1] = reduce_line(f"c{i + 1}", check(4 * HALF * HALF, EXACT, "inttFirst c1"), "inttFirst c1")
            yield line
            yield f"local c{i + 2} = (s{g}0 - s{g}1) * z{g}2"
            line, cb[i + 2] = reduce_line(f"c{i + 2}", check(4 * HALF * HALF, EXACT, "inttFirst c2"), "inttFirst c2")
            yield line
            yield f"local c{i + 3} = d{g}0 * z{g}3 - d{g}1 * z{g}4"
            line, cb[i + 3] = reduce_line(f"c{i + 3}", check(4 * HALF * HALF, EXACT, "inttFirst c3"), "inttFirst c3")
            yield line
        yield "local y0, y1, y2, y3, y4 = readf64(zetas, z + 160), readf64(zetas, z + 168), readf64(zetas, z + 176), readf64(zetas, z + 184), readf64(zetas, z + 192)"
        stored = [0] * 16
        for g in range(4):
            sb = check(cb[g] + cb[g + 4] + cb[g + 8] + cb[g + 12], EXACT, "inttFirst outer sum")
            yield "do"
            yield f"local s0, d0, s1, d1 = c{g} + c{g + 4}, c{g} - c{g + 4}, c{g + 8} + c{g + 12}, c{g + 8} - c{g + 12}"
            yield f"writef64(f, j + {8 * g}, s0 + s1)"
            stored[g] = sb
            yield "local r1 = d0 * y0 + d1 * y1"
            line, stored[g + 4] = reduce_line("r1", check(sb * HALF, EXACT, "inttFirst r1"), "inttFirst r1")
            yield line
            yield f"writef64(f, j + {8 * (g + 4)}, r1)"
            yield "local r2 = (s0 - s1) * y2"
            line, stored[g + 8] = reduce_line("r2", check(sb * HALF, EXACT, "inttFirst r2"), "inttFirst r2")
            yield line
            yield f"writef64(f, j + {8 * (g + 8)}, r2)"
            yield "local r3 = d0 * y3 - d1 * y4"
            line, stored[g + 12] = reduce_line("r3", check(sb * HALF, EXACT, "inttFirst r3"), "inttFirst r3")
            yield line
            yield f"writef64(f, j + {8 * (g + 12)}, r3)"
            yield "end"
        yield "end"
        yield "end"
    max_in = max(stored)
    for mode in ("plain", "split", "subtract", "hint"):
        yield ""
        yield from emit_intt_second(mode, max_in)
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


class Packer:
    """Writes values of d bits, eight at a time, into d bytes at `o` of `out`, lowest bits first.
    `add` returns the write of every output word that value i completes. Values must be below
    2^d. Bits a word shifts out at the top belong to the next word."""

    def __init__(self, d: int, out: str, at: str):
        self.d, self.out, self.at = d, out, at
        self.chunks, at_byte = [], 0
        while at_byte < d:
            size = next(s for s in (4, 2, 1) if s <= d - at_byte)
            self.chunks.append((at_byte, size))
            at_byte += size
        self.names: list[str] = []

    def add(self, name: str):
        d = self.d
        self.names.append(name)
        ready = len(self.names) * d
        while self.chunks and 8 * sum(self.chunks[0]) <= ready:
            start, size = self.chunks.pop(0)
            low, high = 8 * start, 8 * (start + size)
            terms = []
            for i, value in enumerate(self.names):
                if i * d < high and (i + 1) * d > low:
                    shift = i * d - low
                    terms.append(value if shift == 0 else f"lshift({value}, {shift})" if shift > 0 else f"rshift({value}, {-shift})")
            joined = terms[0] if len(terms) == 1 else f"bor({', '.join(terms)})"
            offset = f" + {start}" if start else ""
            yield f"writeu{8 * size}({self.out}, {self.at}{offset}, {joined})"


def pack(d: int):
    yield f"-- BitPack of 256 values offset + sign * c, {d} bits each (Algorithms 16 and 17)."
    yield f"local function pack{d}(out: buffer, at: number, f: buffer, base: number, offset: number, sign: number)"
    yield "for g = 0, 31 do"
    yield f"local j, o = base + g * 64, at + g * {d}"
    packer = Packer(d, "out", "o")
    for i in range(8):
        yield f"local v{i} = offset + sign * readf64(f, j + {8 * i})"
        yield from packer.add(f"v{i}")
    yield "end"
    yield "end"


def unpack(d: int):
    yield f"-- BitUnpack of 256 values of {d} bits into offset + scale * value (Algorithms 18 and 19)."
    yield f"local function unpack{d}(f: buffer, base: number, data: buffer, at: number, offset: number, scale: number)"
    yield "for g = 0, 31 do"
    yield f"local j, o = base + g * 64, at + g * {d}"
    mask = (1 << d) - 1
    # Each word is read whole, and never past the d bytes of its group.
    start = None
    word = 0
    for i in range(8):
        if start is None or (i + 1) * d > 8 * start + 32:
            if d == 3:
                start = 0
                yield "local x0 = bor(readu16(data, o), lshift(readu8(data, o + 2), 16))"
            else:
                start = min(i * d // 8, d - 4)
                yield f"local x{word} = readu32(data, o + {start})"
            word += 1
        shift = i * d - 8 * start
        assert 0 <= shift and shift + d <= 32 and (d == 3 or start + 4 <= d)
        value = f"x{word - 1}" if shift == 0 else f"rshift(x{word - 1}, {shift})"
        if shift + d < 32:
            value = f"band({value}, {mask})"
        yield f"writef64(f, j + {8 * i}, offset + scale * {value})"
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


# Products and rounding -----------------------------------------------------------------------
#
# Loops over a polynomial take eight coefficients a pass. Native code then works out one
# address per operand and pass, and adds the constant offsets while it loads.


def eight():
    yield "for o = 0, 1984, 64 do"


def products():
    yield "-- out = a * b, coefficient by coefficient in the NTT domain."
    yield "local function multiply(f: buffer, out: number, a: number, b: number)"
    yield from eight()
    yield "local x, y, z = out + o, a + o, b + o"
    for i in range(0, 64, 8):
        yield f"writef64(f, x + {i}, readf64(f, y + {i}) * readf64(f, z + {i}))"
    yield "end"
    yield "end"
    for name, sign in (("multiplyAdd", "+"), ("multiplySubtract", "-")):
        yield ""
        yield f"-- acc {sign}= a * b, coefficient by coefficient in the NTT domain. With reduced inputs below 2^23,"
        yield "-- each product is below 2^46, so a row of up to eight stays below the 2^49 `intt` accepts."
        yield f"local function {name}(f: buffer, acc: number, a: number, b: number)"
        yield from eight()
        yield "local x, y, z = acc + o, a + o, b + o"
        for i in range(0, 64, 8):
            yield f"writef64(f, x + {i}, readf64(f, x + {i}) {sign} readf64(f, y + {i}) * readf64(f, z + {i}))"
        yield "end"
        yield "end"
    assert 8 * Q * Q < INTT_INPUT
    for l in (4, 5, 7):
        yield ""
        yield f"-- One row of A * vec in the NTT domain, for l = {l}. Same 2^49 bound as multiplyAdd."
        yield f"local function matrixRow{l}(f: buffer, row: number, a: number, vec: number)"
        yield from eight()
        yield "local x = row + o"
        yield "local " + ", ".join(f"y{j}" for j in range(l)) + " = " + ", ".join(f"a + {2048 * j} + o" for j in range(l))
        yield "local " + ", ".join(f"z{j}" for j in range(l)) + " = " + ", ".join(f"vec + {2048 * j} + o" for j in range(l))
        for i in range(0, 64, 8):
            terms = " + ".join(f"readf64(f, y{j} + {i}) * readf64(f, z{j} + {i})" for j in range(l))
            yield f"writef64(f, x + {i}, {terms})"
        yield "end"
        yield "end"
    yield ""
    yield "local function matrixRow(f: buffer, row: number, a: number, vec: number, l: number)"
    yield "if l == 4 then"
    yield "matrixRow4(f, row, a, vec)"
    yield "elseif l == 5 then"
    yield "matrixRow5(f, row, a, vec)"
    yield "else"
    yield "matrixRow7(f, row, a, vec)"
    yield "end"
    yield "end"
    for k, l in ((4, 4), (6, 5), (8, 7)):
        yield ""
        yield f"-- All {k} rows of A * vec in the NTT domain, with A laid out as [coeff][i][j] (stride {k * l * 8}),"
        yield f"-- so vec[0..{l - 1}] is loaded once per coefficient. Same 2^49 bound as multiplyAdd."
        yield f"local function matrixTransposed{k}x{l}(f: buffer, out: number, a: number, vec: number)"
        yield "for o = 0, 2040, 8 do"
        yield f"local ap = a + o * {k * l}"
        yield "local " + ", ".join(f"b{j}" for j in range(l)) + " = " + ", ".join(f"readf64(f, vec + {2048 * j} + o)" for j in range(l))
        for i in range(k):
            terms = " + ".join(f"readf64(f, ap + {8 * (i * l + j)}) * b{j}" for j in range(l))
            yield f"writef64(f, out + {2048 * i} + o, {terms})"
        yield "end"
        yield "end"
    yield ""
    yield "local function matrixTransposed(f: buffer, out: number, a: number, vec: number, l: number)"
    yield "if l == 4 then"
    yield "matrixTransposed4x4(f, out, a, vec)"
    yield "elseif l == 5 then"
    yield "matrixTransposed6x5(f, out, a, vec)"
    yield "else"
    yield "matrixTransposed8x7(f, out, a, vec)"
    yield "end"
    yield "end"
    for l in (4, 5, 7):
        yield ""
        yield f"-- One row of A * NTT(z) - NTT(c) * NTT(t1 * 2^d) from a prepared key, for l = {l}. Its entries are"
        yield "-- 32-bit floats, 1,024 bytes a polynomial. The same sums as `verify` makes without one, so the"
        yield "-- same 2^49 bound holds and every result is the same exact integer."
        yield f"local function preparedRow{l}(f: buffer, row: number, vec: number, c: number, key: buffer, a: number, t1: number)"
        yield "for o = 0, 992, 32 do"
        yield "local w = o * 2"
        yield "local x, u, v = row + w, c + w, t1 + o"
        yield "local " + ", ".join(f"y{j}" for j in range(l)) + " = " + ", ".join(f"a + {1024 * j} + o" for j in range(l))
        yield "local " + ", ".join(f"z{j}" for j in range(l)) + " = " + ", ".join(f"vec + {2048 * j} + w" for j in range(l))
        for i in range(8):
            terms = " + ".join(f"readf32(key, y{j} + {4 * i}) * readf64(f, z{j} + {8 * i})" for j in range(l))
            yield f"writef64(f, x + {8 * i}, {terms} - readf64(f, u + {8 * i}) * readf32(key, v + {4 * i}))"
        yield "end"
        yield "end"


def exceeds():
    yield "-- Negative as a 32-bit integer when a coefficient of the `count` polynomials from f[base] has"
    yield "-- magnitude above `top`. Accumulates without branching, so only the answer depends on them."
    yield "local function exceeds(f: buffer, base: number, count: number, top: number): number"
    yield "local flag = 0"
    yield "for o = base, base + count * 2048 - 64, 64 do"
    terms = ", ".join(f"top - math.abs(readf64(f, o + {i}))" for i in range(0, 64, 8))
    yield f"flag = bor(flag, {terms})"
    yield "end"
    yield "return flag"
    yield "end"


def decompose(name: str, gamma2: int):
    m = (Q - 1) // (2 * gamma2)
    bits = 6 if m == 44 else 4
    yield f"local function decompose{name}(f: buffer, base: number, out: buffer, at: number)"
    yield "for g = 0, 31 do"
    yield f"local j, o = base + g * 64, at + g * {bits}"
    packer = Packer(bits, "out", "o")
    for i in range(8):
        yield f"local x{i} = readf64(f, j + {8 * i})"
        yield f"local k{i} = x{i} * INV{name} + ROUND - ROUND"
        yield f"local n{i} = bor(k{i}, 0)"
        high = f"bor(n{i} + band(arshift(n{i}, 31), 44), 0)" if m == 44 else f"band(n{i}, 15)"
        yield f"local h{i} = {high}"
        yield (
            f"writef64(f, j + {8 * i}, x{i} * 4 - k{i} * {8 * gamma2} + band(rshift(n{i}, 29), 4)"
            f" - rshift(bor(n{i}, -k{i}), 31))"
        )
        yield from packer.add(f"h{i}")
    yield "end"
    yield "end"


def rounding():
    yield "-- Algorithm 36, Decompose, of a centered polynomial at f[base]. Writes w1Encode (Algorithm 28)"
    yield "-- of the high parts r1 to out[at], and replaces each coefficient by 4 r0 - (r1 ~= 0) for its"
    yield "-- low part r0, which is all that signing and verification need to know of either."
    yield "--"
    yield "-- For centered x, k = x / (2 gamma2) rounded to the nearest integer, halves towards zero, which"
    yield "-- the factor just below 1 / (2 gamma2) sees to. Then r1 = k mod m, and r0 = x - 2 gamma2 k, plus"
    yield "-- 1 when k is negative, as r = x + q and q - 1 = 2 gamma2 m. The arithmetic spec checks every"
    yield "-- residue."
    yield from decompose("88", (Q - 1) // 88)
    yield ""
    yield from decompose("32", (Q - 1) // 32)
    yield ""
    yield "-- Algorithm 35, Power2Round, of t = f[a] + f[b] for a centered polynomial and one of magnitude"
    yield "-- at most 4. Writes BitPack of t1, 10 bits each, to pk[p], and of 4096 - t0, 13 bits each, to"
    yield "-- sk[s]. The sum lies strictly between -q and q, so adding q to a negative one is enough."
    assert HALF + 4 < Q
    yield "local function power2Round(f: buffer, a: number, b: number, pk: buffer, p: number, sk: buffer, s: number)"
    yield "for g = 0, 31 do"
    yield "local x, y = a + g * 64, b + g * 64"
    yield "local u, v = p + g * 10, s + g * 13"
    high, low = Packer(10, "pk", "u"), Packer(13, "sk", "v")
    for i in range(8):
        yield f"local t{i} = bor(readf64(f, x + {8 * i}) + readf64(f, y + {8 * i}), 0)"
        yield f"local r{i} = bor(t{i} + band(arshift(t{i}, 31), Q), 0)"
        yield f"local h{i} = rshift(r{i} + 4095, 13)"
        yield f"local l{i} = bor(4096 + lshift(h{i}, 13) - r{i}, 0)"
        yield from high.add(f"h{i}")
        yield from low.add(f"l{i}")
    yield "end"
    yield "end"


# Signing rows -------------------------------------------------------------------------------
#
# c * s1 and c * s2 have integer coefficients of magnitude at most beta = tau * eta. So
# c * (s1 + 1024 s2) has coefficients below q / 2, and one transform gives both products.
BETAS = {"44": 39 * 2, "65": 49 * 4, "87": 60 * 2}
SECRET_SCALE = 1024
assert all(b * (1 + SECRET_SCALE) <= HALF and 2 * b < SECRET_SCALE for b in BETAS.values())


def signing_rows():
    # Kept empty: splitRow, subtractRow, and hintRow are fused into inttSecondSplit,
    # inttSecondSubtract, and inttSecondHint.
    return
    yield ""


# Private sampling ---------------------------------------------------------------------------
#
# RejBoundedPoly and the private SampleInBall keep the accepted ones of a fixed number of
# candidates without letting any step, address or branch depend on which those are.
#   1. `gather` turns each input word into its accepted fields, moved together inside the
#      register, and appends them to a pending word. Every step writes one word, and one flag
#      bit tells whether that word was completed.
#   2. `settle` moves the completed words to the front. It is the parallel-suffix `compress` of
#      Hacker's Delight (section 7-4) on up to 128 flags held in four words: stage j finds
#      the words with an odd remaining number of gaps, in units of 2^j, below them. Those move
#      down by 2^j words.
# Each stage selects between two words at public offsets with a mask made from one flag bit.


def nibble_fill(name: str) -> str:
    """Bits at positions 0, 4, 8 ... widened to whole nibbles: 15 * x modulo 2^32."""
    return f"bor(lshift({name}, 4) - {name}, 0)"


def append_step(value: str, grown: str, at: str):
    """Append the low fields of `value` to the pending word, and note whether it filled up."""
    yield f"local grown = bor({grown}, 0)"
    yield f"local low = bor(pending, lshift({value}, used))"
    yield f"local high = rshift(rshift({value}, bxor(used, 31)), 1)"
    yield "local full = arshift(lshift(grown, 26), 31)"
    yield f"writeu32(f, {at}, low)"
    yield "pending = bxor(low, band(bxor(low, high), full))"
    yield "used = band(grown, 31)"
    yield "flags = bor(rshift(flags, 1), band(full, 0x80000000))"


GATHER_UNROLL = 2
GATHER_WORDS = {2: "two", 4: "four"}


def gather_nibbles(eta: int):
    yield f"-- The accepted nibbles of the 512 bytes, for eta = {eta}: those below {15 if eta == 2 else 9}. Writes 128 words"
    yield "-- at f[base] and their flags after them. `gaps` counts, in each nibble, the rejected ones up"
    yield "-- to and including it. An accepted nibble moves down by its count, lowest bit first. Native"
    yield f"-- code stores what one pass hands to the next as doubles, so a pass takes {GATHER_WORDS[GATHER_UNROLL]} words. For the"
    yield "-- same reason the two values of eta have a function each: a branch would do the same to `bad`."
    yield f"local function gatherEta{eta}(f: buffer, base: number, bytes: buffer)"
    yield "local pending, used, flags = 0, 0, 0"
    yield f"for at = 0, 511, {4 * GATHER_UNROLL} do"
    yield "local to = base + at"
    for word in range(0, 4 * GATHER_UNROLL, 4):
        yield "do"
        yield f"local x = readu32(bytes, at + {word})"
        if eta == 2:
            yield "local bad = band(x, rshift(x, 1), rshift(x, 2), rshift(x, 3), 0x11111111)"
        else:
            yield "local bad = band(rshift(x, 3), bor(x, rshift(x, 1), rshift(x, 2)), 0x11111111)"
        yield "local gaps = bor(bad + lshift(bad, 4), 0)"
        yield "gaps = bor(gaps + lshift(gaps, 8), 0)"
        yield "gaps = bor(gaps + lshift(gaps, 16), 0)"
        yield "local kept = bor(32 - band(rshift(gaps, 26), 60), 0)"
        yield f"local live = bnot({nibble_fill('bad')})"
        yield "x = band(x, live)"
        yield "gaps = band(gaps, live)"
        for stage, distance in enumerate((4, 8, 16)):
            prefix = "local " if stage == 0 else ""
            source = "gaps" if stage == 0 else f"rshift(gaps, {stage})"
            yield f"{prefix}move = band({source}, 0x11111111)"
            yield f"move = {nibble_fill('move')}"
            yield f"{prefix}moved = band(x, move)"
            yield f"x = bxor(x, moved, rshift(moved, {distance}))"
            if stage < 2:
                yield "moved = band(gaps, move)"
                yield f"gaps = bxor(gaps, moved, rshift(moved, {distance}))"
        yield from append_step("x", "used + kept", f"to + {word}")
        yield "end"
    yield f"if band(at, 127) == {128 - 4 * GATHER_UNROLL} then"
    yield "writeu32(f, base + 512 + rshift(at, 5) - 3, flags)"
    yield "end"
    yield "end"
    yield "end"


def gather_positions():
    yield "-- The accepted challenge positions among the 256 bytes after the 8 sign bytes. A byte is"
    yield "-- accepted when it is below a limit that starts at 257 - tau and grows by one each time."
    yield "-- Writes 64 words at f[base] and their flags after them. The pending word starts part full,"
    yield "-- so that the last of tau positions completes a word. Returns the final limit."
    yield "local function gatherPositions(f: buffer, base: number, bytes: buffer, tau: number): number"
    yield "local limit = 257 - tau"
    yield "local pending, used, flags = 0, lshift(band(-tau, 3), 3), 0"
    yield f"for at = 0, 255, {4 * GATHER_UNROLL} do"
    yield "local to, from = base + at, at + 8"
    for word in range(0, 4 * GATHER_UNROLL, 4):
        yield "do"
        yield "local x, fill = 0, 0"
        for i in range(4):
            yield "do"
            yield f"local j = readu8(bytes, from + {word + i})"
            yield "local live = arshift(j - limit, 31)"
            yield "limit = bor(limit - live, 0)"
            yield "x = bor(x, lshift(band(j, live), fill))"
            yield "fill = bor(fill + band(live, 8), 0)"
            yield "end"
        yield from append_step("x", "used + fill", f"to + {word}")
        yield "end"
    yield f"if band(at, 127) == {128 - 4 * GATHER_UNROLL} then"
    yield "writeu32(f, base + 256 + rshift(at, 5) - 3, flags)"
    yield "end"
    yield "end"
    yield "writeu32(f, base + 264, 0)"
    yield "writeu32(f, base + 268, 0)"
    yield "return limit"
    yield "end"


def place():
    planes = range(8)
    yield "-- The swaps of Algorithm 29 for the positions at f[positions], a byte each, into the polynomial at"
    yield "-- f[base], which they may overlap. 256 coefficients of 0, 1 and -1 are held as a bit that says a"
    yield "-- coefficient is set, in n0 to n7, and one that says it is negative, in s0 to s7. Step i moves c_j"
    yield "-- to c_i and puts the new sign at c_j. Split into three ranges (0..tau-33, tau-32..31, 32..tau-1)"
    yield "-- so neither the sign-word switch nor the destination word (n6 vs n7) branches inside the loops."
    yield "local function place(f: buffer, base: number, positions: number, tau: number, low: number, high: number)"
    for name in "ns":
        yield "local " + ", ".join(f"{name}{q}" for q in planes) + " = 0, 0, 0, 0, 0, 0, 0, 0"
    def body(dest: int):
        yield "local negative = arshift(lshift(signs, 31), 31)"
        yield "signs = rshift(signs, 1)"
        yield "local j = readu8(f, positions + step)"
        yield "local spot, sel = lshift(1, band(j, 31)), lshift(1, rshift(j, 5))"
        yield "local m, held, minus = 0, 0, 0"
        for q in planes:
            yield f"m = band(arshift(lshift(sel, {31 - q}), 31), spot)"
            yield f"held = bor(held, band(n{q}, m))"
            yield f"minus = bor(minus, band(s{q}, m))"
            yield f"n{q} = bor(n{q}, m)"
            yield f"s{q} = bxor(s{q}, band(bxor(s{q}, negative), m))"
        yield "local slot = band(256 - tau + step, 31)"
        yield "held = lshift(rshift(held, band(j, 31)), slot)"
        yield "minus = lshift(rshift(minus, band(j, 31)), slot)"
        yield f"n{dest}, s{dest} = bor(n{dest}, held), bor(s{dest}, minus)"
    yield "local signs = low"
    yield "for step = 0, tau - 33 do"
    yield from body(6)
    yield "end"
    yield "for step = tau - 32, 31 do"
    yield from body(7)
    yield "end"
    yield "signs = high"
    yield "for step = 32, tau - 1 do"
    yield from body(7)
    yield "end"
    for q in planes:
        yield f"writeu32(f, base + {8 * q}, n{q})"
        yield f"writeu32(f, base + {8 * q + 4}, s{q})"
    yield "-- Going down, no word is overwritten before it is read: 16 bits become 128 bytes."
    yield "for w = 15, 0, -1 do"
    yield "local n, s = readu16(f, base + band(w, 14) * 4 + band(w, 1) * 2), readu16(f, base + band(w, 14) * 4 + band(w, 1) * 2 + 4)"
    yield "local o = base + w * 128"
    for i in range(16):
        bit = lambda x: f"band({x}, 1)" if i == 0 else f"rshift({x}, 15)" if i == 15 else f"band(rshift({x}, {i}), 1)"
        yield f"writef64(f, o + {8 * i}, {bit('n')} - 2 * {bit('s')})"
    yield "end"
    yield "end"


SETTLE_UNROLL = 8


def settle():
    words = range(4)
    def parity_stage(n: int, step: int, prefix: str):
        for i in range(n):
            yield f"p{i} = bxor(k{i}, lshift(k{i}, 1))"
            for distance in (2, 4, 8, 16):
                yield f"p{i} = bxor(p{i}, lshift(p{i}, {distance}))"
            if i:
                yield f"p{i} = bxor(p{i}, arshift(p{i - 1}, 31))"
        for i in range(n):
            yield f"v{i} = band(p{i}, m{i})"
        if step < 32:
            back = 32 - step
            names = [f"{prefix}_{i}" for i in range(n)]
            rhs = [f"bor(rshift(v{i}, {step}), lshift(v{i + 1}, {back}))" if i + 1 < n else f"rshift(v{i}, {step})" for i in range(n)]
            yield "local " + ", ".join(names) + " = " + ", ".join(rhs)
            for i in range(n):
                yield f"m{i} = bor(bxor(m{i}, v{i}), {prefix}_{i})"
        elif step == 32:
            if n == 4:
                yield f"local {prefix}_0, {prefix}_2 = v1, v3"
                yield "m0, m1, m2, m3 = bor(bxor(m0, v0), v1), bor(bxor(m1, v1), v2), bor(bxor(m2, v2), v3), bxor(m3, v3)"
            else:
                yield f"local {prefix}_0 = v1"
                yield "m0, m1 = bor(bxor(m0, v0), v1), bxor(m1, v1)"
        else:
            yield f"local {prefix}_0 = v2"
            yield "m0 = bor(bxor(m0, v0), v2)"
        if step < (64 if n == 4 else 32):
            for i in range(n):
                yield f"k{i} = band(k{i}, bnot(p{i}))"

    yield "-- Moves the first 32 flagged words among the 128 at f[base] to the front, in order."
    yield "-- Fuses stages 1, 2 and 4 in one backward pass over 8-word chunks with 7 carry words,"
    yield "-- runs stages 8 and 16 inline, and fuses stages 32 and 64 into one 32-word pass."
    yield "-- Returns the first 32 flags of the result."
    yield "local function settle128(f: buffer, base: number): number"
    yield "local flagsAt = base + 512"
    for i in words:
        yield f"local m{i} = readu32(f, flagsAt + {4 * i})"
    yield "local k0 = lshift(bnot(m0), 1)"
    for i in words[1:]:
        yield f"local k{i} = bor(lshift(bnot(m{i}), 1), rshift(bnot(m{i - 1}), 31))"
    yield "local p0, p1, p2, p3, v0, v1, v2, v3 = 0, 0, 0, 0, 0, 0, 0, 0"
    for step in (1, 2, 4, 8, 16, 32, 64):
        yield from parity_stage(4, step, f"d{step}")
    yield "local c1_0, c2_0, c2_1, c4_0, c4_1, c4_2, c4_3 = 0, 0, 0, 0, 0, 0, 0"
    yield "for chunk = 3, 0, -1 do"
    yield "local m1w = if chunk == 3 then d1_3 elseif chunk == 2 then d1_2 elseif chunk == 1 then d1_1 else d1_0"
    yield "local m2w = if chunk == 3 then d2_3 elseif chunk == 2 then d2_2 elseif chunk == 1 then d2_1 else d2_0"
    yield "local m4w = if chunk == 3 then d4_3 elseif chunk == 2 then d4_2 elseif chunk == 1 then d4_1 else d4_0"
    yield "for sub = 3, 0, -1 do"
    yield "local s = sub * 8"
    yield "local b1, b2, b4 = rshift(m1w, s), rshift(m2w, s), rshift(m4w, s)"
    yield "local at = base + (chunk * 32 + s) * 4"
    yield "local w0, w1, w2, w3 = readu32(f, at), readu32(f, at + 4), readu32(f, at + 8), readu32(f, at + 12)"
    yield "local w4, w5, w6, w7 = readu32(f, at + 16), readu32(f, at + 20), readu32(f, at + 24), readu32(f, at + 28)"
    yield "local n1_0 = w0"
    for i in range(8):
        src = f"w{i + 1}" if i < 7 else "c1_0"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b1, {31 - i}), 31)))"
    yield "c1_0 = n1_0"
    yield "local n2_0, n2_1 = w0, w1"
    for i in range(8):
        src = f"w{i + 2}" if i < 6 else f"c2_{i - 6}"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b2, {31 - i}), 31)))"
    yield "c2_0, c2_1 = n2_0, n2_1"
    yield "local n4_0, n4_1, n4_2, n4_3 = w0, w1, w2, w3"
    for i in range(8):
        src = f"w{i + 4}" if i < 4 else f"c4_{i - 4}"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b4, {31 - i}), 31)))"
    yield "c4_0, c4_1, c4_2, c4_3 = n4_0, n4_1, n4_2, n4_3"
    for i in range(8):
        yield f"writeu32(f, at + {4 * i}, w{i})"
    yield "end"
    yield "end"
    for step, stop in ((8, 476), (16, 444)):
        for i in words:
            yield f"writeu32(f, flagsAt + {4 * i}, d{step}_{i})"
        yield f"for at = 0, {stop}, 32 do"
        yield "local to = base + at"
        yield "local d = readu8(f, flagsAt + rshift(at, 5))"
        for i in range(8):
            yield "do"
            yield f"local here = readu32(f, to + {4 * i})"
            yield f"local take = arshift(lshift(d, {31 - i}), 31)"
            yield f"writeu32(f, to + {4 * i}, bxor(here, band(bxor(here, readu32(f, to + {4 * (i + step)})), take)))"
            yield "end"
        yield "end"
    yield "for i = 0, 31 do"
    yield "local to = base + i * 4"
    yield "local a0, a1, a2, a3 = readu32(f, to), readu32(f, to + 128), readu32(f, to + 256), readu32(f, to + 384)"
    yield "a0 = bxor(a0, band(bxor(a0, a1), arshift(lshift(d32_0, 31 - i), 31)))"
    yield "a2 = bxor(a2, band(bxor(a2, a3), arshift(lshift(d32_2, 31 - i), 31)))"
    yield "writeu32(f, to, bxor(a0, band(bxor(a0, a2), arshift(lshift(d64_0, 31 - i), 31))))"
    yield "end"
    yield "return m0"
    yield "end"
    yield ""
    yield "-- Moves the first `needed` flagged words among the 64 at f[base] to the front, in order,"
    yield "-- using two flag words. Returns the first 32 flags of the result."
    yield "local function settle64(f: buffer, base: number, needed: number): number"
    yield "local flagsAt = base + 256"
    yield "local m0, m1 = readu32(f, flagsAt), readu32(f, flagsAt + 4)"
    yield "local k0 = lshift(bnot(m0), 1)"
    yield "local k1 = bor(lshift(bnot(m1), 1), rshift(bnot(m0), 31))"
    yield "local p0, p1, v0, v1 = 0, 0, 0, 0"
    for step in (1, 2, 4, 8, 16, 32):
        yield from parity_stage(2, step, f"d{step}")
    yield "local c1_0, c2_0, c2_1, c4_0, c4_1, c4_2, c4_3 = 0, 0, 0, 0, 0, 0, 0"
    yield "for chunk = 1, 0, -1 do"
    yield "local m1w = if chunk == 1 then d1_1 else d1_0"
    yield "local m2w = if chunk == 1 then d2_1 else d2_0"
    yield "local m4w = if chunk == 1 then d4_1 else d4_0"
    yield "for sub = 3, 0, -1 do"
    yield "local s = sub * 8"
    yield "local b1, b2, b4 = rshift(m1w, s), rshift(m2w, s), rshift(m4w, s)"
    yield "local at = base + (chunk * 32 + s) * 4"
    yield "local w0, w1, w2, w3 = readu32(f, at), readu32(f, at + 4), readu32(f, at + 8), readu32(f, at + 12)"
    yield "local w4, w5, w6, w7 = readu32(f, at + 16), readu32(f, at + 20), readu32(f, at + 24), readu32(f, at + 28)"
    yield "local n1_0 = w0"
    for i in range(8):
        src = f"w{i + 1}" if i < 7 else "c1_0"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b1, {31 - i}), 31)))"
    yield "c1_0 = n1_0"
    yield "local n2_0, n2_1 = w0, w1"
    for i in range(8):
        src = f"w{i + 2}" if i < 6 else f"c2_{i - 6}"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b2, {31 - i}), 31)))"
    yield "c2_0, c2_1 = n2_0, n2_1"
    yield "local n4_0, n4_1, n4_2, n4_3 = w0, w1, w2, w3"
    for i in range(8):
        src = f"w{i + 4}" if i < 4 else f"c4_{i - 4}"
        yield f"w{i} = bxor(w{i}, band(bxor(w{i}, {src}), arshift(lshift(b4, {31 - i}), 31)))"
    yield "c4_0, c4_1, c4_2, c4_3 = n4_0, n4_1, n4_2, n4_3"
    for i in range(8):
        yield f"writeu32(f, at + {4 * i}, w{i})"
    yield "end"
    yield "end"
    for step, stop in ((8, 220), (16, 188)):
        yield f"writeu32(f, flagsAt, d{step}_0)"
        yield f"writeu32(f, flagsAt + 4, d{step}_1)"
        yield f"for at = 0, {stop}, 32 do"
        yield "local to = base + at"
        yield "local d = readu8(f, flagsAt + rshift(at, 5))"
        for i in range(8):
            yield "do"
            yield f"local here = readu32(f, to + {4 * i})"
            yield f"local take = arshift(lshift(d, {31 - i}), 31)"
            yield f"writeu32(f, to + {4 * i}, bxor(here, band(bxor(here, readu32(f, to + {4 * (i + step)})), take)))"
            yield "end"
        yield "end"
    yield "for i = 0, needed - 1 do"
    yield "local to = base + i * 4"
    yield "local here = readu32(f, to)"
    yield "local take = arshift(lshift(d32_0, 31 - i), 31)"
    yield "writeu32(f, to, bxor(here, band(bxor(here, readu32(f, to + 128)), take)))"
    yield "end"
    yield "return m0"
    yield "end"


def check_settle_bounds():
    """Every offset `settle128` and `settle64` read or write stays inside their words and flags."""
    for step, stop in ((8, 476), (16, 444)):
        last = (stop // 32) * 32 + 28
        assert last + 4 <= 512 and last + 4 * step + 4 <= 512
    for step, stop in ((8, 220), (16, 188)):
        last = (stop // 32) * 32 + 28
        assert last + 4 <= 256 and last + 4 * step + 4 <= 256


def spread(eta: int):
    """Turn the 32 settled words at f[base] into 256 coefficients in place, and pack them."""
    bits = 3 if eta == 2 else 4
    yield f"-- Replaces the 32 words of nibbles z at f[base] by the 256 coefficients {'2 - (z mod 5)' if eta == 2 else '4 - z'}, and writes"
    yield f"-- BitPack of them, {bits} bits each, to out[at]. Going down, no word is overwritten before it is read."
    yield f"local function spreadEta{eta}(f: buffer, base: number, out: buffer, at: number)"
    yield "for w = 31, 0, -1 do"
    yield "local x = readu32(f, base + w * 4)"
    if eta == 2:
        assert all(z * 13 >> 6 == z // 5 for z in range(15)) and 15 * 13 < 256
        yield "-- floor(z / 5) = floor(13 z / 64) for z below 15, in four byte lanes at a time."
        yield "local even, odd = band(x, 0x0f0f0f0f), band(rshift(x, 4), 0x0f0f0f0f)"
        yield "even -= band(rshift(even * 13, 6), 0x03030303) * 5"
        yield "odd -= band(rshift(odd * 13, 6), 0x03030303) * 5"
        yield "x = bor(even, lshift(odd, 4))"
        yield "local y = bor(band(x, 0x07070707), band(rshift(x, 1), 0x38383838))"
        yield "y = bor(band(y, 0x003f003f), band(rshift(y, 2), 0x0fc00fc0))"
        yield "writeu16(out, at + w * 3, bor(band(y, 0xfff), rshift(band(y, 0x000f0000), 4)))"
        yield "writeu8(out, at + w * 3 + 2, rshift(y, 20))"
    else:
        yield "writeu32(out, at + w * 4, x)"
    yield "local o = base + w * 64"
    for i in range(8):
        value = "band(x, 15)" if i == 0 else "rshift(x, 28)" if i == 7 else f"band(rshift(x, {4 * i}), 15)"
        yield f"writef64(f, o + {8 * i}, {eta} - {value})"
    yield "end"
    yield "end"


def unpack_s12():
    for eta, d in ((2, 3), (4, 4)):
        mask = (1 << d) - 1
        offset = eta * (1 + SECRET_SCALE)
        yield f"-- Fused BitUnpack of s1[r] + {SECRET_SCALE} * s2[r] for eta = {eta}, avoiding a second buffer pass."
        yield f"local function unpackS12Eta{eta}(f: buffer, row: number, sk: buffer, s1At: number, s2At: number)"
        yield "for g = 0, 31 do"
        yield f"local j, o1, o2 = row + g * 64, s1At + g * {d}, s2At + g * {d}"
        if d == 3:
            yield "local x1 = bor(readu16(sk, o1), lshift(readu8(sk, o1 + 2), 16))"
            yield "local x2 = bor(readu16(sk, o2), lshift(readu8(sk, o2 + 2), 16))"
        else:
            yield "local x1 = readu32(sk, o1)"
            yield "local x2 = readu32(sk, o2)"
        for i in range(8):
            if i == 0:
                v1, v2 = f"band(x1, {mask})", f"band(x2, {mask})"
            elif i == 7 and d == 4:
                v1, v2 = "rshift(x1, 28)", "rshift(x2, 28)"
            else:
                v1, v2 = f"band(rshift(x1, {i * d}), {mask})", f"band(rshift(x2, {i * d}), {mask})"
            yield f"writef64(f, j + {8 * i}, {offset} - {v1} - {SECRET_SCALE} * {v2})"
        yield "end"
        yield "end"
        yield ""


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
    check_settle_bounds()
    for kernel in (unpack_s12(), products(), exceeds(), rounding(), signing_rows(), gather_nibbles(2), gather_nibbles(4), gather_positions(), place(), settle(), spread(2), spread(4)):
        yield ""
        yield from kernel
    yield ""
    yield "-- Packs with the kernel for `bits`, which is one of " + ", ".join(map(str, WIDTHS)) + "."
    yield from dispatch(
        "pack", "out: buffer, at: number, f: buffer, base: number, offset: number, sign: number", "out, at, f, base, offset, sign"
    )
    yield ""
    yield from dispatch(
        "unpack", "f: buffer, base: number, data: buffer, at: number, offset: number, scale: number", "f, base, data, at, offset, scale"
    )


if __name__ == "__main__":
    # Offsets of zero are left out: the interpreter would add them.
    lines = [re.sub(r" \+ 0(?=[,)])", "", line) for line in generate()]
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(lines) + "\n" + END + tail, encoding="utf-8", newline="\n")
    import math

    print(f"largest intermediate 2^{math.log2(peak):.2f} of 2^53")

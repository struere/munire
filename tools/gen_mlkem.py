"""Generate the ML-KEM polynomial kernels in src/MlKem.luau, then run stylua src.

Emits the transforms, base multiplication and constant tables (FIPS 203, Algorithms 9 to 11),
key and message encoding, and the fused compress-and-pack and unpack-and-decompress kernels
(Algorithms 4 to 6 with the Compress and Decompress maps of section 4.2.1).

Coefficients are doubles holding exact integers. Every value is tracked as an interval
while the code is written, and the script refuses to write the module if a value could
reach 2^53, or if a reduction or compression could see an input outside the range where
it is proven exact. See the comment above `REDUCE_LIMIT`.
"""

import re
import struct
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/MlKem.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_mlkem.py\n"
END = "-- END GENERATED\n"

Q = 3329
HALF = (Q - 1) // 2  # 1664, the largest magnitude of a reduced coefficient
EXACT = 2**53

# reduce(x) = x - round(x * QINV) * Q, with round done by adding and subtracting 1.5 * 2^52.
# QINV = fl(1 / Q) has relative error at most 2^-53, and so does the product, so
# |fl(x * QINV) - x / Q| < |x / Q| * 2^-52 (1 + 2^-54). For an integer x, x / Q is never a
# half-integer, because 2x = (2k + 1) Q has an even left side and an odd right side, so it
# lies at least 1 / (2Q) from one. If |x| < 2^50 the error is below 1 / (2Q), the rounded
# value is round(x / Q) exactly, and the result is the centered residue in [-1664, 1664].
# The same argument with 2^d * QINV, also exact as a power-of-two multiple, gives
# Compress_d(x) = round(2^d x / Q) mod 2^d for |x| < 2^(50 - d). The spec checks both
# exhaustively over the ranges the kernels use.
REDUCE_LIMIT = 2**50


def bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


def centered(value: int) -> int:
    value %= Q
    return value - Q if value > HALF else value


# FIPS 203, section 4.3: zeta = 17 is a primitive 256th root of unity modulo q.
ZETAS = [centered(pow(17, bitrev7(i), Q)) for i in range(128)]
# Section 4.3.1: the base-case multiplication factors 17^(2 BitRev7(i) + 1).
GAMMAS = [centered(pow(17, 2 * bitrev7(i) + 1, Q)) for i in range(128)]
INV128 = pow(128, -1, Q)  # 3303

assert ZETAS[1] == centered(1729) and INV128 == 3303
# Odd pairs use the negated factor, because 17^128 = -1 modulo q.
assert all(GAMMAS[2 * i + 1] == -GAMMAS[2 * i] for i in range(64))

peak = 0.0


def check(bound: int, limit: int, what: str) -> int:
    global peak
    assert bound < limit, f"{what}: bound {bound} reaches {limit}"
    assert bound < EXACT
    peak = max(peak, bound)
    return bound


def f64_string(values: list[int]) -> str:
    return '"' + "".join("".join(f"\\{b}" for b in struct.pack("<d", float(v))) for v in values) + '"'


def reduce_line(name: str, bound: int, what: str) -> tuple[str, int]:
    check(bound, REDUCE_LIMIT, what)
    return f"{name} -= ({name} * QINV + ROUND - ROUND) * Q", HALF


# Forward transform ------------------------------------------------------------------------

# Callers pass coefficients of magnitude at most this.
NTT_INPUT = 2**12


def ntt():
    yield "-- Algorithm 9 in two passes over registers. The first applies the four layers whose"
    yield "-- pairs are 16 coefficients apart, the second the three layers within each run of 16."
    yield f"-- Inputs at most {NTT_INPUT} in magnitude, outputs reduced to [-{HALF}, {HALF}]."
    yield "local function ntt(f: buffer, base: number)"
    yield "for j = base, base + 120, 8 do"
    bounds = [NTT_INPUT] * 16
    # Fuse the final two layers of each four-coefficient group. Expanding their
    # products lets us center the combined twiddles at generation time, so no
    # product in the first two layers needs reduction. Keep four outputs live.
    yield "local t"
    for m in range(8):
        yield f"local c{m} = readf64(f, j + {128 * m})"
        yield f"t = readf64(f, j + {128 * (m + 8)}) * {ZETAS[1]}"
        yield f"local c{m + 8} = c{m} - t"
        yield f"c{m} += t"
        bounds[m] = bounds[m + 8] = check(NTT_INPUT * (1 + abs(ZETAS[1])), EXACT, "ntt layer 1")
    for start in (0, 8):
        z = ZETAS[2 + start // 8]
        for m in range(start, start + 4):
            yield f"t = c{m + 4} * {z}"
            yield f"c{m + 4} = c{m} - t"
            yield f"c{m} += t"
            bounds[m] = bounds[m + 4] = check(bounds[m] * (1 + abs(z)), EXACT, "ntt layer 2")
        for lo in (start, start + 4):
            z = ZETAS[4 + lo // 4]
            a, b = ZETAS[8 + lo // 2 : 10 + lo // 2]
            yield "do"
            yield f"t = c{lo + 2} * {z}"
            for i, (sign, factor) in enumerate((("+", a), ("-", b))):
                # Even part c0 +/- z*c2, odd part w*(c1 +/- z*c3).
                cross = centered((z if i == 0 else -z) * factor)
                yield f"local e{i} = c{lo} {sign} t"
                yield f"local v{i} = c{lo + 1} * {factor} + c{lo + 3} * {cross}"
                bound = check(bounds[lo] * (1 + abs(z) + abs(factor) + abs(cross)), EXACT, "ntt fused layers")
                for u, op in enumerate(("+", "-")):
                    idx = lo + 2 * i + u
                    yield f"local r{idx} = e{i} {op} v{i}"
                    line, _ = reduce_line(f"r{idx}", bound, "ntt pass one output")
                    yield line
                    yield f"writef64(f, j + {128 * idx}, r{idx})"
            yield "end"
    yield "end"
    # Layers with length 8, 4 and 2. Block b uses zetas 16 + b, 32 + 2b, 33 + 2b and 64 + 4b to
    # 67 + 4b, stored in that order.
    yield "local zetas = FORWARD_ZETAS"
    yield "for at = 0, 15 do"
    yield "local j = base + at * 128"
    yield "local z = at * 56"
    bounds = [HALF] * 16
    for m in range(16):
        yield f"local c{m} = readf64(f, j + {8 * m})"
    yield "local t, zeta"
    slot = 0
    largest = [max(abs(ZETAS[16 + b]) for b in range(16))]
    largest.append(max(abs(ZETAS[i]) for i in range(32, 64)))
    largest.append(max(abs(ZETAS[i]) for i in range(64, 128)))
    for layer, span in enumerate((8, 4, 2)):
        for start in range(0, 16, 2 * span):
            yield f"zeta = readf64(zetas, z + {8 * slot})"
            slot += 1
            for m in range(start, start + span):
                low, high = m, m + span
                product = check(bounds[high] * largest[layer], EXACT, "ntt product")
                yield f"t = c{high} * zeta"
                yield f"c{high} = c{low} - t"
                yield f"c{low} += t"
                bounds[low] = bounds[high] = check(bounds[low] + product, EXACT, "ntt sum")
    for m in range(16):
        line, bounds[m] = reduce_line(f"c{m}", bounds[m], "ntt output")
        yield line
        yield f"writef64(f, j + {8 * m}, c{m})"
    yield "end"
    yield "end"


def forward_table() -> list[int]:
    values = []
    for b in range(16):
        values.append(ZETAS[16 + b])
        values += [ZETAS[32 + 2 * b], ZETAS[33 + 2 * b]]
        values += [ZETAS[64 + 4 * b + u] for u in range(4)]
    return values


# Inverse transform ------------------------------------------------------------------------

# Callers pass sums of products. The first pass reduces them as it loads them.
INTT_INPUT = 2**48
# Up to four products plus the centered error term in key generation. A decoded
# key coefficient fits in 12 bits, including a noncanonical secret coefficient.
ACC_BOUND = HALF + 4 * 4095 * HALF * (1 + max(map(abs, GAMMAS)))
check(ACC_BOUND, INTT_INPUT, "base multiplication and accumulation")


def inverse_table() -> list[int]:
    values = []
    for b in range(16):
        values += [ZETAS[127 - 4 * b - v] for v in range(4)]
        values += [ZETAS[63 - 2 * b], ZETAS[62 - 2 * b]]
        values.append(ZETAS[31 - b])
    return values


def intt():
    scale = INV128
    yield "-- Algorithm 10 in the same two passes, in reverse, with the final multiplication by"
    yield f"-- 128^-1 = {scale} folded into the last layer. Inputs below 2^48 in magnitude,"
    yield f"-- outputs reduced to [-{HALF}, {HALF}]."
    yield "local function intt(f: buffer, base: number)"
    yield "local zetas = INVERSE_ZETAS"
    yield "for at = 0, 15 do"
    yield "local j = base + at * 128"
    yield "local z = at * 56"
    bounds = [INTT_INPUT] * 16
    for m in range(16):
        yield f"local c{m} = readf64(f, j + {8 * m})"
        line, bounds[m] = reduce_line(f"c{m}", bounds[m], "intt input")
        yield line
    yield "local t, zeta"
    slot = 0
    largest = [max(abs(ZETAS[i]) for i in range(64, 128))]
    largest.append(max(abs(ZETAS[i]) for i in range(32, 64)))
    largest.append(max(abs(ZETAS[i]) for i in range(16, 32)))
    for layer, span in enumerate((2, 4, 8)):
        for start in range(0, 16, 2 * span):
            yield f"zeta = readf64(zetas, z + {8 * slot})"
            slot += 1
            for m in range(start, start + span):
                low, high = m, m + span
                total = check(bounds[low] + bounds[high], EXACT, "intt sum")
                yield f"t = c{low}"
                yield f"c{low} = t + c{high}"
                yield f"c{high} = (c{high} - t) * zeta"
                bounds[low] = total
                bounds[high] = check(total * largest[layer], EXACT, "intt product")
    for m in range(16):
        yield f"writef64(f, j + {8 * m}, c{m})"
    yield "end"
    stored = max(bounds)
    yield "for j = base, base + 120, 8 do"
    bounds = [stored] * 16
    for m in range(16):
        yield f"local c{m} = readf64(f, j + {128 * m})"
        line, bounds[m] = reduce_line(f"c{m}", bounds[m], "intt second pass input")
        yield line
    yield "local t"
    zeta_index = 15
    for span in (1, 2, 4):
        for start in range(0, 16, 2 * span):
            zeta = ZETAS[zeta_index]
            zeta_index -= 1
            for m in range(start, start + span):
                low, high = m, m + span
                total = check(bounds[low] + bounds[high], EXACT, "intt sum")
                yield f"t = c{low}"
                yield f"c{low} = t + c{high}"
                yield f"c{high} = (c{high} - t) * {zeta}"
                bounds[low] = total
                bounds[high] = check(total * abs(zeta), EXACT, "intt product")
    # Length 128, scaled by 128^-1.
    top = scale if scale <= HALF else scale - Q
    bottom = centered(ZETAS[1] * scale)
    for m in range(8):
        low, high = m, m + 8
        # Only the paths through three consecutive products can exceed the
        # reduction limit after scaling. Decide once here, never at runtime.
        if (bounds[low] + bounds[high]) * max(abs(top), abs(bottom)) >= REDUCE_LIMIT:
            for index in (low, high):
                line, bounds[index] = reduce_line(f"c{index}", bounds[index], "intt before scaling")
                yield line
        total = check(bounds[low] + bounds[high], EXACT, "intt sum")
        yield f"t = c{low}"
        yield f"c{low} = (t + c{high}) * {top}"
        yield f"c{high} = (c{high} - t) * {bottom}"
        for index, factor in ((low, top), (high, bottom)):
            line, _ = reduce_line(f"c{index}", check(total * abs(factor), EXACT, "intt scale"), "intt output")
            yield line
            yield f"writef64(f, j + {128 * index}, c{index})"
    yield "end"
    yield "end"


# Compression and byte packing -------------------------------------------------------------


def packed_group(d: int):
    # 16 coefficients end on a 16-bit boundary even at odd widths. The final
    # halfword is accessed at its true width, including at the end of a buffer.
    count = 8 if d == 4 else 16
    bits = count * d
    words = [(at, min(32, bits - at)) for at in range(0, bits, 32)]
    assert sum(width for _, width in words) == bits
    assert all(width in (16, 32) for _, width in words)
    return count, words


def compress(d: int):
    # The centered inverse output receives eta2 noise and, in v, a message bit.
    check(HALF + 2 + (1665 if d in (4, 5) else 0), REDUCE_LIMIT >> d, "compression input")
    count, words = packed_group(d)
    mask = (1 << d) - 1
    yield f"-- Compress_{d}, then ByteEncode_{d}, for one polynomial. Inputs below 2^{50 - d} in magnitude."
    yield f"local function compress{d}(out: buffer, at: number, f: buffer, base: number)"
    yield f"for g = 0, {256 // count - 1} do"
    yield f"local j, o = base + g * {count * 8}, at + g * {count * d // 8}"
    for start, width in words:
        terms = []
        for i in range(start // d, (start + width - 1) // d + 1):
            shift = i * d - start
            if shift >= 0:
                yield f"local c{i} = band(readf64(f, j + {8 * i}) * COMPRESS{d} + ROUND - ROUND, {mask})"
            if shift < 0:
                terms.append(f"rshift(c{i}, {-shift})")
            elif shift > 0:
                terms.append(f"lshift(c{i}, {shift})")
            else:
                terms.append(f"c{i}")
        yield f"writeu{width}(out, o + {start // 8}, bor({', '.join(terms)}))"
    yield "end"
    yield "end"


def decompress(d: int):
    half = 1 << (d - 1)
    check(Q * ((1 << d) - 1) + half, 2**32, "decompression numerator")
    yield f"-- ByteDecode_{d}, then Decompress_{d}, for one polynomial. Outputs in [0, {Q}]."
    yield f"local function decompress{d}(f: buffer, base: number, data: buffer, at: number)"
    yield "for g = 0, 31 do"
    yield f"local j, o = base + g * 64, at + g * {d}"
    for i in range(8):
        # Use the narrowest load that covers this field. Move a final load
        # back if necessary so it never reaches into the next group.
        byte, shift = divmod(i * d, 8)
        width = next(w for w in (8, 16, 32) if shift + d <= w)
        byte = min(byte, d - width // 8)
        shift = i * d - 8 * byte
        assert 0 <= shift <= width - d
        value = f"readu{width}(data, o + {byte})"
        if shift:
            value = f"rshift({value}, {shift})"
        if shift + d < width:
            value = f"band({value}, {(1 << d) - 1})"
        yield f"writef64(f, j + {8 * i}, rshift({Q} * {value} + {half}, {d}))"
    yield "end"
    yield "end"


def multiply_add():
    # Algorithm 11. The same gamma is used once with each sign, and a vector
    # contributes at most four products on top of the centered error polynomial.
    yield "-- Algorithm 11, accumulating eight coefficient pairs per group."
    yield "local function multiplyAdd(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)"
    yield "local gammas = GAMMAS"
    yield "for i = 0, 15 do"
    yield "local x, y, h = aAt + i * 32, bAt + i * 128, accAt + i * 128"
    for block in range(4):
        yield "do"
        yield f"local gamma = readf64(gammas, i * 32 + {block * 8})"
        for pair, sign in enumerate(("+", "-")):
            j = 4 * block + 2 * pair
            yield "do"
            yield f"local a0, a1 = readu16(a, x + {2 * j}), readu16(a, x + {2 * j + 2})"
            yield f"local b0, b1 = readf64(b, y + {8 * j}), readf64(b, y + {8 * j + 8})"
            yield f"writef64(acc, h + {8 * j}, readf64(acc, h + {8 * j}) + a0 * b0 {sign} a1 * b1 * gamma)"
            yield f"writef64(acc, h + {8 * j + 8}, readf64(acc, h + {8 * j + 8}) + a0 * b1 + a1 * b0)"
            yield "end"
        yield "end"
    yield "end"
    yield "end"
    gamma_max = max(map(abs, GAMMAS))
    for k in (2, 3, 4):
        s_bound = check(HALF + k * 4095 * HALF, EXACT, f"multiplyRow{k} s0")
        p_bound = check(k * 4095 * HALF, EXACT, f"multiplyRow{k} p0")
        s0_bound = check(s_bound + p_bound * gamma_max, REDUCE_LIMIT, f"multiplyRow{k} out0")
        s1_bound = check(HALF + k * 2 * 4095 * HALF, REDUCE_LIMIT, f"multiplyRow{k} out1")
        yield ""
        yield f"-- Fused row product for k = {k}: acc = sum_j a[j] * b[j] with 16-bit a entries 512 bytes apart."
        yield f"local function multiplyRow{k}(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)"
        yield "local gammas = GAMMAS"
        yield "for i = 0, 31 do"
        yield "local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)"
        yield "local x, y, h = aAt + i * 16, bAt + i * 64, accAt + i * 64"
        for pair in range(4):
            sign = "+" if pair % 2 == 0 else "-"
            gname = "g0" if pair < 2 else "g1"
            yield "do"
            yield "local s0, s1, p0 = 0, 0, 0"
            for j in range(k):
                yield f"local a0, a1 = readu16(a, x + {j * 512 + pair * 4}), readu16(a, x + {j * 512 + pair * 4 + 2})"
                yield f"local b0, b1 = readf64(b, y + {j * 2048 + pair * 16}), readf64(b, y + {j * 2048 + pair * 16 + 8})"
                yield "s0 += a0 * b0"
                yield "p0 += a1 * b1"
                yield "s1 += a0 * b1 + a1 * b0"
            yield f"writef64(acc, h + {pair * 16}, s0 {sign} p0 * {gname})"
            yield f"writef64(acc, h + {pair * 16 + 8}, s1)"
            yield "end"
        yield "end"
        yield "end"
        yield ""
        yield f"-- Fused row product, add e, reduce and ByteEncode_12 for k = {k} (peak {max(s0_bound, s1_bound)})."
        yield f"local function multiplyEncodeRow{k}(out: buffer, at: number, f: buffer, eAt: number, aBase: number)"
        yield "local gammas = GAMMAS"
        yield "for i = 0, 31 do"
        yield "local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)"
        yield "local y, x, o = i * 64, aBase + i * 16, at + i * 12"
        yield "local e = eAt + y"
        for pair in range(4):
            sign = "+" if pair % 2 == 0 else "-"
            gname = "g0" if pair < 2 else "g1"
            c0, c1 = 2 * pair, 2 * pair + 1
            yield f"local s{c0}, s{c1}, p{pair} = readf64(f, e + {pair * 16}), readf64(f, e + {pair * 16 + 8}), 0"
            yield "do"
            yield "local a0, a1, b0, b1"
            for j in range(k):
                yield f"a0, a1 = readu16(f, x + {j * 512 + pair * 4}), readu16(f, x + {j * 512 + pair * 4 + 2})"
                yield f"b0, b1 = readf64(f, y + {j * 2048 + pair * 16}), readf64(f, y + {j * 2048 + pair * 16 + 8})"
                yield f"s{c0} += a0 * b0"
                yield f"p{pair} += a1 * b1"
                yield f"s{c1} += a0 * b1 + a1 * b0"
            yield "end"
            yield f"s{c0} {sign}= p{pair} * {gname}"
            yield reduce_line(f"s{c0}", s0_bound, f"multiplyEncodeRow{k}")[0]
            yield f"local n{c0} = bor(s{c0}, 0)"
            yield f"local c{c0} = bor(n{c0} + band(arshift(n{c0}, 31), Q), 0)"
            yield reduce_line(f"s{c1}", s1_bound, f"multiplyEncodeRow{k}")[0]
            yield f"local n{c1} = bor(s{c1}, 0)"
            yield f"local c{c1} = bor(n{c1} + band(arshift(n{c1}, 31), Q), 0)"
        yield "writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))"
        yield "writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))"
        yield "writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))"
        yield "end"
        yield "end"


def encode12(secret: bool):
    # A secret polynomial came straight from ntt and is already centered. The public
    # polynomial also includes the sum of up to four products (see multiplyAdd).
    if secret:
        yield "-- ByteEncode_12 of a centered transform output."
    else:
        yield "-- ByteEncode_12 of the accumulated public polynomial, reduced here once."
    name = "encodeSecret12" if secret else "encode12"
    yield f"local function {name}(out: buffer, at: number, f: buffer, base: number)"
    yield "for i = 0, 31 do"
    yield "local j, o = base + i * 64, at + i * 12"
    for i in range(8):
        yield f"local x{i} = readf64(f, j + {8 * i})"
        if not secret:
            yield reduce_line(f"x{i}", ACC_BOUND, "encode12")[0]
        yield f"local n{i} = bor(x{i}, 0)"
        yield f"local c{i} = bor(n{i} + band(arshift(n{i}, 31), Q), 0)"
    yield "writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))"
    yield "writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))"
    yield "writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))"
    yield "end"
    yield "end"


def decode12():
    yield "-- ByteDecode_12 into pairs of 16-bit slots, preserving all 12 bits of each value."
    yield "local function decode12(f: buffer, base: number, data: buffer, at: number)"
    yield "for i = 0, 31 do"
    yield "local j, o = base + i * 16, at + i * 12"
    for i in range(3):
        yield f"local w{i} = readu32(data, o + {i * 3})"
        yield f"writeu32(f, j + {i * 4}, bor(band(w{i}, 4095), lshift(band(w{i}, 0xfff000), 4)))"
    # Finish with overlapping halfwords to stay inside the last 12-byte group.
    yield "writeu16(f, j + 12, band(readu16(data, o + 9), 4095))"
    yield "writeu16(f, j + 14, rshift(readu16(data, o + 10), 4))"
    yield "end"
    yield "end"


def message():
    yield "-- Add Decompress_1(ByteDecode_1(m)) to f, 1665 for each set bit."
    yield "local function addMessage(f: buffer, base: number, m: buffer)"
    yield "for i = 0, 31 do"
    yield "local byte, j = readu8(m, i), base + i * 64"
    for bit in range(8):
        term = "byte" if not bit else f"rshift(byte, {bit})"
        yield f"writef64(f, j + {bit * 8}, readf64(f, j + {bit * 8}) + band({term}, 1) * 1665)"
    yield "end"
    yield "end"
    yield ""
    # Subtract the inverse-transform output directly when compressing the message.
    check(Q + HALF, REDUCE_LIMIT // 2, "Compress_1 input")
    yield "-- ByteEncode_1(Compress_1(v - product)), with no intermediate polynomial."
    yield "local function compressMessage(m: buffer, f: buffer, v: number, product: number)"
    yield "for i = 0, 31 do"
    yield "local j, h = v + i * 64, product + i * 64"
    for bit in range(8):
        yield f"local x{bit} = readf64(f, j + {bit * 8}) - readf64(f, h + {bit * 8})"
        yield f"local c{bit} = band(x{bit} * COMPRESS1 + ROUND - ROUND, 1)"
    terms = ["c0"] + [f"lshift(c{bit}, {bit})" for bit in range(1, 8)]
    yield f"writeu8(m, i, bor({', '.join(terms)}))"
    yield "end"
    yield "end"


# The words of a squeezed Sha3 state hold a lane's even bits, then its odd bits, with these
# lanes complemented (INVERT in tools/gen_keccak.py). Bit k of both words is the k-th pair.
COMPLEMENTED = {1, 2, 8, 12, 17, 20}
# Must equal INVERT in gen_keccak.py, which decides which lanes Sha3 stores complemented.
_keccak = (Path(__file__).resolve().parent / "gen_keccak.py").read_text(encoding="utf-8")
assert re.search(r"^INVERT = \{1, 2, 8, 12, 17, 20\}$", _keccak, re.M), "INVERT changed in gen_keccak.py"


def lane_mask(lanes) -> str:
    # All ones when bit `lane` of the constant is set, else zero, by shifts alone.
    bits = sum(1 << i for i, lane in enumerate(lanes) if lane in COMPLEMENTED)
    return f"arshift(lshift(0x{bits:x}, 31 - lane), 31)"


def noise():
    # eta = 2. Coefficient i is pair 2i minus pair 2i + 1, plus 2 while in its field. Summing
    # the pairs in 2-bit fields and moving every other field to a word of its own leaves 4-bit
    # fields from 0 to 4, so nothing carries or borrows.
    fields = {(a + b) + 2 - (c + d) for a in (0, 1) for b in (0, 1) for c in (0, 1) for d in (0, 1)}
    assert (min(fields), max(fields)) == (0, 4)
    for add in (False, True):
        if add:
            yield "-- The same, added to the coefficients of f."
        else:
            yield "-- Algorithm 8, SamplePolyCBD, for eta = 2, straight from the state that squeezes PRF(s, n)."
            yield "-- The state keeps even and odd bits apart, and each coefficient is a sum of such pairs less"
            yield "-- another, so nothing converts them to bytes first. Fixed shifts and masks throughout."
        yield f"local function {'addNoise2' if add else 'noise2'}(f: buffer, base: number, state: buffer)"
        yield "for lane = 0, 15 do"
        yield "local o, j = lane * 8, base + lane * 128"
        yield f"local mask = {lane_mask(range(16))}"
        yield "local x, y = bxor(readu32(state, o), mask), bxor(readu32(state, o + 4), mask)"
        yield "local p = bor(band(x, 0x55555555) + band(y, 0x55555555), 0)"
        yield "local m = bor(band(rshift(x, 1), 0x55555555) + band(rshift(y, 1), 0x55555555), 0)"
        yield "local a = bor(bor(band(p, 0x33333333) + 0x22222222, 0) - band(m, 0x33333333), 0)"
        yield "local b = bor(bor(band(rshift(p, 2), 0x33333333) + 0x22222222, 0) - band(rshift(m, 2), 0x33333333), 0)"
        for i in range(16):
            word, shift = "ab"[i % 2], i // 2 * 4
            field = f"rshift({word}, {shift})" if shift else word
            field = field if shift == 28 else f"band({field}, 7)"
            slot = f"j + {8 * i}" if i else "j"
            yield f"writef64(f, {slot}, {f'readf64(f, {slot}) + ' if add else ''}{field} - 2)"
        yield "end"
        yield "end"
        yield ""

    # eta = 3. Coefficient i is b0 + b1 + b2 - b3 - b4 - b5 plus 3 while in its field, where
    # the even bits b0, b2 and b4 are at 3i, 3i + 1 and 3i + 2 of the even words, and the odd
    # bits likewise. The 3-bit fields run from 0 to 6.
    assert 3 + 3 - 0 == 6 < 8 and 0 + 3 - 3 == 0
    yield "-- SamplePolyCBD for eta = 3, from the 24 lanes of PRF(s, n), 17 of one block and 7 of the next,"
    yield "-- at words[at]. Three lanes give 96 even and 96 odd bits, 32 coefficients, taken 24 at a time."
    yield "local function noise3(f: buffer, base: number, words: buffer, at: number)"
    yield "for group = 0, 7 do"
    yield "local o, j = at + group * 24, base + group * 256"
    for i in range(3):
        lanes = [3 * g + i if 3 * g + i < 17 else 3 * g + i - 17 for g in range(8)]
        bits = sum(1 << g for g, lane in enumerate(lanes) if lane in COMPLEMENTED)
        mask = f"arshift(lshift(0x{bits:x}, 31 - group), 31)"
        yield f"local mask{i} = {mask}"
        yield f"local x{i}, y{i} = bxor(readu32(words, o + {8 * i}), mask{i}), bxor(readu32(words, o + {8 * i + 4}), mask{i})"
    for c in range(4):
        yield "do"
        for w in "xy":
            yield f"local {w} = " + (
                f"{w}0", f"bor(rshift({w}0, 24), lshift({w}1, 8))", f"bor(rshift({w}1, 16), lshift({w}2, 16))", f"rshift({w}2, 8)"
            )[c]
        yield "local p = bor(bor(band(x, 0x249249) + band(y, 0x249249), 0) + band(rshift(x, 1), 0x249249), 0)"
        yield "local m = bor(bor(band(rshift(y, 1), 0x249249) + band(rshift(x, 2), 0x249249), 0) + band(rshift(y, 2), 0x249249), 0)"
        yield "local d = bor(bor(p + 0x6db6db, 0) - m, 0)"
        for i in range(8):
            field = f"rshift(d, {3 * i})" if i else "d"
            field = field if i == 7 else f"band({field}, 7)"
            slot = 64 * c + 8 * i
            yield f"writef64(f, {f'j + {slot}' if slot else 'j'}, {field} - 3)"
        yield "end"
    yield "end"
    yield "end"


def generate():
    yield f"local FORWARD_ZETAS = buffer.fromstring({f64_string(forward_table())})"
    yield f"local INVERSE_ZETAS = buffer.fromstring({f64_string(inverse_table())})"
    yield "-- 17^(2 BitRev7(i) + 1) for even i. The odd pair that follows uses its negation."
    yield f"local GAMMAS = buffer.fromstring({f64_string([GAMMAS[2 * i] for i in range(64)])})"
    yield ""
    yield from ntt()
    yield ""
    yield from intt()
    yield ""
    yield from message()
    yield ""
    yield from multiply_add()
    yield ""
    yield from encode12(True)
    yield ""
    yield from encode12(False)
    yield ""
    yield from decode12()
    for d in (4, 5, 10, 11):
        yield ""
        yield from compress(d)
        yield ""
        yield from decompress(d)
    yield ""
    yield from noise()


if __name__ == "__main__":
    lines = list(generate())
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(lines) + "\n" + END + tail, encoding="utf-8", newline="\n")
    import math

    print(f"largest intermediate 2^{math.log2(peak):.2f} of 2^53")

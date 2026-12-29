"""Generate the Keccak-f[1600] round in src/Sha3.luau, then run stylua src."""

from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/Sha3.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_keccak.py\n"
END = "-- END GENERATED\n"

# FIPS 202, Table 2, indexed by [y][x] and reduced modulo 64.
RHO = (
    (0, 1, 62, 28, 27),
    (36, 44, 6, 55, 20),
    (3, 10, 43, 25, 39),
    (41, 45, 15, 21, 8),
    (18, 2, 61, 56, 14),
)


def constants():
    # FIPS 202, Algorithms 5 and 6. Advance the register seven times per round.
    register = 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            rc |= (register & 1) << ((1 << j) - 1)
            register = ((register << 1) & 255) ^ (0x71 if register & 128 else 0)
        for plane in range(2):
            yield sum(((rc >> (2 * i + plane)) & 1) << i for i in range(32))


def rotate(words, n, plane):
    # Left by 2k+1 sends even bits to odd positions with shift k, odd to even with k+1.
    word = words[plane ^ (n % 2)]
    shift = ((n + 1 - plane) // 2) % 32
    return f"lrotate({word}, {shift})" if shift else word


def read(x, y, plane):
    return f"readu32(state, {8 * (5 * y + x) + 4 * plane})"


def shuffle(word, reverse=False):
    # Gather even and odd bits into separate 16-bit halves, or undo the swaps.
    masks = [(1, 0x22222222), (2, 0x0c0c0c0c), (4, 0x00f000f0), (8, 0x0000ff00)]
    for shift, mask in reversed(masks) if reverse else masks:
        yield f"t = band(bxor({word}, rshift({word}, {shift})), 0x{mask:08x})"
        yield f"{word} = bxor({word}, t, lshift(t, {shift}))"


# Keccak lane complementing. Store these six lanes inverted between rounds to
# reduce the number of NOTs in chi. Theta and pi move the mask, rho preserves it.
INVERT = {1, 2, 8, 12, 17, 20}


def chi(x, y):
    def parity(column):
        return sum(index % 5 == column % 5 for index in INVERT) % 2

    def mask(i):
        u = (i + 3 * y) % 5
        return (u + 5 * i in INVERT) ^ parity(u - 1) ^ parity(u + 1)

    # The XOR must change the mask on b[x] back to the round boundary mask.
    # If that inverts the AND, apply De Morgan's law to its two operands.
    invert = mask(x) ^ (x + 5 * y in INVERT)
    a, b = (x + 1) % 5, (x + 2) % 5
    negate_left = 1 ^ mask(a) ^ invert
    negate_right = mask(b) ^ invert
    # Applying De Morgan again moves two NOTs to one NOT on the XOR input.
    if negate_left and negate_right:
        op = "band" if invert else "bor"
        return f"bxor(bnot(b{x}), {op}(b{a}, b{b}))"
    op = "bor" if invert else "band"
    left = f"bnot(b{a})" if negate_left else f"b{a}"
    right = f"bnot(b{b})" if negate_right else f"b{b}"
    return f"bxor(b{x}, {op}({left}, {right}))"


def generate():
    yield "-- Theta scratch (40 bytes), then 24 constants each preceded by a spare byte."
    yield "local RC = buffer.create(40 + 24 * 9)"
    for i, word in enumerate(constants()):
        yield f"writeu32(RC, {41 + 9 * (i // 2) + 4 * (i % 2)}, 0x{word:08x})"
    yield ""
    yield "-- Absorbing by XOR preserves the lane mask, so start with a complemented zero state."
    yield "local function initialize(state: buffer)"
    for lane in range(25):
        if lane in INVERT:
            yield f"writeu32(state, {8 * lane}, 0xffffffff)"
            yield f"writeu32(state, {8 * lane + 4}, 0xffffffff)"
        else:
            yield f"buffer.writef64(state, {8 * lane}, 0)"
    yield "end"
    yield ""
    yield "-- Convert only when crossing between permutation and output."
    yield "local function complement(state: buffer)"
    for lane in sorted(INVERT):
        for offset in (8 * lane, 8 * lane + 4):
            yield f"writeu32(state, {offset}, bnot(readu32(state, {offset})))"
    yield "end"
    yield ""
    yield "local function permute(state: buffer)"
    yield "local other, rc = OTHER, RC"
    yield "for round = 40, 247, 9 do"
    yield "-- Theta column parities and corrections."
    for p in range(2):
        for x in range(5):
            terms = [read(x, y, p) for y in range(5)]
            expr = terms[0]
            for term in terms[1:]:
                expr = f"bxor({expr}, {term})"
            yield f"local c{x}{p} = {expr}"
            if p == 1:
                # Each odd parity completes two corrections, one in each plane.
                left, right = (x - 1) % 5, (x + 1) % 5
                yield f"writeu32(rc, {8*left}, bxor(c{(x-2)%5}0, lrotate(c{x}1, 1)))"
                yield f"writeu32(rc, {8*right+4}, bxor(c{x}1, c{(x+2)%5}0))"
    yield "-- A write at a variable offset drops cached buffer loads between rows."
    yield "-- Apply theta, rho and pi as each row enters chi. Iota affects only lane (0, 0)."
    for y in range(5):
        yield "buffer.writeu8(rc, round, 0)"
        for p in range(2):
            yield "do"
            for x in range(5):
                # Inverse pi maps destination (x, y) to source (x + 3y, x).
                u, v = (x + 3 * y) % 5, x
                words = [f"bxor({read(u, v, i)}, readu32(rc, {8*u+4*i}))" for i in range(2)]
                yield f"local b{x} = {rotate(words, RHO[v][u], p)}"
            for x in range(5):
                expr = chi(x, y)
                if x == y == 0:
                    offset = "round + 5" if p else "round + 1"
                    expr = f"bxor({expr}, readu32(rc, {offset}))"
                yield f"writeu32(other, {8 * (5 * y + x) + 4 * p}, {expr})"
            yield "end"
    yield "state, other = other, state"
    yield "end"
    yield "end"

    # Keep the conversions inline. A call for each 32-bit word dominates absorption.
    yield ""
    yield "local function absorb(state: buffer, data: buffer, offset: number, length: number)"
    yield "for i = 0, length - 1, 8 do"
    yield "local lo, hi = readu32(data, offset + i), readu32(data, offset + i + 4)"
    yield "local t"
    yield from shuffle("lo")
    yield from shuffle("hi")
    yield "writeu32(state, i, bxor(readu32(state, i), band(lo, 0xffff), lshift(hi, 16)))"
    yield "writeu32(state, i + 4, bxor(readu32(state, i + 4), rshift(lo, 16), band(hi, 0xffff0000)))"
    yield "end"
    yield "permute(state)"
    yield "end"
    yield ""
    yield "local function squeeze(state: buffer, out: buffer, rate: number)"
    yield "local length = buffer.len(out)"
    yield "local tail = TAIL"
    yield "for offset = 0, length - 1, rate do"
    yield "if offset > 0 then"
    yield "complement(state)"
    yield "permute(state)"
    yield "end"
    yield "complement(state)"
    yield "local count = math.min(length - offset, rate)"
    yield "for i = 0, count - 1, 8 do"
    yield "local e, o = readu32(state, i), readu32(state, i + 4)"
    yield "local lo = bor(band(e, 0xffff), lshift(o, 16))"
    yield "local hi = bor(rshift(e, 16), band(o, 0xffff0000))"
    yield "local t"
    yield from shuffle("lo", reverse=True)
    yield from shuffle("hi", reverse=True)
    yield "writeu32(tail, i, lo)"
    yield "writeu32(tail, i + 4, hi)"
    yield "end"
    yield "buffer.copy(out, offset, tail, 0, count)"
    yield "end"
    yield "end"


if __name__ == "__main__":
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(generate()) + "\n" + END + tail, encoding="utf-8", newline="\n")

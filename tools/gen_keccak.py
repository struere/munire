"""Generate the Keccak-f[1600] rounds in src/Sha3.luau and src/KeccakInterpreted.luau, then
run stylua src."""

from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/Sha3.luau"
INTERPRETED = Path(__file__).resolve().parents[1] / "src/KeccakInterpreted.luau"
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


def swaps(low, high, reverse=False):
    # Between a lane's even and odd words and its low and high ones. A bit's place is six index
    # bits, one choosing the word, and the conversion rotates the six. A rotation is five
    # exchanges that all include the word bit, and each exchange is one swap of bits between the
    # two words: half the work of moving the bits within each word. Low and high start as even
    # and odd, or the other way in reverse.
    steps = [(1 << i, sum(1 << b for b in range(32) if not b >> i & 1)) for i in range(5)]
    for shift, mask in reversed(steps) if reverse else steps:
        yield f"t = band(bxor(rshift({low}, {shift}), {high}), 0x{mask:08x})"
        yield f"{high} = bxor({high}, t)"
        yield f"{low} = bxor({low}, lshift(t, {shift}))"


# Keccak lane complementing. Store these six lanes inverted between rounds to
# reduce the number of NOTs in chi. Theta and pi move the mask, rho preserves it.
INVERT = {1, 2, 8, 12, 17, 20}


def chi(x, y, name=lambda i: f"b{i}"):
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
        return f"bxor(bnot({name(x)}), {op}({name(a)}, {name(b)}))"
    op = "bor" if invert else "band"
    left = f"bnot({name(a)})" if negate_left else name(a)
    right = f"bnot({name(b)})" if negate_right else name(b)
    return f"bxor({name(x)}, {op}({left}, {right}))"


def bxor_nested(terms):
    expr = terms[0]
    for term in terms[1:]:
        expr = f"bxor({expr}, {term})"
    return expr


def chi_row(y, rc_expr=None):
    def parity(column):
        return sum(index % 5 == column % 5 for index in INVERT) % 2

    def mask(i):
        u = (i + 3 * y) % 5
        return (u + 5 * i in INVERT) ^ parity(u - 1) ^ parity(u + 1)

    # Identify the single negated lane in this row (if any) so bnot runs once in-place.
    info = {}
    neg_vars = set()
    for x in range(5):
        invert = mask(x) ^ (x + 5 * y in INVERT)
        a, b = (x + 1) % 5, (x + 2) % 5
        nl = 1 ^ mask(a) ^ invert
        nr = mask(b) ^ invert
        if nl and nr:
            neg = x
        elif nl:
            neg = a
        elif nr:
            neg = b
        else:
            neg = None
        if neg is not None:
            neg_vars.add(neg)
        info[x] = (invert, a, b, nl, nr, neg)
    assert len(neg_vars) <= 1, (y, neg_vars)
    nv = next(iter(neg_vars), None)

    first = [x for x in range(5) if not (nv is not None and info[x][5] == nv)]
    second = [x for x in range(5) if nv is not None and info[x][5] == nv]
    out = []
    did_neg = False
    for x in first + second:
        if not did_neg and nv is not None and x in second:
            out.append((-1, f"b{nv} = bnot(b{nv})", None))
            did_neg = True
        invert, a, b, nl, nr, _ = info[x]
        op = ("band" if invert else "bor") if (nl and nr) else ("bor" if invert else "band")
        if x == y == 0 and rc_expr is not None:
            expr = f"bxor({op}(b{a}, b{b}), b{x}, {rc_expr})"
        else:
            expr = f"bxor({op}(b{a}, b{b}), b{x})"
        out.append((x, None, expr))
    return out


def emit_buffer_round(src, dst, rc_even, rc_odd):
    def sread(x, y, p):
        return f"readu32({src}, {8 * (5 * y + x) + 4 * p})"

    d_locals = {(3, 0), (3, 1), (4, 0), (4, 1)}
    yield "do"
    yield "-- Theta column parities and corrections (nested 2-arg bxor keeps x64 inline)."
    for p in range(2):
        for x in range(5):
            terms = [sread(x, y, p) for y in range(5)]
            yield f"local c{x}{p} = {bxor_nested(terms)}"
            if p == 1:
                left, right = (x - 1) % 5, (x + 1) % 5
                even = f"bxor(c{(x - 2) % 5}0, lrotate(c{x}1, 1))"
                odd = f"bxor(c{x}1, c{(x + 2) % 5}0)"
                if (left, 0) in d_locals:
                    yield f"local d{left}0 = {even}"
                else:
                    yield f"writeu32(rc, {8 * left}, {even})"
                if (right, 1) in d_locals:
                    yield f"local d{right}1 = {odd}"
                else:
                    yield f"writeu32(rc, {8 * right + 4}, {odd})"
    # A write at a variable offset drops cached buffer loads between planes.
    # Apply theta, rho and pi as each row enters chi. Iota affects only lane (0, 0).
    for y in range(5):
        for p in range(2):
            yield "buffer.writeu8(rc, round, 0)"
            yield "do"
            if y == 0:
                rc_off = rc_odd if p else rc_even
                yield f"local rcv = readu32(rc, {rc_off})"
                rc_use = "rcv"
            else:
                rc_use = None
            for x in range(5):
                # Inverse pi maps destination (x, y) to source (x + 3y, x).
                u, v = (x + 3 * y) % 5, x
                corrections = [f"d{u}{i}" if (u, i) in d_locals else f"readu32(rc, {8 * u + 4 * i})" for i in range(2)]
                words = [f"bxor({sread(u, v, i)}, {corrections[i]})" for i in range(2)]
                yield f"local b{x} = {rotate(words, RHO[v][u], p)}"
            for x, pre, expr in chi_row(y, rc_expr=rc_use):
                if pre is not None:
                    yield pre
                else:
                    yield f"writeu32({dst}, {8 * (5 * y + x) + 4 * p}, {expr})"
            yield "end"
    yield "end"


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
    yield "local function permuteBuffer(state: buffer)"
    yield "local other, rc = OTHER, RC"
    yield "for round = 40, 238, 18 do"
    yield from emit_buffer_round("state", "other", "round + 1", "round + 5")
    yield "buffer.writeu8(rc, round, 0)"
    yield from emit_buffer_round("other", "state", "round + 10", "round + 14")
    yield "end"
    yield "end"

    # Runs of lanes ending where a rate or a common length does, so that each length runs
    # straight through constant offsets. A loop takes any lanes between the ends.
    def runs(stops, lane, skip=None):
        start = 0
        for stop in stops:
            yield f"if lanes >= {stop} then"
            for i in range(start, stop):
                yield from lane(i)
            if skip is None:
                yield f"done = {stop}"
            else:
                yield f"if {skip} == {8 * stop} then return end"
                yield f"done = {stop}"
            start = stop
        yield from ["end"] * len(stops)

    # Keep the conversions inline. A call for each lane would dominate absorption.
    def absorb_lane(at, state_at):
        yield "do"
        yield f"local lo, hi, t = readu32(data, {at}), readu32(data, {at} + 4), 0"
        yield from swaps("lo", "hi", reverse=True)
        yield f"writeu32(state, {state_at}, bxor(readu32(state, {state_at}), lo))"
        yield f"writeu32(state, {state_at} + 4, bxor(readu32(state, {state_at} + 4), hi))"
        yield "end"

    yield ""
    yield "-- XORs whole lanes of `data` into the state, without permuting."
    yield "local function absorb(state: buffer, data: buffer, offset: number, lanes: number)"
    yield "local done = 0"
    # The loop takes lanes 17 to 20, of the two largest rates, which only long inputs fill.
    yield from runs((4, 8, 9, 13, 17), lambda i: absorb_lane(f"offset + {8 * i}", 8 * i))
    yield "for at = 8 * done, 8 * lanes - 8, 8 do"
    yield from absorb_lane("offset + at", "at")
    yield "end"
    yield "end"
    yield ""
    yield "-- Absorbs the last `count` bytes of a message, less than a rate, then the suffix and the final"
    yield "-- bit, and permutes."
    yield "local function pad(state: buffer, data: buffer, offset: number, count: number, rate: number, suffix: number)"
    yield "local lanes = rshift(count, 3)"
    yield "local at = 8 * lanes"
    yield "if lanes > 0 then"
    yield "absorb(state, data, offset, lanes)"
    yield "end"
    yield "local lo, hi, t = 0, 0, 0"
    yield "for i = at, count do"
    yield "local byte = lshift(if i == count then suffix else buffer.readu8(data, offset + i), 8 * band(i, 3))"
    yield "if i < at + 4 then"
    yield "lo = bor(lo, byte)"
    yield "else"
    yield "hi = bor(hi, byte)"
    yield "end"
    yield "end"
    yield from swaps("lo", "hi", reverse=True)
    yield "writeu32(state, at, bxor(readu32(state, at), lo))"
    yield "writeu32(state, at + 4, bxor(readu32(state, at + 4), hi))"
    yield "-- Bit 63 of the last lane is bit 31 of its odd word, even when it shares a byte with the"
    yield "-- suffix. XOR it directly into the interleaved state."
    yield "local last = rate - 4"
    yield "writeu32(state, last, bxor(readu32(state, last), 0x80000000))"
    yield "permute(state)"
    yield "end"
    yield ""
    yield "-- Copies a seed's state and adds the bytes after the seed, then permutes. See `xofSeed`."
    yield "local function xofFork(state: buffer, seeded: buffer, at: number, tail: number)"
    yield "buffer.copy(state, 0, seeded)"
    yield "local lo, hi, t = tail, 0, 0"
    yield from swaps("lo", "hi", reverse=True)
    yield "writeu32(state, at, bxor(readu32(state, at), lo))"
    yield "writeu32(state, at + 4, bxor(readu32(state, at + 4), hi))"
    yield "permute(state)"
    yield "end"
    yield ""

    def extract_lane(lane):
        words = [f"readu32(state, {8 * lane + 4 * p})" for p in range(2)]
        if lane in INVERT:
            words = [f"bnot({word})" for word in words]
        yield "do"
        yield f"local lo, hi, t = {', '.join(words)}, 0"
        yield from swaps("lo", "hi")
        yield f"writeu32(out, offset + {8 * lane}, lo)"
        yield f"writeu32(out, offset + {8 * lane + 4}, hi)"
        yield "end"

    yield "-- Writes the first `count` bytes of the state, at most a rate, to out[offset]. Takes the same"
    yield "-- steps whatever the bytes are, and leaves the state as it is."
    yield "local function extract(state: buffer, out: buffer, offset: number, count: number)"
    yield "local lanes, done = rshift(count, 3), 0"
    yield from runs((4, 8, 16, 17, 21), extract_lane, "count")
    yield "for lane = done, rshift(count + 7, 3) - 1 do"
    yield "local at = 8 * lane"
    yield f"local mask = bit32.arshift(lshift(0x{sum(1 << i for i in INVERT):x}, 31 - lane), 31)"
    yield "local lo, hi, t = bxor(readu32(state, at), mask), bxor(readu32(state, at + 4), mask), 0"
    yield from swaps("lo", "hi")
    yield "if lane < lanes then"
    yield "writeu32(out, offset + at, lo)"
    yield "writeu32(out, offset + at + 4, hi)"
    yield "else"
    yield "for i = 0, count - at - 1 do"
    yield "buffer.writeu8(out, offset + at + i, rshift(if i < 4 then lo else hi, 8 * band(i, 3)))"
    yield "end"
    yield "end"
    yield "end"
    yield "end"
    yield ""
    # Inline 64-bit zero stores avoid buffer.fill C-call overhead on the native path.
    yield "-- Clears the shared state and what a permutation leaves behind. Each store costs the interpreter"
    yield "-- as much as a whole fill, and native code far less than one."
    yield "local function wipeAll()"
    yield 'if kernel == "buffer" then'
    for name, size in (("WORK", 200), ("OTHER", 200)):
        for off in range(0, size, 8):
            yield f"buffer.writef64({name}, {off}, 0)"
    # Theta's corrections for columns 3 and 4 stay in locals, so only three reach the scratch.
    for off in range(0, 24, 8):
        yield f"buffer.writef64(RC, {off}, 0)"
    yield "else"
    # The locals kernel never touches OTHER or the scratch rows of RC. Only the timing that
    # chooses a kernel writes them, and it clears them itself.
    yield "buffer.fill(WORK, 0, 0)"
    yield "end"
    yield "end"


def interpreted():
    # The same round with all 50 state words in locals. Each word is named by lane and plane.
    def lane(prefix, x, y, plane):
        return f"{prefix}{x}{y}{plane}"

    yield "--!strict"
    yield "--!optimize 2"
    yield "-- Keccak-f[1600] for the interpreter, written by tools/gen_keccak.py. The state uses the"
    yield "-- layout of src/Sha3.luau, with the same six lanes complemented. All 50 words stay in"
    yield "-- locals for the 24 rounds, which saves about 150 buffer calls a round. Each such call"
    yield "-- costs the interpreter a dispatch and a C call, but costs native code next to nothing,"
    yield "-- and native code runs out of machine registers here. So this module is not marked"
    yield "-- --!native, and src/Sha3.luau times both kernels on first use and keeps the faster."
    yield ""
    yield "local band, bor, bxor, bnot, lrotate = bit32.band, bit32.bor, bit32.bxor, bit32.bnot, bit32.lrotate"
    yield "local lshift = bit32.lshift"
    yield "local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32"
    yield ""
    yield "-- `rc` is the round constant buffer of src/Sha3.luau: round r's words at 41 + 9r and 45 + 9r."
    yield "local function permute(state: buffer, rc: buffer)"
    for y in range(5):
        for x in range(5):
            for p in range(2):
                yield f"local {lane('a', x, y, p)} = {read(x, y, p)}"
    yield "for round = 40, 247, 9 do"
    yield "-- Theta column parities and corrections."
    for x in range(5):
        for p in range(2):
            yield f"local c{x}{p} = bxor({', '.join(lane('a', x, y, p) for y in range(5))})"
    for x in range(5):
        left, right = (x - 1) % 5, (x + 1) % 5
        yield f"local d{x}0 = bxor(c{left}0, lrotate(c{right}1, 1))"
        yield f"local d{x}1 = bxor(c{left}1, c{right}0)"
    yield "-- Theta, rho and pi."
    for y in range(5):
        for x in range(5):
            # Inverse pi maps destination (x, y) to source (x + 3y, x).
            u, v = (x + 3 * y) % 5, x
            words = [f"bxor({lane('a', u, v, i)}, d{u}{i})" for i in range(2)]
            for p in range(2):
                yield f"local {lane('b', x, y, p)} = {rotate(words, RHO[v][u], p)}"
    yield "-- Chi on complemented lanes, and iota on lane (0, 0)."
    for y in range(5):
        for x in range(5):
            for p in range(2):
                expr = chi(x, y, lambda i: lane("b", i, y, p))
                if x == y == 0:
                    expr = f"bxor({expr}, readu32(rc, round + {5 if p else 1}))"
                yield f"{lane('a', x, y, p)} = {expr}"
    yield "end"
    for y in range(5):
        for x in range(5):
            for p in range(2):
                yield f"writeu32(state, {8 * (5 * y + x) + 4 * p}, {lane('a', x, y, p)})"
    yield "end"
    yield ""
    yield "-- Byte x spread to the even bits of 16 at index x + 1, and doubled at x + 257. Built on"
    yield "-- first use, so a program whose Keccak runs as native code never pays for it."
    yield "local spread: { number }? = nil"
    yield ""
    yield "local function build(): { number }"
    yield "local t = table.create(512, 0)"
    yield "for x = 0, 255 do"
    yield "local v = bor(band(x, 0x0f), lshift(band(x, 0xf0), 4))"
    yield "v = band(bor(v, lshift(v, 2)), 0x3333)"
    yield "v = band(bor(v, lshift(v, 1)), 0x5555)"
    yield "t[x + 1] = v"
    yield "t[x + 257] = 2 * v"
    yield "end"
    yield "spread = t"
    yield "return t"
    yield "end"
    yield ""
    yield "-- Allocate before a caller puts secrets in reusable sampling scratch."
    yield "local function readyPublic()"
    yield "if not spread then"
    yield "build()"
    yield "end"
    yield "end"
    yield ""
    yield "-- Writes the first 136 or 168 bytes of the state, as buffer.len(out) says, to `out`, as the"
    yield "-- squeeze of src/Sha3.luau does. Byte k of a lane interleaves nibble k of its even word with"
    yield "-- nibble k of its odd word, so each output halfword is two lookups. A complemented lane holds"
    yield "-- 255 - x where another holds x, so its lookups count down. That takes the interpreter 10"
    yield "-- library calls a lane instead of 34, but indexes a table by the output: use it only where"
    yield "-- the output is public, as in matrix sampling for ML-KEM and ML-DSA."
    yield "local function unpackPublic(state: buffer, out: buffer)"
    yield "local s = spread or build()"
    for lane in range(21):
        if lane == 17:
            yield "if buffer.len(out) == 136 then"
            yield "return"
            yield "end"

        def look(byte, odd):
            word = f"readu8(state, {8 * lane + byte + 4 * odd})"
            return f"s[{256 * (odd + 1)} - {word}]" if lane in INVERT else f"s[{word} + {256 * odd + 1}]"

        for half in range(2):
            b = 2 * half
            yield (f"writeu32(out, {8 * lane + 4 * half}, {look(b, 0)} + {look(b, 1)} "
                   f"+ 65536 * ({look(b + 1, 0)} + {look(b + 1, 1)}))")
    yield "end"
    yield ""
    yield "return table.freeze({ permute = permute, unpackPublic = unpackPublic, readyPublic = readyPublic })"


if __name__ == "__main__":
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END)
    SOURCE.write_text(head + BEGIN + "\n".join(generate()) + "\n" + END + tail, encoding="utf-8", newline="\n")
    INTERPRETED.write_text("\n".join(interpreted()) + "\n", encoding="utf-8", newline="\n")

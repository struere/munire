"""Regenerates fixed-step Bernstein-Yang safegcd in src/Invert25519.luau.

Uses the delta = 1/2 variant (zeta = -1 initially) batched into k = 26 divsteps per
iteration for 22 iterations plus 18 final divsteps (590 total) with 10 self-weighted signed 26-bit
limbs (limb i carries its own weight 2^(26 i), so carries need no scaling inside the loop).
No branches or memory indices depend on secret values.

`prove_bounds` checks the implementation bounds for weighted limbs, conversion
and batch updates. It assumes the standard divstep matrix invariants and fixed
iteration count. It does not prove the safegcd convergence theorem.

Run from the repository root:

    python tools/gen_invert25519.py
    stylua src/Invert25519.luau src/Curve25519Interpreted.luau
"""

import math
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Invert25519.luau"
INTERPRETED = SOURCE.with_name("Curve25519Interpreted.luau")
BEGIN = "-- BEGIN GENERATED: tools/gen_invert25519.py\n"
END = "-- END GENERATED\n"

P = (1 << 255) - 19
# Field25519 limb weights (12 weighted f64 limbs summing to the value mod p).
F_LIMBS = 12
F_WEIGHT = [math.ceil(21.25 * i) for i in range(F_LIMBS + 1)]

# Internal safegcd representation: 10 self-weighted signed limbs of radix 2^26.
# Note 9 * 26 = 234, so 2^255 = 2^21 * 2^234 lands cleanly on limb 9.
LIMBS = 10
RADIX_BITS = 26
RADIX = 1 << RADIX_BITS
INV_RADIX = 2.0 ** -RADIX_BITS
P_TOP_WEIGHTED = 2.0 ** (255 - RADIX_BITS)  # 2^255 scaled down by 2^-26 = 2^229

# Divstep schedule: 22 batches of k = 26 plus a final 18-step batch = 590 divsteps.
K = 26
BATCHES = 22
LAST_K = 18
P_INV_K = pow(-P, -1, 1 << K)
P_INV_LAST = pow(-P, -1, 1 << LAST_K)
TO_INT_BIAS = 2**52 + 2**51

# Scratch buffer layout (bytes, all 8-byte aligned for f64).
OFF_F = 0          # 10 f64 = 80 B (0..79)
OFF_G = 80         # 10 f64 = 80 B (80..159)
OFF_D = 160        # 10 f64 = 80 B (160..239)
OFF_E = 240        # 10 f64 = 80 B (240..319)
OFF_ZETA = 320     # 4 B u32/i32 (320..323)
OFF_TMP = 328      # 8 B f64/u32 temp (328..335)
OFF_BAR = 336      # 4 B dynamic barrier target (336..339)
SCRATCH_SIZE = 344


LOAD_ORDER = (5, 11, 0, 6, 1, 7, 2, 8, 3, 9, 4, 10, 5, 11)
# Finish each limb before visiting the next. Only limb zero receives a late carry.
STORE_ORDER = tuple(range(F_LIMBS))


def balance(bounds, order):
    for i in order:
        step = 1 << F_WEIGHT[i + 1]
        assert bounds[i] < (1 << (F_WEIGHT[i] + 53))
        assert bounds[i] < step << 51
        carry = (bounds[i] + step // 2) // step
        bounds[i] = min(bounds[i], step // 2)
        if i == F_LIMBS - 1:
            bounds[0] += 19 * carry
        else:
            bounds[i + 1] += step * carry
    return bounds


def check_conversions():
    loaded = balance([2 << w for w in F_WEIGHT[1:]], LOAD_ORDER)
    assert sum(loaded) < P
    g = [0] * LIMBS
    for i, magnitude in enumerate(loaded):
        g[F_WEIGHT[i] // RADIX_BITS] += magnitude
    for i in range(LIMBS - 1):
        step = 1 << ((i + 1) * RADIX_BITS)
        assert g[i] < (1 << (i * RADIX_BITS + 53))
        assert g[i] < step << 51
        g[i + 1] += ((g[i] + step // 2) // step) * step
    assert g[-1] <= 1 << (LIMBS * RADIX_BITS - 1)

    # Top limb is a multiple of 2^234. Folding the nearest multiple of
    # 2^255 into limb zero adds at most 13 * 19.
    assert 13 * P < 1 << (255 + 51)
    stored = [0] * F_LIMBS
    for j in range(LIMBS):
        weight = j * RADIX_BITS
        i = max(i for i in range(F_LIMBS) if F_WEIGHT[i] <= weight)
        stored[i] += 1 << (254 if j == LIMBS - 1 else weight + 25)
    stored[0] += 13 * 19
    for i, bound in enumerate(balance(stored, STORE_ORDER)):
        assert bound <= (1 << (F_WEIGHT[i + 1] - 1)) + (19 if i == 0 else 0)


def prove_bounds() -> list[tuple[str, int, int, int, int]]:
    """Proves exact bounds for every step and returns per-batch (label, f, g, d, e)."""
    check_conversions()
    # 1. Input normalization: |a_i| <= 2^(F_WEIGHT[i+1] + 1).
    for i in range(F_LIMBS):
        w = F_WEIGHT[i + 1] - F_WEIGHT[i]
        assert w <= 22 and (1 << (w + 1)) < 2**53

    # 2. Divstep matrix invariants by induction on j = 0..K:
    #    |u| + |v| <= 2^j and |q| + |r| <= 2^j.
    #    All divsteps intermediates fit in [-2^26, 2^26] << [-2^31, 2^31).
    two_k = 1 << K
    half_k = 1 << (K - 1)
    assert two_k < (1 << 30)
    assert BATCHES * K + LAST_K >= 590
    assert BATCHES * K + LAST_K + 1 < (1 << 31)

    # The interpreter takes the same low-bit decisions with signed doubles.
    # f and g start as the bottom integer limbs. Selecting f or g, and
    # halving g or g +/- f, never increases their maximum magnitude. The
    # low K bits suffice: each divstep consumes exactly one bit of precision.
    # zeta starts at -1; -zeta-2 or zeta-1 gives |zeta| <= 1 + 2*steps.
    assert 2 * (RADIX - 1) < 2**53 and RADIX < 2**31
    assert 2 * (1 + 2 * (BATCHES * K + LAST_K)) + 2 < 2**31
    # Both row differences and sums at step j are bounded by 2^j.
    # The short final matrix is scaled to the usual denominator. Thus
    # the ordinary full-batch update bounds cover all interpreter batches.
    assert (1 << LAST_K) * (1 << (K - LAST_K)) == two_k
    assert OFF_G + 8 * LIMBS <= 240 and OFF_D + 8 * LIMBS == 240

    # 3. f, g stay in [-2P, 2P] with balanced signed 26-bit limbs (|f_i|, |g_i| <= 2^25).
    #    d, e use centered m in [-2^(K-1), 2^(K-1)].
    #    Because |u| + |v| <= 2^K and |m| <= 2^(K-1):
    #      max(|d_b|, |e_b|) <= (2^K * max(|d_{b-1}|, |e_{b-1}|) + 2^(K-1) * P) / 2^K
    #                        = max(|d_{b-1}|, |e_{b-1}|) + P / 2.
    #    Starting from d_0 = 0, e_0 = 1:
    #      max(|d_b|, |e_b|) <= 1 + b * (P / 2) <= 12 * P < 2^259 for all b <= 23.
    half_radix = RADIX // 2  # 2^25
    assert two_k * half_radix + half_radix + 1 < 2**53
    assert two_k * half_radix + half_radix + 1 < (1 << (RADIX_BITS + 51))

    # Check update_de limb bounds under |d|, |e| <= 12 * P and |m| <= 2^25:
    #   Limbs 0..8: |dv_i|, |ev_i| <= 2^25 units of 2^(26 i).
    #   Limb 0: |nd0| <= 2^26 * 2^25 = 2^51 < 2^53.
    #           |nd0lo * P_INV_K| <= 2^25 * P_INV_K < 2^51 < 2^53.
    #           |nd0 - 19 * m| <= 2^51 + 19 * 2^25 < 2^51.01 < 2^53.
    #           |c| = |(nd0 - 19 * m) * 2^-26| <= 2^25 + 10.
    #   Limbs 1..8: |u26*dv_i + v26*ev_i + c| <= 2^51 + 2^25 + 10 < 2^51.01 < 2^53.
    #   Limb 9 (weight 234 -> dest weight 208):
    #           |dv_9|, |ev_9| <= ceil(12 * P / 2^234) + 1 units of 2^234.
    #           |u26*dv_9 + v26*ev_9 + m*2^229 + c| < 2^51 < 2^53.
    max_de_top_units = -(-(1 + (BATCHES + 1) * P // 2) >> (9 * RADIX_BITS)) + 1
    assert max_de_top_units < half_radix, f"top limb {max_de_top_units} >= 2^25"
    assert two_k * half_radix + 19 * half_k < 2**53
    assert half_radix * P_INV_K < 2**53
    assert two_k * max_de_top_units + half_k * (1 << 21) + half_radix + 19 < 2**53

    # Initially f is unsigned p. Later f,g stay within P because each
    # step selects a prior row or halves the sum/difference of two rows.
    # Bound each update in units of the finest input limb after scaling.
    assert K == RADIX_BITS and 0 < LAST_K < K
    assert two_k * P_INV_K < 2**53
    assert two_k + 19 * half_k < 2**53
    assert half_k * (1 << 21) < 2**51
    for bits, inverse in ((K, P_INV_K), (LAST_K, P_INV_LAST)):
        divisor = 1 << bits
        assert (19 * inverse) % divisor == 1
        assert divisor * (RADIX - 1) + RADIX + 1 < 2**53
        assert (divisor // 2) * inverse < 2**53
        # In the short batch use units of 2^(26*i - bits) for products,
        # but the carry from the preceding limb can be as fine as 2^(26*(i-1)).
        assert RADIX * half_radix + RADIX + 19 < 2**53
        assert RADIX * max_de_top_units + half_radix * (1 << 21) + RADIX < 2**53
        assert (RADIX + 1) < 2**51  # carry rounding stays in one binade
    assert ((1 << LAST_K) * half_radix >> LAST_K) + RADIX * half_radix < 2**53

    # 4. Check final fold of dd = fSign * d (|dd| <= 12 * P) into 12 weighted Field25519 limbs:
    #    Top fold: carry from 2^255 is at most 13, adding <= 13 * 19 = 247 to limb 0.
    max_dd = 1 + ((BATCHES + 1) * P) // 2
    max_fold = -(-(max_dd * 19) >> 255)
    assert max_fold < (1 << 10)
    # After storeField balances all 12 limbs with ROUND constants, each limb is at most
    # 2^(F_WEIGHT[i+1] - 1) (plus at most 19 on limb 0 from the final top carry).
    summary = []
    for b in range(1, BATCHES + 1):
        de_bound = 1 + (b * P) // 2
        summary.append((f"batch {b:2d} (step {b * K:3d})", 2 * P, 2 * P, de_bound, de_bound))
    de_final = 1 + ((BATCHES + 1) * P) // 2
    summary.append((f"batch {BATCHES + 1:2d} (step {BATCHES * K + LAST_K:3d})", 2 * P, 2 * P, de_final, de_final))
    return summary


def emit_divsteps(lines: list[str], steps: int):
    """Emits `steps` unrolled branchless pure-int32 divsteps (libsecp256k1 c1/c2 form)."""
    lines.append("\t\tlocal u, v, q, r = 1, 0, 0, 1")
    for _ in range(steps):
        lines.append("\t\tdo")
        lines.append("\t\t\tlocal c1 = arshift(zeta, 31)")
        lines.append("\t\t\tlocal c2 = arshift(lshift(g0, 31), 31)")
        lines.append("\t\t\tlocal m = band(c1, c2)")
        lines.append("\t\t\tzeta = bor(bxor(zeta, m) - 1, 0)")
        lines.append("\t\t\tlocal ng = arshift(bor(g0 + band(bor(bxor(f0, c1) - c1, 0), c2), 0), 1)")
        lines.append("\t\t\tf0 = bxor(f0, band(bxor(f0, g0), m))")
        lines.append("\t\t\tg0 = ng")
        lines.append("\t\t\tlocal nq = bor(q + band(bor(bxor(u, c1) - c1, 0), c2), 0)")
        lines.append("\t\t\tu = lshift(bxor(u, band(bxor(u, q), m)), 1)")
        lines.append("\t\t\tq = nq")
        lines.append("\t\t\tlocal nr = bor(r + band(bor(bxor(v, c1) - c1, 0), c2), 0)")
        lines.append("\t\t\tv = lshift(bxor(v, band(bxor(v, r), m)), 1)")
        lines.append("\t\t\tr = nr")
        lines.append("\t\tend")


def emit_signed_from_u32(lines: list[str], var: str):
    # Branchless sign-extension for a 32-bit wrapped bit32 value in [-2^30, 2^30].
    lines.append(f"\t\t{var} -= rshift({var}, 31) * 4294967296")


def emit_to_u32(lines: list[str], dst: str, expr: str, indent: str = "\t\t"):
    """Converts an exact integer double in [-2^51, 2^51 - 1] to its low 32 bits."""
    lines.append(f"{indent}writef64(buf, {OFF_TMP}, {expr} + TO_INT_BIAS)")
    lines.append(f"{indent}local {dst} = readu32(buf, {OFF_TMP})")


def emit_fg_update(lines: list[str]):
    lines.append("\t\twriteu8(buf, bar, 0)")
    for i in range(LIMBS):
        lines.append(f"\t\tlocal fv{i} = readf64(buf, {OFF_F + 8 * i})")
        lines.append(f"\t\tlocal gv{i} = readf64(buf, {OFF_G + 8 * i})")
    lines.append("\t\tlocal u26, v26 = u * INV_RADIX, v * INV_RADIX")
    lines.append("\t\tlocal q26, r26 = q * INV_RADIX, r * INV_RADIX")
    for off, c1, c2, c26_1, c26_2 in ((OFF_F, "u", "v", "u26", "v26"), (OFF_G, "q", "r", "q26", "r26")):
        lines.append("\t\tdo")
        lines.append(f"\t\t\tlocal c = ({c1} * fv0 + {c2} * gv0) * INV_RADIX")
        for i in range(1, LIMBS):
            lines.append(f"\t\t\tlocal x = {c26_1} * fv{i} + {c26_2} * gv{i} + c")
            lines.append(f"\t\t\tlocal carry = (x + R{i}) - R{i}")
            lines.append(f"\t\t\twritef64(buf, {off + 8 * (i - 1)}, x - carry)")
            lines.append("\t\t\tc = carry")
        lines.append(f"\t\t\twritef64(buf, {off + 8 * (LIMBS - 1)}, c)")
        lines.append("\t\tend")


def emit_de_update(lines: list[str]):
    lines.append("\t\twriteu8(buf, bar, 0)")
    for i in range(LIMBS):
        lines.append(f"\t\tlocal dv{i} = readf64(buf, {OFF_D + 8 * i})")
        lines.append(f"\t\tlocal ev{i} = readf64(buf, {OFF_E + 8 * i})")
    for off, c1, c2, c26_1, c26_2 in ((OFF_D, "u", "v", "u26", "v26"), (OFF_E, "q", "r", "q26", "r26")):
        lines.append("\t\tdo")
        lines.append(f"\t\t\tlocal nd0 = {c1} * dv0 + {c2} * ev0")
        lines.append("\t\t\tlocal nd0lo = nd0 - ((nd0 + R1) - R1)")
        lines.append("\t\t\tlocal prod = nd0lo * P_INV_K")
        # Centered m in [-2^25, 2^25]: keeps update completely branchless (|d|, |e| <= 12 P).
        lines.append("\t\t\tlocal m = prod - ((prod + R1) - R1)")
        lines.append("\t\t\tlocal c = (nd0 - 19 * m) * INV_RADIX")
        for i in range(1, LIMBS - 1):
            lines.append(f"\t\t\tlocal x = {c26_1} * dv{i} + {c26_2} * ev{i} + c")
            lines.append(f"\t\t\tlocal carry = (x + R{i}) - R{i}")
            lines.append(f"\t\t\twritef64(buf, {off + 8 * (i - 1)}, x - carry)")
            lines.append("\t\t\tc = carry")
        lines.append(f"\t\t\tlocal x9 = {c26_1} * dv{LIMBS - 1} + {c26_2} * ev{LIMBS - 1} + P_TOP_W * m + c")
        lines.append(f"\t\t\tlocal carry9 = (x9 + R{LIMBS - 1}) - R{LIMBS - 1}")
        lines.append(f"\t\t\twritef64(buf, {off + 8 * (LIMBS - 2)}, x9 - carry9)")
        lines.append(f"\t\t\twritef64(buf, {off + 8 * (LIMBS - 1)}, carry9)")
        lines.append("\t\tend")


def generate() -> list[str]:
    lines: list[str] = [
        f"local P_INV_K = {P_INV_K}",
        f"local INV_RADIX = {INV_RADIX!r}",
        f"local P_TOP_W = {P_TOP_WEIGHTED!r}",
        f"local TO_INT_BIAS = {TO_INT_BIAS}.0",
        "",
    ]
    for i in range(1, LIMBS):
        lines.append(f"local R{i} = 1.5 * 2 ^ {i * RADIX_BITS + 52}")
    lines.append("")
    for i in range(LIMBS):
        w_limb = ((P >> (i * RADIX_BITS)) & ((1 << RADIX_BITS) - 1)) << (i * RADIX_BITS)
        lines.append(f"local PW{i} = {float(w_limb)!r}")
    lines.append("")

    # Helper: normalize 12 weighted Field25519 limbs into balanced |g| < p (exact 0 for
    # all multiples of p), then map directly into 10 self-weighted 26-bit limbs. Zero floor calls!
    lines += [
        "local function loadCanonicalG(buf: buffer, a: buffer, aAt: number)",
    ]
    for i in range(F_LIMBS):
        lines.append(f"\tlocal l{i} = readf64(a, aAt + {8 * i})")
    lines.append("\tlocal carry")
    # Two-chain balance pass matching Field25519: maps any |limb i| <= 2^(W[i+1]+1) into
    # the bounds checked by check_conversions, with |sum| < p and
    # every multiple of p reduced identically to 0.
    for i in LOAD_ORDER:
        rnd = f"1.5 * 2 ^ {F_WEIGHT[i + 1] + 52}"
        lines.append(f"\tcarry = (l{i} + {rnd}) - {rnd}")
        lines.append(f"\tl{i} -= carry")
        if i == F_LIMBS - 1:
            lines.append("\tl0 += carry * (19 * 2 ^ -255)")
        else:
            lines.append(f"\tl{i + 1} += carry")
    # Direct mapping into 10 self-weighted 26-bit limbs (every F_WEIGHT[i] >= 26 * j, all sums < 2^45).
    g_exprs: list[list[str]] = [[] for _ in range(LIMBS)]
    for i in range(F_LIMBS):
        j = max(idx for idx in range(LIMBS) if idx * RADIX_BITS <= F_WEIGHT[i])
        max_units = 1 << (F_WEIGHT[i + 1] - 1 - j * RADIX_BITS)
        assert max_units < (1 << 50), f"l{i} too wide for g{j}"
        g_exprs[j].append(f"l{i}")
    for j in range(LIMBS):
        lines.append(f"\tlocal g{j} = {' + '.join(g_exprs[j]) if g_exprs[j] else '0'}")
    # One pass balances g0..g9 into |g_j| <= 2^(26*(j+1) - 1) so g fits update_fg bounds.
    for j in range(LIMBS - 1):
        lines.append(f"\tcarry = (g{j} + R{j + 1}) - R{j + 1}")
        lines.append(f"\twritef64(buf, {OFF_G + 8 * j}, g{j} - carry)")
        lines.append(f"\tg{j + 1} += carry")
    lines.append(f"\twritef64(buf, {OFF_G + 8 * (LIMBS - 1)}, g{LIMBS - 1})")
    lines.append("end")
    lines.append("")

    # Helper: convert 10 self-weighted signed 26-bit limbs (|d| <= 12 P) scaled by fSign
    # into 12 balanced weighted Field25519 limbs. Zero floor calls, zero splits: every
    # 2^(26 j) already satisfies 26 j >= F_WEIGHT[i] for its matching Field25519 limb!
    lines += [
        "local function storeField(out: buffer, outAt: number, buf: buffer, fSign: number)",
    ]
    for i in range(LIMBS):
        lines.append(f"\tlocal d{i} = readf64(buf, {OFF_D + 8 * i}) * fSign")
    # Single fold of multiples of 2^255 in d9 back into d0 as 19.
    lines.append("\tlocal foldTop = (d9 + 1.5 * 2 ^ 307) - 1.5 * 2 ^ 307")
    lines.append("\td9 -= foldTop")
    lines.append("\td0 += foldTop * (19 * 2 ^ -255)")
    # Map each 26-bit limb directly to the highest Field25519 limb whose weight <= 26*j.
    exprs: list[list[str]] = [[] for _ in range(F_LIMBS)]
    for j in range(LIMBS):
        w26 = j * RADIX_BITS
        fi = max(i for i in range(F_LIMBS) if F_WEIGHT[i] <= w26)
        assert w26 - F_WEIGHT[fi] + 25 < 52, f"d{j} too wide for Field25519 limb {fi}"
        exprs[fi].append(f"d{j}")
    for i in range(F_LIMBS):
        lines.append(f"\tlocal l{i} = {' + '.join(exprs[i]) if exprs[i] else '0'}")
    # Sequential balance pass (|l_i| <= 2^(F_WEIGHT[i+1] - 1), + <= 19 on l0).
    lines.append("\tlocal carry")
    for i in STORE_ORDER:
        rnd = f"1.5 * 2 ^ {F_WEIGHT[i + 1] + 52}"
        lines.append(f"\tcarry = (l{i} + {rnd}) - {rnd}")
        lines.append(f"\tl{i} -= carry")
        if i == F_LIMBS - 1:
            lines.append("\tl0 += carry * (19 * 2 ^ -255)")
        else:
            lines.append(f"\tl{i + 1} += carry")
    for i in range(F_LIMBS):
        lines.append(f"\twritef64(out, outAt + {8 * i}, l{i})")
    lines.append("end")
    lines.append("")

    # Main invert function.
    lines += [
        f"local P_INV_LAST = {P_INV_LAST}",
        f"local INV_LAST = {2.0 ** -LAST_K!r}",
        f"local R_LAST = 1.5 * 2 ^ {LAST_K + 52}",
        f"local P_TOP_LAST = {2.0 ** (255 - LAST_K)!r}",
        "",
        "local function invert(out: buffer, outAt: number, a: buffer, aAt: number)",
        f"\tlocal buf = buffer.create({SCRATCH_SIZE})",
        "\tlocal bar = 336 + readu8(BAR_ZERO, 0)",
        "\tloadCanonicalG(buf, a, aAt)",
    ]
    for i in range(LIMBS):
        lines.append(f"\twritef64(buf, {OFF_F + 8 * i}, PW{i})")
    lines.append("")

    # Batch 0 special case: d = 0, e = 1, zeta = -1 initially.
    # Avoids reading/multiplying 40 zero/one limbs for d and e.
    lines.append("\tdo")
    lines.append("\t\twriteu8(buf, bar, 0)")
    lines.append("\t\tlocal zeta = 0xffffffff")
    emit_to_u32(lines, "f0", f"readf64(buf, {OFF_F})")
    emit_to_u32(lines, "g0", f"readf64(buf, {OFF_G})")
    emit_divsteps(lines, K)
    lines.append(f"\t\twriteu32(buf, {OFF_ZETA}, zeta)")
    for v in ("u", "v", "q", "r"):
        emit_signed_from_u32(lines, v)
    emit_fg_update(lines)
    # Initialize d = (v + m_d * p) / 2^26, e = (r + m_e * p) / 2^26 directly.
    lines.append("\t\twriteu8(buf, bar, 0)")
    for off, coeff in ((OFF_D, "v"), (OFF_E, "r")):
        lines.append("\t\tdo")
        lines.append(f"\t\t\tlocal prod = {coeff} * P_INV_K")
        lines.append("\t\t\tlocal m = prod - ((prod + R1) - R1)")
        lines.append(f"\t\t\twritef64(buf, {off}, ({coeff} - 19 * m) * INV_RADIX)")
        for i in range(1, LIMBS - 2):
            lines.append(f"\t\t\twritef64(buf, {off + 8 * i}, 0)")
        lines.append("\t\t\tlocal x9 = P_TOP_W * m")
        lines.append(f"\t\t\tlocal c9 = (x9 + R{LIMBS - 1}) - R{LIMBS - 1}")
        lines.append(f"\t\t\twritef64(buf, {off + 8 * (LIMBS - 2)}, x9 - c9)")
        lines.append(f"\t\t\twritef64(buf, {off + 8 * (LIMBS - 1)}, c9)")
        lines.append("\t\tend")
    lines.append("\tend")
    lines.append("")

    # Batches 1 .. 21 (21 full batches of 26 divsteps).
    lines.append(f"\tfor _ = 2, {BATCHES} do")
    lines.append("\t\twriteu8(buf, bar, 0)")
    lines.append(f"\t\tlocal zeta = readu32(buf, {OFF_ZETA})")
    emit_to_u32(lines, "f0", f"readf64(buf, {OFF_F})")
    emit_to_u32(lines, "g0", f"readf64(buf, {OFF_G})")
    emit_divsteps(lines, K)
    lines.append(f"\t\twriteu32(buf, {OFF_ZETA}, zeta)")
    for v in ("u", "v", "q", "r"):
        emit_signed_from_u32(lines, v)
    lines.append("")
    emit_fg_update(lines)
    emit_de_update(lines)
    lines.append("\tend")
    lines.append("")

    # Final batch: 18 divsteps (total 22*26 + 18 = 590). Only f0 (for sign) and d are needed.
    lines.append("\tdo")
    lines.append("\t\twriteu8(buf, bar, 0)")
    lines.append(f"\t\tlocal zeta = readu32(buf, {OFF_ZETA})")
    emit_to_u32(lines, "f0", f"readf64(buf, {OFF_F})")
    emit_to_u32(lines, "g0", f"readf64(buf, {OFF_G})")
    emit_divsteps(lines, LAST_K)
    for v in ("u", "v"):
        emit_signed_from_u32(lines, v)
    # Only need sign of f_new = (u * f + v * g) / 2^18; since f_new is +/-1, f_new = +/-2^18 before shift.
    # The low limb is +/-1 for nonzero inputs. For zero, f remains p and d is zero.
    lines.append("\t\twriteu8(buf, bar, 0)")
    lines.append(f"\t\tlocal fEnd0 = (u * readf64(buf, {OFF_F}) + v * readf64(buf, {OFF_G})) * INV_LAST")
    lines.append(f"\t\tlocal fEnd1 = (u * readf64(buf, {OFF_F + 8}) + v * readf64(buf, {OFF_G + 8})) * INV_LAST + fEnd0")
    lines.append("\t\tlocal fCarry = (fEnd1 + R1) - R1")
    lines.append("\t\tlocal fLow = fEnd1 - fCarry")
    # Update d by (u * d + v * e + m * p) / 2^18 (exact for LAST_K = 18!).
    for i in range(LIMBS):
        lines.append(f"\t\tlocal dv{i} = readf64(buf, {OFF_D + 8 * i})")
        lines.append(f"\t\tlocal ev{i} = readf64(buf, {OFF_E + 8 * i})")
    lines.append("\t\tlocal uL, vL = u * INV_LAST, v * INV_LAST")
    lines.append("\t\tlocal nd0 = u * dv0 + v * ev0")
    lines.append("\t\tlocal nd0lo = nd0 - ((nd0 + R_LAST) - R_LAST)")
    lines.append("\t\tlocal prod = nd0lo * P_INV_LAST")
    lines.append("\t\tlocal m = prod - ((prod + R_LAST) - R_LAST)")
    lines.append("\t\tlocal c = (nd0 - 19 * m) * INV_LAST")
    for i in range(1, LIMBS - 1):
        lines.append(f"\t\tlocal x = uL * dv{i} + vL * ev{i} + c")
        lines.append(f"\t\tlocal carry = (x + R{i}) - R{i}")
        lines.append(f"\t\twritef64(buf, {OFF_D + 8 * (i - 1)}, x - carry)")
        lines.append("\t\tc = carry")
    # Note limb 9 has weight 234, destination weight 234 - 18 = 216; P_TOP_LAST = 2^(255 - 18) = 2^237.
    # For limb 9 we fold right into d9 (weight 234) and d8 (weight 208):
    lines.append(f"\t\tlocal x9 = uL * dv{LIMBS - 1} + vL * ev{LIMBS - 1} + P_TOP_LAST * m + c")
    lines.append(f"\t\tlocal carry9 = (x9 + R{LIMBS - 1}) - R{LIMBS - 1}")
    lines.append(f"\t\twritef64(buf, {OFF_D + 8 * (LIMBS - 2)}, x9 - carry9)")
    lines.append(f"\t\twritef64(buf, {OFF_D + 8 * (LIMBS - 1)}, carry9)")
    emit_to_u32(lines, "fEnd", "fLow")
    lines.append("\t\tlocal fSign = 1 - 2 * rshift(fEnd, 31)")
    lines.append("\t\tstoreField(out, outAt, buf, fSign)")
    lines.append("\tend")
    lines.append(f"\tbuffer.fill(buf, 0, 0, {SCRATCH_SIZE})")
    lines.append("end")
    return lines


def interpreted():
    """Same matrix and reduction, with all four rows kept in VM registers."""
    yield f"local P_INV_K = {P_INV_K}"
    yield f"local INV_RADIX = {INV_RADIX!r}"
    yield f"local P_TOP_W = {P_TOP_WEIGHTED!r}"
    for i in range(1, LIMBS):
        yield f"local R{i} = 1.5 * 2 ^ {i * RADIX_BITS + 52}"
    yield ""
    yield "-- The caller supplies the same balanced g as in the native kernel."
    yield "-- Only g on input and d on output travel through the private buffer."
    yield "local function invert(buf: buffer): number"
    yield "local zeta = -1"
    for i in range(LIMBS):
        shift = i * RADIX_BITS
        pw = ((P >> shift) & (RADIX - 1)) << shift
        yield f"local f{i}, g{i} = {float(pw)!r}, readf64(buf, {OFF_G + 8*i})"
        yield f"local d{i}, e{i} = 0, {int(i == 0)}"
    yield f"for batch = 1, {BATCHES + 1} do"
    yield "local f, g = f0, g0"
    yield "local u, v, q, r = 1, 0, 0, 1"
    yield f"local last = batch == {BATCHES + 1}"
    yield "-- swap is 1 precisely for odd g and negative zeta. The second"
    yield "-- row adds 0, +1 or -1 times the first, using the old rows."
    yield f"for _ = 1, if last then {LAST_K} else {K} do"
    yield "local odd = bit32.band(g, 1)"
    yield "local swap = bit32.band(odd, bit32.rshift(zeta, 31))"
    yield "local s = odd - 2 * swap"
    yield "zeta -= 1 + swap * (2 * zeta + 1)"
    yield "local nextG = (g + s * f) * 0.5"
    yield "f += swap * (g - f)"
    yield "g = nextG"
    for a, b in (("u", "q"), ("v", "r")):
        yield f"local next{b.upper()} = {b} + s * {a}"
        yield f"{a} = 2 * ({a} + swap * ({b} - {a}))"
        yield f"{b} = next{b.upper()}"
    yield "end"
    yield "-- Give the final 18-step matrix the same 2^26 denominator."
    yield "if last then"
    for coefficient in "uvqr":
        yield f"{coefficient} *= {1 << (K - LAST_K)}"
    yield "end"
    yield "local us, vs, qs, rs = u * INV_RADIX, v * INV_RADIX, q * INV_RADIX, r * INV_RADIX"
    for a, b in (("f", "g"), ("d", "e")):
        yield "do"
        yield f"local h = u * {a}0 + v * {b}0"
        yield f"local l = q * {a}0 + r * {b}0"
        if a == "d":
            yield "-- Centered multiples of p make both low limbs divisible by 2^26."
            for k in ("h", "l"):
                yield f"local t{k} = ({k} - (({k} + R1) - R1)) * P_INV_K"
                yield f"local m{k} = t{k} - ((t{k} + R1) - R1)"
                yield f"{k} -= 19 * m{k}"
        yield "h *= INV_RADIX"
        yield "l *= INV_RADIX"
        yield "local x"
        for i in range(1, LIMBS):
            for k, first, second, dest in (("h", "us", "vs", a), ("l", "qs", "rs", b)):
                top = f" + m{k} * P_TOP_W" if i == LIMBS - 1 and a == "d" else ""
                yield f"x = {first} * {a}{i} + {second} * {b}{i} + {k}{top}"
                yield f"{k} = (x + R{i}) - R{i}"
                yield f"{dest}{i-1} = x - {k}"
        yield f"{a}{LIMBS-1} = h"
        yield f"{b}{LIMBS-1} = l"
        yield "end"
    yield "end"
    for i in range(LIMBS):
        yield f"writef64(buf, {OFF_D + 8*i}, d{i})"
    yield "-- For nonzero inputs f is +/-1. For zero d is zero for either sign."
    yield "return 1 - 2 * bit32.rshift(f0, 31)"
    yield "end"


def main() -> None:
    summary = prove_bounds()
    code = generate()
    head, rest = SOURCE.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    SOURCE.write_text(head + BEGIN + "\n".join(code) + "\n" + END + tail, encoding="utf-8", newline="\n")
    head, rest = INTERPRETED.read_text(encoding="utf-8").split(BEGIN)
    _, tail = rest.split(END, 1)
    INTERPRETED.write_text(head + BEGIN + "\n".join(interpreted()) + "\n" + END + tail,
                           encoding="utf-8", newline="\n")
    print(f"Generated {len(code)} lines in src/Invert25519.luau")
    print(f"Proven bounds (K={K}, {BATCHES}x{K}+{LAST_K} = {BATCHES * K + LAST_K} divsteps, {LIMBS}x{RADIX_BITS}-bit self-weighted):")
    print(f"  {summary[0][0]}: |f|,|g| <= 2P, |d|,|e| <= 1 + 0.5P")
    print(f"  {summary[-1][0]}: |f|,|g| <= 2P, |d|,|e| <= 1 + 11.5P (< 2^259)")
    print(f"  max |u|+|v|, |q|+|r| <= 2^{K}, max |m| <= 2^{K - 1}, checked weighted accumulators below 2^53 units")


if __name__ == "__main__":
    main()

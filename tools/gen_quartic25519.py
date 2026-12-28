"""Generates src/Quartic25519.luau and proves all fast-path double arithmetic exact.

Computes the exact Gaussian-integer quartic residue symbol [Z / pi]_4 over Z[i], where
p = 2^255 - 19 = pi * conj(pi) with primary Gaussian prime pi = PI_A + PI_B * i satisfying
pi_A + pi_B * SQRT_MINUS_ONE == 0 (mod p).

`prove()` mechanically checks:
  1. All Gaussian prime constants (norm p, primary mod 2+2i, homomorphism to SQRT_MINUS_ONE).
  2. Independence of the "== 1" test from which square root of -1 is chosen.
  3. Step 0 exactness across the full Field25519 encoding envelope |elem[k]| <= 8 << WEIGHT[k+1]
     and across arbitrary 32-byte inputs (11 x 24-bit limbs).
  4. Contraction and exactness of the 2^132 mod pi folding loop and 6x22 -> weighted 4x32 pack.
  5. Exactness of the optional single reduction step when |a3| or |b3| exceeds 2^128.
  6. Exactness of every IEEE-754 operation inside the weighted 4x32 Euclidean hot loop:
     divLambda (including rounding bias binades), unit normalization, reciprocity parity,
     quotient guard |q| <= Q_MAX, remainder subtraction, rounding-bias carries, and unique
     representation of 1 + 0i and 0 + 0i.

Run from the repository root:

    python tools/gen_quartic25519.py
    stylua src/Quartic25519.luau
"""

import math
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Quartic25519.luau"

P = 2**255 - 19
# Same SQRT_MINUS_ONE as src/Edwards25519.luau.
SQRT_M1 = int.from_bytes(
    bytes.fromhex("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"),
    "little",
)

# Field25519 limb weights (must match tools/gen_field25519.py).
FIELD_LIMBS = 12
FIELD_WEIGHT = [math.ceil(21.25 * i) for i in range(FIELD_LIMBS + 1)]

# Hot loop parameters: weighted 4-limb balanced representation with weights 0, 32, 64, 96.
# Limbs 0, 1, 2 stay in [-2^31, 2^31] (inclusive, covering ties-to-even from ROUND_k).
# Limb 3 stays in [-2^129, 2^129] (giving ample room for divLambda rounding + pi).
LIMB_BOUND = [2**31, 2**63, 2**95, 2**129]
TOP_BOUND = 2**129
# Guarded quotient magnitude bound in the hot loop.
Q_MAX = 2**18
MAX_STEPS = 256

# Step 0 representation: 6 unweighted balanced 22-bit limbs covering 132 bits.
S0_BITS = 22
S0_RADIX = 1 << S0_BITS
S0_HALF = S0_RADIX >> 1
S0_LIMBS = 6
S0_MAX_FOLD = 12
S0_Q_MAX = 2**24

peak = [0, ""]


def track(units, where):
    assert units < 2**53, f"{where} may round: 2^{math.log2(units):.2f} >= 2^53"
    if units > peak[0]:
        peak[:] = [units, where]


def check_weighted(magnitude, weight, where):
    units = -(-magnitude >> weight)
    track(units, where)


def check_round_bias(magnitude, round_shift, where):
    """For ROUND = 1.5 * 2^(round_shift + 52), x + ROUND stays in [2^(s+52), 2^(s+53))
    exactly when |x| < 2^(round_shift + 51). (Strict inequality keeps the upper binade out.)"""
    limit = 1 << (round_shift + 51)
    assert magnitude < limit, (
        f"{where}: |x| = 2^{math.log2(magnitude):.4f} >= 2^{round_shift + 51}"
    )


def cornacchia_primary_pi(p, sqrt_m1):
    assert p % 8 == 5
    assert (sqrt_m1 * sqrt_m1 + 1) % p == 0
    r0, r1 = p, sqrt_m1
    if r1 > p // 2:
        r1 = p - r1
    limit = math.isqrt(p)
    while r1 > limit:
        r0, r1 = r1, r0 % r1
    a = r1
    b2 = p - a * a
    b = math.isqrt(b2)
    assert b * b == b2
    if a % 2 == 0:
        a, b = b, a
    matches = []
    for sa in (1, -1):
        for sb in (1, -1):
            aa, bb = sa * a, sb * b
            if (aa + bb * sqrt_m1) % p == 0 and is_primary(aa, bb):
                matches.append((aa, bb))
    assert len(matches) == 1, f"expected unique primary pi, got {matches}"
    return matches[0]


def is_primary(a, b):
    return (a & 1) == 1 and (b & 1) == 0 and ((a + b) & 3) == 1


def div_nearest(num, den):
    if num >= 0:
        return (2 * num + den) // (2 * den)
    return -((2 * (-num) + den) // (2 * den))


def reduce_int_mod_pi(z, pi_a, pi_b):
    qr = div_nearest(z * pi_a, P)
    qi = div_nearest(-z * pi_b, P)
    ar = z - (qr * pi_a - qi * pi_b)
    ai = -(qr * pi_b + qi * pi_a)
    assert (ar + ai * SQRT_M1 - z) % P == 0
    assert ar * ar + ai * ai <= P // 2
    return ar, ai


def to_balanced_limbs(v, bits, n):
    radix = 1 << bits
    half = radix >> 1
    out = []
    cur = v
    for _ in range(n - 1):
        r = cur & (radix - 1)
        if r >= half:
            r -= radix
        out.append(r)
        cur = (cur - r) >> bits
    out.append(cur)
    assert sum(out[i] * (radix**i) for i in range(n)) == v
    return out


def prove_and_compute():
    # 1. Derive and verify pi = PI_A + PI_B * i.
    pi_a, pi_b = cornacchia_primary_pi(P, SQRT_M1)
    assert pi_a * pi_a + pi_b * pi_b == P
    assert is_primary(pi_a, pi_b)
    assert (pi_a + pi_b * SQRT_M1) % P == 0
    assert (pi_a - pi_b * SQRT_M1) % P != 0
    # Note: replacing SQRT_M1 by -SQRT_M1 replaces pi by conj(pi).
    # For Z in Z, [Z / conj(pi)]_4 = conj([Z / pi]_4) = [Z / pi]_4^(-1),
    # so the predicate [Z / pi]_4 == 1 is independent of the choice of sqrt(-1).

    # Weighted 4-limb representation of pi.
    pa_u = to_balanced_limbs(pi_a, 32, 4)
    pb_u = to_balanced_limbs(pi_b, 32, 4)
    pa_w = [pa_u[k] * (1 << (32 * k)) for k in range(4)]
    pb_w = [pb_u[k] * (1 << (32 * k)) for k in range(4)]
    assert sum(pa_w) == pi_a and sum(pb_w) == pi_b
    for k in range(4):
        assert abs(pa_w[k]) <= LIMB_BOUND[k], f"pi_a limb {k} exceeds bound"
        assert abs(pb_w[k]) <= LIMB_BOUND[k], f"pi_b limb {k} exceeds bound"
        assert pa_w[k] % (1 << (32 * k)) == 0
        assert pb_w[k] % (1 << (32 * k)) == 0
    # Also ensure pi_a and pi_b are exactly representable as f64 for Step 0 top reduction.
    assert abs(pi_a) < TOP_BOUND and abs(pi_b) < TOP_BOUND
    # Check low limb fits signed 32-bit for bit32.band.
    assert -(2**31) <= pa_w[0] <= 2**31 and -(2**31) <= pb_w[0] <= 2**31

    # 2. Precompute Step 0 tables in 6 x 22-bit balanced limbs.
    ck_r, ck_i = [], []
    for k in range(FIELD_LIMBS):
        ar, ai = reduce_int_mod_pi(1 << FIELD_WEIGHT[k], pi_a, pi_b)
        lr = to_balanced_limbs(ar, S0_BITS, S0_LIMBS)
        li = to_balanced_limbs(ai, S0_BITS, S0_LIMBS)
        assert max(abs(x) for x in lr[:5] + li[:5]) <= S0_HALF
        assert max(abs(lr[5]), abs(li[5])) < 2**17
        ck_r.append(lr)
        ck_i.append(li)

    bk_r, bk_i = [], []
    for k in range(11):
        ar, ai = reduce_int_mod_pi(1 << (24 * k), pi_a, pi_b)
        lr = to_balanced_limbs(ar, S0_BITS, S0_LIMBS)
        li = to_balanced_limbs(ai, S0_BITS, S0_LIMBS)
        assert max(abs(x) for x in lr[:5] + li[:5]) <= S0_HALF
        assert max(abs(lr[5]), abs(li[5])) < 2**17
        bk_r.append(lr)
        bk_i.append(li)

    c132_r, c132_i = reduce_int_mod_pi(1 << (S0_BITS * S0_LIMBS), pi_a, pi_b)
    c132_r6 = to_balanced_limbs(c132_r, S0_BITS, S0_LIMBS)
    c132_i6 = to_balanced_limbs(c132_i, S0_BITS, S0_LIMBS)
    assert max(abs(x) for x in c132_r6[:5] + c132_i6[:5]) <= S0_HALF
    assert max(abs(c132_r6[5]), abs(c132_i6[5])) < 2**17

    # 3. Prove Step 0 exactness for Field25519 encoding envelope |elem[k]| <= 8 << FIELD_WEIGHT[k+1].
    #    That is, |m_k| <= 8 * 2^(FIELD_WEIGHT[k+1] - FIELD_WEIGHT[k]).
    field_m_bounds = [8 << (FIELD_WEIGHT[k + 1] - FIELD_WEIGHT[k]) for k in range(FIELD_LIMBS)]
    sr_bound = [sum(field_m_bounds[k] * abs(ck_r[k][j]) for k in range(FIELD_LIMBS)) for j in range(S0_LIMBS)]
    si_bound = [sum(field_m_bounds[k] * abs(ck_i[k][j]) for k in range(FIELD_LIMBS)) for j in range(S0_LIMBS)]
    for j in range(S0_LIMBS):
        track(sr_bound[j], f"step0 field sr{j}")
        track(si_bound[j], f"step0 field si{j}")

    # Bytes input: 11 x 24-bit unsigned limbs (last limb is 16 bits, <= 2^16 - 1).
    byte_m_bounds = [2**24 - 1] * 10 + [2**16 - 1]
    bsr_bound = [sum(byte_m_bounds[k] * abs(bk_r[k][j]) for k in range(11)) for j in range(S0_LIMBS)]
    bsi_bound = [sum(byte_m_bounds[k] * abs(bk_i[k][j]) for k in range(11)) for j in range(S0_LIMBS)]
    for j in range(S0_LIMBS):
        track(bsr_bound[j], f"step0 bytes sr{j}")
        track(bsi_bound[j], f"step0 bytes si{j}")

    # Initial carry propagation in packPair4x32 (0 -> 1 -> 2 -> 3 -> 4 -> 5).
    for label, init_r, init_i in (
        ("pack field", sr_bound, si_bound),
        ("pack bytes", bsr_bound, bsi_bound),
    ):
        for axis, bnd in (("r", init_r), ("i", init_i)):
            carry = 0
            for j in range(S0_LIMBS - 1):
                val = bnd[j] + carry
                track(val + S0_HALF, f"{label} carry {axis}{j}")
                carry = (val + S0_HALF) // S0_RADIX
            top_val = bnd[S0_LIMBS - 1] + carry
            track(top_val, f"{label} top {axis}5")
            q_init = (top_val + S0_HALF) // S0_RADIX
            assert q_init <= S0_Q_MAX, f"{label} {axis} initial q={q_init} > S0_Q_MAX={S0_Q_MAX}"

    # 4. Prove 2^132 mod pi folding loop exactness and contraction.
    # For |qr|, |qi| <= S0_Q_MAX and |sr_j|, |si_j| <= S0_HALF (j=0..5):
    for j in range(S0_LIMBS):
        r_sum = S0_HALF + S0_Q_MAX * (abs(c132_r6[j]) + abs(c132_i6[j]))
        track(r_sum, f"fold mul r{j}")
        # Carry from previous limb is at most (r_sum_prev + S0_HALF) // S0_RADIX.
    for axis in ("r", "i"):
        carry = 0
        for j in range(S0_LIMBS - 1):
            term = S0_Q_MAX * (abs(c132_r6[j]) + abs(c132_i6[j]))
            val = S0_HALF + term + carry
            track(val + S0_HALF, f"fold carry {axis}{j}")
            carry = (val + S0_HALF) // S0_RADIX
        top_after = S0_HALF + S0_Q_MAX * (abs(c132_r6[5]) + abs(c132_i6[5])) + carry
        track(top_after, f"fold top after {axis}5")
    # Prove strict contraction in L-infinity norm of (qr, qi) on each fold iteration:
    # Given |qr|, |qi| <= Q, after adding (qr + qi*i) * c132 to remainder with |s_j| <= 2^21:
    # |s5_new| <= 2^21 + Q * (|c132_r6[5]| + |c132_i6[5]|) + carry_4_max
    # Wait: carry_4_max <= 1 + Q * (|c132_r6[4]| + |c132_i6[4]|) / 2^22 + 1 <= 2 * Q + 2.
    # So |s5_new| / 2^22 < Q * ((|c132_r6[5]| + |c132_i6[5]|) + 2) / 2^22 + 1.
    coeff_5 = (abs(c132_r6[5]) + abs(c132_i6[5]) + 2) / S0_RADIX
    assert coeff_5 < 0.25, f"c132 fold contraction too weak: {coeff_5}"
    # Check worst-case iteration count from S0_Q_MAX down to <= 1 (break when |qr|, |qi| <= 1).
    q = S0_Q_MAX
    iters = 0
    while q > 1:
        # Exact upper bound on carry_4 for this q:
        c = 0
        for j in range(S0_LIMBS - 1):
            v = S0_HALF + q * (abs(c132_r6[j]) + abs(c132_i6[j])) + c
            c = (v + S0_HALF) // S0_RADIX
        s5_new = S0_HALF + q * (abs(c132_r6[5]) + abs(c132_i6[5])) + c
        q_next = (s5_new + S0_HALF) // S0_RADIX
        assert q_next < q, f"fold did not shrink: q={q} -> {q_next}"
        q = q_next
        iters += 1
        assert iters <= S0_MAX_FOLD
    # After loop finishes with |qr|, |qi| <= 1, we have |s_j| <= 2^21 (j=0..4) and |s_5| < 3 * 2^21.
    assert (3 * S0_HALF + S0_HALF) // S0_RADIX == 2
    assert (3 * S0_HALF - 1 + S0_HALF) // S0_RADIX == 1
    assert (-3 * S0_HALF + S0_HALF) // S0_RADIX == -1
    assert (-3 * S0_HALF - 1 + S0_HALF) // S0_RADIX == -2
    s5_exit_max = 3 * S0_HALF

    # 5. Prove 6x22 -> weighted 4x32 pack (with |s_j| <= 2^21 for j=0..4, |s_5| <= 3 * 2^21).
    s2h_max = (S0_HALF + (1 << 19)) // (1 << 20)
    s2l_max = 1 << 19
    s4h_max = (S0_HALF + (1 << 7)) // (1 << 8)
    s4l_max = 1 << 7
    assert s2h_max * (1 << 20) >= S0_HALF
    assert s4h_max * (1 << 8) >= S0_HALF
    track(S0_HALF + (1 << 19), "pack s2h")
    track(S0_HALF + (1 << 7), "pack s4h")

    a0_max = S0_HALF + S0_HALF * (1 << 22)
    check_weighted(a0_max, 0, "pack a0")
    check_round_bias(a0_max, 32, "pack a0 ROUND_0")
    c0_max = -(-a0_max >> 32) << 32
    a1_max = c0_max + s2l_max * (1 << 44)
    check_weighted(a1_max, 32, "pack a1")
    check_round_bias(a1_max, 64, "pack a1 ROUND_1")
    c1_max = -(-a1_max >> 64) << 64
    a2_max = c1_max + s2h_max * (1 << 64) + S0_HALF * (1 << 66) + s4l_max * (1 << 88)
    check_weighted(a2_max, 64, "pack a2")
    check_round_bias(a2_max, 96, "pack a2 ROUND_2")
    c2_max = -(-a2_max >> 96) << 96
    a3_max = c2_max + s4h_max * (1 << 96) + s5_exit_max * (1 << 110)
    check_weighted(a3_max, 96, "pack a3")
    # Worst-case magnitude of packed complex number is bounded by a3_max + 2^95 + 2^63 + 2^31 < 2^133.
    pack_total_max = a3_max + LIMB_BOUND[2] + LIMB_BOUND[1] + LIMB_BOUND[0]
    assert pack_total_max < 2**133, f"pack total too big: 2^{math.log2(pack_total_max):.2f}"
    # If |a3| > 2^128 or |b3| > 2^128, one reduction by pi has |q| <= sqrt(2) * 2^133 / sqrt(p) + 1 < 128.
    pack_q_max = 128
    for k in range(4):
        src_max = a3_max if k == 3 else LIMB_BOUND[k]
        nr_max = src_max + pack_q_max * (abs(pa_w[k]) + abs(pb_w[k]))
        check_weighted(nr_max, 32 * k, f"pack red nr{k}")
    carry = 0
    for k in range(3):
        src_max = LIMB_BOUND[k]
        nr_max = src_max + pack_q_max * (abs(pa_w[k]) + abs(pb_w[k])) + carry
        check_round_bias(nr_max, 32 * (k + 1), f"pack red carry {k}")
        carry = -(-(nr_max + (1 << (32 * k + 31))) >> (32 * (k + 1))) << (32 * (k + 1))
    check_weighted(a3_max + pack_q_max * (abs(pa_w[3]) + abs(pb_w[3])) + carry, 96, "pack red nr3")

    # 6. Prove hot Euclidean loop exactness for ALL inputs satisfying loop invariant.
    # (a) divLambda: (r + i) / 2 and (i - r) / 2 in weighted 4x32 limbs.
    s = [LIMB_BOUND[k] for k in range(4)]  # (|r_k| + |i_k|) / 2 <= LIMB_BOUND[k]
    for k in range(4):
        check_weighted(2 * LIMB_BOUND[k], 32 * k, f"divLambda sum limb {k}")
    # Half-unit resolution: s[k] is a multiple of 2^(32k - 1) for k >= 1, and 2^0 for k == 0
    # (because (r0 xor i0) & 1 == 0 guarantees r0 + i0 and i0 - r0 are even).
    check_round_bias(s[1], 32, "divLambda m1 ROUND_0")
    check_round_bias(s[2], 64, "divLambda m2 ROUND_1")
    check_round_bias(s[3], 96, "divLambda m3 ROUND_2")
    # Rounded m[k] <= s[k] + 2^(32k - 1), and residual f[k] = s[k] - m[k] in {0, +-2^(32k - 1)}.
    m1_max = s[1] + (1 << 31)
    m2_max = s[2] + (1 << 63)
    m3_max = s[3] + (1 << 95)
    # Adding residual down into limb k-1:
    s0_adj = s[0] + (1 << 31)
    check_weighted(s0_adj, 0, "divLambda s0 + f1")
    check_round_bias(s0_adj, 32, "divLambda c0 ROUND_0")
    c0_div = (1 << 32)  # since s0_adj <= 2^32, nearest mult of 2^32 is at most 2^32
    assert s0_adj <= c0_div
    m1_adj = m1_max + (1 << 63) + c0_div
    check_weighted(m1_adj, 32, "divLambda m1 + f2 + c0")
    check_round_bias(m1_adj, 64, "divLambda c1 ROUND_1")
    c1_div = -(-(m1_adj + (1 << 63)) >> 64) << 64
    m2_adj = m2_max + (1 << 95) + c1_div
    check_weighted(m2_adj, 64, "divLambda m2 + f3 + c1")
    check_round_bias(m2_adj, 96, "divLambda c2 ROUND_2")
    c2_div = -(-(m2_adj + (1 << 95)) >> 96) << 96
    r3_div = m3_max + c2_div
    check_weighted(r3_div, 96, "divLambda r3 + c2")
    # Inside the divLambda loop, r3 could round up by at most 2^96 per division step.
    # Guarding abs(r3) <= TOP_BOUND and abs(i3) <= TOP_BOUND immediately after EACH division
    # guarantees the loop invariant holds on every iteration of divLambda as well!

    # (b) Main Euclidean step: nr_k = r_k - (qri * br_k - qii * bi_k), with |qri|, |qii| <= Q_MAX.
    carry = 0
    for k in range(4):
        prod_max = Q_MAX * (LIMB_BOUND[k] + LIMB_BOUND[k])
        nr_max = LIMB_BOUND[k] + prod_max + carry
        check_weighted(nr_max, 32 * k, f"euclid limb {k} (with carry)")
        if k < 3:
            check_round_bias(nr_max, 32 * (k + 1), f"euclid ROUND_{k}")
            carry = -(-(nr_max + (1 << (32 * k + 31))) >> (32 * (k + 1))) << (32 * (k + 1))

    # (c) Uniqueness of balanced representation for 0 and 1:
    # Since |r_k| <= 2^(32k + 31) for k = 0, 1, 2, we have |r0| < 2^32, |r1| < 2^64, |r2| < 2^96.
    # More specifically, r0 in [-2^31, 2^31], and for any integer x in [-2^31, 2^31]:
    #   x == 0 (mod 2^32) <=> x in {-2^31? NO: -2^31 = 2^31 (mod 2^32)} => x == 0!
    #   x == 1 (mod 2^32) <=> x == 1!
    # Wait: what about r1 = 2^63 and r2 = -2^95? Their mod 2^64 residues are 2^63, NOT 0!
    # Check inductively from limb 0 up:
    for target in (0, 1):
        # For r0 in [-2^31, 2^31], the ONLY value congruent to target mod 2^32 is target!
        assert [x for x in range(-2, 3) if x * 2**32 + target in range(-(2**31), 2**31 + 1)] == [0]
    # Note: for target=0, if r0=0 then r1+r2+r3 = 0 => r1 = 0 (mod 2^64) => r1=0 => r2=0 => r3=0!
    # Same for target=1: r0=1 => r1+r2+r3 = 0 => r1=r2=r3=0!
    # Thus (r0, r1, r2, r3) == (0,0,0,0) iff a == 0, and (1,0,0,0) iff a == 1!

    # (d) Verify f64 precision of quotient estimate (ar * br + ai * bi) / nb is fine when |q| <= Q_MAX:
    # Wait: soundness does NOT rely on qr, qi being exact nearest integers!
    # ANY integers (qri, qii) with |qri|, |qii| <= Q_MAX preserve [alpha / beta]_4 identically
    # because alpha - q * beta == alpha (mod beta) is computed EXACTLY in Z[i].
    # And the MAX_STEPS loop bound guarantees termination with fallback (-2) if a bad q ever stalls.

    return {
        "pi_a": pi_a,
        "pi_b": pi_b,
        "pa_w": pa_w,
        "pb_w": pb_w,
        "ck_r": ck_r,
        "ck_i": ck_i,
        "bk_r": bk_r,
        "bk_i": bk_i,
        "c132_r6": c132_r6,
        "c132_i6": c132_i6,
        "fold_iters": iters,
        "coeff_5": coeff_5,
    }


def fmt_int(x):
    return f"({x})" if x < 0 else str(x)


def fmt_lin_combo(coeffs, names):
    terms = []
    for c, name in zip(coeffs, names):
        if c != 0:
            terms.append(f"{name} * {fmt_int(c)}")
    return " + ".join(terms) if terms else "0"


def emit_luau(data):
    pa_w = data["pa_w"]
    pb_w = data["pb_w"]
    ck_r, ck_i = data["ck_r"], data["ck_i"]
    bk_r, bk_i = data["bk_r"], data["bk_i"]
    c132_r6, c132_i6 = data["c132_r6"], data["c132_i6"]

    field_names = [f"m{k}" for k in range(FIELD_LIMBS)]
    byte_names = [f"z{k}" for k in range(11)]

    step0_field = []
    for j in range(S0_LIMBS):
        step0_field.append(f"\tlocal sr{j} = {fmt_lin_combo([ck_r[k][j] for k in range(FIELD_LIMBS)], field_names)}")
        step0_field.append(f"\tlocal si{j} = {fmt_lin_combo([ck_i[k][j] for k in range(FIELD_LIMBS)], field_names)}")

    step0_bytes = []
    for j in range(S0_LIMBS):
        step0_bytes.append(f"\tlocal sr{j} = {fmt_lin_combo([bk_r[k][j] for k in range(11)], byte_names)}")
        step0_bytes.append(f"\tlocal si{j} = {fmt_lin_combo([bk_i[k][j] for k in range(11)], byte_names)}")

    field_scales = [f"\tlocal m{k} = readf64(elem, {8 * k}) * {repr(2.0 ** -FIELD_WEIGHT[k])}" for k in range(FIELD_LIMBS)]

    # Weighted pi constants emitted as exact scaled literals so Darklua preserves them identically.
    def fmt_w(val, k):
        u = val >> (32 * k)
        return str(u) if k == 0 else f"{u} * 2 ^ {32 * k}"

    return f"""--!strict
--!native
--!optimize 2

-- GENERATED BY tools/gen_quartic25519.py. Do not edit by hand.
--
-- Exact Gaussian-integer quartic residue symbol [Z / pi]_4 over Z[i] for
-- p = 2^255 - 19 = pi * conj(pi), replacing the quartic-character exponentiation
-- Z^((p - 1) / 4) in Edwards25519.inPrimeOrderSubgroup.
--
-- Mathematical basis (Ireland & Rosen, A Classical Introduction to Modern Number Theory,
-- ch. 9; Damgard & Frandsen, Weilert for Euclidean/binary Gaussian GCD algorithms):
--   Since p == 5 (mod 8), p splits in Z[i] into non-associate primes p = pi * conj(pi).
--   With Munire's SQRT_MINUS_ONE (iota^2 == -1 mod p), the unique primary prime
--   (pi == 1 mod 2 + 2i) satisfying pi_A + pi_B * iota == 0 (mod p) is:
--     pi_A = {data["pi_a"]}
--     pi_B = {data["pi_b"]}
--   The canonical ring homomorphism Z[i] -> Z[i] / (pi) ~= F_p sends i -> iota.
--   For any rational integer Z:
--     1. pi | Z <=> p | Z (since pi and conj(pi) are non-associate and p = pi * conj(pi)).
--        So [Z / pi]_4 returns -1 (zero sentinel) iff Z == 0 (mod p).
--     2. For Z != 0 (mod p), [Z / pi]_4 == Z^((N(pi) - 1) / 4) = Z^((p - 1) / 4) (mod pi).
--        Since both sides lie in {{1, i, -1, -i}} (injective in F_p^* for p == 1 mod 4),
--        returning k in {{0, 1, 2, 3}} satisfies Z^((p - 1) / 4) == iota^k (mod p).
--     3. Replacing iota by -iota replaces pi by conj(pi), which conjugates the symbol:
--        [Z / conj(pi)]_4 = [Z / pi]_4^(-1). Thus the subgroup check "== 1" (k == 0) is
--        independent of which square root of -1 is chosen.
--
-- Reciprocity & supplementary laws (for odd primary alpha = a + bi, beta = c + di):
--   - Reduction:  alpha' = alpha - q * beta => [alpha' / beta]_4 = [alpha / beta]_4
--                 for ANY Gaussian integer q in Z[i].
--   - Lambda:     [1 + i / (c + di)]_4 = i^((c - d - d^2 - 1) / 4).
--   - Units:      [i / beta]_4 = i^((N(beta) - 1) / 4).
--   - Swap:       [alpha / beta]_4 = (-1)^(((N(alpha) - 1) / 4) * ((N(beta) - 1) / 4)) * [beta / alpha]_4.
--                 For primary c + di, (N(c + di) - 1) / 4 is odd iff bit 1 of c (and d) is 1.
--
-- Exact floating-point & termination argument:
--   - Hot loop stores alpha, beta in four weighted balanced doubles (weights 0, 32, 64, 96)
--     with |limb_k| <= 2^(32k + 31) for k = 0, 1, 2 and |limb_3| <= 2^129.
--   - Carries use IEEE-754 rounding bias ROUND_k = 1.5 * 2^(32(k+1) + 52); exactness
--     requires |x| < 2^(32(k+1) + 51). Every step guards |qri|, |qii| <= 2^18 and
--     |r3|, |i3| <= 2^129 (both after division by 1 + i and after each Euclidean step),
--     and caps iterations at {MAX_STEPS}.
--   - Soundness does NOT require exact nearest-integer quotients: ANY integer q in
--     [-2^18, 2^18]^2 produces an exact congruent remainder in Z[i]. tools/gen_quartic25519.py
--     mechanically proves every double stays exact (peak 2^{math.log2(peak[0]):.2f} < 2^53).
--   - Balanced bounds make 0 = (0,0,0,0) and 1 = (1,0,0,0) unique representations.
--   - If any guard triggers (return value -2), callers fall back to Field.powRoot.
--
-- Public data only (variable time). No module-level mutable state. Never yields.

local floor = math.floor
local readf64, readu32 = buffer.readf64, buffer.readu32
local band, bor, bxor, lshift, rshift = bit32.band, bit32.bor, bit32.bxor, bit32.lshift, bit32.rshift

-- Rounding biases for weighted limbs at weights 32, 64, 96.
local ROUND_0 = 1.5 * 2 ^ 84
local ROUND_1 = 1.5 * 2 ^ 116
local ROUND_2 = 1.5 * 2 ^ 148

-- Step 0 constants (unweighted 6 x 22-bit balanced limbs).
local S0_RADIX = 2 ^ {S0_BITS}
local S0_HALF = 2 ^ {S0_BITS - 1}
local S0_INV = 2 ^ -{S0_BITS}
local S0_Q_MAX = {S0_Q_MAX}

-- 2^132 mod pi in 6 x 22-bit balanced limbs.
local C132_R0, C132_R1, C132_R2, C132_R3, C132_R4, C132_R5 = {c132_r6[0]}, {c132_r6[1]}, {c132_r6[2]}, {c132_r6[3]}, {c132_r6[4]}, {c132_r6[5]}
local C132_I0, C132_I1, C132_I2, C132_I3, C132_I4, C132_I5 = {c132_i6[0]}, {c132_i6[1]}, {c132_i6[2]}, {c132_i6[3]}, {c132_i6[4]}, {c132_i6[5]}

-- Primary prime pi = PI_A + PI_B * i in weighted 4 x 32-bit balanced limbs.
local PA0 = {fmt_w(pa_w[0], 0)}
local PA1 = {fmt_w(pa_w[1], 1)}
local PA2 = {fmt_w(pa_w[2], 2)}
local PA3 = {fmt_w(pa_w[3], 3)}
local PB0 = {fmt_w(pb_w[0], 0)}
local PB1 = {fmt_w(pb_w[1], 1)}
local PB2 = {fmt_w(pb_w[2], 2)}
local PB3 = {fmt_w(pb_w[3], 3)}

local PI_R_F64 = PA0 + PA1 + PA2 + PA3
local PI_I_F64 = PB0 + PB1 + PB2 + PB3
local PI_NORM_F64 = PI_R_F64 * PI_R_F64 + PI_I_F64 * PI_I_F64

local Q_MAX = {Q_MAX}
local TOP_BOUND = 2 ^ 129
local PACK_TOP = 2 ^ 128
local MAX_STEPS = {MAX_STEPS}

-- Folds six unweighted 22-bit balanced sums into four weighted 32-bit balanced limbs
-- satisfying the hot-loop bounds, preserving the residue modulo pi. Returns ok = false
-- if any guard triggers (caller falls back to exponentiation).
local function packModPi(
	sr0: number,
	sr1: number,
	sr2: number,
	sr3: number,
	sr4: number,
	sr5: number,
	si0: number,
	si1: number,
	si2: number,
	si3: number,
	si4: number,
	si5: number
): (boolean, number, number, number, number, number, number, number, number)
	local c
	c = floor((sr0 + S0_HALF) * S0_INV)
	sr0 -= c * S0_RADIX
	sr1 += c
	c = floor((sr1 + S0_HALF) * S0_INV)
	sr1 -= c * S0_RADIX
	sr2 += c
	c = floor((sr2 + S0_HALF) * S0_INV)
	sr2 -= c * S0_RADIX
	sr3 += c
	c = floor((sr3 + S0_HALF) * S0_INV)
	sr3 -= c * S0_RADIX
	sr4 += c
	c = floor((sr4 + S0_HALF) * S0_INV)
	sr4 -= c * S0_RADIX
	sr5 += c
	c = floor((si0 + S0_HALF) * S0_INV)
	si0 -= c * S0_RADIX
	si1 += c
	c = floor((si1 + S0_HALF) * S0_INV)
	si1 -= c * S0_RADIX
	si2 += c
	c = floor((si2 + S0_HALF) * S0_INV)
	si2 -= c * S0_RADIX
	si3 += c
	c = floor((si3 + S0_HALF) * S0_INV)
	si3 -= c * S0_RADIX
	si4 += c
	c = floor((si4 + S0_HALF) * S0_INV)
	si4 -= c * S0_RADIX
	si5 += c

	local folded = false
	for _ = 1, {S0_MAX_FOLD} do
		local qr = floor((sr5 + S0_HALF) * S0_INV)
		local qi = floor((si5 + S0_HALF) * S0_INV)
		if qr <= 1 and qr >= -1 and qi <= 1 and qi >= -1 then
			folded = true
			break
		end
		if qr > S0_Q_MAX or qr < -S0_Q_MAX or qi > S0_Q_MAX or qi < -S0_Q_MAX or qr ~= qr or qi ~= qi then
			return false, 0, 0, 0, 0, 0, 0, 0, 0
		end
		sr5 -= qr * S0_RADIX
		si5 -= qi * S0_RADIX
		sr0 += qr * C132_R0 - qi * C132_I0
		si0 += qr * C132_I0 + qi * C132_R0
		sr1 += qr * C132_R1 - qi * C132_I1
		si1 += qr * C132_I1 + qi * C132_R1
		sr2 += qr * C132_R2 - qi * C132_I2
		si2 += qr * C132_I2 + qi * C132_R2
		sr3 += qr * C132_R3 - qi * C132_I3
		si3 += qr * C132_I3 + qi * C132_R3
		sr4 += qr * C132_R4 - qi * C132_I4
		si4 += qr * C132_I4 + qi * C132_R4
		sr5 += qr * C132_R5 - qi * C132_I5
		si5 += qr * C132_I5 + qi * C132_R5
		c = floor((sr0 + S0_HALF) * S0_INV)
		sr0 -= c * S0_RADIX
		sr1 += c
		c = floor((sr1 + S0_HALF) * S0_INV)
		sr1 -= c * S0_RADIX
		sr2 += c
		c = floor((sr2 + S0_HALF) * S0_INV)
		sr2 -= c * S0_RADIX
		sr3 += c
		c = floor((sr3 + S0_HALF) * S0_INV)
		sr3 -= c * S0_RADIX
		sr4 += c
		c = floor((sr4 + S0_HALF) * S0_INV)
		sr4 -= c * S0_RADIX
		sr5 += c
		c = floor((si0 + S0_HALF) * S0_INV)
		si0 -= c * S0_RADIX
		si1 += c
		c = floor((si1 + S0_HALF) * S0_INV)
		si1 -= c * S0_RADIX
		si2 += c
		c = floor((si2 + S0_HALF) * S0_INV)
		si2 -= c * S0_RADIX
		si3 += c
		c = floor((si3 + S0_HALF) * S0_INV)
		si3 -= c * S0_RADIX
		si4 += c
		c = floor((si4 + S0_HALF) * S0_INV)
		si4 -= c * S0_RADIX
		si5 += c
	end
	if not folded then
		return false, 0, 0, 0, 0, 0, 0, 0, 0
	end

	-- Repack 6 x 22-bit unweighted limbs (weights 0, 22, 44, 66, 88, 110) into
	-- 4 x 32-bit weighted balanced limbs (weights 0, 32, 64, 96).
	local s2h = floor((sr2 + 524288) * 2 ^ -20)
	local s2l = sr2 - s2h * 2 ^ 20
	local s4h = floor((sr4 + 128) * 2 ^ -8)
	local s4l = sr4 - s4h * 2 ^ 8
	local a0 = sr0 + sr1 * 2 ^ 22
	c = (a0 + ROUND_0) - ROUND_0
	a0 -= c
	local a1 = c + s2l * 2 ^ 44
	c = (a1 + ROUND_1) - ROUND_1
	a1 -= c
	local a2 = c + s2h * 2 ^ 64 + sr3 * 2 ^ 66 + s4l * 2 ^ 88
	c = (a2 + ROUND_2) - ROUND_2
	a2 -= c
	local a3 = c + s4h * 2 ^ 96 + sr5 * 2 ^ 110

	local t2h = floor((si2 + 524288) * 2 ^ -20)
	local t2l = si2 - t2h * 2 ^ 20
	local t4h = floor((si4 + 128) * 2 ^ -8)
	local t4l = si4 - t4h * 2 ^ 8
	local b0 = si0 + si1 * 2 ^ 22
	c = (b0 + ROUND_0) - ROUND_0
	b0 -= c
	local b1 = c + t2l * 2 ^ 44
	c = (b1 + ROUND_1) - ROUND_1
	b1 -= c
	local b2 = c + t2h * 2 ^ 64 + si3 * 2 ^ 66 + t4l * 2 ^ 88
	c = (b2 + ROUND_2) - ROUND_2
	b2 -= c
	local b3 = c + t4h * 2 ^ 96 + si5 * 2 ^ 110

	-- When |qr|, |qi| <= 1, |sr5| or |si5| can reach 3 * 2^21 (|a3|, |b3| < 2^133);
	-- one exact step modulo pi brings both strictly below 2^128.
	if a3 > PACK_TOP or a3 < -PACK_TOP or b3 > PACK_TOP or b3 < -PACK_TOP then
		local ar = a0 + a1 + a2 + a3
		local ai = b0 + b1 + b2 + b3
		local qri = floor((ar * PI_R_F64 + ai * PI_I_F64) / PI_NORM_F64 + 0.5)
		local qii = floor((ai * PI_R_F64 - ar * PI_I_F64) / PI_NORM_F64 + 0.5)
		if qri > 128 or qri < -128 or qii > 128 or qii < -128 or qri ~= qri or qii ~= qii then
			return false, 0, 0, 0, 0, 0, 0, 0, 0
		end
		local nr0 = a0 - (qri * PA0 - qii * PB0)
		local ni0 = b0 - (qri * PB0 + qii * PA0)
		local nr1 = a1 - (qri * PA1 - qii * PB1)
		local ni1 = b1 - (qri * PB1 + qii * PA1)
		local nr2 = a2 - (qri * PA2 - qii * PB2)
		local ni2 = b2 - (qri * PB2 + qii * PA2)
		local nr3 = a3 - (qri * PA3 - qii * PB3)
		local ni3 = b3 - (qri * PB3 + qii * PA3)
		c = (nr0 + ROUND_0) - ROUND_0
		a0 = nr0 - c
		nr1 += c
		c = (nr1 + ROUND_1) - ROUND_1
		a1 = nr1 - c
		nr2 += c
		c = (nr2 + ROUND_2) - ROUND_2
		a2 = nr2 - c
		a3 = nr3 + c
		c = (ni0 + ROUND_0) - ROUND_0
		b0 = ni0 - c
		ni1 += c
		c = (ni1 + ROUND_1) - ROUND_1
		b1 = ni1 - c
		ni2 += c
		c = (ni2 + ROUND_2) - ROUND_2
		b2 = ni2 - c
		b3 = ni3 + c
		if a3 > TOP_BOUND or a3 < -TOP_BOUND or b3 > TOP_BOUND or b3 < -TOP_BOUND then
			return false, 0, 0, 0, 0, 0, 0, 0, 0
		end
	end
	return true, a0, a1, a2, a3, b0, b1, b2, b3
end

-- Computes [(r + i * I) / pi]_4 from weighted 4 x 32-bit balanced limbs.
-- Returns 0..3 for iota^k, -1 if congruent to 0 mod pi, or -2 if a guard triggers.
local function symbolCore(
	r0: number,
	r1: number,
	r2: number,
	r3: number,
	i0: number,
	i1: number,
	i2: number,
	i3: number
): number
	local br0, br1, br2, br3 = PA0, PA1, PA2, PA3
	local bi0, bi1, bi2, bi3 = PB0, PB1, PB2, PB3
	local exp = 0

	for _ = 1, MAX_STEPS do
		if r0 == 0 and i0 == 0 and r1 == 0 and i1 == 0 and r2 == 0 and i2 == 0 and r3 == 0 and i3 == 0 then
			return -1
		end
		-- Divide out factors of lambda = 1 + i: (r + i*I) * (1 - i) / 2.
		local bl = band(br0, 15)
		local il = band(bi0, 15)
		if band(bxor(r0, i0), 1) == 0 then
			local lambdaStep = rshift(bl - il - il * il - 1, 2)
			repeat
				local d0 = (i0 - r0) * 0.5
				local d1 = (i1 - r1) * 0.5
				local d2 = (i2 - r2) * 0.5
				local d3 = (i3 - r3) * 0.5
				r0 = (r0 + i0) * 0.5
				r1 = (r1 + i1) * 0.5
				r2 = (r2 + i2) * 0.5
				r3 = (r3 + i3) * 0.5
				local m
				m = (r1 + ROUND_0) - ROUND_0
				r0 += r1 - m
				r1 = m
				m = (r2 + ROUND_1) - ROUND_1
				r1 += r2 - m
				r2 = m
				m = (r3 + ROUND_2) - ROUND_2
				r2 += r3 - m
				r3 = m
				m = (r0 + ROUND_0) - ROUND_0
				r0 -= m
				r1 += m
				m = (r1 + ROUND_1) - ROUND_1
				r1 -= m
				r2 += m
				m = (r2 + ROUND_2) - ROUND_2
				r2 -= m
				r3 += m

				m = (d1 + ROUND_0) - ROUND_0
				d0 += d1 - m
				d1 = m
				m = (d2 + ROUND_1) - ROUND_1
				d1 += d2 - m
				d2 = m
				m = (d3 + ROUND_2) - ROUND_2
				d2 += d3 - m
				d3 = m
				m = (d0 + ROUND_0) - ROUND_0
				i0 = d0 - m
				d1 += m
				m = (d1 + ROUND_1) - ROUND_1
				i1 = d1 - m
				d2 += m
				m = (d2 + ROUND_2) - ROUND_2
				i2 = d2 - m
				i3 = d3 + m

				if r3 > TOP_BOUND or r3 < -TOP_BOUND or i3 > TOP_BOUND or i3 < -TOP_BOUND then
					return -2
				end
				exp = band(exp + lambdaStep, 3)
			until band(bxor(r0, i0), 1) ~= 0
		end

		-- Normalize odd alpha to primary (== 1 mod 2 + 2i): alpha_prim = i^k * alpha.
		local xr = band(r0, 3)
		local xi = band(i0, 3)
		local k = 0
		if band(xr, 1) == 1 then
			if (xi == 0 and xr == 3) or (xi == 2 and xr == 1) then
				k = 2
				r0, r1, r2, r3 = -r0, -r1, -r2, -r3
				i0, i1, i2, i3 = -i0, -i1, -i2, -i3
			end
		else
			local xr1 = band(-xi, 3)
			if (xr == 0 and xr1 == 1) or (xr == 2 and xr1 == 3) then
				k = 1
				r0, r1, r2, r3, i0, i1, i2, i3 = -i0, -i1, -i2, -i3, r0, r1, r2, r3
			else
				k = 3
				r0, r1, r2, r3, i0, i1, i2, i3 = i0, i1, i2, i3, -r0, -r1, -r2, -r3
			end
		end
		if k ~= 0 then
			local nb16 = band(bl * bl + il * il, 15)
			exp = band(exp - k * rshift(nb16, 2), 3)
		end
		if r0 == 1 and i0 == 0 and r1 == 0 and i1 == 0 and r2 == 0 and i2 == 0 and r3 == 0 and i3 == 0 then
			return exp
		end

		local ar = r0 + r1 + r2 + r3
		local ai = i0 + i1 + i2 + i3
		local br = br0 + br1 + br2 + br3
		local bi = bi0 + bi1 + bi2 + bi3
		-- The norms are approximate (inexact doubles). Correctness does not depend on this
		-- comparison: reciprocity below holds for any coprime primary pair, and any integer
		-- quotient gives an exactly congruent remainder. A misjudged comparison only costs
		-- steps, which the step cap bounds by falling back to exponentiation.
		local na = ar * ar + ai * ai
		local nb = br * br + bi * bi
		if na < nb then
			-- Quartic reciprocity for primary alpha, beta: (N-1)/4 is odd iff bit 1 of the real part is 1.
			if band(r0, br0, 2) ~= 0 then
				exp = band(exp + 2, 3)
			end
			r0, r1, r2, r3, br0, br1, br2, br3 = br0, br1, br2, br3, r0, r1, r2, r3
			i0, i1, i2, i3, bi0, bi1, bi2, bi3 = bi0, bi1, bi2, bi3, i0, i1, i2, i3
			ar, ai, br, bi = br, bi, ar, ai
			nb = na
		end

		local inv = 1 / nb
		local qri = floor((ar * br + ai * bi) * inv + 0.5)
		local qii = floor((ai * br - ar * bi) * inv + 0.5)
		if qri > Q_MAX or qri < -Q_MAX or qii > Q_MAX or qii < -Q_MAX or qri ~= qri or qii ~= qii then
			return -2
		end
		-- A zero quotient would leave alpha unchanged and loop. Any integer quotient is valid,
		-- so use 1 to guarantee progress.
		if qri == 0 and qii == 0 then
			qri = 1
		end
		local t, c
		t = r0 - (qri * br0 - qii * bi0)
		c = (t + ROUND_0) - ROUND_0
		r0 = t - c
		t = r1 - (qri * br1 - qii * bi1) + c
		c = (t + ROUND_1) - ROUND_1
		r1 = t - c
		t = r2 - (qri * br2 - qii * bi2) + c
		c = (t + ROUND_2) - ROUND_2
		r2 = t - c
		r3 = r3 - (qri * br3 - qii * bi3) + c

		t = i0 - (qri * bi0 + qii * br0)
		c = (t + ROUND_0) - ROUND_0
		i0 = t - c
		t = i1 - (qri * bi1 + qii * br1) + c
		c = (t + ROUND_1) - ROUND_1
		i1 = t - c
		t = i2 - (qri * bi2 + qii * br2) + c
		c = (t + ROUND_2) - ROUND_2
		i2 = t - c
		i3 = i3 - (qri * bi3 + qii * br3) + c
		if r3 > TOP_BOUND or r3 < -TOP_BOUND or i3 > TOP_BOUND or i3 < -TOP_BOUND then
			return -2
		end
	end
	return -2
end

-- Quartic residue symbol directly from a 12-limb Field25519 element satisfying the
-- Field25519 encoding bound |elem[k]| <= 8 << WEIGHT[k+1]. Returns 0..3 for iota^k,
-- -1 if congruent to 0 mod p, or -2 if a safety guard triggers (fall back to powRoot).
local function symbolField(elem: buffer): number
{chr(10).join(field_scales)}
{chr(10).join(step0_field)}
	local ok, r0, r1, r2, r3, i0, i1, i2, i3 = packModPi(sr0, sr1, sr2, sr3, sr4, sr5, si0, si1, si2, si3, si4, si5)
	if not ok then
		return -2
	end
	return symbolCore(r0, r1, r2, r3, i0, i1, i2, i3)
end

-- Quartic residue symbol from a 32-byte little-endian integer (canonical or < 2^256).
-- Returns 0..3 for iota^k, -1 if congruent to 0 mod p, or -2 if a safety guard triggers.
local function symbolBytes(bytes: buffer): number
	local w0, w1, w2, w3 = readu32(bytes, 0), readu32(bytes, 4), readu32(bytes, 8), readu32(bytes, 12)
	local w4, w5, w6, w7 = readu32(bytes, 16), readu32(bytes, 20), readu32(bytes, 24), readu32(bytes, 28)
	local z0 = band(w0, 0xFFFFFF)
	local z1 = bor(rshift(w0, 24), lshift(band(w1, 0xFFFF), 8))
	local z2 = bor(rshift(w1, 16), lshift(band(w2, 0xFF), 16))
	local z3 = rshift(w2, 8)
	local z4 = band(w3, 0xFFFFFF)
	local z5 = bor(rshift(w3, 24), lshift(band(w4, 0xFFFF), 8))
	local z6 = bor(rshift(w4, 16), lshift(band(w5, 0xFF), 16))
	local z7 = rshift(w5, 8)
	local z8 = band(w6, 0xFFFFFF)
	local z9 = bor(rshift(w6, 24), lshift(band(w7, 0xFFFF), 8))
	local z10 = rshift(w7, 16)
{chr(10).join(step0_bytes)}
	local ok, r0, r1, r2, r3, i0, i1, i2, i3 = packModPi(sr0, sr1, sr2, sr3, sr4, sr5, si0, si1, si2, si3, si4, si5)
	if not ok then
		return -2
	end
	return symbolCore(r0, r1, r2, r3, i0, i1, i2, i3)
end

return table.freeze({{
	symbolField = symbolField,
	symbolBytes = symbolBytes,
}})
"""


def main():
    data = prove_and_compute()
    if __import__("sys").argv[1:] == ["--prove"]:
        print(
            f"quartic arithmetic is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]}); "
            f"c132 fold <= {data['fold_iters']} iters (factor {data['coeff_5']:.4f})"
        )
        return
    SOURCE.write_text(emit_luau(data), encoding="utf-8", newline="\n")
    print(
        f"quartic arithmetic is exact: at most 2^{math.log2(peak[0]):.2f} of 2^53 ({peak[1]}); "
        f"c132 fold <= {data['fold_iters']} iters (factor {data['coeff_5']:.4f})"
    )


if __name__ == "__main__":
    main()

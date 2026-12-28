"""Independent big-integer Python check of the Gaussian-integer quartic residue symbol
[Z / pi]_4 against Z^((p - 1) / 4) mod p for p = 2^255 - 19.

Usage:
    python tools/check_quartic.py          # fast gate subset (25,000 random + adversarial)
    python tools/check_quartic.py --full   # full offline run (1,000,000 random + adversarial)
"""

import math
import random
import sys
import time

P = 2**255 - 19
E4 = (P - 1) // 4
SQRT_M1 = int.from_bytes(
    bytes.fromhex("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"),
    "little",
)
PI_A = 68651491678749784955913861047835464643
PI_B = -230614434303103947632580767254119327050

assert P % 8 == 5
assert (SQRT_M1 * SQRT_M1 + 1) % P == 0
assert PI_A * PI_A + PI_B * PI_B == P
assert (PI_A + PI_B * SQRT_M1) % P == 0
assert (PI_A & 1) == 1 and (PI_B & 1) == 0 and ((PI_A + PI_B) & 3) == 1

ROOT_TO_K = {1: 0, SQRT_M1: 1, P - 1: 2, P - SQRT_M1: 3}
# Conjugated prime (maps i -> -SQRT_M1): "== 1" must agree identically!
PI_CONJ_A, PI_CONJ_B = PI_A, -PI_B


def div_nearest(num, den):
    if num >= 0:
        return (2 * num + den) // (2 * den)
    return -((2 * (-num) + den) // (2 * den))


def quartic_symbol(z, pa=PI_A, pb=PI_B):
    z %= P
    if z == 0:
        return -1, 0
    qr = div_nearest(z * pa, P)
    qi = div_nearest(-z * pb, P)
    ar = z - (qr * pa - qi * pb)
    ai = -(qr * pb + qi * pa)
    br, bi = pa, pb
    exp = 0
    steps = 0
    while True:
        if ar == 0 and ai == 0:
            return -1, steps
        while ((ar ^ ai) & 1) == 0:
            ar, ai = (ar + ai) >> 1, (ai - ar) >> 1
            exp = (exp + ((br - bi - bi * bi - 1) >> 2)) & 3
        # Make odd alpha primary: alpha_prim = i^k * alpha.
        xr, xi = ar & 3, ai & 3
        if xr & 1:
            if (xi == 0 and xr == 3) or (xi == 2 and xr == 1):
                k = 2
                ar, ai = -ar, -ai
            else:
                k = 0
        else:
            xr1 = (-xi) & 3
            if (xr == 0 and xr1 == 1) or (xr == 2 and xr1 == 3):
                k = 1
                ar, ai = -ai, ar
            else:
                k = 3
                ar, ai = ai, -ar
        if k:
            nb = br * br + bi * bi
            exp = (exp - k * ((nb - 1) >> 2)) & 3
        if ar == 1 and ai == 0:
            return exp, steps
        # Quartic reciprocity: (N-1)/4 is odd iff bit 1 of real part is 1.
        if (ar & br & 2) != 0:
            exp = (exp + 2) & 3
        ar, ai, br, bi = br, bi, ar, ai
        nb = br * br + bi * bi
        qr = div_nearest(ar * br + ai * bi, nb)
        qi = div_nearest(ai * br - ar * bi, nb)
        ar, ai = ar - (qr * br - qi * bi), ai - (qr * bi + qi * br)
        steps += 1


def adversarial_inputs():
    vals = [0, 1, 2, 3, 4, 5, 7, 11, 19, P - 1, P - 2, P - 3, P - 19, P, P + 1, 2 * P, 2**255 - 1]
    vals += [SQRT_M1, P - SQRT_M1, (1 + SQRT_M1) % P, (1 - SQRT_M1) % P]
    vals += [1 << b for b in range(255)]
    vals += [(P - (1 << b)) % P for b in range(255)]
    # Near multiples of pi_A and pi_B
    for m in range(1, 10):
        for d in range(-4, 5):
            vals.append((m * PI_A + d) % P)
            vals.append((m * abs(PI_B) + d) % P)
    # Small Gaussian elements (r + s * iota) mod p (huge quotients!)
    for r in range(-8, 9):
        for s in range(-8, 9):
            vals.append((r + s * SQRT_M1) % P)
    # Near p/2, p/3, p/4
    for den in (2, 3, 4, 5, 7):
        for d in range(-3, 4):
            vals.append((P // den + d) % P)
    return vals


def main():
    full = "--full" in sys.argv[1:]
    count = 1_000_000 if full else 25_000
    t0 = time.perf_counter()

    # Adversarial check (also verify conjugation invariance of "== 1").
    adv = adversarial_inputs()
    max_steps = 0
    for z in adv:
        exp = -1 if (z % P) == 0 else ROOT_TO_K[pow(z % P, E4, P)]
        got, st = quartic_symbol(z)
        assert got == exp, f"adversarial mismatch z={z}: got={got}, exp={exp}"
        got_c, _ = quartic_symbol(z, PI_CONJ_A, PI_CONJ_B)
        assert (got == 0) == (got_c == 0), f"conjugation mismatch z={z}"
        if got >= 0:
            assert got_c == ((-got) & 3), f"conjugation value mismatch z={z}: {got} vs {got_c}"
        max_steps = max(max_steps, st)

    rng = random.Random(20261228)
    total_steps = 0
    counts = [0, 0, 0, 0]
    for i in range(count):
        z = rng.randrange(1, P)
        # Note: pow(z, E4, P) is fast in CPython C; verify exact equality on every input.
        got, st = quartic_symbol(z)
        exp = ROOT_TO_K[pow(z, E4, P)]
        assert got == exp, f"random[{i}] mismatch z={z}: got={got}, exp={exp}"
        counts[got] += 1
        total_steps += st
        if st > max_steps:
            max_steps = st

    elapsed = time.perf_counter() - t0
    print(
        f"quartic Python check passed: {count} random + {len(adv)} adversarial "
        f"(avg_steps={total_steps / count:.2f}, max_steps={max_steps}, "
        f"counts={counts}, {elapsed:.2f}s)"
    )


if __name__ == "__main__":
    main()

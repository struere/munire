"""Vectors for tests/Spec/split.spec.luau, from plain integer Edwards25519 arithmetic.

It also prints the affine coordinates of 2^127 B as little-endian field elements, which
Edwards25519.luau embeds as HIGH_BASE_X and HIGH_BASE_Y.

Each row is A = [a] B, R = [s] B - [k] A + [j] T8 with T8 of order 8, S = s, an arbitrary
reduced k, and whether R is in the prime-order subgroup (j = 0). Prints Luau rows:

    python tests/Spec/split.py
"""
import hashlib, random, pathlib
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, -1, p) % p
I = pow(2, (p - 1) // 4, p)
def recover_x(y, sign):
    x2 = (y*y - 1) * pow(d*y*y + 1, -1, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x*x - x2) % p: x = x * I % p
    if x % 2 != sign: x = p - x
    return x
By = 4 * pow(5, -1, p) % p
B = (recover_x(By, 0), By, 1, recover_x(By, 0) * By % p)
O = (0, 1, 1, 0)
def add(P, Q):
    A = (P[1]-P[0])*(Q[1]-Q[0]) % p; Bv = (P[1]+P[0])*(Q[1]+Q[0]) % p
    C = 2*P[3]*Q[3]*d % p; D = 2*P[2]*Q[2] % p
    E, F, G, H = Bv-A, D-C, D+C, Bv+A
    return (E*F % p, G*H % p, F*G % p, E*H % p)
def mul(k, P):
    Q = O
    while k:
        if k & 1: Q = add(Q, P)
        P = add(P, P); k >>= 1
    return Q
def enc(P):
    zi = pow(P[2], -1, p); x = P[0]*zi % p; y = P[1]*zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")
def neg(P): return ((-P[0]) % p, P[1], P[2], (-P[3]) % p)
# A point of order 8.
T8 = None
for yy in range(2, 1000):
    x2 = (yy*yy - 1) * pow(d*yy*yy + 1, -1, p) % p
    if pow(x2, (p-1)//2, p) != 1: continue
    P = (recover_x(yy, 0), yy, 1, recover_x(yy, 0)*yy % p)
    T = mul(L, P)
    if enc(mul(4, T)) != enc(O): T8 = T; break
assert enc(mul(8, T8)) == enc(O)
rng = random.Random(20261228)
rows = []
# Small, large and boundary challenges, and ratios near the golden ratio, whose Euclidean
# quotients are all 1.
golden = (L * 61803398874989484820458683436563811772) // 10**38
specials = [0, 1, 2, 3, L - 1, L - 2, 2**126, 2**126 - 1, 2**127 + 1, (L - 1) // 2, 2**200 + 12345, 7 * 2**140, golden, golden + 1, golden - 1, L // 3]
for n in range(64):
    a = rng.randrange(1, L); s = rng.randrange(0, L)
    k = specials[n] if n < len(specials) else rng.randrange(0, L)
    j = n % 8
    A = mul(a, B)
    R = add(add(mul(s, B), neg(mul(k, A))), mul(j, T8))
    rows.append((enc(A).hex(), enc(R).hex(), int.to_bytes(s, 32, "little").hex(), int.to_bytes(k, 32, "little").hex(), j == 0))
for r in rows:
    print('	{ "%s", "%s", "%s", "%s", %s },' % (r[0], r[1], r[2], r[3], "true" if r[4] else "false"))
H = mul(2**127, B)
zi = pow(H[2], -1, p)
print("-- HIGH_BASE_X", int.to_bytes(H[0] * zi % p, 32, "little").hex())
print("-- HIGH_BASE_Y", int.to_bytes(H[1] * zi % p, 32, "little").hex())

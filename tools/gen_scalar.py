"""Regenerates the unrolled Ed25519 scalar arithmetic in src/Ed25519.luau and proves it
exact.

A scalar is represented as self-weighted IEEE 754 doubles in base 2^21. Limb i is an integer
multiple of 2^(21 * i). Because 12 * 21 = 252, the group order L = 2^252 + l aligns cleanly on
limb 12, and l = L - 2^252 < 2^125 occupies only six limbs (l_0..l_5). Reducing any limb
d_k (k >= 12) modulo L subtracts d_k * (l_m * 2^(21 * m - 252)) from d_{k - 12 + m} for
m = 0..5.

`prove` follows worst-case absolute limb magnitudes and exact alignment through every step of
both `reduce` (512-bit buffer -> 32-byte canonical scalar) and `multiplyAdd`
((a * b + c) mod L for 32-byte buffers -> 32-byte canonical scalar). The script refuses to write
if any intermediate value could round, overflow, or leave the final canonicalization range.

No branches or memory indices depend on secret values. All intermediates live in locals; no
heap table or shared scratch buffer is allocated or retained.

Run from the repository root:

    python tools/gen_scalar.py
    stylua src/Ed25519.luau
"""

import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "Ed25519.luau"
BEGIN = "-- BEGIN GENERATED: tools/gen_scalar.py\n"
END = "-- END GENERATED\n"

RADIX_BITS = 21
RADIX = 1 << RADIX_BITS
HALF_RADIX = RADIX >> 1
L = (1 << 252) + 27742317777372353535851937790883648493
L_LOW = L - (1 << 252)
assert 0 < L_LOW < (1 << 125)

L_LIMBS = [(L_LOW >> (RADIX_BITS * m)) & (RADIX - 1) for m in range(6)]
assert sum(L_LIMBS[m] << (RADIX_BITS * m) for m in range(6)) == L_LOW
assert L_LIMBS[5] < (1 << 20)

MANTISSA_LIMIT = 1 << 53
# For (x + ROUND) - ROUND to round x to the nearest integer multiple of 2^(21 * (i + 1)),
# x + 1.5 * 2^(21 * (i + 1) + 52) must stay strictly inside [2^(e), 2^(e+1)) where e = 21*(i+1)+52.
# That requires |x| < 2^(21 * (i + 1) + 51).
ROUND_LIMIT_BITS = 51

out = []


def emit(line=""):
    out.append(line)


def weight_expr(exp):
    if exp == 0:
        return ""
    if exp == 1:
        return " * 2"
    return f" * 2 ^ {exp}"


def check_exact(label, limb_index, mag):
    """Checks that an integer multiple of 2^(RADIX_BITS * limb_index) with magnitude <= mag
    (expressed in unscaled integer units of 2^(RADIX_BITS * limb_index)) is exact in f64."""
    assert mag < MANTISSA_LIMIT, f"{label}: d{limb_index} magnitude {mag} >= 2^53"


def check_round(label, limb_index, mag):
    """Checks that balanced carry rounding at limb_index is exact."""
    # Unscaled bound: |d_i| < 2^(RADIX_BITS + 51).
    # Also |d_i| < 2^53 so d_i itself is exact before adding ROUND.
    check_exact(label, limb_index, mag)
    assert mag < (1 << (RADIX_BITS + ROUND_LIMIT_BITS)), f"{label}: d{limb_index} exceeds round range"


def check_floor(label, limb_index, mag):
    """Checks that floor carry (d_i - HALF_BIAS_i + ROUND_{i+1}) - ROUND_{i+1} is exact."""
    # Subtracting (2^20 - 0.5) adds at most 2^20 to magnitude and shifts alignment down by 1 bit.
    shifted_mag = (mag + HALF_RADIX) * 2
    assert shifted_mag < MANTISSA_LIMIT, f"{label}: floor d{limb_index} shifted mag {shifted_mag} >= 2^53"
    assert mag + HALF_RADIX < (1 << (RADIX_BITS + ROUND_LIMIT_BITS)), f"{label}: floor d{limb_index} exceeds round range"


def apply_balanced_carry(bounds, indices, label):
    for i in indices:
        check_round(label, i, bounds[i])
        carry = (bounds[i] + HALF_RADIX) // RADIX
        bounds[i] = min(bounds[i], HALF_RADIX)
        bounds[i + 1] += carry


def apply_floor_carry(bounds, indices, label):
    for i in indices:
        check_floor(label, i, bounds[i])
        # Floor of ([-mag, mag]) / RADIX has magnitude at most ceil(mag / RADIX).
        carry = (bounds[i] + RADIX - 1) // RADIX
        bounds[i] = RADIX - 1
        bounds[i + 1] += carry


def apply_fold(bounds, high_indices, label):
    for k in high_indices:
        mag = bounds[k]
        for m in range(6):
            target = k - 12 + m
            bounds[target] += mag * L_LIMBS[m]
            check_exact(f"{label} fold d{k}->d{target}", target, bounds[target])
        bounds[k] = 0


def prove():
    """Proves exactness and final bounds for both 512-bit reduction and multiplyAdd."""
    # Case 1: 64-byte input (512 bits) -> 25 limbs.
    b512 = [RADIX - 1] * 24 + [255]
    prove_reduce(b512, "reduce512")

    # Case 2: a * b + c (32-byte inputs each) -> 25 limbs.
    a = [RADIX - 1] * 12 + [15]
    b = [RADIX - 1] * 12 + [15]
    c = [RADIX - 1] * 12 + [15]
    d = [0] * 25
    for i in range(13):
        d[i] += c[i]
        for j in range(13):
            d[i + j] += a[i] * b[j]
            check_exact(f"mul d{i+j}", i + j, d[i + j])
    prove_reduce(d, "multiplyAdd")


def prove_reduce(initial_bounds, label):
    bounds = list(initial_bounds)
    assert len(bounds) == 25

    # Step 1: Balanced carry d0..d23 into d24.
    apply_balanced_carry(bounds, range(24), f"{label}.carry1")

    # Step 2: Fold d24..d18 into d6..d17.
    apply_fold(bounds, range(24, 17, -1), f"{label}.fold1")

    # Step 3: Balanced carry d0..d17 into d18.
    apply_balanced_carry(bounds, range(18), f"{label}.carry2")

    # Step 4: Fold d18..d12 into d0..d11.
    apply_fold(bounds, range(18, 11, -1), f"{label}.fold2")

    # Step 5: Balanced carry d0..d11 into d12.
    apply_balanced_carry(bounds, range(12), f"{label}.carry3")

    # Step 6: Fold d12 into d0..d5.
    apply_fold(bounds, [12], f"{label}.fold3")

    # Step 7: Unsigned floor carry d0..d11 into q = floor(value / 2^252).
    # Verify exact range of q using tight signed interval arithmetic.
    # After step 6, d6..d11 are still bounded by HALF_RADIX (untouched by fold3).
    tmp = list(bounds)
    apply_floor_carry(tmp, range(6), f"{label}.floor1_low")
    c_hi = tmp[6] - bounds[6]
    lo, hi = -HALF_RADIX, HALF_RADIX
    c_lo = -c_hi
    for i in range(6, 12):
        apply_floor_carry(tmp, [i], f"{label}.floor1_{i}")
        v_lo = lo + c_lo
        v_hi = hi + c_hi
        c_lo = v_lo // RADIX
        c_hi = v_hi // RADIX
    q_lo, q_hi = c_lo, c_hi
    assert -1 <= q_lo and q_hi <= 1, f"{label}: quotient q in [{q_lo}, {q_hi}], expected subset of [-1, 1]"

    # After step 7: value = rem + q * 2^252 with rem in [0, 2^252 - 1] and q in {-1, 0, 1}.
    # Subtracting q * L gives value2 = rem - q * L_LOW:
    #   q = -1 -> [L_LOW, L - 1]
    #   q =  0 -> [0, 2^252 - 1]
    #   q =  1 -> [-L_LOW, 2^252 - L_LOW - 1]
    # So value2 is strictly in [-L_LOW, L - 1].
    # Note that for q = -1, value2 can lie in [2^252, L - 1], so step 8 carries d0..d10 into
    # d11 (leaving d11 in {-1, 0, ..., 2^21}) and extracts borrow = floor(d11 / 2^22) in {-1, 0},
    # which equals -1 iff value2 < 0 (exact for all d11 in [-2^21, 2^22 - 1]).
    step8 = [RADIX - 1] * 12 + [0]
    for m in range(6):
        step8[m] += L_LIMBS[m]  # |q| <= 1
        check_exact(f"{label}.sub_qL", m, step8[m])
    apply_floor_carry(step8, range(11), f"{label}.floor2")
    check_exact(f"{label}.floor2_d11", 11, step8[11])
    # Exactness of ((d11 - (2^21 - 0.5) * 2^231) + 1.5 * 2^305) - 1.5 * 2^305:
    assert (step8[11] + RADIX) * 2 < MANTISSA_LIMIT
    assert step8[11] + RADIX < (1 << (RADIX_BITS + 1 + ROUND_LIMIT_BITS))

    # When borrow = 0: value2 is already in [0, L - 1].
    # When borrow = -1: value2 in [-L_LOW, -1], so value2 + L is in [2^252, L - 1].
    # In both cases, d11 after step 9 is in [0, 2^21] and packs cleanly into 32 bytes.
    step9 = [RADIX - 1] * 12 + [0]
    for m in range(6):
        step9[m] += L_LIMBS[m]  # |borrow| <= 1
        check_exact(f"{label}.add_bL", m, step9[m])
    apply_floor_carry(step9, range(11), f"{label}.floor3")
    check_exact(f"{label}.final_d11", 11, step9[11])
    # Verify exactness of final d11 shift in bit32.lshift(u11, 7).
    assert (L - 1) >> (RADIX_BITS * 11) == RADIX
    assert (RADIX << 7) < (1 << 32)


def emit_constants():
    for i in range(1, 25):
        emit(f"local SROUND_{i} = 1.5 * 2 ^ {RADIX_BITS * i + 52}")
    emit(f"local SROUND_SIGN = 1.5 * 2 ^ {RADIX_BITS * 12 + 1 + 52}")
    for i in range(12):
        # (2^20 - 0.5) * 2^(21 * i)
        emit(f"local SHALF_{i} = {HALF_RADIX - 0.5} * 2 ^ {RADIX_BITS * i}")
    emit(f"local SHALF_SIGN = {RADIX - 0.5} * 2 ^ {RADIX_BITS * 11}")
    for m in range(6):
        emit(f"local LFOLD_{m} = {L_LIMBS[m]} * 2 ^ {RADIX_BITS * m - 252}")
    for m in range(6):
        emit(f"local LLIMB_{m} = {L_LIMBS[m]} * 2 ^ {RADIX_BITS * m}")
    for i in range(1, 12):
        emit(f"local INV_{i} = 2 ^ {-RADIX_BITS * i}")
    emit()


def emit_balanced_carry(indices):
    for i in indices:
        emit(f"carry = (d{i} + SROUND_{i + 1}) - SROUND_{i + 1}")
        emit(f"d{i} -= carry")
        emit(f"d{i + 1} += carry")


def emit_floor_carry(indices, stop_at_11=False):
    for i in indices:
        emit(f"carry = ((d{i} - SHALF_{i}) + SROUND_{i + 1}) - SROUND_{i + 1}")
        emit(f"d{i} -= carry")
        if stop_at_11 and i == 11:
            emit(f"q = carry * 2 ^ -252")
        else:
            emit(f"d{i + 1} += carry")


def emit_fold(high_indices):
    lowest = min(high_indices)
    for k in high_indices:
        for m in range(6):
            emit(f"d{k - 12 + m} -= d{k} * LFOLD_{m}")
    # Clear the lowest folded limb if the next carry pass accumulates into it.
    if lowest in (12, 18):
        emit(f"d{lowest} = 0")


def emit_reduce_tail():
    """Reduces self-weighted limbs d0..d24 in place and returns a canonical 32-byte buffer."""
    emit_balanced_carry(range(24))
    emit_fold(range(24, 17, -1))
    emit_balanced_carry(range(18))
    emit_fold(range(18, 11, -1))
    emit_balanced_carry(range(12))
    emit_fold([12])

    emit("local q")
    emit_floor_carry(range(12), stop_at_11=True)

    # Subtract q * L (q * 2^252 cancels the high part already removed into q).
    # The result lies in [-L_LOW, L - 1]; note that q = -1 can land in [2^252, L - 1],
    # so carry d0..d10 into d11 and extract borrow = floor(d11 / 2^22) in {-1, 0}.
    for m in range(6):
        emit(f"d{m} -= q * LLIMB_{m}")
    emit_floor_carry(range(11))
    emit("local borrow = (((d11 - SHALF_SIGN) + SROUND_SIGN) - SROUND_SIGN) * 2 ^ -253")

    # Add (-borrow) * L back when the result was negative.
    for m in range(6):
        emit(f"d{m} -= borrow * LLIMB_{m}")
    emit("d11 -= borrow * 2 ^ 252")
    emit_floor_carry(range(11))

    # Convert 12 unsigned 21-bit limbs to 8 little-endian u32 words.
    emit("local u0 = d0")
    for i in range(1, 12):
        emit(f"local u{i} = d{i} * INV_{i}")

    emit("local out = buffer.create(KEY_SIZE)")
    # Bit offsets of limbs 0..11 in the 256-bit result:
    #   word 0 (bits   0.. 31): u0[0..20]  | u1[0..10] << 21
    #   word 1 (bits  32.. 63): u1[11..20] | u2[0..20] << 10 | u3[0..0] << 31
    #   word 2 (bits  64.. 95): u3[1..20]  | u4[0..11] << 20
    #   word 3 (bits  96..127): u4[12..20] | u5[0..20] << 9  | u6[0..1] << 30
    #   word 4 (bits 128..159): u6[2..20]  | u7[0..12] << 19
    #   word 5 (bits 160..191): u7[13..20] | u8[0..20] << 8  | u9[0..2] << 29
    #   word 6 (bits 192..223): u9[3..20]  | u10[0..13] << 18
    #   word 7 (bits 224..255): u10[14..20] | u11[0..20] << 7
    word_exprs = [
        "bor(u0, lshift(u1, 21))",
        "bor(rshift(u1, 11), lshift(u2, 10), lshift(u3, 31))",
        "bor(rshift(u3, 1), lshift(u4, 20))",
        "bor(rshift(u4, 12), lshift(u5, 9), lshift(u6, 30))",
        "bor(rshift(u6, 2), lshift(u7, 19))",
        "bor(rshift(u7, 13), lshift(u8, 8), lshift(u9, 29))",
        "bor(rshift(u9, 3), lshift(u10, 18))",
        "bor(rshift(u10, 14), lshift(u11, 7))",
    ]
    for w, expr in enumerate(word_exprs):
        emit(f"writeu32(out, {w * 4}, {expr})")
    emit("return out")


def emit_unpack_limbs(buf_name, prefix, total_bits, declare_words=True):
    """Unpacks little-endian bytes from `buf_name` into base-2^21 self-weighted limbs."""
    num_words = total_bits // 32
    num_limbs = (total_bits + RADIX_BITS - 1) // RADIX_BITS
    for w in range(num_words):
        kw = "local " if declare_words else ""
        emit(f"{kw}w{w} = readu32({buf_name}, {w * 4})")
    for i in range(num_limbs):
        lo_bit = i * RADIX_BITS
        hi_bit = min(lo_bit + RADIX_BITS, total_bits)
        width = hi_bit - lo_bit
        w_lo = lo_bit // 32
        off_lo = lo_bit % 32
        bits_from_lo = min(width, 32 - off_lo)
        mask_lo = (1 << bits_from_lo) - 1
        part_lo = f"rshift(w{w_lo}, {off_lo})" if off_lo else f"w{w_lo}"
        if bits_from_lo < 32 - off_lo:
            part_lo = f"band({part_lo}, 0x{mask_lo:x})"
        if bits_from_lo == width:
            val_expr = part_lo
        else:
            rem_bits = width - bits_from_lo
            mask_hi = (1 << rem_bits) - 1
            part_hi = f"w{w_lo + 1}"
            if rem_bits < 32:
                part_hi = f"band({part_hi}, 0x{mask_hi:x})"
            val_expr = f"bor({part_lo}, lshift({part_hi}, {bits_from_lo}))"
        scale = weight_expr(lo_bit)
        emit(f"local {prefix}{i} = {val_expr}{scale}")


def generate():
    emit_constants()

    emit("-- Reduces 64 little-endian bytes modulo L into 32 canonical bytes.")
    emit("local function reduce(bytes: buffer): buffer")
    emit_unpack_limbs("bytes", "d", 512)
    emit("local carry")
    emit_reduce_tail()
    emit("end")
    emit()

    emit("-- Computes (a * b + c) modulo L for 32-byte little-endian scalars.")
    emit("local function multiplyAdd(a: buffer, b: buffer, c: buffer): buffer")
    # Load c directly into d0..d12 first so c's word temps are dead before loading a and b.
    emit("local w0, w1, w2, w3, w4, w5, w6, w7")
    emit_unpack_limbs("c", "d", 256, declare_words=False)
    for k in range(13, 25):
        emit(f"local d{k} = 0")
    emit("do")
    emit_unpack_limbs("a", "a", 256, declare_words=False)
    emit_unpack_limbs("b", "b", 256, declare_words=False)
    for i in range(13):
        for j in range(13):
            emit(f"d{i + j} += a{i} * b{j}")
    emit("end")
    emit("local carry")
    emit_reduce_tail()
    emit("end")


def main():
    prove()
    generate()
    text = SOURCE.read_text(encoding="utf-8")
    start = text.index(BEGIN) + len(BEGIN)
    end = text.index(END, start)
    updated = text[:start] + "\n".join(out) + "\n" + text[end:]
    SOURCE.write_text(updated, encoding="utf-8")
    print(f"wrote {len(out)} lines to {SOURCE.name}; proof ok")


if __name__ == "__main__":
    main()

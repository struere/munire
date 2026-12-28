--!strict
--!native
--!optimize 2

-- Ascon lightweight cryptography suite (NIST SP 800-232, final, August 2025):
--   Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128.
--
-- SP 800-232 is little-endian. Because Luau's bit32 library is 32-bit, each 64-bit lane
-- uses the bit-interleaved bi32 representation (even bits in word 0, odd bits in word 1).
-- Every 64-bit rotation becomes two 32-bit rotations, and the S-box runs bitsliced across
-- both halves.

local Input = require("./Input")

local STATE_SIZE = 40
local HASH_RATE = 8
local HASH_DIGEST_SIZE = 32
local AEAD_RATE = 16
local TAG_SIZE = 16
local CXOF_CUSTOM_LIMIT = 256
local XOF_LENGTH_LIMIT = 2 ^ 30

-- Precomputed bi32 initialization constants (after p^12 for the hash/XOF/CXOF variants),
-- verified against NIST SP 800-232 and ascon-c's bi32/constants.h.
local AEAD_IV_E, AEAD_IV_O = 0x00400201, 0x00008a00
local DSEP_O = 0x80000000

local HASH256_IV0_E, HASH256_IV0_O = 0x56e696e1, 0xb308e498
local HASH256_IV1_E, HASH256_IV1_O = 0x990657dc, 0x39c35509
local HASH256_IV2_E, HASH256_IV2_O = 0x2b5a9644, 0xf46674e3
local HASH256_IV3_E, HASH256_IV3_O = 0x6fe2f8b5, 0x678c872d
local HASH256_IV4_E, HASH256_IV4_O = 0x4ea92b7b, 0x32121896

local XOF128_IV0_E, XOF128_IV0_O = 0xc0ae36b9, 0xb9b5a81f
local XOF128_IV1_E, XOF128_IV1_O = 0xaeabf6d9, 0xa6d933e6
local XOF128_IV2_E, XOF128_IV2_O = 0xbc3f00e5, 0xd0b98214
local XOF128_IV3_E, XOF128_IV3_O = 0x288d99ca, 0x3cf1072a
local XOF128_IV4_E, XOF128_IV4_O = 0x8ef2db1e, 0xc044b73b

local CXOF128_IV0_E, CXOF128_IV0_O = 0xbf3808e1, 0x5059ceb1
local CXOF128_IV1_E, CXOF128_IV1_O = 0x9d3f87d6, 0x1866857e
local CXOF128_IV2_E, CXOF128_IV2_O = 0x947a8a17, 0xe82e178c
local CXOF128_IV3_E, CXOF128_IV3_O = 0x0593c306, 0x7c21518d
local CXOF128_IV4_E, CXOF128_IV4_O = 0x3770e46a, 0xb72185e1

local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lshift, rshift, rrotate = bit32.lshift, bit32.rshift, bit32.rrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32
local writef64 = buffer.writef64

-- Module-level scratch space. None of these functions yield, and every public entry point
-- wipes WORK before returning.
--   0..39    active bi32 state (10 u32 words: x0e, x0o, ..., x4e, x4o)
--   40..79   saved post-AD bi32 state for AEAD decryption (10 u32 words)
--   80..95   tail scratch for partial-block padding and squeezing (16 bytes)
--   96..111  bi32 key (k0e, k0o, k1e, k1o)
local WORK = buffer.create(112)
local SAVED = 40
local TAIL = 80
local KEY = 96

-- Splits a little-endian 64-bit lane (lo, hi) into even and odd bit planes (bi32).
-- Branch-free Hacker's Delight deinterleave, matching ascon-c's TOBI.
local function toBi(lo: number, hi: number): (number, number)
	local t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
	lo = bxor(lo, t, lshift(t, 1))
	t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
	lo = bxor(lo, t, lshift(t, 2))
	t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
	lo = bxor(lo, t, lshift(t, 4))
	t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
	lo = bxor(lo, t, lshift(t, 8))

	t = band(bxor(hi, rshift(hi, 1)), 0x22222222)
	hi = bxor(hi, t, lshift(t, 1))
	t = band(bxor(hi, rshift(hi, 2)), 0x0c0c0c0c)
	hi = bxor(hi, t, lshift(t, 2))
	t = band(bxor(hi, rshift(hi, 4)), 0x00f000f0)
	hi = bxor(hi, t, lshift(t, 4))
	t = band(bxor(hi, rshift(hi, 8)), 0x0000ff00)
	hi = bxor(hi, t, lshift(t, 8))

	return bor(band(lo, 0x0000ffff), lshift(hi, 16)), bor(rshift(lo, 16), band(hi, 0xffff0000))
end

-- Recombines even and odd bit planes (bi32) into a little-endian 64-bit lane (lo, hi).
-- Branch-free Hacker's Delight interleave, matching ascon-c's FROMBI.
local function fromBi(e: number, o: number): (number, number)
	local lo = bor(band(e, 0x0000ffff), lshift(o, 16))
	local hi = bor(rshift(e, 16), band(o, 0xffff0000))

	local t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
	lo = bxor(lo, t, lshift(t, 8))
	t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
	lo = bxor(lo, t, lshift(t, 4))
	t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
	lo = bxor(lo, t, lshift(t, 2))
	t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
	lo = bxor(lo, t, lshift(t, 1))

	t = band(bxor(hi, rshift(hi, 8)), 0x0000ff00)
	hi = bxor(hi, t, lshift(t, 8))
	t = band(bxor(hi, rshift(hi, 4)), 0x00f000f0)
	hi = bxor(hi, t, lshift(t, 4))
	t = band(bxor(hi, rshift(hi, 2)), 0x0c0c0c0c)
	hi = bxor(hi, t, lshift(t, 2))
	t = band(bxor(hi, rshift(hi, 1)), 0x22222222)
	hi = bxor(hi, t, lshift(t, 1))

	return lo, hi
end

-- BEGIN GENERATED: tools/gen_ascon.py p12
local function p12(state: buffer)
	local x0e, x0o = readu32(state, 0), readu32(state, 4)
	local x1e, x1o = readu32(state, 8), readu32(state, 12)
	local x2e, x2o = readu32(state, 16), readu32(state, 20)
	local x3e, x3o = readu32(state, 24), readu32(state, 28)
	local x4e, x4o = readu32(state, 32), readu32(state, 36)
	local t0e, t0o, t1e, t1o, t2e, t2o, t3e, t3o, t4e, t4o
	-- round 0 (rc = 0xf0)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 1 (rc = 0xe1)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 2 (rc = 0xd2)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 3 (rc = 0xc3)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 4 (rc = 0xb4)
	x2e = bxor(x2e, 0x06)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 5 (rc = 0xa5)
	x2e = bxor(x2e, 0x03)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 6 (rc = 0x96)
	x2e = bxor(x2e, 0x06)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 7 (rc = 0x87)
	x2e = bxor(x2e, 0x03)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 8 (rc = 0x78)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x06)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 9 (rc = 0x69)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x06)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 10 (rc = 0x5a)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x03)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 11 (rc = 0x4b)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x03)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	writeu32(state, 0, x0e)
	writeu32(state, 4, x0o)
	writeu32(state, 8, x1e)
	writeu32(state, 12, x1o)
	writeu32(state, 16, x2e)
	writeu32(state, 20, x2o)
	writeu32(state, 24, x3e)
	writeu32(state, 28, x3o)
	writeu32(state, 32, x4e)
	writeu32(state, 36, x4o)
end
-- END GENERATED

-- BEGIN GENERATED: tools/gen_ascon.py p8
local function p8(state: buffer)
	local x0e, x0o = readu32(state, 0), readu32(state, 4)
	local x1e, x1o = readu32(state, 8), readu32(state, 12)
	local x2e, x2o = readu32(state, 16), readu32(state, 20)
	local x3e, x3o = readu32(state, 24), readu32(state, 28)
	local x4e, x4o = readu32(state, 32), readu32(state, 36)
	local t0e, t0o, t1e, t1o, t2e, t2o, t3e, t3o, t4e, t4o
	-- round 4 (rc = 0xb4)
	x2e = bxor(x2e, 0x06)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 5 (rc = 0xa5)
	x2e = bxor(x2e, 0x03)
	x2o = bxor(x2o, 0x0c)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 6 (rc = 0x96)
	x2e = bxor(x2e, 0x06)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 7 (rc = 0x87)
	x2e = bxor(x2e, 0x03)
	x2o = bxor(x2o, 0x09)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 8 (rc = 0x78)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x06)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 9 (rc = 0x69)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x06)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 10 (rc = 0x5a)
	x2e = bxor(x2e, 0x0c)
	x2o = bxor(x2o, 0x03)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	-- round 11 (rc = 0x4b)
	x2e = bxor(x2e, 0x09)
	x2o = bxor(x2o, 0x03)
	x0e = bxor(x0e, x4e)
	x0o = bxor(x0o, x4o)
	x4e = bxor(x4e, x3e)
	x4o = bxor(x4o, x3o)
	x2e = bxor(x2e, x1e)
	x2o = bxor(x2o, x1o)
	t0e = bxor(x0e, band(bnot(x1e), x2e))
	t0o = bxor(x0o, band(bnot(x1o), x2o))
	t2e = bxor(x2e, band(bnot(x3e), x4e))
	t2o = bxor(x2o, band(bnot(x3o), x4o))
	t4e = bxor(x4e, band(bnot(x0e), x1e))
	t4o = bxor(x4o, band(bnot(x0o), x1o))
	t1e = bxor(x1e, band(bnot(x2e), x3e))
	t1o = bxor(x1o, band(bnot(x2o), x3o))
	t3e = bxor(x3e, band(bnot(x4e), x0e))
	t3o = bxor(x3o, band(bnot(x4o), x0o))
	t1e = bxor(t1e, t0e)
	t1o = bxor(t1o, t0o)
	t3e = bxor(t3e, t2e)
	t3o = bxor(t3o, t2o)
	t0e = bxor(t0e, t4e)
	t0o = bxor(t0o, t4o)
	x0e = bxor(t0e, rrotate(t0o, 9), rrotate(t0e, 14))
	x0o = bxor(t0o, rrotate(t0e, 10), rrotate(t0o, 14))
	x1e = bxor(t1e, rrotate(t1o, 30), rrotate(t1o, 19))
	x1o = bxor(t1o, rrotate(t1e, 31), rrotate(t1e, 20))
	x2e = bnot(bxor(t2e, t2o, rrotate(t2e, 3)))
	x2o = bnot(bxor(t2o, rrotate(t2e, 1), rrotate(t2o, 3)))
	x3e = bxor(t3e, rrotate(t3e, 5), rrotate(t3o, 8))
	x3o = bxor(t3o, rrotate(t3o, 5), rrotate(t3e, 9))
	x4e = bxor(t4e, rrotate(t4o, 3), rrotate(t4o, 20))
	x4o = bxor(t4o, rrotate(t4e, 4), rrotate(t4e, 21))
	writeu32(state, 0, x0e)
	writeu32(state, 4, x0o)
	writeu32(state, 8, x1e)
	writeu32(state, 12, x1o)
	writeu32(state, 16, x2e)
	writeu32(state, 20, x2o)
	writeu32(state, 24, x3e)
	writeu32(state, 28, x3o)
	writeu32(state, 32, x4e)
	writeu32(state, 36, x4o)
end
-- END GENERATED

-- XORs a 64-bit little-endian lane read from `data` at `offset` into lane 0 of `state`.
local function xorLane0(state: buffer, data: buffer, offset: number)
	local e, o = toBi(readu32(data, offset), readu32(data, offset + 4))
	writeu32(state, 0, bxor(readu32(state, 0), e))
	writeu32(state, 4, bxor(readu32(state, 4), o))
end

-- Writes lane 0 of `state` as a 64-bit little-endian lane to `out` at `offset`.
local function writeLane0(state: buffer, out: buffer, offset: number)
	local lo, hi = fromBi(readu32(state, 0), readu32(state, 4))
	writeu32(out, offset, lo)
	writeu32(out, offset + 4, hi)
end

-- Absorbs `blocks` whole 8-byte blocks of `data`, starting at `offset`, into `state`.
local function absorbHashBlocks(state: buffer, data: buffer, offset: number, blocks: number)
	for at = offset, offset + (blocks - 1) * HASH_RATE, HASH_RATE do
		xorLane0(state, data, at)
		p12(state)
	end
end

-- Absorbs the final `remaining` (0..7) bytes with the SP 800-232 0x01 || 0* padding rule.
local function absorbHashFinal(state: buffer, data: buffer, offset: number, remaining: number)
	local work = WORK
	writef64(work, TAIL, 0)
	if remaining > 0 then
		buffer.copy(work, TAIL, data, offset, remaining)
	end
	buffer.writeu8(work, TAIL + remaining, 0x01)
	xorLane0(state, work, TAIL)
	p12(state)
end

-- Squeezes `length` bytes from `state` (rate 8 bytes) into `out`.
local function squeezeXof(state: buffer, out: buffer, length: number)
	if length == 0 then
		return
	end
	local offset = 0
	while offset + HASH_RATE < length do
		writeLane0(state, out, offset)
		p12(state)
		offset += HASH_RATE
	end
	local remaining = length - offset
	if remaining == HASH_RATE then
		writeLane0(state, out, offset)
	else
		writeLane0(state, WORK, TAIL)
		buffer.copy(out, offset, WORK, TAIL, remaining)
	end
end

local function loadState(
	state: buffer,
	x0e: number,
	x0o: number,
	x1e: number,
	x1o: number,
	x2e: number,
	x2o: number,
	x3e: number,
	x3o: number,
	x4e: number,
	x4o: number
)
	writeu32(state, 0, x0e)
	writeu32(state, 4, x0o)
	writeu32(state, 8, x1e)
	writeu32(state, 12, x1o)
	writeu32(state, 16, x2e)
	writeu32(state, 20, x2o)
	writeu32(state, 24, x3e)
	writeu32(state, 28, x3o)
	writeu32(state, 32, x4e)
	writeu32(state, 36, x4o)
end

local function resetHash256(state: buffer)
	loadState(
		state,
		HASH256_IV0_E,
		HASH256_IV0_O,
		HASH256_IV1_E,
		HASH256_IV1_O,
		HASH256_IV2_E,
		HASH256_IV2_O,
		HASH256_IV3_E,
		HASH256_IV3_O,
		HASH256_IV4_E,
		HASH256_IV4_O
	)
end

-- Computes the 32-byte Ascon-Hash256 digest of `message`.
local function hash256(message: buffer): buffer
	local work = WORK
	resetHash256(work)
	local size = buffer.len(message)
	local remaining = size % HASH_RATE
	local whole = size - remaining
	if whole > 0 then
		absorbHashBlocks(work, message, 0, whole // HASH_RATE)
	end
	absorbHashFinal(work, message, whole, remaining)

	local out = buffer.create(HASH_DIGEST_SIZE)
	writeLane0(work, out, 0)
	p12(work)
	writeLane0(work, out, 8)
	p12(work)
	writeLane0(work, out, 16)
	p12(work)
	writeLane0(work, out, 24)
	buffer.fill(work, 0, 0)
	return out
end

-- Computes `length` bytes of Ascon-XOF128 output for `message`.
local function xof128(message: buffer, length: number): buffer
	local work = WORK
	loadState(
		work,
		XOF128_IV0_E,
		XOF128_IV0_O,
		XOF128_IV1_E,
		XOF128_IV1_O,
		XOF128_IV2_E,
		XOF128_IV2_O,
		XOF128_IV3_E,
		XOF128_IV3_O,
		XOF128_IV4_E,
		XOF128_IV4_O
	)
	local size = buffer.len(message)
	local remaining = size % HASH_RATE
	local whole = size - remaining
	if whole > 0 then
		absorbHashBlocks(work, message, 0, whole // HASH_RATE)
	end
	absorbHashFinal(work, message, whole, remaining)

	local out = buffer.create(length)
	squeezeXof(work, out, length)
	buffer.fill(work, 0, 0)
	return out
end

-- Computes `length` bytes of Ascon-CXOF128 output for `message` and `customization`
-- (at most CXOF_CUSTOM_LIMIT bytes).
local function cxof128(message: buffer, length: number, customization: buffer): buffer
	local work = WORK
	loadState(
		work,
		CXOF128_IV0_E,
		CXOF128_IV0_O,
		CXOF128_IV1_E,
		CXOF128_IV1_O,
		CXOF128_IV2_E,
		CXOF128_IV2_O,
		CXOF128_IV3_E,
		CXOF128_IV3_O,
		CXOF128_IV4_E,
		CXOF128_IV4_O
	)
	-- SP 800-232: absorb 64-bit LE bit length of customization, then permute.
	local customSize = buffer.len(customization)
	local lenE, lenO = toBi(customSize * 8, 0)
	writeu32(work, 0, bxor(readu32(work, 0), lenE))
	writeu32(work, 4, bxor(readu32(work, 4), lenO))
	p12(work)

	-- Absorb customization bytes with 0x01 || 0* padding (even when empty).
	local customRem = customSize % HASH_RATE
	local customWhole = customSize - customRem
	if customWhole > 0 then
		absorbHashBlocks(work, customization, 0, customWhole // HASH_RATE)
	end
	absorbHashFinal(work, customization, customWhole, customRem)

	-- Absorb message bytes with 0x01 || 0* padding.
	local size = buffer.len(message)
	local remaining = size % HASH_RATE
	local whole = size - remaining
	if whole > 0 then
		absorbHashBlocks(work, message, 0, whole // HASH_RATE)
	end
	absorbHashFinal(work, message, whole, remaining)

	local out = buffer.create(length)
	squeezeXof(work, out, length)
	buffer.fill(work, 0, 0)
	return out
end

-- Streaming Ascon-Hash256 hasher -----------------------------------------------------------

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer,
	_pendingLength: number,
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

local function absorbStream(self: Hasher, data: buffer)
	local size = buffer.len(data)
	local pendingLength = self._pendingLength
	local offset = 0

	if pendingLength > 0 then
		local taken = math.min(HASH_RATE - pendingLength, size)
		buffer.copy(self._pending, pendingLength, data, 0, taken)
		pendingLength += taken
		if pendingLength < HASH_RATE then
			self._pendingLength = pendingLength
			return
		end
		xorLane0(self._state, self._pending, 0)
		p12(self._state)
		offset = taken
	end

	local blocks = (size - offset) // HASH_RATE
	if blocks > 0 then
		absorbHashBlocks(self._state, data, offset, blocks)
		offset += blocks * HASH_RATE
	end

	local remaining = size - offset
	if remaining > 0 then
		buffer.copy(self._pending, 0, data, offset, remaining)
	end
	self._pendingLength = remaining
end

function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	absorbStream(self, Input.bytes(message, "Hasher:update", "data"))
end

-- Returns the 32-byte digest of everything absorbed so far without altering the hasher.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local work = WORK
	buffer.copy(work, 0, self._state, 0, STATE_SIZE)
	absorbHashFinal(work, self._pending, 0, self._pendingLength)

	local out = buffer.create(HASH_DIGEST_SIZE)
	writeLane0(work, out, 0)
	p12(work)
	writeLane0(work, out, 8)
	p12(work)
	writeLane0(work, out, 16)
	p12(work)
	writeLane0(work, out, 24)
	buffer.fill(work, 0, 0)
	return out
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local function newHash256(): Hasher
	local state = buffer.create(STATE_SIZE)
	resetHash256(state)
	return setmetatable({
		_state = state,
		_pending = buffer.create(HASH_RATE),
		_pendingLength = 0,
	}, Hasher)
end

-- Ascon-AEAD128 ----------------------------------------------------------------------------

-- Initializes WORK with key (stored at KEY in bi32), nonce, and absorbs associated data
-- plus domain separation.
local function initAndAad(work: buffer, key: buffer, nonce: buffer, aad: buffer)
	local k0e, k0o = toBi(readu32(key, 0), readu32(key, 4))
	local k1e, k1o = toBi(readu32(key, 8), readu32(key, 12))
	local n0e, n0o = toBi(readu32(nonce, 0), readu32(nonce, 4))
	local n1e, n1o = toBi(readu32(nonce, 8), readu32(nonce, 12))

	writeu32(work, KEY, k0e)
	writeu32(work, KEY + 4, k0o)
	writeu32(work, KEY + 8, k1e)
	writeu32(work, KEY + 12, k1o)

	loadState(work, AEAD_IV_E, AEAD_IV_O, k0e, k0o, k1e, k1o, n0e, n0o, n1e, n1o)
	p12(work)

	writeu32(work, 24, bxor(readu32(work, 24), k0e))
	writeu32(work, 28, bxor(readu32(work, 28), k0o))
	writeu32(work, 32, bxor(readu32(work, 32), k1e))
	writeu32(work, 36, bxor(readu32(work, 36), k1o))

	local aadSize = buffer.len(aad)
	if aadSize > 0 then
		local rem = aadSize % AEAD_RATE
		local whole = aadSize - rem
		for at = 0, whole - AEAD_RATE, AEAD_RATE do
			local a0e, a0o = toBi(readu32(aad, at), readu32(aad, at + 4))
			local a1e, a1o = toBi(readu32(aad, at + 8), readu32(aad, at + 12))
			writeu32(work, 0, bxor(readu32(work, 0), a0e))
			writeu32(work, 4, bxor(readu32(work, 4), a0o))
			writeu32(work, 8, bxor(readu32(work, 8), a1e))
			writeu32(work, 12, bxor(readu32(work, 12), a1o))
			p8(work)
		end
		writef64(work, TAIL, 0)
		writef64(work, TAIL + 8, 0)
		if rem > 0 then
			buffer.copy(work, TAIL, aad, whole, rem)
		end
		buffer.writeu8(work, TAIL + rem, 0x01)
		local a0e, a0o = toBi(readu32(work, TAIL), readu32(work, TAIL + 4))
		local a1e, a1o = toBi(readu32(work, TAIL + 8), readu32(work, TAIL + 12))
		writeu32(work, 0, bxor(readu32(work, 0), a0e))
		writeu32(work, 4, bxor(readu32(work, 4), a0o))
		writeu32(work, 8, bxor(readu32(work, 8), a1e))
		writeu32(work, 12, bxor(readu32(work, 12), a1o))
		p8(work)
	end

	-- Domain separation: XOR 1 << 63 into x4.
	writeu32(work, 36, bxor(readu32(work, 36), DSEP_O))
end

local function finalizeAead(work: buffer)
	local k0e, k0o = readu32(work, KEY), readu32(work, KEY + 4)
	local k1e, k1o = readu32(work, KEY + 8), readu32(work, KEY + 12)
	writeu32(work, 16, bxor(readu32(work, 16), k0e))
	writeu32(work, 20, bxor(readu32(work, 20), k0o))
	writeu32(work, 24, bxor(readu32(work, 24), k1e))
	writeu32(work, 28, bxor(readu32(work, 28), k1o))
	p12(work)
	writeu32(work, 24, bxor(readu32(work, 24), k0e))
	writeu32(work, 28, bxor(readu32(work, 28), k0o))
	writeu32(work, 32, bxor(readu32(work, 32), k1e))
	writeu32(work, 36, bxor(readu32(work, 36), k1o))
end

-- Encrypts `plaintext` with a 16-byte key and 16-byte nonce, returning ciphertext || tag.
local function seal(key: buffer, nonce: buffer, plaintext: buffer, aad: buffer): buffer
	local work = WORK
	initAndAad(work, key, nonce, aad)

	local length = buffer.len(plaintext)
	local rem = length % AEAD_RATE
	local whole = length - rem
	local out = buffer.create(length + TAG_SIZE)

	for at = 0, whole - AEAD_RATE, AEAD_RATE do
		local p0e, p0o = toBi(readu32(plaintext, at), readu32(plaintext, at + 4))
		local p1e, p1o = toBi(readu32(plaintext, at + 8), readu32(plaintext, at + 12))
		local x0e, x0o = bxor(readu32(work, 0), p0e), bxor(readu32(work, 4), p0o)
		local x1e, x1o = bxor(readu32(work, 8), p1e), bxor(readu32(work, 12), p1o)
		writeu32(work, 0, x0e)
		writeu32(work, 4, x0o)
		writeu32(work, 8, x1e)
		writeu32(work, 12, x1o)
		local lo0, hi0 = fromBi(x0e, x0o)
		local lo1, hi1 = fromBi(x1e, x1o)
		writeu32(out, at, lo0)
		writeu32(out, at + 4, hi0)
		writeu32(out, at + 8, lo1)
		writeu32(out, at + 12, hi1)
		p8(work)
	end

	writef64(work, TAIL, 0)
	writef64(work, TAIL + 8, 0)
	if rem > 0 then
		buffer.copy(work, TAIL, plaintext, whole, rem)
	end
	buffer.writeu8(work, TAIL + rem, 0x01)
	local p0e, p0o = toBi(readu32(work, TAIL), readu32(work, TAIL + 4))
	local p1e, p1o = toBi(readu32(work, TAIL + 8), readu32(work, TAIL + 12))
	local x0e, x0o = bxor(readu32(work, 0), p0e), bxor(readu32(work, 4), p0o)
	local x1e, x1o = bxor(readu32(work, 8), p1e), bxor(readu32(work, 12), p1o)
	writeu32(work, 0, x0e)
	writeu32(work, 4, x0o)
	writeu32(work, 8, x1e)
	writeu32(work, 12, x1o)
	if rem > 0 then
		local lo0, hi0 = fromBi(x0e, x0o)
		local lo1, hi1 = fromBi(x1e, x1o)
		writeu32(work, TAIL, lo0)
		writeu32(work, TAIL + 4, hi0)
		writeu32(work, TAIL + 8, lo1)
		writeu32(work, TAIL + 12, hi1)
		buffer.copy(out, whole, work, TAIL, rem)
	end

	finalizeAead(work)
	local t0lo, t0hi = fromBi(readu32(work, 24), readu32(work, 28))
	local t1lo, t1hi = fromBi(readu32(work, 32), readu32(work, 36))
	writeu32(out, length, t0lo)
	writeu32(out, length + 4, t0hi)
	writeu32(out, length + 8, t1lo)
	writeu32(out, length + 12, t1hi)

	buffer.fill(work, 0, 0)
	return out
end

-- Verifies the tag before decrypting anything; returns nil on any authentication failure.
local function open(key: buffer, nonce: buffer, sealed: buffer, aad: buffer): buffer?
	local length = buffer.len(sealed) - TAG_SIZE
	if length < 0 then
		return nil
	end

	local work = WORK
	initAndAad(work, key, nonce, aad)
	buffer.copy(work, SAVED, work, 0, STATE_SIZE)

	local rem = length % AEAD_RATE
	local whole = length - rem

	-- Pass 1: authenticate ciphertext without producing plaintext.
	for at = 0, whole - AEAD_RATE, AEAD_RATE do
		local c0e, c0o = toBi(readu32(sealed, at), readu32(sealed, at + 4))
		local c1e, c1o = toBi(readu32(sealed, at + 8), readu32(sealed, at + 12))
		writeu32(work, 0, c0e)
		writeu32(work, 4, c0o)
		writeu32(work, 8, c1e)
		writeu32(work, 12, c1o)
		p8(work)
	end
	if rem == 0 then
		writeu32(work, 0, bxor(readu32(work, 0), 1))
	else
		-- Replace bytes [0..rem-1] with ciphertext and XOR 0x01 into byte [rem];
		-- bytes [rem+1..15] keep the state lane bytes unchanged.
		local lo0, hi0 = fromBi(readu32(work, 0), readu32(work, 4))
		local lo1, hi1 = fromBi(readu32(work, 8), readu32(work, 12))
		writeu32(work, TAIL, lo0)
		writeu32(work, TAIL + 4, hi0)
		writeu32(work, TAIL + 8, lo1)
		writeu32(work, TAIL + 12, hi1)
		buffer.copy(work, TAIL, sealed, whole, rem)
		buffer.writeu8(work, TAIL + rem, bxor(buffer.readu8(work, TAIL + rem), 0x01))
		local x0e, x0o = toBi(readu32(work, TAIL), readu32(work, TAIL + 4))
		local x1e, x1o = toBi(readu32(work, TAIL + 8), readu32(work, TAIL + 12))
		writeu32(work, 0, x0e)
		writeu32(work, 4, x0o)
		writeu32(work, 8, x1e)
		writeu32(work, 12, x1o)
	end

	finalizeAead(work)
	local t0e, t0o = toBi(readu32(sealed, length), readu32(sealed, length + 4))
	local t1e, t1o = toBi(readu32(sealed, length + 8), readu32(sealed, length + 12))
	local difference = bor(
		bxor(readu32(work, 24), t0e),
		bxor(readu32(work, 28), t0o),
		bxor(readu32(work, 32), t1e),
		bxor(readu32(work, 36), t1o)
	)

	-- Pass 2: decrypt only after the tag matches.
	local plaintext = nil
	if difference == 0 then
		plaintext = buffer.create(length)
		buffer.copy(work, 0, work, SAVED, STATE_SIZE)
		for at = 0, whole - AEAD_RATE, AEAD_RATE do
			local c0e, c0o = toBi(readu32(sealed, at), readu32(sealed, at + 4))
			local c1e, c1o = toBi(readu32(sealed, at + 8), readu32(sealed, at + 12))
			local p0lo, p0hi = fromBi(bxor(readu32(work, 0), c0e), bxor(readu32(work, 4), c0o))
			local p1lo, p1hi = fromBi(bxor(readu32(work, 8), c1e), bxor(readu32(work, 12), c1o))
			writeu32(plaintext, at, p0lo)
			writeu32(plaintext, at + 4, p0hi)
			writeu32(plaintext, at + 8, p1lo)
			writeu32(plaintext, at + 12, p1hi)
			writeu32(work, 0, c0e)
			writeu32(work, 4, c0o)
			writeu32(work, 8, c1e)
			writeu32(work, 12, c1o)
			p8(work)
		end
		if rem > 0 then
			local lo0, hi0 = fromBi(readu32(work, 0), readu32(work, 4))
			local lo1, hi1 = fromBi(readu32(work, 8), readu32(work, 12))
			writeu32(work, TAIL, lo0)
			writeu32(work, TAIL + 4, hi0)
			writeu32(work, TAIL + 8, lo1)
			writeu32(work, TAIL + 12, hi1)
			for i = 0, rem - 1 do
				buffer.writeu8(
					plaintext,
					whole + i,
					bxor(buffer.readu8(work, TAIL + i), buffer.readu8(sealed, whole + i))
				)
			end
		end
	end

	buffer.fill(work, 0, 0)
	return plaintext
end

return table.freeze({
	CXOF_CUSTOM_LIMIT = CXOF_CUSTOM_LIMIT,
	XOF_LENGTH_LIMIT = XOF_LENGTH_LIMIT,
	seal = seal,
	open = open,
	hash256 = hash256,
	newHash256 = newHash256,
	xof128 = xof128,
	cxof128 = cxof128,
	_work = WORK,
})

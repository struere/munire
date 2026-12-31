--!strict
--!native
--!optimize 2

-- ML-KEM (FIPS 203). Needs only Input and Sha3, so that a project can load key encapsulation
-- and one AEAD without the rest of Munire. The public tables come from `create`, which takes
-- the random source, so this module never requires the generator itself.
--
-- Transforms use exact integer doubles, 2,048 bytes a polynomial. Decoded keys
-- and sampled matrix entries use 16-bit slots until multiplication.
-- Reduction multiplies by a rounded reciprocal of q and rounds by adding and subtracting
-- 1.5 * 2^52. Nothing divides, takes a remainder of, branches on or indexes by a secret.
-- tools/gen_mlkem.py writes the transforms and packing kernels and proves their bounds.
local Input = require("./Input")
local Sha3 = require("./Sha3")

type Bytes = Input.Bytes

local band, bor, bxor, lshift, rshift, arshift =
	bit32.band, bit32.bor, bit32.bxor, bit32.lshift, bit32.rshift, bit32.arshift
local readf64, writef64 = buffer.readf64, buffer.writef64
local readu8, writeu8, readu16, writeu16 = buffer.readu8, buffer.writeu8, buffer.readu16, buffer.writeu16
local readu32, writeu32 = buffer.readu32, buffer.writeu32

local Q = 3329
local QINV = 1 / Q
local ROUND = 6755399441055744 -- 1.5 * 2^52
-- 2^d / q is exactly 2^d times QINV, so the bound in tools/gen_mlkem.py carries over.
local COMPRESS1 = 2 / Q
local COMPRESS4 = 16 / Q
local COMPRESS5 = 32 / Q
local COMPRESS10 = 1024 / Q
local COMPRESS11 = 2048 / Q
local POLY = 2048
-- A row of matrix entries sits last; each sampled entry may spill 14 bytes into the next,
-- and the last entry spills into the trailing 14 bytes, wiped with the workspace.
local SAMPLE_SPILL = 14

local spongeInto, xofSeed, xofFork = Sha3.spongeInto, Sha3.xofSeed, Sha3.xofFork
local sha3Ready, sha3Kernel = Sha3.ready, Sha3.kernel
local xofSqueezePublic, permute, xofWipe = Sha3.xofSqueezePublic, Sha3.permute, Sha3.xofWipe

-- Scratch for sampling and the fixed-size hash inputs. No operation yields, and each is
-- cleared before the call that used it returns. The seeded states hold rho and the noise
-- seed absorbed once, for every matrix entry and noise polynomial to start from.
local XOF_STATE = buffer.create(200)
local XOF_BLOCK = buffer.create(168)
local MATRIX_SEEDED = buffer.create(200)
local NOISE_SEEDED = buffer.create(200)
local NOISE_WORDS = buffer.create(192)
-- The input of G, then its output in the same place: K || r, or rho || sigma.
local SEEDS = buffer.create(64)
local MESSAGE = buffer.create(32)

-- The polynomials an operation works on, 6 to 11 KiB, in one buffer that the next operation may
-- use again. Only this weak table holds it between calls, so the garbage collector frees it.
-- Every operation makes its other buffers before it puts a secret here, clears what it used
-- before it returns, and never relies on finding zeros, since a script timeout can stop it.
local HELD: { buffer } = setmetatable({}, { __mode = "v" }) :: any
local function workspace(k: number): buffer
	local size = (k + 1) * POLY + k * 512 + SAMPLE_SPILL
	local held = HELD[1]
	if held and buffer.len(held) >= size then
		return held
	end
	local made = buffer.create(size)
	HELD[1] = made
	return made
end

-- BEGIN GENERATED: tools/gen_mlkem.py
local FORWARD_ZETAS = buffer.fromstring(
	"\0\0\0\0\0\128\114\64\0\0\0\0\0\16\114\64\0\0\0\0\0\176\116\64\0\0\0\0\0\0\49\64\0\0\0\0\0\192\129\192\0\0\0\0\0\56\130\64\0\0\0\0\0\64\133\192\0\0\0\0\0\144\139\192\0\0\0\0\0\0\83\192\0\0\0\0\0\148\152\192\0\0\0\0\0\148\153\64\0\0\0\0\0\152\134\64\0\0\0\0\0\68\144\192\0\0\0\0\0\48\145\64\0\0\0\0\0\236\148\64\0\0\0\0\0\180\146\64\0\0\0\0\0\4\144\192\0\0\0\0\0\4\150\64\0\0\0\0\0\216\132\192\0\0\0\0\0\0\72\192\0\0\0\0\0\32\109\64\0\0\0\0\0\16\151\64\0\0\0\0\0\112\144\192\0\0\0\0\0\232\147\192\0\0\0\0\0\160\135\64\0\0\0\0\0\84\146\192\0\0\0\0\0\160\115\192\0\0\0\0\0\112\113\192\0\0\0\0\0\176\113\192\0\0\0\0\0\80\132\64\0\0\0\0\0\32\149\192\0\0\0\0\0\104\153\192\0\0\0\0\0\204\153\64\0\0\0\0\0\224\128\192\0\0\0\0\0\16\152\192\0\0\0\0\0\0\76\64\0\0\0\0\0\128\137\192\0\0\0\0\0\192\131\64\0\0\0\0\0\40\151\192\0\0\0\0\0\192\141\64\0\0\0\0\0\212\150\64\0\0\0\0\0\16\132\192\0\0\0\0\0\4\145\192\0\0\0\0\0\0\125\192\0\0\0\0\0\128\64\64\0\0\0\0\0\88\141\64\0\0\0\0\0\232\143\192\0\0\0\0\0\224\139\192\0\0\0\0\0\104\141\192\0\0\0\0\0\212\148\64\0\0\0\0\0\160\148\64\0\0\0\0\0\24\150\192\0\0\0\0\0\232\134\64\0\0\0\0\0\0\143\192\0\0\0\0\0\192\112\64\0\0\0\0\0\8\132\64\0\0\0\0\0\72\150\64\0\0\0\0\0\144\143\192\0\0\0\0\0\108\150\64\0\0\0\0\0\192\152\64\0\0\0\0\0\28\144\192\0\0\0\0\0\48\148\192\0\0\0\0\0\64\91\192\0\0\0\0\0\76\147\192\0\0\0\0\0\56\137\64\0\0\0\0\0\64\124\64\0\0\0\0\0\112\119\64\0\0\0\0\0\96\136\192\0\0\0\0\0\92\147\192\0\0\0\0\0\180\153\64\0\0\0\0\0\184\128\64\0\0\0\0\0\120\150\64\0\0\0\0\0\208\124\192\0\0\0\0\0\156\144\64\0\0\0\0\0\240\115\64\0\0\0\0\0\96\129\192\0\0\0\0\0\168\135\64\0\0\0\0\0\240\123\192\0\0\0\0\0\248\151\64\0\0\0\0\0\248\140\192\0\0\0\0\0\56\147\192\0\0\0\0\0\136\129\64\0\0\0\0\0\248\138\192\0\0\0\0\0\248\134\192\0\0\0\0\0\64\141\192\0\0\0\0\0\80\133\192\0\0\0\0\0\64\134\192\0\0\0\0\0\104\128\192\0\0\0\0\0\16\145\64\0\0\0\0\0\48\121\64\0\0\0\0\0\8\144\64\0\0\0\0\0\32\124\192\0\0\0\0\0\36\151\64\0\0\0\0\0\64\132\64\0\0\0\0\0\220\145\64\0\0\0\0\0\108\146\192\0\0\0\0\0\80\129\192\0\0\0\0\0\176\139\64\0\0\0\0\0\44\149\192\0\0\0\0\0\184\138\192\0\0\0\0\0\96\107\192\0\0\0\0\0\28\153\192\0\0\0\0\0\240\146\64\0\0\0\0\0\188\150\192\0\0\0\0\0\20\144\64\0\0\0\0\0\168\137\64\0\0\0\0\0\44\147\64\0\0\0\0\0\112\140\64\0\0\0\0\0\12\147\192\0\0\0\0\0\160\120\192\0\0\0\0\0\168\139\64\0\0\0\0\0\92\146\192"
)
local INVERSE_ZETAS = buffer.fromstring(
	"\0\0\0\0\0\92\146\192\0\0\0\0\0\168\139\64\0\0\0\0\0\160\120\192\0\0\0\0\0\12\147\192\0\0\0\0\0\112\140\64\0\0\0\0\0\44\147\64\0\0\0\0\0\168\137\64\0\0\0\0\0\20\144\64\0\0\0\0\0\188\150\192\0\0\0\0\0\240\146\64\0\0\0\0\0\28\153\192\0\0\0\0\0\96\107\192\0\0\0\0\0\184\138\192\0\0\0\0\0\44\149\192\0\0\0\0\0\176\139\64\0\0\0\0\0\80\129\192\0\0\0\0\0\108\146\192\0\0\0\0\0\220\145\64\0\0\0\0\0\64\132\64\0\0\0\0\0\36\151\64\0\0\0\0\0\32\124\192\0\0\0\0\0\8\144\64\0\0\0\0\0\48\121\64\0\0\0\0\0\16\145\64\0\0\0\0\0\104\128\192\0\0\0\0\0\64\134\192\0\0\0\0\0\80\133\192\0\0\0\0\0\64\141\192\0\0\0\0\0\248\134\192\0\0\0\0\0\248\138\192\0\0\0\0\0\136\129\64\0\0\0\0\0\56\147\192\0\0\0\0\0\248\140\192\0\0\0\0\0\248\151\64\0\0\0\0\0\240\123\192\0\0\0\0\0\168\135\64\0\0\0\0\0\96\129\192\0\0\0\0\0\240\115\64\0\0\0\0\0\156\144\64\0\0\0\0\0\208\124\192\0\0\0\0\0\120\150\64\0\0\0\0\0\184\128\64\0\0\0\0\0\180\153\64\0\0\0\0\0\92\147\192\0\0\0\0\0\96\136\192\0\0\0\0\0\112\119\64\0\0\0\0\0\64\124\64\0\0\0\0\0\56\137\64\0\0\0\0\0\76\147\192\0\0\0\0\0\64\91\192\0\0\0\0\0\48\148\192\0\0\0\0\0\28\144\192\0\0\0\0\0\192\152\64\0\0\0\0\0\108\150\64\0\0\0\0\0\144\143\192\0\0\0\0\0\72\150\64\0\0\0\0\0\8\132\64\0\0\0\0\0\192\112\64\0\0\0\0\0\0\143\192\0\0\0\0\0\232\134\64\0\0\0\0\0\24\150\192\0\0\0\0\0\160\148\64\0\0\0\0\0\212\148\64\0\0\0\0\0\104\141\192\0\0\0\0\0\224\139\192\0\0\0\0\0\232\143\192\0\0\0\0\0\88\141\64\0\0\0\0\0\128\64\64\0\0\0\0\0\0\125\192\0\0\0\0\0\4\145\192\0\0\0\0\0\16\132\192\0\0\0\0\0\212\150\64\0\0\0\0\0\192\141\64\0\0\0\0\0\40\151\192\0\0\0\0\0\192\131\64\0\0\0\0\0\128\137\192\0\0\0\0\0\0\76\64\0\0\0\0\0\16\152\192\0\0\0\0\0\224\128\192\0\0\0\0\0\204\153\64\0\0\0\0\0\104\153\192\0\0\0\0\0\32\149\192\0\0\0\0\0\80\132\64\0\0\0\0\0\176\113\192\0\0\0\0\0\112\113\192\0\0\0\0\0\160\115\192\0\0\0\0\0\84\146\192\0\0\0\0\0\160\135\64\0\0\0\0\0\232\147\192\0\0\0\0\0\112\144\192\0\0\0\0\0\16\151\64\0\0\0\0\0\32\109\64\0\0\0\0\0\0\72\192\0\0\0\0\0\216\132\192\0\0\0\0\0\4\150\64\0\0\0\0\0\4\144\192\0\0\0\0\0\180\146\64\0\0\0\0\0\236\148\64\0\0\0\0\0\48\145\64\0\0\0\0\0\68\144\192\0\0\0\0\0\152\134\64\0\0\0\0\0\148\153\64\0\0\0\0\0\148\152\192\0\0\0\0\0\0\83\192\0\0\0\0\0\144\139\192\0\0\0\0\0\64\133\192\0\0\0\0\0\56\130\64\0\0\0\0\0\192\129\192\0\0\0\0\0\0\49\64\0\0\0\0\0\176\116\64\0\0\0\0\0\16\114\64\0\0\0\0\0\128\114\64"
)
-- 17^(2 BitRev7(i) + 1) for even i. The odd pair that follows uses its negation.
local GAMMAS = buffer.fromstring(
	"\0\0\0\0\0\0\49\64\0\0\0\0\0\192\129\192\0\0\0\0\0\56\130\64\0\0\0\0\0\64\133\192\0\0\0\0\0\148\153\64\0\0\0\0\0\152\134\64\0\0\0\0\0\68\144\192\0\0\0\0\0\48\145\64\0\0\0\0\0\4\150\64\0\0\0\0\0\216\132\192\0\0\0\0\0\0\72\192\0\0\0\0\0\32\109\64\0\0\0\0\0\160\135\64\0\0\0\0\0\84\146\192\0\0\0\0\0\160\115\192\0\0\0\0\0\112\113\192\0\0\0\0\0\104\153\192\0\0\0\0\0\204\153\64\0\0\0\0\0\224\128\192\0\0\0\0\0\16\152\192\0\0\0\0\0\40\151\192\0\0\0\0\0\192\141\64\0\0\0\0\0\212\150\64\0\0\0\0\0\16\132\192\0\0\0\0\0\88\141\64\0\0\0\0\0\232\143\192\0\0\0\0\0\224\139\192\0\0\0\0\0\104\141\192\0\0\0\0\0\232\134\64\0\0\0\0\0\0\143\192\0\0\0\0\0\192\112\64\0\0\0\0\0\8\132\64\0\0\0\0\0\192\152\64\0\0\0\0\0\28\144\192\0\0\0\0\0\48\148\192\0\0\0\0\0\64\91\192\0\0\0\0\0\112\119\64\0\0\0\0\0\96\136\192\0\0\0\0\0\92\147\192\0\0\0\0\0\180\153\64\0\0\0\0\0\156\144\64\0\0\0\0\0\240\115\64\0\0\0\0\0\96\129\192\0\0\0\0\0\168\135\64\0\0\0\0\0\56\147\192\0\0\0\0\0\136\129\64\0\0\0\0\0\248\138\192\0\0\0\0\0\248\134\192\0\0\0\0\0\104\128\192\0\0\0\0\0\16\145\64\0\0\0\0\0\48\121\64\0\0\0\0\0\8\144\64\0\0\0\0\0\220\145\64\0\0\0\0\0\108\146\192\0\0\0\0\0\80\129\192\0\0\0\0\0\176\139\64\0\0\0\0\0\28\153\192\0\0\0\0\0\240\146\64\0\0\0\0\0\188\150\192\0\0\0\0\0\20\144\64\0\0\0\0\0\12\147\192\0\0\0\0\0\160\120\192\0\0\0\0\0\168\139\64\0\0\0\0\0\92\146\192"
)

-- Algorithm 9 in two passes over registers. The first applies the four layers whose
-- pairs are 16 coefficients apart, the second the three layers within each run of 16.
-- Inputs at most 4096 in magnitude, outputs reduced to [-1664, 1664].
local function ntt(f: buffer, base: number)
	for j = base, base + 120, 8 do
		local t
		local c0 = readf64(f, j + 0)
		t = readf64(f, j + 1024) * -1600
		local c8 = c0 - t
		c0 += t
		local c1 = readf64(f, j + 128)
		t = readf64(f, j + 1152) * -1600
		local c9 = c1 - t
		c1 += t
		local c2 = readf64(f, j + 256)
		t = readf64(f, j + 1280) * -1600
		local c10 = c2 - t
		c2 += t
		local c3 = readf64(f, j + 384)
		t = readf64(f, j + 1408) * -1600
		local c11 = c3 - t
		c3 += t
		local c4 = readf64(f, j + 512)
		t = readf64(f, j + 1536) * -1600
		local c12 = c4 - t
		c4 += t
		local c5 = readf64(f, j + 640)
		t = readf64(f, j + 1664) * -1600
		local c13 = c5 - t
		c5 += t
		local c6 = readf64(f, j + 768)
		t = readf64(f, j + 1792) * -1600
		local c14 = c6 - t
		c6 += t
		local c7 = readf64(f, j + 896)
		t = readf64(f, j + 1920) * -1600
		local c15 = c7 - t
		c7 += t
		t = c4 * -749
		c4 = c0 - t
		c0 += t
		t = c5 * -749
		c5 = c1 - t
		c1 += t
		t = c6 * -749
		c6 = c2 - t
		c2 += t
		t = c7 * -749
		c7 = c3 - t
		c3 += t
		do
			t = c2 * -687
			local e0 = c0 + t
			local v0 = c1 * 1062 + c3 * -543
			local r0 = e0 + v0
			r0 -= (r0 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 0, r0)
			local r1 = e0 - v0
			r1 -= (r1 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 128, r1)
			local e1 = c0 - t
			local v1 = c1 * -1410 + c3 * 69
			local r2 = e1 + v1
			r2 -= (r2 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 256, r2)
			local r3 = e1 - v1
			r3 -= (r3 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 384, r3)
		end
		do
			t = c6 * 630
			local e0 = c4 + t
			local v0 = c5 * 193 + c7 * -1583
			local r4 = e0 + v0
			r4 -= (r4 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 512, r4)
			local r5 = e0 - v0
			r5 -= (r5 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 640, r5)
			local e1 = c4 - t
			local v1 = c5 * 797 + c7 * 569
			local r6 = e1 + v1
			r6 -= (r6 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 768, r6)
			local r7 = e1 - v1
			r7 -= (r7 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 896, r7)
		end
		t = c12 * -40
		c12 = c8 - t
		c8 += t
		t = c13 * -40
		c13 = c9 - t
		c9 += t
		t = c14 * -40
		c14 = c10 - t
		c10 += t
		t = c15 * -40
		c15 = c11 - t
		c11 += t
		do
			t = c10 * -1432
			local e0 = c8 + t
			local v0 = c9 * -543 + c11 * -1410
			local r8 = e0 + v0
			r8 -= (r8 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1024, r8)
			local r9 = e0 - v0
			r9 -= (r9 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1152, r9)
			local e1 = c8 - t
			local v1 = c9 * -69 + c11 * 1062
			local r10 = e1 + v1
			r10 -= (r10 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1280, r10)
			local r11 = e1 - v1
			r11 -= (r11 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1408, r11)
		end
		do
			t = c14 * 848
			local e0 = c12 + t
			local v0 = c13 * 569 + c15 * -193
			local r12 = e0 + v0
			r12 -= (r12 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1536, r12)
			local r13 = e0 - v0
			r13 -= (r13 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1664, r13)
			local e1 = c12 - t
			local v1 = c13 * -1583 + c15 * 797
			local r14 = e1 + v1
			r14 -= (r14 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1792, r14)
			local r15 = e1 - v1
			r15 -= (r15 * QINV + ROUND - ROUND) * Q
			writef64(f, j + 1920, r15)
		end
	end
	local zetas = FORWARD_ZETAS
	for at = 0, 15 do
		local j = base + at * 128
		local z = at * 56
		local c0 = readf64(f, j + 0)
		local c1 = readf64(f, j + 8)
		local c2 = readf64(f, j + 16)
		local c3 = readf64(f, j + 24)
		local c4 = readf64(f, j + 32)
		local c5 = readf64(f, j + 40)
		local c6 = readf64(f, j + 48)
		local c7 = readf64(f, j + 56)
		local c8 = readf64(f, j + 64)
		local c9 = readf64(f, j + 72)
		local c10 = readf64(f, j + 80)
		local c11 = readf64(f, j + 88)
		local c12 = readf64(f, j + 96)
		local c13 = readf64(f, j + 104)
		local c14 = readf64(f, j + 112)
		local c15 = readf64(f, j + 120)
		local t, zeta
		zeta = readf64(zetas, z + 0)
		t = c8 * zeta
		c8 = c0 - t
		c0 += t
		t = c9 * zeta
		c9 = c1 - t
		c1 += t
		t = c10 * zeta
		c10 = c2 - t
		c2 += t
		t = c11 * zeta
		c11 = c3 - t
		c3 += t
		t = c12 * zeta
		c12 = c4 - t
		c4 += t
		t = c13 * zeta
		c13 = c5 - t
		c5 += t
		t = c14 * zeta
		c14 = c6 - t
		c6 += t
		t = c15 * zeta
		c15 = c7 - t
		c7 += t
		zeta = readf64(zetas, z + 8)
		t = c4 * zeta
		c4 = c0 - t
		c0 += t
		t = c5 * zeta
		c5 = c1 - t
		c1 += t
		t = c6 * zeta
		c6 = c2 - t
		c2 += t
		t = c7 * zeta
		c7 = c3 - t
		c3 += t
		zeta = readf64(zetas, z + 16)
		t = c12 * zeta
		c12 = c8 - t
		c8 += t
		t = c13 * zeta
		c13 = c9 - t
		c9 += t
		t = c14 * zeta
		c14 = c10 - t
		c10 += t
		t = c15 * zeta
		c15 = c11 - t
		c11 += t
		zeta = readf64(zetas, z + 24)
		t = c2 * zeta
		c2 = c0 - t
		c0 += t
		t = c3 * zeta
		c3 = c1 - t
		c1 += t
		zeta = readf64(zetas, z + 32)
		t = c6 * zeta
		c6 = c4 - t
		c4 += t
		t = c7 * zeta
		c7 = c5 - t
		c5 += t
		zeta = readf64(zetas, z + 40)
		t = c10 * zeta
		c10 = c8 - t
		c8 += t
		t = c11 * zeta
		c11 = c9 - t
		c9 += t
		zeta = readf64(zetas, z + 48)
		t = c14 * zeta
		c14 = c12 - t
		c12 += t
		t = c15 * zeta
		c15 = c13 - t
		c13 += t
		c0 -= (c0 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 0, c0)
		c1 -= (c1 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 8, c1)
		c2 -= (c2 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 16, c2)
		c3 -= (c3 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 24, c3)
		c4 -= (c4 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 32, c4)
		c5 -= (c5 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 40, c5)
		c6 -= (c6 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 48, c6)
		c7 -= (c7 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 56, c7)
		c8 -= (c8 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 64, c8)
		c9 -= (c9 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 72, c9)
		c10 -= (c10 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 80, c10)
		c11 -= (c11 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 88, c11)
		c12 -= (c12 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 96, c12)
		c13 -= (c13 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 104, c13)
		c14 -= (c14 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 112, c14)
		c15 -= (c15 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 120, c15)
	end
end

-- Algorithm 10 in the same two passes, in reverse, with the final multiplication by
-- 128^-1 = 3303 folded into the last layer. Inputs below 2^48 in magnitude,
-- outputs reduced to [-1664, 1664].
local function intt(f: buffer, base: number)
	local zetas = INVERSE_ZETAS
	for at = 0, 15 do
		local j = base + at * 128
		local z = at * 56
		local c0 = readf64(f, j + 0)
		c0 -= (c0 * QINV + ROUND - ROUND) * Q
		local c1 = readf64(f, j + 8)
		c1 -= (c1 * QINV + ROUND - ROUND) * Q
		local c2 = readf64(f, j + 16)
		c2 -= (c2 * QINV + ROUND - ROUND) * Q
		local c3 = readf64(f, j + 24)
		c3 -= (c3 * QINV + ROUND - ROUND) * Q
		local c4 = readf64(f, j + 32)
		c4 -= (c4 * QINV + ROUND - ROUND) * Q
		local c5 = readf64(f, j + 40)
		c5 -= (c5 * QINV + ROUND - ROUND) * Q
		local c6 = readf64(f, j + 48)
		c6 -= (c6 * QINV + ROUND - ROUND) * Q
		local c7 = readf64(f, j + 56)
		c7 -= (c7 * QINV + ROUND - ROUND) * Q
		local c8 = readf64(f, j + 64)
		c8 -= (c8 * QINV + ROUND - ROUND) * Q
		local c9 = readf64(f, j + 72)
		c9 -= (c9 * QINV + ROUND - ROUND) * Q
		local c10 = readf64(f, j + 80)
		c10 -= (c10 * QINV + ROUND - ROUND) * Q
		local c11 = readf64(f, j + 88)
		c11 -= (c11 * QINV + ROUND - ROUND) * Q
		local c12 = readf64(f, j + 96)
		c12 -= (c12 * QINV + ROUND - ROUND) * Q
		local c13 = readf64(f, j + 104)
		c13 -= (c13 * QINV + ROUND - ROUND) * Q
		local c14 = readf64(f, j + 112)
		c14 -= (c14 * QINV + ROUND - ROUND) * Q
		local c15 = readf64(f, j + 120)
		c15 -= (c15 * QINV + ROUND - ROUND) * Q
		local t, zeta
		zeta = readf64(zetas, z + 0)
		t = c0
		c0 = t + c2
		c2 = (c2 - t) * zeta
		t = c1
		c1 = t + c3
		c3 = (c3 - t) * zeta
		zeta = readf64(zetas, z + 8)
		t = c4
		c4 = t + c6
		c6 = (c6 - t) * zeta
		t = c5
		c5 = t + c7
		c7 = (c7 - t) * zeta
		zeta = readf64(zetas, z + 16)
		t = c8
		c8 = t + c10
		c10 = (c10 - t) * zeta
		t = c9
		c9 = t + c11
		c11 = (c11 - t) * zeta
		zeta = readf64(zetas, z + 24)
		t = c12
		c12 = t + c14
		c14 = (c14 - t) * zeta
		t = c13
		c13 = t + c15
		c15 = (c15 - t) * zeta
		zeta = readf64(zetas, z + 32)
		t = c0
		c0 = t + c4
		c4 = (c4 - t) * zeta
		t = c1
		c1 = t + c5
		c5 = (c5 - t) * zeta
		t = c2
		c2 = t + c6
		c6 = (c6 - t) * zeta
		t = c3
		c3 = t + c7
		c7 = (c7 - t) * zeta
		zeta = readf64(zetas, z + 40)
		t = c8
		c8 = t + c12
		c12 = (c12 - t) * zeta
		t = c9
		c9 = t + c13
		c13 = (c13 - t) * zeta
		t = c10
		c10 = t + c14
		c14 = (c14 - t) * zeta
		t = c11
		c11 = t + c15
		c15 = (c15 - t) * zeta
		zeta = readf64(zetas, z + 48)
		t = c0
		c0 = t + c8
		c8 = (c8 - t) * zeta
		t = c1
		c1 = t + c9
		c9 = (c9 - t) * zeta
		t = c2
		c2 = t + c10
		c10 = (c10 - t) * zeta
		t = c3
		c3 = t + c11
		c11 = (c11 - t) * zeta
		t = c4
		c4 = t + c12
		c12 = (c12 - t) * zeta
		t = c5
		c5 = t + c13
		c13 = (c13 - t) * zeta
		t = c6
		c6 = t + c14
		c14 = (c14 - t) * zeta
		t = c7
		c7 = t + c15
		c15 = (c15 - t) * zeta
		writef64(f, j + 0, c0)
		writef64(f, j + 8, c1)
		writef64(f, j + 16, c2)
		writef64(f, j + 24, c3)
		writef64(f, j + 32, c4)
		writef64(f, j + 40, c5)
		writef64(f, j + 48, c6)
		writef64(f, j + 56, c7)
		writef64(f, j + 64, c8)
		writef64(f, j + 72, c9)
		writef64(f, j + 80, c10)
		writef64(f, j + 88, c11)
		writef64(f, j + 96, c12)
		writef64(f, j + 104, c13)
		writef64(f, j + 112, c14)
		writef64(f, j + 120, c15)
	end
	for j = base, base + 120, 8 do
		local c0 = readf64(f, j + 0)
		c0 -= (c0 * QINV + ROUND - ROUND) * Q
		local c1 = readf64(f, j + 128)
		c1 -= (c1 * QINV + ROUND - ROUND) * Q
		local c2 = readf64(f, j + 256)
		c2 -= (c2 * QINV + ROUND - ROUND) * Q
		local c3 = readf64(f, j + 384)
		c3 -= (c3 * QINV + ROUND - ROUND) * Q
		local c4 = readf64(f, j + 512)
		c4 -= (c4 * QINV + ROUND - ROUND) * Q
		local c5 = readf64(f, j + 640)
		c5 -= (c5 * QINV + ROUND - ROUND) * Q
		local c6 = readf64(f, j + 768)
		c6 -= (c6 * QINV + ROUND - ROUND) * Q
		local c7 = readf64(f, j + 896)
		c7 -= (c7 * QINV + ROUND - ROUND) * Q
		local c8 = readf64(f, j + 1024)
		c8 -= (c8 * QINV + ROUND - ROUND) * Q
		local c9 = readf64(f, j + 1152)
		c9 -= (c9 * QINV + ROUND - ROUND) * Q
		local c10 = readf64(f, j + 1280)
		c10 -= (c10 * QINV + ROUND - ROUND) * Q
		local c11 = readf64(f, j + 1408)
		c11 -= (c11 * QINV + ROUND - ROUND) * Q
		local c12 = readf64(f, j + 1536)
		c12 -= (c12 * QINV + ROUND - ROUND) * Q
		local c13 = readf64(f, j + 1664)
		c13 -= (c13 * QINV + ROUND - ROUND) * Q
		local c14 = readf64(f, j + 1792)
		c14 -= (c14 * QINV + ROUND - ROUND) * Q
		local c15 = readf64(f, j + 1920)
		c15 -= (c15 * QINV + ROUND - ROUND) * Q
		local t
		t = c0
		c0 = t + c1
		c1 = (c1 - t) * -1583
		t = c2
		c2 = t + c3
		c3 = (c3 - t) * 569
		t = c4
		c4 = t + c5
		c5 = (c5 - t) * -69
		t = c6
		c6 = t + c7
		c7 = (c7 - t) * -543
		t = c8
		c8 = t + c9
		c9 = (c9 - t) * 797
		t = c10
		c10 = t + c11
		c11 = (c11 - t) * 193
		t = c12
		c12 = t + c13
		c13 = (c13 - t) * -1410
		t = c14
		c14 = t + c15
		c15 = (c15 - t) * 1062
		t = c0
		c0 = t + c2
		c2 = (c2 - t) * 848
		t = c1
		c1 = t + c3
		c3 = (c3 - t) * 848
		t = c4
		c4 = t + c6
		c6 = (c6 - t) * -1432
		t = c5
		c5 = t + c7
		c7 = (c7 - t) * -1432
		t = c8
		c8 = t + c10
		c10 = (c10 - t) * 630
		t = c9
		c9 = t + c11
		c11 = (c11 - t) * 630
		t = c12
		c12 = t + c14
		c14 = (c14 - t) * -687
		t = c13
		c13 = t + c15
		c15 = (c15 - t) * -687
		t = c0
		c0 = t + c4
		c4 = (c4 - t) * -40
		t = c1
		c1 = t + c5
		c5 = (c5 - t) * -40
		t = c2
		c2 = t + c6
		c6 = (c6 - t) * -40
		t = c3
		c3 = t + c7
		c7 = (c7 - t) * -40
		t = c8
		c8 = t + c12
		c12 = (c12 - t) * -749
		t = c9
		c9 = t + c13
		c13 = (c13 - t) * -749
		t = c10
		c10 = t + c14
		c14 = (c14 - t) * -749
		t = c11
		c11 = t + c15
		c15 = (c15 - t) * -749
		t = c0
		c0 = (t + c8) * -26
		c8 = (c8 - t) * 1652
		c0 -= (c0 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 0, c0)
		c8 -= (c8 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1024, c8)
		t = c1
		c1 = (t + c9) * -26
		c9 = (c9 - t) * 1652
		c1 -= (c1 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 128, c1)
		c9 -= (c9 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1152, c9)
		t = c2
		c2 = (t + c10) * -26
		c10 = (c10 - t) * 1652
		c2 -= (c2 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 256, c2)
		c10 -= (c10 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1280, c10)
		t = c3
		c3 = (t + c11) * -26
		c11 = (c11 - t) * 1652
		c3 -= (c3 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 384, c3)
		c11 -= (c11 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1408, c11)
		t = c4
		c4 = (t + c12) * -26
		c12 = (c12 - t) * 1652
		c4 -= (c4 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 512, c4)
		c12 -= (c12 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1536, c12)
		t = c5
		c5 = (t + c13) * -26
		c13 = (c13 - t) * 1652
		c5 -= (c5 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 640, c5)
		c13 -= (c13 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1664, c13)
		t = c6
		c6 = (t + c14) * -26
		c14 = (c14 - t) * 1652
		c6 -= (c6 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 768, c6)
		c14 -= (c14 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1792, c14)
		c7 -= (c7 * QINV + ROUND - ROUND) * Q
		c15 -= (c15 * QINV + ROUND - ROUND) * Q
		t = c7
		c7 = (t + c15) * -26
		c15 = (c15 - t) * 1652
		c7 -= (c7 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 896, c7)
		c15 -= (c15 * QINV + ROUND - ROUND) * Q
		writef64(f, j + 1920, c15)
	end
end

-- Add Decompress_1(ByteDecode_1(m)) to f, 1665 for each set bit.
local function addMessage(f: buffer, base: number, m: buffer)
	for i = 0, 31 do
		local byte, j = readu8(m, i), base + i * 64
		writef64(f, j + 0, readf64(f, j + 0) + band(byte, 1) * 1665)
		writef64(f, j + 8, readf64(f, j + 8) + band(rshift(byte, 1), 1) * 1665)
		writef64(f, j + 16, readf64(f, j + 16) + band(rshift(byte, 2), 1) * 1665)
		writef64(f, j + 24, readf64(f, j + 24) + band(rshift(byte, 3), 1) * 1665)
		writef64(f, j + 32, readf64(f, j + 32) + band(rshift(byte, 4), 1) * 1665)
		writef64(f, j + 40, readf64(f, j + 40) + band(rshift(byte, 5), 1) * 1665)
		writef64(f, j + 48, readf64(f, j + 48) + band(rshift(byte, 6), 1) * 1665)
		writef64(f, j + 56, readf64(f, j + 56) + band(rshift(byte, 7), 1) * 1665)
	end
end

-- ByteEncode_1(Compress_1(v - product)), with no intermediate polynomial.
local function compressMessage(m: buffer, f: buffer, v: number, product: number)
	for i = 0, 31 do
		local j, h = v + i * 64, product + i * 64
		local x0 = readf64(f, j + 0) - readf64(f, h + 0)
		local c0 = band(x0 * COMPRESS1 + ROUND - ROUND, 1)
		local x1 = readf64(f, j + 8) - readf64(f, h + 8)
		local c1 = band(x1 * COMPRESS1 + ROUND - ROUND, 1)
		local x2 = readf64(f, j + 16) - readf64(f, h + 16)
		local c2 = band(x2 * COMPRESS1 + ROUND - ROUND, 1)
		local x3 = readf64(f, j + 24) - readf64(f, h + 24)
		local c3 = band(x3 * COMPRESS1 + ROUND - ROUND, 1)
		local x4 = readf64(f, j + 32) - readf64(f, h + 32)
		local c4 = band(x4 * COMPRESS1 + ROUND - ROUND, 1)
		local x5 = readf64(f, j + 40) - readf64(f, h + 40)
		local c5 = band(x5 * COMPRESS1 + ROUND - ROUND, 1)
		local x6 = readf64(f, j + 48) - readf64(f, h + 48)
		local c6 = band(x6 * COMPRESS1 + ROUND - ROUND, 1)
		local x7 = readf64(f, j + 56) - readf64(f, h + 56)
		local c7 = band(x7 * COMPRESS1 + ROUND - ROUND, 1)
		writeu8(
			m,
			i,
			bor(
				c0,
				lshift(c1, 1),
				lshift(c2, 2),
				lshift(c3, 3),
				lshift(c4, 4),
				lshift(c5, 5),
				lshift(c6, 6),
				lshift(c7, 7)
			)
		)
	end
end

-- Algorithm 11, accumulating eight coefficient pairs per group.
local function multiplyAdd(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)
	local gammas = GAMMAS
	for i = 0, 15 do
		local x, y, h = aAt + i * 32, bAt + i * 128, accAt + i * 128
		do
			local gamma = readf64(gammas, i * 32 + 0)
			do
				local a0, a1 = readu16(a, x + 0), readu16(a, x + 2)
				local b0, b1 = readf64(b, y + 0), readf64(b, y + 8)
				writef64(acc, h + 0, readf64(acc, h + 0) + a0 * b0 + a1 * b1 * gamma)
				writef64(acc, h + 8, readf64(acc, h + 8) + a0 * b1 + a1 * b0)
			end
			do
				local a0, a1 = readu16(a, x + 4), readu16(a, x + 6)
				local b0, b1 = readf64(b, y + 16), readf64(b, y + 24)
				writef64(acc, h + 16, readf64(acc, h + 16) + a0 * b0 - a1 * b1 * gamma)
				writef64(acc, h + 24, readf64(acc, h + 24) + a0 * b1 + a1 * b0)
			end
		end
		do
			local gamma = readf64(gammas, i * 32 + 8)
			do
				local a0, a1 = readu16(a, x + 8), readu16(a, x + 10)
				local b0, b1 = readf64(b, y + 32), readf64(b, y + 40)
				writef64(acc, h + 32, readf64(acc, h + 32) + a0 * b0 + a1 * b1 * gamma)
				writef64(acc, h + 40, readf64(acc, h + 40) + a0 * b1 + a1 * b0)
			end
			do
				local a0, a1 = readu16(a, x + 12), readu16(a, x + 14)
				local b0, b1 = readf64(b, y + 48), readf64(b, y + 56)
				writef64(acc, h + 48, readf64(acc, h + 48) + a0 * b0 - a1 * b1 * gamma)
				writef64(acc, h + 56, readf64(acc, h + 56) + a0 * b1 + a1 * b0)
			end
		end
		do
			local gamma = readf64(gammas, i * 32 + 16)
			do
				local a0, a1 = readu16(a, x + 16), readu16(a, x + 18)
				local b0, b1 = readf64(b, y + 64), readf64(b, y + 72)
				writef64(acc, h + 64, readf64(acc, h + 64) + a0 * b0 + a1 * b1 * gamma)
				writef64(acc, h + 72, readf64(acc, h + 72) + a0 * b1 + a1 * b0)
			end
			do
				local a0, a1 = readu16(a, x + 20), readu16(a, x + 22)
				local b0, b1 = readf64(b, y + 80), readf64(b, y + 88)
				writef64(acc, h + 80, readf64(acc, h + 80) + a0 * b0 - a1 * b1 * gamma)
				writef64(acc, h + 88, readf64(acc, h + 88) + a0 * b1 + a1 * b0)
			end
		end
		do
			local gamma = readf64(gammas, i * 32 + 24)
			do
				local a0, a1 = readu16(a, x + 24), readu16(a, x + 26)
				local b0, b1 = readf64(b, y + 96), readf64(b, y + 104)
				writef64(acc, h + 96, readf64(acc, h + 96) + a0 * b0 + a1 * b1 * gamma)
				writef64(acc, h + 104, readf64(acc, h + 104) + a0 * b1 + a1 * b0)
			end
			do
				local a0, a1 = readu16(a, x + 28), readu16(a, x + 30)
				local b0, b1 = readf64(b, y + 112), readf64(b, y + 120)
				writef64(acc, h + 112, readf64(acc, h + 112) + a0 * b0 - a1 * b1 * gamma)
				writef64(acc, h + 120, readf64(acc, h + 120) + a0 * b1 + a1 * b0)
			end
		end
	end
end

-- Fused row product for k = 2: acc = sum_j a[j] * b[j] with 16-bit a entries 512 bytes apart.
local function multiplyRow2(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local x, y, h = aAt + i * 16, bAt + i * 64, accAt + i * 64
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 0), readu16(a, x + 2)
			local b0, b1 = readf64(b, y + 0), readf64(b, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 512), readu16(a, x + 514)
			local b0, b1 = readf64(b, y + 2048), readf64(b, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 0, s0 + p0 * g0)
			writef64(acc, h + 8, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 4), readu16(a, x + 6)
			local b0, b1 = readf64(b, y + 16), readf64(b, y + 24)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 516), readu16(a, x + 518)
			local b0, b1 = readf64(b, y + 2064), readf64(b, y + 2072)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 16, s0 - p0 * g0)
			writef64(acc, h + 24, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 8), readu16(a, x + 10)
			local b0, b1 = readf64(b, y + 32), readf64(b, y + 40)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 520), readu16(a, x + 522)
			local b0, b1 = readf64(b, y + 2080), readf64(b, y + 2088)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 32, s0 + p0 * g1)
			writef64(acc, h + 40, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 12), readu16(a, x + 14)
			local b0, b1 = readf64(b, y + 48), readf64(b, y + 56)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 524), readu16(a, x + 526)
			local b0, b1 = readf64(b, y + 2096), readf64(b, y + 2104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 48, s0 - p0 * g1)
			writef64(acc, h + 56, s1)
		end
	end
end

-- Fused row product, add e, reduce and ByteEncode_12 for k = 2 (peak 22513721984).
local function multiplyEncodeRow2(out: buffer, at: number, f: buffer, eAt: number, aBase: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local y, x, o = i * 64, aBase + i * 16, at + i * 12
		local e = eAt + y
		local s0, s1, p0 = readf64(f, e + 0), readf64(f, e + 8), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 0), readu16(f, x + 2)
			b0, b1 = readf64(f, y + 0), readf64(f, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 512), readu16(f, x + 514)
			b0, b1 = readf64(f, y + 2048), readf64(f, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
		end
		s0 += p0 * g0
		s0 -= (s0 * QINV + ROUND - ROUND) * Q
		local n0 = bor(s0, 0)
		local c0 = bor(n0 + band(arshift(n0, 31), Q), 0)
		s1 -= (s1 * QINV + ROUND - ROUND) * Q
		local n1 = bor(s1, 0)
		local c1 = bor(n1 + band(arshift(n1, 31), Q), 0)
		local s2, s3, p1 = readf64(f, e + 16), readf64(f, e + 24), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 4), readu16(f, x + 6)
			b0, b1 = readf64(f, y + 16), readf64(f, y + 24)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 516), readu16(f, x + 518)
			b0, b1 = readf64(f, y + 2064), readf64(f, y + 2072)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
		end
		s2 -= p1 * g0
		s2 -= (s2 * QINV + ROUND - ROUND) * Q
		local n2 = bor(s2, 0)
		local c2 = bor(n2 + band(arshift(n2, 31), Q), 0)
		s3 -= (s3 * QINV + ROUND - ROUND) * Q
		local n3 = bor(s3, 0)
		local c3 = bor(n3 + band(arshift(n3, 31), Q), 0)
		local s4, s5, p2 = readf64(f, e + 32), readf64(f, e + 40), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 8), readu16(f, x + 10)
			b0, b1 = readf64(f, y + 32), readf64(f, y + 40)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 520), readu16(f, x + 522)
			b0, b1 = readf64(f, y + 2080), readf64(f, y + 2088)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
		end
		s4 += p2 * g1
		s4 -= (s4 * QINV + ROUND - ROUND) * Q
		local n4 = bor(s4, 0)
		local c4 = bor(n4 + band(arshift(n4, 31), Q), 0)
		s5 -= (s5 * QINV + ROUND - ROUND) * Q
		local n5 = bor(s5, 0)
		local c5 = bor(n5 + band(arshift(n5, 31), Q), 0)
		local s6, s7, p3 = readf64(f, e + 48), readf64(f, e + 56), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 12), readu16(f, x + 14)
			b0, b1 = readf64(f, y + 48), readf64(f, y + 56)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 524), readu16(f, x + 526)
			b0, b1 = readf64(f, y + 2096), readf64(f, y + 2104)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
		end
		s6 -= p3 * g1
		s6 -= (s6 * QINV + ROUND - ROUND) * Q
		local n6 = bor(s6, 0)
		local c6 = bor(n6 + band(arshift(n6, 31), Q), 0)
		s7 -= (s7 * QINV + ROUND - ROUND) * Q
		local n7 = bor(s7, 0)
		local c7 = bor(n7 + band(arshift(n7, 31), Q), 0)
		writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))
		writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))
		writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))
	end
end

-- Fused row product for k = 3: acc = sum_j a[j] * b[j] with 16-bit a entries 512 bytes apart.
local function multiplyRow3(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local x, y, h = aAt + i * 16, bAt + i * 64, accAt + i * 64
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 0), readu16(a, x + 2)
			local b0, b1 = readf64(b, y + 0), readf64(b, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 512), readu16(a, x + 514)
			local b0, b1 = readf64(b, y + 2048), readf64(b, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1024), readu16(a, x + 1026)
			local b0, b1 = readf64(b, y + 4096), readf64(b, y + 4104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 0, s0 + p0 * g0)
			writef64(acc, h + 8, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 4), readu16(a, x + 6)
			local b0, b1 = readf64(b, y + 16), readf64(b, y + 24)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 516), readu16(a, x + 518)
			local b0, b1 = readf64(b, y + 2064), readf64(b, y + 2072)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1028), readu16(a, x + 1030)
			local b0, b1 = readf64(b, y + 4112), readf64(b, y + 4120)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 16, s0 - p0 * g0)
			writef64(acc, h + 24, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 8), readu16(a, x + 10)
			local b0, b1 = readf64(b, y + 32), readf64(b, y + 40)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 520), readu16(a, x + 522)
			local b0, b1 = readf64(b, y + 2080), readf64(b, y + 2088)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1032), readu16(a, x + 1034)
			local b0, b1 = readf64(b, y + 4128), readf64(b, y + 4136)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 32, s0 + p0 * g1)
			writef64(acc, h + 40, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 12), readu16(a, x + 14)
			local b0, b1 = readf64(b, y + 48), readf64(b, y + 56)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 524), readu16(a, x + 526)
			local b0, b1 = readf64(b, y + 2096), readf64(b, y + 2104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1036), readu16(a, x + 1038)
			local b0, b1 = readf64(b, y + 4144), readf64(b, y + 4152)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 48, s0 - p0 * g1)
			writef64(acc, h + 56, s1)
		end
	end
end

-- Fused row product, add e, reduce and ByteEncode_12 for k = 3 (peak 33770582144).
local function multiplyEncodeRow3(out: buffer, at: number, f: buffer, eAt: number, aBase: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local y, x, o = i * 64, aBase + i * 16, at + i * 12
		local e = eAt + y
		local s0, s1, p0 = readf64(f, e + 0), readf64(f, e + 8), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 0), readu16(f, x + 2)
			b0, b1 = readf64(f, y + 0), readf64(f, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 512), readu16(f, x + 514)
			b0, b1 = readf64(f, y + 2048), readf64(f, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1024), readu16(f, x + 1026)
			b0, b1 = readf64(f, y + 4096), readf64(f, y + 4104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
		end
		s0 += p0 * g0
		s0 -= (s0 * QINV + ROUND - ROUND) * Q
		local n0 = bor(s0, 0)
		local c0 = bor(n0 + band(arshift(n0, 31), Q), 0)
		s1 -= (s1 * QINV + ROUND - ROUND) * Q
		local n1 = bor(s1, 0)
		local c1 = bor(n1 + band(arshift(n1, 31), Q), 0)
		local s2, s3, p1 = readf64(f, e + 16), readf64(f, e + 24), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 4), readu16(f, x + 6)
			b0, b1 = readf64(f, y + 16), readf64(f, y + 24)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 516), readu16(f, x + 518)
			b0, b1 = readf64(f, y + 2064), readf64(f, y + 2072)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1028), readu16(f, x + 1030)
			b0, b1 = readf64(f, y + 4112), readf64(f, y + 4120)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
		end
		s2 -= p1 * g0
		s2 -= (s2 * QINV + ROUND - ROUND) * Q
		local n2 = bor(s2, 0)
		local c2 = bor(n2 + band(arshift(n2, 31), Q), 0)
		s3 -= (s3 * QINV + ROUND - ROUND) * Q
		local n3 = bor(s3, 0)
		local c3 = bor(n3 + band(arshift(n3, 31), Q), 0)
		local s4, s5, p2 = readf64(f, e + 32), readf64(f, e + 40), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 8), readu16(f, x + 10)
			b0, b1 = readf64(f, y + 32), readf64(f, y + 40)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 520), readu16(f, x + 522)
			b0, b1 = readf64(f, y + 2080), readf64(f, y + 2088)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1032), readu16(f, x + 1034)
			b0, b1 = readf64(f, y + 4128), readf64(f, y + 4136)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
		end
		s4 += p2 * g1
		s4 -= (s4 * QINV + ROUND - ROUND) * Q
		local n4 = bor(s4, 0)
		local c4 = bor(n4 + band(arshift(n4, 31), Q), 0)
		s5 -= (s5 * QINV + ROUND - ROUND) * Q
		local n5 = bor(s5, 0)
		local c5 = bor(n5 + band(arshift(n5, 31), Q), 0)
		local s6, s7, p3 = readf64(f, e + 48), readf64(f, e + 56), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 12), readu16(f, x + 14)
			b0, b1 = readf64(f, y + 48), readf64(f, y + 56)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 524), readu16(f, x + 526)
			b0, b1 = readf64(f, y + 2096), readf64(f, y + 2104)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1036), readu16(f, x + 1038)
			b0, b1 = readf64(f, y + 4144), readf64(f, y + 4152)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
		end
		s6 -= p3 * g1
		s6 -= (s6 * QINV + ROUND - ROUND) * Q
		local n6 = bor(s6, 0)
		local c6 = bor(n6 + band(arshift(n6, 31), Q), 0)
		s7 -= (s7 * QINV + ROUND - ROUND) * Q
		local n7 = bor(s7, 0)
		local c7 = bor(n7 + band(arshift(n7, 31), Q), 0)
		writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))
		writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))
		writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))
	end
end

-- Fused row product for k = 4: acc = sum_j a[j] * b[j] with 16-bit a entries 512 bytes apart.
local function multiplyRow4(acc: buffer, accAt: number, a: buffer, aAt: number, b: buffer, bAt: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local x, y, h = aAt + i * 16, bAt + i * 64, accAt + i * 64
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 0), readu16(a, x + 2)
			local b0, b1 = readf64(b, y + 0), readf64(b, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 512), readu16(a, x + 514)
			local b0, b1 = readf64(b, y + 2048), readf64(b, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1024), readu16(a, x + 1026)
			local b0, b1 = readf64(b, y + 4096), readf64(b, y + 4104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1536), readu16(a, x + 1538)
			local b0, b1 = readf64(b, y + 6144), readf64(b, y + 6152)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 0, s0 + p0 * g0)
			writef64(acc, h + 8, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 4), readu16(a, x + 6)
			local b0, b1 = readf64(b, y + 16), readf64(b, y + 24)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 516), readu16(a, x + 518)
			local b0, b1 = readf64(b, y + 2064), readf64(b, y + 2072)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1028), readu16(a, x + 1030)
			local b0, b1 = readf64(b, y + 4112), readf64(b, y + 4120)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1540), readu16(a, x + 1542)
			local b0, b1 = readf64(b, y + 6160), readf64(b, y + 6168)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 16, s0 - p0 * g0)
			writef64(acc, h + 24, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 8), readu16(a, x + 10)
			local b0, b1 = readf64(b, y + 32), readf64(b, y + 40)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 520), readu16(a, x + 522)
			local b0, b1 = readf64(b, y + 2080), readf64(b, y + 2088)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1032), readu16(a, x + 1034)
			local b0, b1 = readf64(b, y + 4128), readf64(b, y + 4136)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1544), readu16(a, x + 1546)
			local b0, b1 = readf64(b, y + 6176), readf64(b, y + 6184)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 32, s0 + p0 * g1)
			writef64(acc, h + 40, s1)
		end
		do
			local s0, s1, p0 = 0, 0, 0
			local a0, a1 = readu16(a, x + 12), readu16(a, x + 14)
			local b0, b1 = readf64(b, y + 48), readf64(b, y + 56)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 524), readu16(a, x + 526)
			local b0, b1 = readf64(b, y + 2096), readf64(b, y + 2104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1036), readu16(a, x + 1038)
			local b0, b1 = readf64(b, y + 4144), readf64(b, y + 4152)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			local a0, a1 = readu16(a, x + 1548), readu16(a, x + 1550)
			local b0, b1 = readf64(b, y + 6192), readf64(b, y + 6200)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			writef64(acc, h + 48, s0 - p0 * g1)
			writef64(acc, h + 56, s1)
		end
	end
end

-- Fused row product, add e, reduce and ByteEncode_12 for k = 4 (peak 45027442304).
local function multiplyEncodeRow4(out: buffer, at: number, f: buffer, eAt: number, aBase: number)
	local gammas = GAMMAS
	for i = 0, 31 do
		local g0, g1 = readf64(gammas, i * 16), readf64(gammas, i * 16 + 8)
		local y, x, o = i * 64, aBase + i * 16, at + i * 12
		local e = eAt + y
		local s0, s1, p0 = readf64(f, e + 0), readf64(f, e + 8), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 0), readu16(f, x + 2)
			b0, b1 = readf64(f, y + 0), readf64(f, y + 8)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 512), readu16(f, x + 514)
			b0, b1 = readf64(f, y + 2048), readf64(f, y + 2056)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1024), readu16(f, x + 1026)
			b0, b1 = readf64(f, y + 4096), readf64(f, y + 4104)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1536), readu16(f, x + 1538)
			b0, b1 = readf64(f, y + 6144), readf64(f, y + 6152)
			s0 += a0 * b0
			p0 += a1 * b1
			s1 += a0 * b1 + a1 * b0
		end
		s0 += p0 * g0
		s0 -= (s0 * QINV + ROUND - ROUND) * Q
		local n0 = bor(s0, 0)
		local c0 = bor(n0 + band(arshift(n0, 31), Q), 0)
		s1 -= (s1 * QINV + ROUND - ROUND) * Q
		local n1 = bor(s1, 0)
		local c1 = bor(n1 + band(arshift(n1, 31), Q), 0)
		local s2, s3, p1 = readf64(f, e + 16), readf64(f, e + 24), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 4), readu16(f, x + 6)
			b0, b1 = readf64(f, y + 16), readf64(f, y + 24)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 516), readu16(f, x + 518)
			b0, b1 = readf64(f, y + 2064), readf64(f, y + 2072)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1028), readu16(f, x + 1030)
			b0, b1 = readf64(f, y + 4112), readf64(f, y + 4120)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1540), readu16(f, x + 1542)
			b0, b1 = readf64(f, y + 6160), readf64(f, y + 6168)
			s2 += a0 * b0
			p1 += a1 * b1
			s3 += a0 * b1 + a1 * b0
		end
		s2 -= p1 * g0
		s2 -= (s2 * QINV + ROUND - ROUND) * Q
		local n2 = bor(s2, 0)
		local c2 = bor(n2 + band(arshift(n2, 31), Q), 0)
		s3 -= (s3 * QINV + ROUND - ROUND) * Q
		local n3 = bor(s3, 0)
		local c3 = bor(n3 + band(arshift(n3, 31), Q), 0)
		local s4, s5, p2 = readf64(f, e + 32), readf64(f, e + 40), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 8), readu16(f, x + 10)
			b0, b1 = readf64(f, y + 32), readf64(f, y + 40)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 520), readu16(f, x + 522)
			b0, b1 = readf64(f, y + 2080), readf64(f, y + 2088)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1032), readu16(f, x + 1034)
			b0, b1 = readf64(f, y + 4128), readf64(f, y + 4136)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1544), readu16(f, x + 1546)
			b0, b1 = readf64(f, y + 6176), readf64(f, y + 6184)
			s4 += a0 * b0
			p2 += a1 * b1
			s5 += a0 * b1 + a1 * b0
		end
		s4 += p2 * g1
		s4 -= (s4 * QINV + ROUND - ROUND) * Q
		local n4 = bor(s4, 0)
		local c4 = bor(n4 + band(arshift(n4, 31), Q), 0)
		s5 -= (s5 * QINV + ROUND - ROUND) * Q
		local n5 = bor(s5, 0)
		local c5 = bor(n5 + band(arshift(n5, 31), Q), 0)
		local s6, s7, p3 = readf64(f, e + 48), readf64(f, e + 56), 0
		do
			local a0, a1, b0, b1
			a0, a1 = readu16(f, x + 12), readu16(f, x + 14)
			b0, b1 = readf64(f, y + 48), readf64(f, y + 56)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 524), readu16(f, x + 526)
			b0, b1 = readf64(f, y + 2096), readf64(f, y + 2104)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1036), readu16(f, x + 1038)
			b0, b1 = readf64(f, y + 4144), readf64(f, y + 4152)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
			a0, a1 = readu16(f, x + 1548), readu16(f, x + 1550)
			b0, b1 = readf64(f, y + 6192), readf64(f, y + 6200)
			s6 += a0 * b0
			p3 += a1 * b1
			s7 += a0 * b1 + a1 * b0
		end
		s6 -= p3 * g1
		s6 -= (s6 * QINV + ROUND - ROUND) * Q
		local n6 = bor(s6, 0)
		local c6 = bor(n6 + band(arshift(n6, 31), Q), 0)
		s7 -= (s7 * QINV + ROUND - ROUND) * Q
		local n7 = bor(s7, 0)
		local c7 = bor(n7 + band(arshift(n7, 31), Q), 0)
		writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))
		writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))
		writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))
	end
end

-- ByteEncode_12 of a centered transform output.
local function encodeSecret12(out: buffer, at: number, f: buffer, base: number)
	for i = 0, 31 do
		local j, o = base + i * 64, at + i * 12
		local x0 = readf64(f, j + 0)
		local n0 = bor(x0, 0)
		local c0 = bor(n0 + band(arshift(n0, 31), Q), 0)
		local x1 = readf64(f, j + 8)
		local n1 = bor(x1, 0)
		local c1 = bor(n1 + band(arshift(n1, 31), Q), 0)
		local x2 = readf64(f, j + 16)
		local n2 = bor(x2, 0)
		local c2 = bor(n2 + band(arshift(n2, 31), Q), 0)
		local x3 = readf64(f, j + 24)
		local n3 = bor(x3, 0)
		local c3 = bor(n3 + band(arshift(n3, 31), Q), 0)
		local x4 = readf64(f, j + 32)
		local n4 = bor(x4, 0)
		local c4 = bor(n4 + band(arshift(n4, 31), Q), 0)
		local x5 = readf64(f, j + 40)
		local n5 = bor(x5, 0)
		local c5 = bor(n5 + band(arshift(n5, 31), Q), 0)
		local x6 = readf64(f, j + 48)
		local n6 = bor(x6, 0)
		local c6 = bor(n6 + band(arshift(n6, 31), Q), 0)
		local x7 = readf64(f, j + 56)
		local n7 = bor(x7, 0)
		local c7 = bor(n7 + band(arshift(n7, 31), Q), 0)
		writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))
		writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))
		writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))
	end
end

-- ByteEncode_12 of the accumulated public polynomial, reduced here once.
local function encode12(out: buffer, at: number, f: buffer, base: number)
	for i = 0, 31 do
		local j, o = base + i * 64, at + i * 12
		local x0 = readf64(f, j + 0)
		x0 -= (x0 * QINV + ROUND - ROUND) * Q
		local n0 = bor(x0, 0)
		local c0 = bor(n0 + band(arshift(n0, 31), Q), 0)
		local x1 = readf64(f, j + 8)
		x1 -= (x1 * QINV + ROUND - ROUND) * Q
		local n1 = bor(x1, 0)
		local c1 = bor(n1 + band(arshift(n1, 31), Q), 0)
		local x2 = readf64(f, j + 16)
		x2 -= (x2 * QINV + ROUND - ROUND) * Q
		local n2 = bor(x2, 0)
		local c2 = bor(n2 + band(arshift(n2, 31), Q), 0)
		local x3 = readf64(f, j + 24)
		x3 -= (x3 * QINV + ROUND - ROUND) * Q
		local n3 = bor(x3, 0)
		local c3 = bor(n3 + band(arshift(n3, 31), Q), 0)
		local x4 = readf64(f, j + 32)
		x4 -= (x4 * QINV + ROUND - ROUND) * Q
		local n4 = bor(x4, 0)
		local c4 = bor(n4 + band(arshift(n4, 31), Q), 0)
		local x5 = readf64(f, j + 40)
		x5 -= (x5 * QINV + ROUND - ROUND) * Q
		local n5 = bor(x5, 0)
		local c5 = bor(n5 + band(arshift(n5, 31), Q), 0)
		local x6 = readf64(f, j + 48)
		x6 -= (x6 * QINV + ROUND - ROUND) * Q
		local n6 = bor(x6, 0)
		local c6 = bor(n6 + band(arshift(n6, 31), Q), 0)
		local x7 = readf64(f, j + 56)
		x7 -= (x7 * QINV + ROUND - ROUND) * Q
		local n7 = bor(x7, 0)
		local c7 = bor(n7 + band(arshift(n7, 31), Q), 0)
		writeu32(out, o, bor(c0, lshift(c1, 12), lshift(c2, 24)))
		writeu32(out, o + 4, bor(rshift(c2, 8), lshift(c3, 4), lshift(c4, 16), lshift(c5, 28)))
		writeu32(out, o + 8, bor(rshift(c5, 4), lshift(c6, 8), lshift(c7, 20)))
	end
end

-- ByteDecode_12 into pairs of 16-bit slots, preserving all 12 bits of each value.
local function decode12(f: buffer, base: number, data: buffer, at: number)
	for i = 0, 31 do
		local j, o = base + i * 16, at + i * 12
		local w0 = readu32(data, o + 0)
		writeu32(f, j + 0, bor(band(w0, 4095), lshift(band(w0, 0xfff000), 4)))
		local w1 = readu32(data, o + 3)
		writeu32(f, j + 4, bor(band(w1, 4095), lshift(band(w1, 0xfff000), 4)))
		local w2 = readu32(data, o + 6)
		writeu32(f, j + 8, bor(band(w2, 4095), lshift(band(w2, 0xfff000), 4)))
		writeu16(f, j + 12, band(readu16(data, o + 9), 4095))
		writeu16(f, j + 14, rshift(readu16(data, o + 10), 4))
	end
end

-- Compress_4, then ByteEncode_4, for one polynomial. Inputs below 2^46 in magnitude.
local function compress4(out: buffer, at: number, f: buffer, base: number)
	for g = 0, 31 do
		local j, o = base + g * 64, at + g * 4
		local c0 = band(readf64(f, j + 0) * COMPRESS4 + ROUND - ROUND, 15)
		local c1 = band(readf64(f, j + 8) * COMPRESS4 + ROUND - ROUND, 15)
		local c2 = band(readf64(f, j + 16) * COMPRESS4 + ROUND - ROUND, 15)
		local c3 = band(readf64(f, j + 24) * COMPRESS4 + ROUND - ROUND, 15)
		local c4 = band(readf64(f, j + 32) * COMPRESS4 + ROUND - ROUND, 15)
		local c5 = band(readf64(f, j + 40) * COMPRESS4 + ROUND - ROUND, 15)
		local c6 = band(readf64(f, j + 48) * COMPRESS4 + ROUND - ROUND, 15)
		local c7 = band(readf64(f, j + 56) * COMPRESS4 + ROUND - ROUND, 15)
		writeu32(
			out,
			o + 0,
			bor(
				c0,
				lshift(c1, 4),
				lshift(c2, 8),
				lshift(c3, 12),
				lshift(c4, 16),
				lshift(c5, 20),
				lshift(c6, 24),
				lshift(c7, 28)
			)
		)
	end
end

-- ByteDecode_4, then Decompress_4, for one polynomial. Outputs in [0, 3329].
local function decompress4(f: buffer, base: number, data: buffer, at: number)
	for g = 0, 31 do
		local j, o = base + g * 64, at + g * 4
		writef64(f, j + 0, rshift(3329 * band(readu8(data, o + 0), 15) + 8, 4))
		writef64(f, j + 8, rshift(3329 * rshift(readu8(data, o + 0), 4) + 8, 4))
		writef64(f, j + 16, rshift(3329 * band(readu8(data, o + 1), 15) + 8, 4))
		writef64(f, j + 24, rshift(3329 * rshift(readu8(data, o + 1), 4) + 8, 4))
		writef64(f, j + 32, rshift(3329 * band(readu8(data, o + 2), 15) + 8, 4))
		writef64(f, j + 40, rshift(3329 * rshift(readu8(data, o + 2), 4) + 8, 4))
		writef64(f, j + 48, rshift(3329 * band(readu8(data, o + 3), 15) + 8, 4))
		writef64(f, j + 56, rshift(3329 * rshift(readu8(data, o + 3), 4) + 8, 4))
	end
end

-- Compress_5, then ByteEncode_5, for one polynomial. Inputs below 2^45 in magnitude.
local function compress5(out: buffer, at: number, f: buffer, base: number)
	for g = 0, 15 do
		local j, o = base + g * 128, at + g * 10
		local c0 = band(readf64(f, j + 0) * COMPRESS5 + ROUND - ROUND, 31)
		local c1 = band(readf64(f, j + 8) * COMPRESS5 + ROUND - ROUND, 31)
		local c2 = band(readf64(f, j + 16) * COMPRESS5 + ROUND - ROUND, 31)
		local c3 = band(readf64(f, j + 24) * COMPRESS5 + ROUND - ROUND, 31)
		local c4 = band(readf64(f, j + 32) * COMPRESS5 + ROUND - ROUND, 31)
		local c5 = band(readf64(f, j + 40) * COMPRESS5 + ROUND - ROUND, 31)
		local c6 = band(readf64(f, j + 48) * COMPRESS5 + ROUND - ROUND, 31)
		writeu32(
			out,
			o + 0,
			bor(c0, lshift(c1, 5), lshift(c2, 10), lshift(c3, 15), lshift(c4, 20), lshift(c5, 25), lshift(c6, 30))
		)
		local c7 = band(readf64(f, j + 56) * COMPRESS5 + ROUND - ROUND, 31)
		local c8 = band(readf64(f, j + 64) * COMPRESS5 + ROUND - ROUND, 31)
		local c9 = band(readf64(f, j + 72) * COMPRESS5 + ROUND - ROUND, 31)
		local c10 = band(readf64(f, j + 80) * COMPRESS5 + ROUND - ROUND, 31)
		local c11 = band(readf64(f, j + 88) * COMPRESS5 + ROUND - ROUND, 31)
		local c12 = band(readf64(f, j + 96) * COMPRESS5 + ROUND - ROUND, 31)
		writeu32(
			out,
			o + 4,
			bor(
				rshift(c6, 2),
				lshift(c7, 3),
				lshift(c8, 8),
				lshift(c9, 13),
				lshift(c10, 18),
				lshift(c11, 23),
				lshift(c12, 28)
			)
		)
		local c13 = band(readf64(f, j + 104) * COMPRESS5 + ROUND - ROUND, 31)
		local c14 = band(readf64(f, j + 112) * COMPRESS5 + ROUND - ROUND, 31)
		local c15 = band(readf64(f, j + 120) * COMPRESS5 + ROUND - ROUND, 31)
		writeu16(out, o + 8, bor(rshift(c12, 4), lshift(c13, 1), lshift(c14, 6), lshift(c15, 11)))
	end
end

-- ByteDecode_5, then Decompress_5, for one polynomial. Outputs in [0, 3329].
local function decompress5(f: buffer, base: number, data: buffer, at: number)
	for g = 0, 31 do
		local j, o = base + g * 64, at + g * 5
		writef64(f, j + 0, rshift(3329 * band(readu8(data, o + 0), 31) + 16, 5))
		writef64(f, j + 8, rshift(3329 * band(rshift(readu16(data, o + 0), 5), 31) + 16, 5))
		writef64(f, j + 16, rshift(3329 * band(rshift(readu8(data, o + 1), 2), 31) + 16, 5))
		writef64(f, j + 24, rshift(3329 * band(rshift(readu16(data, o + 1), 7), 31) + 16, 5))
		writef64(f, j + 32, rshift(3329 * band(rshift(readu16(data, o + 2), 4), 31) + 16, 5))
		writef64(f, j + 40, rshift(3329 * band(rshift(readu8(data, o + 3), 1), 31) + 16, 5))
		writef64(f, j + 48, rshift(3329 * band(rshift(readu16(data, o + 3), 6), 31) + 16, 5))
		writef64(f, j + 56, rshift(3329 * rshift(readu8(data, o + 4), 3) + 16, 5))
	end
end

-- Compress_10, then ByteEncode_10, for one polynomial. Inputs below 2^40 in magnitude.
local function compress10(out: buffer, at: number, f: buffer, base: number)
	for g = 0, 15 do
		local j, o = base + g * 128, at + g * 20
		local c0 = band(readf64(f, j + 0) * COMPRESS10 + ROUND - ROUND, 1023)
		local c1 = band(readf64(f, j + 8) * COMPRESS10 + ROUND - ROUND, 1023)
		local c2 = band(readf64(f, j + 16) * COMPRESS10 + ROUND - ROUND, 1023)
		local c3 = band(readf64(f, j + 24) * COMPRESS10 + ROUND - ROUND, 1023)
		writeu32(out, o + 0, bor(c0, lshift(c1, 10), lshift(c2, 20), lshift(c3, 30)))
		local c4 = band(readf64(f, j + 32) * COMPRESS10 + ROUND - ROUND, 1023)
		local c5 = band(readf64(f, j + 40) * COMPRESS10 + ROUND - ROUND, 1023)
		local c6 = band(readf64(f, j + 48) * COMPRESS10 + ROUND - ROUND, 1023)
		writeu32(out, o + 4, bor(rshift(c3, 2), lshift(c4, 8), lshift(c5, 18), lshift(c6, 28)))
		local c7 = band(readf64(f, j + 56) * COMPRESS10 + ROUND - ROUND, 1023)
		local c8 = band(readf64(f, j + 64) * COMPRESS10 + ROUND - ROUND, 1023)
		local c9 = band(readf64(f, j + 72) * COMPRESS10 + ROUND - ROUND, 1023)
		writeu32(out, o + 8, bor(rshift(c6, 4), lshift(c7, 6), lshift(c8, 16), lshift(c9, 26)))
		local c10 = band(readf64(f, j + 80) * COMPRESS10 + ROUND - ROUND, 1023)
		local c11 = band(readf64(f, j + 88) * COMPRESS10 + ROUND - ROUND, 1023)
		local c12 = band(readf64(f, j + 96) * COMPRESS10 + ROUND - ROUND, 1023)
		writeu32(out, o + 12, bor(rshift(c9, 6), lshift(c10, 4), lshift(c11, 14), lshift(c12, 24)))
		local c13 = band(readf64(f, j + 104) * COMPRESS10 + ROUND - ROUND, 1023)
		local c14 = band(readf64(f, j + 112) * COMPRESS10 + ROUND - ROUND, 1023)
		local c15 = band(readf64(f, j + 120) * COMPRESS10 + ROUND - ROUND, 1023)
		writeu32(out, o + 16, bor(rshift(c12, 8), lshift(c13, 2), lshift(c14, 12), lshift(c15, 22)))
	end
end

-- ByteDecode_10, then Decompress_10, for one polynomial. Outputs in [0, 3329].
local function decompress10(f: buffer, base: number, data: buffer, at: number)
	for g = 0, 31 do
		local j, o = base + g * 64, at + g * 10
		writef64(f, j + 0, rshift(3329 * band(readu16(data, o + 0), 1023) + 512, 10))
		writef64(f, j + 8, rshift(3329 * band(rshift(readu16(data, o + 1), 2), 1023) + 512, 10))
		writef64(f, j + 16, rshift(3329 * band(rshift(readu16(data, o + 2), 4), 1023) + 512, 10))
		writef64(f, j + 24, rshift(3329 * rshift(readu16(data, o + 3), 6) + 512, 10))
		writef64(f, j + 32, rshift(3329 * band(readu16(data, o + 5), 1023) + 512, 10))
		writef64(f, j + 40, rshift(3329 * band(rshift(readu16(data, o + 6), 2), 1023) + 512, 10))
		writef64(f, j + 48, rshift(3329 * band(rshift(readu16(data, o + 7), 4), 1023) + 512, 10))
		writef64(f, j + 56, rshift(3329 * rshift(readu16(data, o + 8), 6) + 512, 10))
	end
end

-- Compress_11, then ByteEncode_11, for one polynomial. Inputs below 2^39 in magnitude.
local function compress11(out: buffer, at: number, f: buffer, base: number)
	for g = 0, 15 do
		local j, o = base + g * 128, at + g * 22
		local c0 = band(readf64(f, j + 0) * COMPRESS11 + ROUND - ROUND, 2047)
		local c1 = band(readf64(f, j + 8) * COMPRESS11 + ROUND - ROUND, 2047)
		local c2 = band(readf64(f, j + 16) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu32(out, o + 0, bor(c0, lshift(c1, 11), lshift(c2, 22)))
		local c3 = band(readf64(f, j + 24) * COMPRESS11 + ROUND - ROUND, 2047)
		local c4 = band(readf64(f, j + 32) * COMPRESS11 + ROUND - ROUND, 2047)
		local c5 = band(readf64(f, j + 40) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu32(out, o + 4, bor(rshift(c2, 10), lshift(c3, 1), lshift(c4, 12), lshift(c5, 23)))
		local c6 = band(readf64(f, j + 48) * COMPRESS11 + ROUND - ROUND, 2047)
		local c7 = band(readf64(f, j + 56) * COMPRESS11 + ROUND - ROUND, 2047)
		local c8 = band(readf64(f, j + 64) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu32(out, o + 8, bor(rshift(c5, 9), lshift(c6, 2), lshift(c7, 13), lshift(c8, 24)))
		local c9 = band(readf64(f, j + 72) * COMPRESS11 + ROUND - ROUND, 2047)
		local c10 = band(readf64(f, j + 80) * COMPRESS11 + ROUND - ROUND, 2047)
		local c11 = band(readf64(f, j + 88) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu32(out, o + 12, bor(rshift(c8, 8), lshift(c9, 3), lshift(c10, 14), lshift(c11, 25)))
		local c12 = band(readf64(f, j + 96) * COMPRESS11 + ROUND - ROUND, 2047)
		local c13 = band(readf64(f, j + 104) * COMPRESS11 + ROUND - ROUND, 2047)
		local c14 = band(readf64(f, j + 112) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu32(out, o + 16, bor(rshift(c11, 7), lshift(c12, 4), lshift(c13, 15), lshift(c14, 26)))
		local c15 = band(readf64(f, j + 120) * COMPRESS11 + ROUND - ROUND, 2047)
		writeu16(out, o + 20, bor(rshift(c14, 6), lshift(c15, 5)))
	end
end

-- ByteDecode_11, then Decompress_11, for one polynomial. Outputs in [0, 3329].
local function decompress11(f: buffer, base: number, data: buffer, at: number)
	for g = 0, 31 do
		local j, o = base + g * 64, at + g * 11
		writef64(f, j + 0, rshift(3329 * band(readu16(data, o + 0), 2047) + 1024, 11))
		writef64(f, j + 8, rshift(3329 * band(rshift(readu16(data, o + 1), 3), 2047) + 1024, 11))
		writef64(f, j + 16, rshift(3329 * band(rshift(readu32(data, o + 2), 6), 2047) + 1024, 11))
		writef64(f, j + 24, rshift(3329 * band(rshift(readu16(data, o + 4), 1), 2047) + 1024, 11))
		writef64(f, j + 32, rshift(3329 * band(rshift(readu16(data, o + 5), 4), 2047) + 1024, 11))
		writef64(f, j + 40, rshift(3329 * band(rshift(readu32(data, o + 6), 7), 2047) + 1024, 11))
		writef64(f, j + 48, rshift(3329 * band(rshift(readu16(data, o + 8), 2), 2047) + 1024, 11))
		writef64(f, j + 56, rshift(3329 * rshift(readu16(data, o + 9), 5) + 1024, 11))
	end
end

-- Algorithm 8, SamplePolyCBD, for eta = 2, straight from the state that squeezes PRF(s, n).
-- The state keeps even and odd bits apart, and each coefficient is a sum of such pairs less
-- another, so nothing converts them to bytes first. Fixed shifts and masks throughout.
local function noise2(f: buffer, base: number, state: buffer)
	for lane = 0, 15 do
		local o, j = lane * 8, base + lane * 128
		local mask = arshift(lshift(0x1106, 31 - lane), 31)
		local x, y = bxor(readu32(state, o), mask), bxor(readu32(state, o + 4), mask)
		local p = bor(band(x, 0x55555555) + band(y, 0x55555555), 0)
		local m = bor(band(rshift(x, 1), 0x55555555) + band(rshift(y, 1), 0x55555555), 0)
		local a = bor(bor(band(p, 0x33333333) + 0x22222222, 0) - band(m, 0x33333333), 0)
		local b = bor(bor(band(rshift(p, 2), 0x33333333) + 0x22222222, 0) - band(rshift(m, 2), 0x33333333), 0)
		writef64(f, j, band(a, 7) - 2)
		writef64(f, j + 8, band(b, 7) - 2)
		writef64(f, j + 16, band(rshift(a, 4), 7) - 2)
		writef64(f, j + 24, band(rshift(b, 4), 7) - 2)
		writef64(f, j + 32, band(rshift(a, 8), 7) - 2)
		writef64(f, j + 40, band(rshift(b, 8), 7) - 2)
		writef64(f, j + 48, band(rshift(a, 12), 7) - 2)
		writef64(f, j + 56, band(rshift(b, 12), 7) - 2)
		writef64(f, j + 64, band(rshift(a, 16), 7) - 2)
		writef64(f, j + 72, band(rshift(b, 16), 7) - 2)
		writef64(f, j + 80, band(rshift(a, 20), 7) - 2)
		writef64(f, j + 88, band(rshift(b, 20), 7) - 2)
		writef64(f, j + 96, band(rshift(a, 24), 7) - 2)
		writef64(f, j + 104, band(rshift(b, 24), 7) - 2)
		writef64(f, j + 112, rshift(a, 28) - 2)
		writef64(f, j + 120, rshift(b, 28) - 2)
	end
end

-- The same, added to the coefficients of f.
local function addNoise2(f: buffer, base: number, state: buffer)
	for lane = 0, 15 do
		local o, j = lane * 8, base + lane * 128
		local mask = arshift(lshift(0x1106, 31 - lane), 31)
		local x, y = bxor(readu32(state, o), mask), bxor(readu32(state, o + 4), mask)
		local p = bor(band(x, 0x55555555) + band(y, 0x55555555), 0)
		local m = bor(band(rshift(x, 1), 0x55555555) + band(rshift(y, 1), 0x55555555), 0)
		local a = bor(bor(band(p, 0x33333333) + 0x22222222, 0) - band(m, 0x33333333), 0)
		local b = bor(bor(band(rshift(p, 2), 0x33333333) + 0x22222222, 0) - band(rshift(m, 2), 0x33333333), 0)
		writef64(f, j, readf64(f, j) + band(a, 7) - 2)
		writef64(f, j + 8, readf64(f, j + 8) + band(b, 7) - 2)
		writef64(f, j + 16, readf64(f, j + 16) + band(rshift(a, 4), 7) - 2)
		writef64(f, j + 24, readf64(f, j + 24) + band(rshift(b, 4), 7) - 2)
		writef64(f, j + 32, readf64(f, j + 32) + band(rshift(a, 8), 7) - 2)
		writef64(f, j + 40, readf64(f, j + 40) + band(rshift(b, 8), 7) - 2)
		writef64(f, j + 48, readf64(f, j + 48) + band(rshift(a, 12), 7) - 2)
		writef64(f, j + 56, readf64(f, j + 56) + band(rshift(b, 12), 7) - 2)
		writef64(f, j + 64, readf64(f, j + 64) + band(rshift(a, 16), 7) - 2)
		writef64(f, j + 72, readf64(f, j + 72) + band(rshift(b, 16), 7) - 2)
		writef64(f, j + 80, readf64(f, j + 80) + band(rshift(a, 20), 7) - 2)
		writef64(f, j + 88, readf64(f, j + 88) + band(rshift(b, 20), 7) - 2)
		writef64(f, j + 96, readf64(f, j + 96) + band(rshift(a, 24), 7) - 2)
		writef64(f, j + 104, readf64(f, j + 104) + band(rshift(b, 24), 7) - 2)
		writef64(f, j + 112, readf64(f, j + 112) + rshift(a, 28) - 2)
		writef64(f, j + 120, readf64(f, j + 120) + rshift(b, 28) - 2)
	end
end

-- SamplePolyCBD for eta = 3, from the 24 lanes of PRF(s, n), 17 of one block and 7 of the next,
-- at words[at]. Three lanes give 96 even and 96 odd bits, 32 coefficients, taken 24 at a time.
local function noise3(f: buffer, base: number, words: buffer, at: number)
	for group = 0, 7 do
		local o, j = at + group * 24, base + group * 256
		local mask0 = arshift(lshift(0x50, 31 - group), 31)
		local x0, y0 = bxor(readu32(words, o + 0), mask0), bxor(readu32(words, o + 4), mask0)
		local mask1 = arshift(lshift(0x41, 31 - group), 31)
		local x1, y1 = bxor(readu32(words, o + 8), mask1), bxor(readu32(words, o + 12), mask1)
		local mask2 = arshift(lshift(0x5, 31 - group), 31)
		local x2, y2 = bxor(readu32(words, o + 16), mask2), bxor(readu32(words, o + 20), mask2)
		do
			local x = x0
			local y = y0
			local p = bor(bor(band(x, 0x249249) + band(y, 0x249249), 0) + band(rshift(x, 1), 0x249249), 0)
			local m = bor(
				bor(band(rshift(y, 1), 0x249249) + band(rshift(x, 2), 0x249249), 0) + band(rshift(y, 2), 0x249249),
				0
			)
			local d = bor(bor(p + 0x6db6db, 0) - m, 0)
			writef64(f, j, band(d, 7) - 3)
			writef64(f, j + 8, band(rshift(d, 3), 7) - 3)
			writef64(f, j + 16, band(rshift(d, 6), 7) - 3)
			writef64(f, j + 24, band(rshift(d, 9), 7) - 3)
			writef64(f, j + 32, band(rshift(d, 12), 7) - 3)
			writef64(f, j + 40, band(rshift(d, 15), 7) - 3)
			writef64(f, j + 48, band(rshift(d, 18), 7) - 3)
			writef64(f, j + 56, rshift(d, 21) - 3)
		end
		do
			local x = bor(rshift(x0, 24), lshift(x1, 8))
			local y = bor(rshift(y0, 24), lshift(y1, 8))
			local p = bor(bor(band(x, 0x249249) + band(y, 0x249249), 0) + band(rshift(x, 1), 0x249249), 0)
			local m = bor(
				bor(band(rshift(y, 1), 0x249249) + band(rshift(x, 2), 0x249249), 0) + band(rshift(y, 2), 0x249249),
				0
			)
			local d = bor(bor(p + 0x6db6db, 0) - m, 0)
			writef64(f, j + 64, band(d, 7) - 3)
			writef64(f, j + 72, band(rshift(d, 3), 7) - 3)
			writef64(f, j + 80, band(rshift(d, 6), 7) - 3)
			writef64(f, j + 88, band(rshift(d, 9), 7) - 3)
			writef64(f, j + 96, band(rshift(d, 12), 7) - 3)
			writef64(f, j + 104, band(rshift(d, 15), 7) - 3)
			writef64(f, j + 112, band(rshift(d, 18), 7) - 3)
			writef64(f, j + 120, rshift(d, 21) - 3)
		end
		do
			local x = bor(rshift(x1, 16), lshift(x2, 16))
			local y = bor(rshift(y1, 16), lshift(y2, 16))
			local p = bor(bor(band(x, 0x249249) + band(y, 0x249249), 0) + band(rshift(x, 1), 0x249249), 0)
			local m = bor(
				bor(band(rshift(y, 1), 0x249249) + band(rshift(x, 2), 0x249249), 0) + band(rshift(y, 2), 0x249249),
				0
			)
			local d = bor(bor(p + 0x6db6db, 0) - m, 0)
			writef64(f, j + 128, band(d, 7) - 3)
			writef64(f, j + 136, band(rshift(d, 3), 7) - 3)
			writef64(f, j + 144, band(rshift(d, 6), 7) - 3)
			writef64(f, j + 152, band(rshift(d, 9), 7) - 3)
			writef64(f, j + 160, band(rshift(d, 12), 7) - 3)
			writef64(f, j + 168, band(rshift(d, 15), 7) - 3)
			writef64(f, j + 176, band(rshift(d, 18), 7) - 3)
			writef64(f, j + 184, rshift(d, 21) - 3)
		end
		do
			local x = rshift(x2, 8)
			local y = rshift(y2, 8)
			local p = bor(bor(band(x, 0x249249) + band(y, 0x249249), 0) + band(rshift(x, 1), 0x249249), 0)
			local m = bor(
				bor(band(rshift(y, 1), 0x249249) + band(rshift(x, 2), 0x249249), 0) + band(rshift(y, 2), 0x249249),
				0
			)
			local d = bor(bor(p + 0x6db6db, 0) - m, 0)
			writef64(f, j + 192, band(d, 7) - 3)
			writef64(f, j + 200, band(rshift(d, 3), 7) - 3)
			writef64(f, j + 208, band(rshift(d, 6), 7) - 3)
			writef64(f, j + 216, band(rshift(d, 9), 7) - 3)
			writef64(f, j + 224, band(rshift(d, 12), 7) - 3)
			writef64(f, j + 232, band(rshift(d, 15), 7) - 3)
			writef64(f, j + 240, band(rshift(d, 18), 7) - 3)
			writef64(f, j + 248, rshift(d, 21) - 3)
		end
	end
end
-- END GENERATED

-- Sampling ---------------------------------------------------------------------------------

-- Algorithm 7, SampleNTT, from SHAKE128(rho || j || i), with rho already in MATRIX_SEEDED.
-- Only public data, so rejection may take a varying number of blocks.
local function sampleNtt(f: buffer, base: number, i: number, j: number)
	local state, block = XOF_STATE, XOF_BLOCK
	xofFork(state, MATRIX_SEEDED, 32, 0x1f0000 + i * 256 + j)
	local at, last = base, base + 255 * 2
	local first = true
	if sha3Kernel and sha3Kernel() == "locals" then
		while at <= last do
			xofSqueezePublic(state, block, first)
			first = false
			for o = 0, 156, 12 do
				local w = readu32(block, o)
				local d0, d1 = band(w, 4095), band(rshift(w, 12), 4095)
				if d0 < Q then
					writeu16(f, at, d0)
					at += 2
				end
				if d1 < Q then
					writeu16(f, at, d1)
					at += 2
				end
				w = readu32(block, o + 3)
				d0, d1 = band(w, 4095), band(rshift(w, 12), 4095)
				if d0 < Q then
					writeu16(f, at, d0)
					at += 2
				end
				if d1 < Q then
					writeu16(f, at, d1)
					at += 2
				end
				w = readu32(block, o + 6)
				d0, d1 = band(w, 4095), band(rshift(w, 12), 4095)
				if d0 < Q then
					writeu16(f, at, d0)
					at += 2
				end
				if d1 < Q then
					writeu16(f, at, d1)
					at += 2
				end
				d0 = band(readu16(block, o + 9), 4095)
				d1 = rshift(readu16(block, o + 10), 4)
				if d0 < Q then
					writeu16(f, at, d0)
					at += 2
				end
				if d1 < Q then
					writeu16(f, at, d1)
					at += 2
				end
				if at > last then
					break
				end
			end
		end
	else
		local p = bor(at, 0)
		while p <= last do
			xofSqueezePublic(state, block, first)
			first = false
			-- Eight 12-bit candidates from three aligned words. A rejected candidate is
			-- overwritten at the same offset. Test the count once per group.
			for o = 0, 156, 12 do
				local w0, w1, w2 = readu32(block, o), readu32(block, o + 4), readu32(block, o + 8)
				local d0 = band(w0, 4095)
				writeu16(f, p, d0)
				p = bor(p + band(arshift(d0 - Q, 31), 2), 0)
				local d1 = band(rshift(w0, 12), 4095)
				writeu16(f, p, d1)
				p = bor(p + band(arshift(d1 - Q, 31), 2), 0)
				local d2 = band(bor(rshift(w0, 24), lshift(w1, 8)), 4095)
				writeu16(f, p, d2)
				p = bor(p + band(arshift(d2 - Q, 31), 2), 0)
				local d3 = band(rshift(w1, 4), 4095)
				writeu16(f, p, d3)
				p = bor(p + band(arshift(d3 - Q, 31), 2), 0)
				local d4 = band(rshift(w1, 16), 4095)
				writeu16(f, p, d4)
				p = bor(p + band(arshift(d4 - Q, 31), 2), 0)
				local d5 = band(bor(rshift(w1, 28), lshift(w2, 4)), 4095)
				writeu16(f, p, d5)
				p = bor(p + band(arshift(d5 - Q, 31), 2), 0)
				local d6 = band(rshift(w2, 8), 4095)
				writeu16(f, p, d6)
				p = bor(p + band(arshift(d6 - Q, 31), 2), 0)
				local d7 = rshift(w2, 20)
				writeu16(f, p, d7)
				p = bor(p + band(arshift(d7 - Q, 31), 2), 0)
				if p > last then
					break
				end
			end
		end
	end
end

-- PRF(s, n) = SHAKE256(s || n), with s already in NOISE_SEEDED, as noise that replaces f.
local function sampleNoise(f: buffer, base: number, n: number, eta: number)
	local state = XOF_STATE
	xofFork(state, NOISE_SEEDED, 32, 0x1f00 + n)
	if eta == 2 then
		noise2(f, base, state)
	else
		local words = NOISE_WORDS
		buffer.copy(words, 0, state, 0, 136)
		permute(state)
		buffer.copy(words, 136, state, 0, 56)
		noise3(f, base, words, 0)
	end
end

-- The same for eta = 2, added to f.
local function sampleError(f: buffer, base: number, n: number)
	xofFork(XOF_STATE, NOISE_SEEDED, 32, 0x1f00 + n)
	addNoise2(f, base, XOF_STATE)
end

-- Every sample overwrites the state, block and words in full, so they are cleared once, after
-- the last one.
local function wipeSampling()
	xofWipe(XOF_STATE)
	buffer.fill(XOF_BLOCK, 0, 0)
	buffer.fill(MATRIX_SEEDED, 0, 0)
	buffer.fill(NOISE_SEEDED, 0, 0)
	buffer.fill(NOISE_WORDS, 0, 0)
end

-- Encoding ---------------------------------------------------------------------------------

-- Section 7.2, modulus check: every 12-bit value in the encoded vector is below q. Public.
local function reduced(data: buffer, at: number, length: number): boolean
	for o = at, at + length - 3, 3 do
		if band(readu16(data, o), 0xfff) >= Q or rshift(readu16(data, o + 1), 4) >= Q then
			return false
		end
	end
	return true
end

local function compress(d: number, out: buffer, at: number, f: buffer, base: number)
	if d == 4 then
		compress4(out, at, f, base)
	elseif d == 5 then
		compress5(out, at, f, base)
	elseif d == 10 then
		compress10(out, at, f, base)
	else
		compress11(out, at, f, base)
	end
end

local function decompress(d: number, f: buffer, base: number, data: buffer, at: number)
	if d == 4 then
		decompress4(f, base, data, at)
	elseif d == 5 then
		decompress5(f, base, data, at)
	elseif d == 10 then
		decompress10(f, base, data, at)
	else
		decompress11(f, base, data, at)
	end
end

-- K-PKE (Algorithms 13 to 15) ----------------------------------------------------------------

export type Set = {
	name: string,
	k: number,
	eta1: number,
	du: number,
	dv: number,
	publicKeySize: number,
	secretKeySize: number,
	ciphertextSize: number,
}

local function parameters(name: string, k: number, eta1: number, du: number, dv: number): Set
	return table.freeze({
		name = name,
		k = k,
		eta1 = eta1,
		du = du,
		dv = dv,
		publicKeySize = 384 * k + 32,
		secretKeySize = 768 * k + 96,
		ciphertextSize = 32 * (du * k + dv),
	})
end

-- Encrypts m under the public key at ek[ekAt...] with the randomness SEEDS[32...] into out, using
-- k + 1 double polynomials and a padded 16-bit polynomial. With `prepared` from `prepare`,
-- the matrix and t come from it, and ek is not read.
local function encrypt(set: Set, ek: buffer, ekAt: number, m: buffer, out: buffer, work: buffer, prepared: buffer?)
	local k, du = set.k, set.du
	local acc, tmp = k * POLY, (k + 1) * POLY
	local rhoAt = ekAt + 384 * k
	xofSeed(NOISE_SEEDED, SEEDS, 32, 32, 136)
	if not prepared then
		xofSeed(MATRIX_SEEDED, ek, rhoAt, 32, 168)
	end
	for i = 0, k - 1 do
		sampleNoise(work, i * POLY, i, set.eta1)
		ntt(work, i * POLY)
	end
	for i = 0, k - 1 do
		-- Row i of the transpose: entry (j, i), sampled from rho || i || j.
		if prepared then
			if k == 2 then
				multiplyRow2(work, acc, prepared, i * 1024, work, 0)
			elseif k == 3 then
				multiplyRow3(work, acc, prepared, i * 1536, work, 0)
			else
				multiplyRow4(work, acc, prepared, i * 2048, work, 0)
			end
		else
			for j = 0, k - 1 do
				sampleNtt(work, tmp + j * 512, j, i)
			end
			if k == 2 then
				multiplyRow2(work, acc, work, tmp, work, 0)
			elseif k == 3 then
				multiplyRow3(work, acc, work, tmp, work, 0)
			else
				multiplyRow4(work, acc, work, tmp, work, 0)
			end
		end
		intt(work, acc)
		sampleError(work, acc, k + i)
		compress(du, out, i * 32 * du, work, acc)
	end
	if prepared then
		if k == 2 then
			multiplyRow2(work, acc, prepared, 2048, work, 0)
		elseif k == 3 then
			multiplyRow3(work, acc, prepared, 4608, work, 0)
		else
			multiplyRow4(work, acc, prepared, 8192, work, 0)
		end
	else
		for i = 0, k - 1 do
			decode12(work, tmp + i * 512, ek, ekAt + 384 * i)
		end
		if k == 2 then
			multiplyRow2(work, acc, work, tmp, work, 0)
		elseif k == 3 then
			multiplyRow3(work, acc, work, tmp, work, 0)
		else
			multiplyRow4(work, acc, work, tmp, work, 0)
		end
	end
	intt(work, acc)
	sampleError(work, acc, 2 * k)
	wipeSampling()
	addMessage(work, acc, m)
	compress(set.dv, out, 32 * du * k, work, acc)
end

-- Decrypts c with the secret vector at dk[0...] into MESSAGE. The workspace
-- holds two double polynomials and one 16-bit polynomial.
local function decrypt(set: Set, dk: buffer, c: buffer, work: buffer)
	local k, du = set.k, set.du
	local acc, u, s = 0, POLY, 2 * POLY
	buffer.fill(work, acc, 0, POLY)
	for i = 0, k - 1 do
		decompress(du, work, u, c, i * 32 * du)
		ntt(work, u)
		decode12(work, s, dk, 384 * i)
		multiplyAdd(work, acc, work, s, work, u)
	end
	intt(work, acc)
	decompress(set.dv, work, u, c, 32 * du * k)
	compressMessage(MESSAGE, work, u, acc)
end

-- ML-KEM (Algorithms 16 to 18) ---------------------------------------------------------------

-- H = SHA3-256 of the first `size` bytes at data[from], to out[at].
local function hashH(out: buffer, at: number, data: buffer, from: number, size: number)
	spongeInto(out, at, 32, data, from, size, 136, 0x06)
end

-- G = SHA3-512 of the first `size` bytes of SEEDS, in place.
local function hashG(size: number)
	spongeInto(SEEDS, 0, 64, SEEDS, 0, size, 72, 0x06)
end

-- Algorithm 16 with d = seed[0..32] and z = seed[32..64].
local function keyPair(set: Set, seed: buffer): (buffer, buffer)
	sha3Ready() -- Pick the Keccak kernel before any secret is staged.
	local k = set.k
	local ek, dk = buffer.create(set.publicKeySize), buffer.create(set.secretKeySize)
	local work = workspace(k)
	buffer.copy(dk, 768 * k + 64, seed, 32, 32)
	-- (rho, sigma) = G(d || k).
	buffer.copy(SEEDS, 0, seed, 0, 32)
	writeu8(SEEDS, 32, k)
	hashG(33)
	xofSeed(MATRIX_SEEDED, SEEDS, 0, 32, 168)
	xofSeed(NOISE_SEEDED, SEEDS, 32, 32, 136)
	buffer.copy(ek, 384 * k, SEEDS, 0, 32)
	buffer.fill(SEEDS, 0, 0)
	local acc, tmp = k * POLY, (k + 1) * POLY
	for j = 0, k - 1 do
		sampleNoise(work, j * POLY, j, set.eta1)
		ntt(work, j * POLY)
		encodeSecret12(dk, 384 * j, work, j * POLY)
	end
	for i = 0, k - 1 do
		sampleNoise(work, acc, k + i, set.eta1)
		ntt(work, acc)
		for j = 0, k - 1 do
			sampleNtt(work, tmp + j * 512, i, j)
		end
		if k == 2 then
			multiplyEncodeRow2(ek, 384 * i, work, acc, tmp)
		elseif k == 3 then
			multiplyEncodeRow3(ek, 384 * i, work, acc, tmp)
		else
			multiplyEncodeRow4(ek, 384 * i, work, acc, tmp)
		end
	end
	wipeSampling()
	buffer.fill(work, 0, 0)
	buffer.copy(dk, 384 * k, ek)
	hashH(dk, 768 * k + 32, ek, 0, set.publicKeySize)
	return ek, dk
end

-- Section 7.2: whether an encapsulation key of the right length passes the modulus check.
local function checkPublicKey(set: Set, ek: buffer): boolean
	return buffer.len(ek) == set.publicKeySize and reduced(ek, 0, 384 * set.k)
end

-- Section 7.3: whether a decapsulation key of the right length passes the hash check.
local function checkSecretKey(set: Set, dk: buffer): boolean
	local k = set.k
	if buffer.len(dk) ~= set.secretKeySize then
		return false
	end
	local h = buffer.create(32)
	hashH(h, 0, dk, 384 * k, set.publicKeySize)
	local difference = 0
	for o = 0, 28, 4 do
		difference = bor(difference, bxor(readu32(h, o), readu32(dk, 768 * k + 32 + o)))
	end
	buffer.fill(h, 0, 0)
	return difference == 0
end

-- Algorithm 17 with a checked key and the message m. Returns the ciphertext and secret.
local function encapsulate(set: Set, ek: buffer, m: buffer): (buffer, buffer)
	sha3Ready() -- Pick the Keccak kernel before any secret is staged.
	local c, secret = buffer.create(set.ciphertextSize), buffer.create(32)
	local work = workspace(set.k)
	-- (K, r) = G(m || H(ek)).
	hashH(SEEDS, 32, ek, 0, set.publicKeySize)
	buffer.copy(SEEDS, 0, m, 0, 32)
	hashG(64)
	buffer.copy(secret, 0, SEEDS, 0, 32)
	encrypt(set, ek, 0, m, c, work)
	buffer.fill(SEEDS, 0, 0)
	buffer.fill(work, 0, 0)
	return c, secret
end

-- A checked encapsulation key expanded once for repeated encapsulation, all public: the k * k
-- matrix entries in the order `encrypt` reads them, then t decoded, 512 bytes each, then
-- H(ek). Each sampled entry may spill 14 bytes into the next slot, which is written after it.
local function prepare(set: Set, ek: buffer): buffer
	local k = set.k
	local entries = k * k + k
	local prepared = buffer.create(entries * 512 + 32)
	xofSeed(MATRIX_SEEDED, ek, 384 * k, 32, 168)
	for i = 0, k - 1 do
		for j = 0, k - 1 do
			sampleNtt(prepared, (i * k + j) * 512, j, i)
		end
	end
	wipeSampling()
	for i = 0, k - 1 do
		decode12(prepared, (k * k + i) * 512, ek, 384 * i)
	end
	hashH(prepared, entries * 512, ek, 0, set.publicKeySize)
	return prepared
end

-- Algorithm 17 with a key from `prepare` and the message m. The same results as `encapsulate`.
local function encapsulatePrepared(set: Set, prepared: buffer, m: buffer): (buffer, buffer)
	sha3Ready() -- Pick the Keccak kernel before any secret is staged.
	local k = set.k
	local c, secret = buffer.create(set.ciphertextSize), buffer.create(32)
	local work = workspace(k)
	buffer.copy(SEEDS, 0, m, 0, 32)
	buffer.copy(SEEDS, 32, prepared, (k * k + k) * 512, 32)
	hashG(64)
	buffer.copy(secret, 0, SEEDS, 0, 32)
	encrypt(set, prepared, 0, m, c, work, prepared)
	buffer.fill(SEEDS, 0, 0)
	buffer.fill(work, 0, 0)
	return c, secret
end

-- Algorithm 18 with a checked key and a ciphertext of the right length. A ciphertext that
-- does not re-encrypt to itself yields J(z || c), selected without a branch.
local function decapsulate(set: Set, dk: buffer, c: buffer): buffer
	sha3Ready() -- Pick the Keccak kernel before any secret is staged.
	local k = set.k
	local size = buffer.len(c)
	local again, secret = buffer.create(size), buffer.create(32)
	local work = workspace(k)
	decrypt(set, dk, c, work)
	-- (K', r') = G(m' || h), and the secret of a rejected ciphertext, J(z || c), for now in the
	-- result. The workspace has room for its input between decrypting and encrypting.
	buffer.copy(SEEDS, 0, MESSAGE)
	buffer.copy(SEEDS, 32, dk, 768 * k + 32, 32)
	hashG(64)
	buffer.copy(work, 0, dk, 768 * k + 64, 32)
	buffer.copy(work, 32, c)
	spongeInto(secret, 0, 32, work, 0, 32 + size, 136, 0x1f)
	encrypt(set, dk, 384 * k, MESSAGE, again, work)
	buffer.fill(work, 0, 0)
	buffer.fill(MESSAGE, 0, 0)
	-- Compare without an early exit. The ciphertext size is a multiple of 32.
	local lo, hi = 0, 0
	for o = 0, size - 32, 32 do
		lo = bor(lo, bxor(readu32(c, o), readu32(again, o)), bxor(readu32(c, o + 4), readu32(again, o + 4)))
		hi = bor(hi, bxor(readu32(c, o + 8), readu32(again, o + 8)), bxor(readu32(c, o + 12), readu32(again, o + 12)))
		lo = bor(lo, bxor(readu32(c, o + 16), readu32(again, o + 16)), bxor(readu32(c, o + 20), readu32(again, o + 20)))
		hi = bor(hi, bxor(readu32(c, o + 24), readu32(again, o + 24)), bxor(readu32(c, o + 28), readu32(again, o + 28)))
	end
	local difference = bor(lo, hi)
	buffer.fill(again, 0, 0)
	-- 1 when they differ, else 0, then a mask that keeps K' only when they match.
	local differs = rshift(bor(band(difference, 0xffff), rshift(difference, 16)) + 0xffff, 16)
	local keep = (1 - differs) * 0xffffffff
	for o = 0, 28, 4 do
		local chosen, other = readu32(SEEDS, o), readu32(secret, o)
		writeu32(secret, o, bxor(other, band(keep, bxor(chosen, other))))
	end
	buffer.fill(SEEDS, 0, 0)
	return secret
end

-- Public tables ----------------------------------------------------------------------------

-- Encapsulates to the public key it was prepared from, with fresh randomness each call.
export type Encapsulator = () -> (buffer, buffer)

export type Kem = {
	generateKeyPair: () -> (buffer, buffer),
	keyPairFromSeed: (seed: Bytes) -> (buffer, buffer),
	encapsulate: (publicKey: Bytes) -> (buffer?, buffer?),
	decapsulate: (secretKey: Bytes, ciphertext: Bytes) -> buffer?,
	prepare: (publicKey: Bytes) -> Encapsulator?,
}

export type Kems = {
	mlkem512: Kem,
	mlkem768: Kem,
	mlkem1024: Kem,
}

local ML_KEM_512 = parameters("mlkem512", 2, 3, 10, 4)
local ML_KEM_768 = parameters("mlkem768", 3, 2, 10, 4)
local ML_KEM_1024 = parameters("mlkem1024", 4, 2, 11, 5)

-- The public functions check every argument's type, then every length, before they copy a
-- string, so a mistake never leaves a copy of a secret behind. Errors are raised here, at
-- level 2, because -O2 inlines local helpers.
local function size(value: Bytes): number
	return if type(value) == "string" then #value else buffer.len(value)
end

local function own(value: Bytes): buffer
	return if type(value) == "string" then buffer.fromstring(value) else value
end

-- Returns `n` fresh bytes from `random`, or the problem with what it returned, after wiping it.
local function draw(random: (number) -> buffer, n: number): (buffer?, string?)
	local out = random(n)
	if type(out) ~= "buffer" or buffer.len(out) ~= n then
		if type(out) == "buffer" then
			buffer.fill(out, 0, 0)
		end
		return nil, `the random source did not return {n} bytes`
	end
	return out, nil
end

local function wrap(set: Set, random: (number) -> buffer): Kem
	local name = set.name
	local generateApi = `{name}.generateKeyPair`
	local seedApi = `{name}.keyPairFromSeed`
	local encapsulateApi = `{name}.encapsulate`
	local decapsulateApi = `{name}.decapsulate`
	local prepareApi = `{name}.prepare`
	local preparedApi = `{name} prepared encapsulator`
	return table.freeze({
		generateKeyPair = function(): (buffer, buffer)
			local seed, problem = draw(random, 64)
			if not seed then
				error(`Munire.{generateApi}: {problem}`, 2)
			end
			local ek, dk = keyPair(set, seed)
			buffer.fill(seed, 0, 0)
			return ek, dk
		end,
		keyPairFromSeed = function(seed: Bytes): (buffer, buffer)
			if type(seed) ~= "string" and type(seed) ~= "buffer" then
				error(`Munire.{seedApi}: seed must be a string or buffer, got {type(seed)}`, 2)
			end
			if size(seed) ~= 64 then
				error(`Munire.{seedApi}: seed must be 64 bytes, got {size(seed)}`, 2)
			end
			local seedBytes = own(seed)
			local ek, dk = keyPair(set, seedBytes)
			if type(seed) == "string" then
				buffer.fill(seedBytes, 0, 0)
			end
			return ek, dk
		end,
		encapsulate = function(publicKey: Bytes): (buffer?, buffer?)
			if type(publicKey) ~= "string" and type(publicKey) ~= "buffer" then
				error(`Munire.{encapsulateApi}: publicKey must be a string or buffer, got {type(publicKey)}`, 2)
			end
			if size(publicKey) ~= set.publicKeySize then
				return nil, nil
			end
			-- Draw first, so that a random source that raises finds nothing to clean up.
			local m, problem = draw(random, 32)
			if not m then
				error(`Munire.{encapsulateApi}: {problem}`, 2)
			end
			local ek = own(publicKey)
			local c, secret = nil, nil
			if checkPublicKey(set, ek) then
				c, secret = encapsulate(set, ek, m)
			end
			buffer.fill(m, 0, 0)
			if type(publicKey) == "string" then
				buffer.fill(ek, 0, 0)
			end
			return c, secret
		end,
		decapsulate = function(secretKey: Bytes, ciphertext: Bytes): buffer?
			if type(secretKey) ~= "string" and type(secretKey) ~= "buffer" then
				error(`Munire.{decapsulateApi}: secretKey must be a string or buffer, got {type(secretKey)}`, 2)
			end
			if type(ciphertext) ~= "string" and type(ciphertext) ~= "buffer" then
				error(`Munire.{decapsulateApi}: ciphertext must be a string or buffer, got {type(ciphertext)}`, 2)
			end
			if size(secretKey) ~= set.secretKeySize then
				error(`Munire.{decapsulateApi}: secretKey must be {set.secretKeySize} bytes, got {size(secretKey)}`, 2)
			end
			local dk = own(secretKey)
			if not checkSecretKey(set, dk) then
				if type(secretKey) == "string" then
					buffer.fill(dk, 0, 0)
				end
				error(`Munire.{decapsulateApi}: secretKey failed its hash check, so it is damaged`, 2)
			end
			local secret = nil
			if size(ciphertext) == set.ciphertextSize then
				local c = own(ciphertext)
				secret = decapsulate(set, dk, c)
				if type(ciphertext) == "string" then
					buffer.fill(c, 0, 0)
				end
			end
			if type(secretKey) == "string" then
				buffer.fill(dk, 0, 0)
			end
			return secret
		end,
		prepare = function(publicKey: Bytes): Encapsulator?
			if type(publicKey) ~= "string" and type(publicKey) ~= "buffer" then
				error(`Munire.{prepareApi}: publicKey must be a string or buffer, got {type(publicKey)}`, 2)
			end
			if size(publicKey) ~= set.publicKeySize then
				return nil
			end
			local ek = own(publicKey)
			local prepared = if checkPublicKey(set, ek) then prepare(set, ek) else nil
			if type(publicKey) == "string" then
				buffer.fill(ek, 0, 0)
			end
			if not prepared then
				return nil
			end
			local expanded: buffer = prepared
			return function(): (buffer, buffer)
				local m, problem = draw(random, 32)
				if not m then
					error(`Munire.{preparedApi}: {problem}`, 2)
				end
				local c, secret = encapsulatePrepared(set, expanded, m)
				buffer.fill(m, 0, 0)
				return c, secret
			end
		end,
	})
end

-- Builds the three public tables around a random source, which returns `n` fresh bytes.
local function create(random: (number) -> buffer): Kems
	return table.freeze({
		mlkem512 = wrap(ML_KEM_512, random),
		mlkem768 = wrap(ML_KEM_768, random),
		mlkem1024 = wrap(ML_KEM_1024, random),
	})
end

return table.freeze({
	ML_KEM_512 = ML_KEM_512,
	ML_KEM_768 = ML_KEM_768,
	ML_KEM_1024 = ML_KEM_1024,
	keyPair = keyPair,
	checkPublicKey = checkPublicKey,
	checkSecretKey = checkSecretKey,
	encapsulate = encapsulate,
	decapsulate = decapsulate,
	prepare = prepare,
	encapsulatePrepared = encapsulatePrepared,
	create = create,
	-- Only for the specs.
	ntt = function(f: buffer, base: number)
		ntt(f, base)
	end,
	intt = function(f: buffer, base: number)
		intt(f, base)
	end,
})

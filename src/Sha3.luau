--!strict
--!native
--!optimize 2

-- SHA-3 and SHAKE (FIPS 202). Each lane stores its even bits first, then its odd bits.
-- All 24 rounds use that representation. Only absorption and squeezing convert bytes.
local Input = require("./Input")
local Interpreted = require("./KeccakInterpreted")
local permuteInterpreted, unpackPublic = Interpreted.permute, Interpreted.unpackPublic
local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lshift, rshift, lrotate = bit32.lshift, bit32.rshift, bit32.lrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- No operation yields. An even number of rounds leaves the result in the input state.
local STATE_SIZE = 200
local WORK = buffer.create(STATE_SIZE)
local OTHER = buffer.create(STATE_SIZE)
local TAIL = buffer.create(168) -- largest rate

-- The permutation in use: `pick` on first use, then whichever kernel it chose.
local permute: (state: buffer) -> ()

-- BEGIN GENERATED: tools/gen_keccak.py
-- Theta scratch (40 bytes), then 24 constants each preceded by a spare byte.
local RC = buffer.create(40 + 24 * 9)
writeu32(RC, 41, 0x00000001)
writeu32(RC, 45, 0x00000000)
writeu32(RC, 50, 0x00000000)
writeu32(RC, 54, 0x00000089)
writeu32(RC, 59, 0x00000000)
writeu32(RC, 63, 0x8000008b)
writeu32(RC, 68, 0x00000000)
writeu32(RC, 72, 0x80008080)
writeu32(RC, 77, 0x00000001)
writeu32(RC, 81, 0x0000008b)
writeu32(RC, 86, 0x00000001)
writeu32(RC, 90, 0x00008000)
writeu32(RC, 95, 0x00000001)
writeu32(RC, 99, 0x80008088)
writeu32(RC, 104, 0x00000001)
writeu32(RC, 108, 0x80000082)
writeu32(RC, 113, 0x00000000)
writeu32(RC, 117, 0x0000000b)
writeu32(RC, 122, 0x00000000)
writeu32(RC, 126, 0x0000000a)
writeu32(RC, 131, 0x00000001)
writeu32(RC, 135, 0x00008082)
writeu32(RC, 140, 0x00000000)
writeu32(RC, 144, 0x00008003)
writeu32(RC, 149, 0x00000001)
writeu32(RC, 153, 0x0000808b)
writeu32(RC, 158, 0x00000001)
writeu32(RC, 162, 0x8000000b)
writeu32(RC, 167, 0x00000001)
writeu32(RC, 171, 0x8000008a)
writeu32(RC, 176, 0x00000001)
writeu32(RC, 180, 0x80000081)
writeu32(RC, 185, 0x00000000)
writeu32(RC, 189, 0x80000081)
writeu32(RC, 194, 0x00000000)
writeu32(RC, 198, 0x80000008)
writeu32(RC, 203, 0x00000000)
writeu32(RC, 207, 0x00000083)
writeu32(RC, 212, 0x00000000)
writeu32(RC, 216, 0x80008003)
writeu32(RC, 221, 0x00000001)
writeu32(RC, 225, 0x80008088)
writeu32(RC, 230, 0x00000000)
writeu32(RC, 234, 0x80000088)
writeu32(RC, 239, 0x00000001)
writeu32(RC, 243, 0x00008000)
writeu32(RC, 248, 0x00000000)
writeu32(RC, 252, 0x80008082)

-- Absorbing by XOR preserves the lane mask, so start with a complemented zero state.
local function initialize(state: buffer)
	buffer.writef64(state, 0, 0)
	writeu32(state, 8, 0xffffffff)
	writeu32(state, 12, 0xffffffff)
	writeu32(state, 16, 0xffffffff)
	writeu32(state, 20, 0xffffffff)
	buffer.writef64(state, 24, 0)
	buffer.writef64(state, 32, 0)
	buffer.writef64(state, 40, 0)
	buffer.writef64(state, 48, 0)
	buffer.writef64(state, 56, 0)
	writeu32(state, 64, 0xffffffff)
	writeu32(state, 68, 0xffffffff)
	buffer.writef64(state, 72, 0)
	buffer.writef64(state, 80, 0)
	buffer.writef64(state, 88, 0)
	writeu32(state, 96, 0xffffffff)
	writeu32(state, 100, 0xffffffff)
	buffer.writef64(state, 104, 0)
	buffer.writef64(state, 112, 0)
	buffer.writef64(state, 120, 0)
	buffer.writef64(state, 128, 0)
	writeu32(state, 136, 0xffffffff)
	writeu32(state, 140, 0xffffffff)
	buffer.writef64(state, 144, 0)
	buffer.writef64(state, 152, 0)
	writeu32(state, 160, 0xffffffff)
	writeu32(state, 164, 0xffffffff)
	buffer.writef64(state, 168, 0)
	buffer.writef64(state, 176, 0)
	buffer.writef64(state, 184, 0)
	buffer.writef64(state, 192, 0)
end

-- Convert only when crossing between permutation and output.
local function complement(state: buffer)
	writeu32(state, 8, bnot(readu32(state, 8)))
	writeu32(state, 12, bnot(readu32(state, 12)))
	writeu32(state, 16, bnot(readu32(state, 16)))
	writeu32(state, 20, bnot(readu32(state, 20)))
	writeu32(state, 64, bnot(readu32(state, 64)))
	writeu32(state, 68, bnot(readu32(state, 68)))
	writeu32(state, 96, bnot(readu32(state, 96)))
	writeu32(state, 100, bnot(readu32(state, 100)))
	writeu32(state, 136, bnot(readu32(state, 136)))
	writeu32(state, 140, bnot(readu32(state, 140)))
	writeu32(state, 160, bnot(readu32(state, 160)))
	writeu32(state, 164, bnot(readu32(state, 164)))
end

local function initComplementOnly(state: buffer)
	writeu32(state, 8, 0xffffffff)
	writeu32(state, 12, 0xffffffff)
	writeu32(state, 16, 0xffffffff)
	writeu32(state, 20, 0xffffffff)
	writeu32(state, 64, 0xffffffff)
	writeu32(state, 68, 0xffffffff)
	writeu32(state, 96, 0xffffffff)
	writeu32(state, 100, 0xffffffff)
	writeu32(state, 136, 0xffffffff)
	writeu32(state, 140, 0xffffffff)
	writeu32(state, 160, 0xffffffff)
	writeu32(state, 164, 0xffffffff)
end

local function permuteBuffer(state: buffer)
	local other, rc = OTHER, RC
	for round = 40, 238, 18 do
		do
			-- Theta column parities and corrections (nested 2-arg bxor keeps x64 inline).
			local c00 = bxor(
				bxor(bxor(bxor(readu32(state, 0), readu32(state, 40)), readu32(state, 80)), readu32(state, 120)),
				readu32(state, 160)
			)
			local c10 = bxor(
				bxor(bxor(bxor(readu32(state, 8), readu32(state, 48)), readu32(state, 88)), readu32(state, 128)),
				readu32(state, 168)
			)
			local c20 = bxor(
				bxor(bxor(bxor(readu32(state, 16), readu32(state, 56)), readu32(state, 96)), readu32(state, 136)),
				readu32(state, 176)
			)
			local c30 = bxor(
				bxor(bxor(bxor(readu32(state, 24), readu32(state, 64)), readu32(state, 104)), readu32(state, 144)),
				readu32(state, 184)
			)
			local c40 = bxor(
				bxor(bxor(bxor(readu32(state, 32), readu32(state, 72)), readu32(state, 112)), readu32(state, 152)),
				readu32(state, 192)
			)
			local c01 = bxor(
				bxor(bxor(bxor(readu32(state, 4), readu32(state, 44)), readu32(state, 84)), readu32(state, 124)),
				readu32(state, 164)
			)
			local d40 = bxor(c30, lrotate(c01, 1))
			writeu32(rc, 12, bxor(c01, c20))
			local c11 = bxor(
				bxor(bxor(bxor(readu32(state, 12), readu32(state, 52)), readu32(state, 92)), readu32(state, 132)),
				readu32(state, 172)
			)
			writeu32(rc, 0, bxor(c40, lrotate(c11, 1)))
			writeu32(rc, 20, bxor(c11, c30))
			local c21 = bxor(
				bxor(bxor(bxor(readu32(state, 20), readu32(state, 60)), readu32(state, 100)), readu32(state, 140)),
				readu32(state, 180)
			)
			writeu32(rc, 8, bxor(c00, lrotate(c21, 1)))
			local d31 = bxor(c21, c40)
			local c31 = bxor(
				bxor(bxor(bxor(readu32(state, 28), readu32(state, 68)), readu32(state, 108)), readu32(state, 148)),
				readu32(state, 188)
			)
			writeu32(rc, 16, bxor(c10, lrotate(c31, 1)))
			local d41 = bxor(c31, c00)
			local c41 = bxor(
				bxor(bxor(bxor(readu32(state, 36), readu32(state, 76)), readu32(state, 116)), readu32(state, 156)),
				readu32(state, 196)
			)
			local d30 = bxor(c20, lrotate(c41, 1))
			writeu32(rc, 4, bxor(c41, c10))
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 1)
				local b0 = bxor(readu32(state, 0), readu32(rc, 0))
				local b1 = lrotate(bxor(readu32(state, 48), readu32(rc, 8)), 22)
				local b2 = lrotate(bxor(readu32(state, 100), readu32(rc, 20)), 22)
				local b3 = lrotate(bxor(readu32(state, 148), d31), 11)
				local b4 = lrotate(bxor(readu32(state, 192), d40), 7)
				writeu32(other, 0, bxor(bor(b1, b2), b0, rcv))
				writeu32(other, 16, bxor(band(b3, b4), b2))
				writeu32(other, 24, bxor(bor(b4, b0), b3))
				writeu32(other, 32, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(other, 8, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 5)
				local b0 = bxor(readu32(state, 4), readu32(rc, 4))
				local b1 = lrotate(bxor(readu32(state, 52), readu32(rc, 12)), 22)
				local b2 = lrotate(bxor(readu32(state, 96), readu32(rc, 16)), 21)
				local b3 = lrotate(bxor(readu32(state, 144), d30), 10)
				local b4 = lrotate(bxor(readu32(state, 196), d41), 7)
				writeu32(other, 4, bxor(bor(b1, b2), b0, rcv))
				writeu32(other, 20, bxor(band(b3, b4), b2))
				writeu32(other, 28, bxor(bor(b4, b0), b3))
				writeu32(other, 36, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(other, 12, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 24), d30), 14)
				local b1 = lrotate(bxor(readu32(state, 72), d40), 10)
				local b2 = lrotate(bxor(readu32(state, 84), readu32(rc, 4)), 2)
				local b3 = lrotate(bxor(readu32(state, 132), readu32(rc, 12)), 23)
				local b4 = lrotate(bxor(readu32(state, 180), readu32(rc, 20)), 31)
				writeu32(other, 40, bxor(bor(b1, b2), b0))
				writeu32(other, 48, bxor(band(b2, b3), b1))
				writeu32(other, 64, bxor(bor(b4, b0), b3))
				writeu32(other, 72, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(other, 56, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 28), d31), 14)
				local b1 = lrotate(bxor(readu32(state, 76), d41), 10)
				local b2 = lrotate(bxor(readu32(state, 80), readu32(rc, 0)), 1)
				local b3 = lrotate(bxor(readu32(state, 128), readu32(rc, 8)), 22)
				local b4 = lrotate(bxor(readu32(state, 176), readu32(rc, 16)), 30)
				writeu32(other, 44, bxor(bor(b1, b2), b0))
				writeu32(other, 52, bxor(band(b2, b3), b1))
				writeu32(other, 68, bxor(bor(b4, b0), b3))
				writeu32(other, 76, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(other, 60, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 12), readu32(rc, 12)), 1)
				local b1 = lrotate(bxor(readu32(state, 56), readu32(rc, 16)), 3)
				local b2 = lrotate(bxor(readu32(state, 108), d31), 13)
				local b3 = lrotate(bxor(readu32(state, 152), d40), 4)
				local b4 = lrotate(bxor(readu32(state, 160), readu32(rc, 0)), 9)
				writeu32(other, 80, bxor(bor(b1, b2), b0))
				writeu32(other, 88, bxor(band(b2, b3), b1))
				writeu32(other, 112, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(other, 96, bxor(band(b3, b4), b2))
				writeu32(other, 104, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = bxor(readu32(state, 8), readu32(rc, 8))
				local b1 = lrotate(bxor(readu32(state, 60), readu32(rc, 20)), 3)
				local b2 = lrotate(bxor(readu32(state, 104), d30), 12)
				local b3 = lrotate(bxor(readu32(state, 156), d41), 4)
				local b4 = lrotate(bxor(readu32(state, 164), readu32(rc, 4)), 9)
				writeu32(other, 84, bxor(bor(b1, b2), b0))
				writeu32(other, 92, bxor(band(b2, b3), b1))
				writeu32(other, 116, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(other, 100, bxor(band(b3, b4), b2))
				writeu32(other, 108, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 36), d41), 14)
				local b1 = lrotate(bxor(readu32(state, 40), readu32(rc, 0)), 18)
				local b2 = lrotate(bxor(readu32(state, 88), readu32(rc, 8)), 5)
				local b3 = lrotate(bxor(readu32(state, 140), readu32(rc, 20)), 8)
				local b4 = lrotate(bxor(readu32(state, 184), d30), 28)
				writeu32(other, 120, bxor(band(b1, b2), b0))
				writeu32(other, 128, bxor(bor(b2, b3), b1))
				writeu32(other, 152, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(other, 136, bxor(bor(b3, b4), b2))
				writeu32(other, 144, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 32), d40), 13)
				local b1 = lrotate(bxor(readu32(state, 44), readu32(rc, 4)), 18)
				local b2 = lrotate(bxor(readu32(state, 92), readu32(rc, 12)), 5)
				local b3 = lrotate(bxor(readu32(state, 136), readu32(rc, 16)), 7)
				local b4 = lrotate(bxor(readu32(state, 188), d31), 28)
				writeu32(other, 124, bxor(band(b1, b2), b0))
				writeu32(other, 132, bxor(bor(b2, b3), b1))
				writeu32(other, 156, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(other, 140, bxor(bor(b3, b4), b2))
				writeu32(other, 148, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 16), readu32(rc, 16)), 31)
				local b1 = lrotate(bxor(readu32(state, 68), d31), 28)
				local b2 = lrotate(bxor(readu32(state, 116), d41), 20)
				local b3 = lrotate(bxor(readu32(state, 124), readu32(rc, 4)), 21)
				local b4 = lrotate(bxor(readu32(state, 168), readu32(rc, 8)), 1)
				writeu32(other, 176, bxor(band(b3, b4), b2))
				writeu32(other, 184, bxor(bor(b4, b0), b3))
				writeu32(other, 192, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(other, 160, bxor(band(b1, b2), b0))
				writeu32(other, 168, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 20), readu32(rc, 20)), 31)
				local b1 = lrotate(bxor(readu32(state, 64), d30), 27)
				local b2 = lrotate(bxor(readu32(state, 112), d40), 19)
				local b3 = lrotate(bxor(readu32(state, 120), readu32(rc, 0)), 20)
				local b4 = lrotate(bxor(readu32(state, 172), readu32(rc, 12)), 1)
				writeu32(other, 180, bxor(band(b3, b4), b2))
				writeu32(other, 188, bxor(bor(b4, b0), b3))
				writeu32(other, 196, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(other, 164, bxor(band(b1, b2), b0))
				writeu32(other, 172, bxor(bor(b2, b3), b1))
			end
		end
		buffer.writeu8(rc, round, 0)
		do
			-- Theta column parities and corrections (nested 2-arg bxor keeps x64 inline).
			local c00 = bxor(
				bxor(bxor(bxor(readu32(other, 0), readu32(other, 40)), readu32(other, 80)), readu32(other, 120)),
				readu32(other, 160)
			)
			local c10 = bxor(
				bxor(bxor(bxor(readu32(other, 8), readu32(other, 48)), readu32(other, 88)), readu32(other, 128)),
				readu32(other, 168)
			)
			local c20 = bxor(
				bxor(bxor(bxor(readu32(other, 16), readu32(other, 56)), readu32(other, 96)), readu32(other, 136)),
				readu32(other, 176)
			)
			local c30 = bxor(
				bxor(bxor(bxor(readu32(other, 24), readu32(other, 64)), readu32(other, 104)), readu32(other, 144)),
				readu32(other, 184)
			)
			local c40 = bxor(
				bxor(bxor(bxor(readu32(other, 32), readu32(other, 72)), readu32(other, 112)), readu32(other, 152)),
				readu32(other, 192)
			)
			local c01 = bxor(
				bxor(bxor(bxor(readu32(other, 4), readu32(other, 44)), readu32(other, 84)), readu32(other, 124)),
				readu32(other, 164)
			)
			local d40 = bxor(c30, lrotate(c01, 1))
			writeu32(rc, 12, bxor(c01, c20))
			local c11 = bxor(
				bxor(bxor(bxor(readu32(other, 12), readu32(other, 52)), readu32(other, 92)), readu32(other, 132)),
				readu32(other, 172)
			)
			writeu32(rc, 0, bxor(c40, lrotate(c11, 1)))
			writeu32(rc, 20, bxor(c11, c30))
			local c21 = bxor(
				bxor(bxor(bxor(readu32(other, 20), readu32(other, 60)), readu32(other, 100)), readu32(other, 140)),
				readu32(other, 180)
			)
			writeu32(rc, 8, bxor(c00, lrotate(c21, 1)))
			local d31 = bxor(c21, c40)
			local c31 = bxor(
				bxor(bxor(bxor(readu32(other, 28), readu32(other, 68)), readu32(other, 108)), readu32(other, 148)),
				readu32(other, 188)
			)
			writeu32(rc, 16, bxor(c10, lrotate(c31, 1)))
			local d41 = bxor(c31, c00)
			local c41 = bxor(
				bxor(bxor(bxor(readu32(other, 36), readu32(other, 76)), readu32(other, 116)), readu32(other, 156)),
				readu32(other, 196)
			)
			local d30 = bxor(c20, lrotate(c41, 1))
			writeu32(rc, 4, bxor(c41, c10))
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 10)
				local b0 = bxor(readu32(other, 0), readu32(rc, 0))
				local b1 = lrotate(bxor(readu32(other, 48), readu32(rc, 8)), 22)
				local b2 = lrotate(bxor(readu32(other, 100), readu32(rc, 20)), 22)
				local b3 = lrotate(bxor(readu32(other, 148), d31), 11)
				local b4 = lrotate(bxor(readu32(other, 192), d40), 7)
				writeu32(state, 0, bxor(bor(b1, b2), b0, rcv))
				writeu32(state, 16, bxor(band(b3, b4), b2))
				writeu32(state, 24, bxor(bor(b4, b0), b3))
				writeu32(state, 32, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(state, 8, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 14)
				local b0 = bxor(readu32(other, 4), readu32(rc, 4))
				local b1 = lrotate(bxor(readu32(other, 52), readu32(rc, 12)), 22)
				local b2 = lrotate(bxor(readu32(other, 96), readu32(rc, 16)), 21)
				local b3 = lrotate(bxor(readu32(other, 144), d30), 10)
				local b4 = lrotate(bxor(readu32(other, 196), d41), 7)
				writeu32(state, 4, bxor(bor(b1, b2), b0, rcv))
				writeu32(state, 20, bxor(band(b3, b4), b2))
				writeu32(state, 28, bxor(bor(b4, b0), b3))
				writeu32(state, 36, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(state, 12, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 24), d30), 14)
				local b1 = lrotate(bxor(readu32(other, 72), d40), 10)
				local b2 = lrotate(bxor(readu32(other, 84), readu32(rc, 4)), 2)
				local b3 = lrotate(bxor(readu32(other, 132), readu32(rc, 12)), 23)
				local b4 = lrotate(bxor(readu32(other, 180), readu32(rc, 20)), 31)
				writeu32(state, 40, bxor(bor(b1, b2), b0))
				writeu32(state, 48, bxor(band(b2, b3), b1))
				writeu32(state, 64, bxor(bor(b4, b0), b3))
				writeu32(state, 72, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(state, 56, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 28), d31), 14)
				local b1 = lrotate(bxor(readu32(other, 76), d41), 10)
				local b2 = lrotate(bxor(readu32(other, 80), readu32(rc, 0)), 1)
				local b3 = lrotate(bxor(readu32(other, 128), readu32(rc, 8)), 22)
				local b4 = lrotate(bxor(readu32(other, 176), readu32(rc, 16)), 30)
				writeu32(state, 44, bxor(bor(b1, b2), b0))
				writeu32(state, 52, bxor(band(b2, b3), b1))
				writeu32(state, 68, bxor(bor(b4, b0), b3))
				writeu32(state, 76, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(state, 60, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 12), readu32(rc, 12)), 1)
				local b1 = lrotate(bxor(readu32(other, 56), readu32(rc, 16)), 3)
				local b2 = lrotate(bxor(readu32(other, 108), d31), 13)
				local b3 = lrotate(bxor(readu32(other, 152), d40), 4)
				local b4 = lrotate(bxor(readu32(other, 160), readu32(rc, 0)), 9)
				writeu32(state, 80, bxor(bor(b1, b2), b0))
				writeu32(state, 88, bxor(band(b2, b3), b1))
				writeu32(state, 112, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 96, bxor(band(b3, b4), b2))
				writeu32(state, 104, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = bxor(readu32(other, 8), readu32(rc, 8))
				local b1 = lrotate(bxor(readu32(other, 60), readu32(rc, 20)), 3)
				local b2 = lrotate(bxor(readu32(other, 104), d30), 12)
				local b3 = lrotate(bxor(readu32(other, 156), d41), 4)
				local b4 = lrotate(bxor(readu32(other, 164), readu32(rc, 4)), 9)
				writeu32(state, 84, bxor(bor(b1, b2), b0))
				writeu32(state, 92, bxor(band(b2, b3), b1))
				writeu32(state, 116, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 100, bxor(band(b3, b4), b2))
				writeu32(state, 108, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 36), d41), 14)
				local b1 = lrotate(bxor(readu32(other, 40), readu32(rc, 0)), 18)
				local b2 = lrotate(bxor(readu32(other, 88), readu32(rc, 8)), 5)
				local b3 = lrotate(bxor(readu32(other, 140), readu32(rc, 20)), 8)
				local b4 = lrotate(bxor(readu32(other, 184), d30), 28)
				writeu32(state, 120, bxor(band(b1, b2), b0))
				writeu32(state, 128, bxor(bor(b2, b3), b1))
				writeu32(state, 152, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 136, bxor(bor(b3, b4), b2))
				writeu32(state, 144, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 32), d40), 13)
				local b1 = lrotate(bxor(readu32(other, 44), readu32(rc, 4)), 18)
				local b2 = lrotate(bxor(readu32(other, 92), readu32(rc, 12)), 5)
				local b3 = lrotate(bxor(readu32(other, 136), readu32(rc, 16)), 7)
				local b4 = lrotate(bxor(readu32(other, 188), d31), 28)
				writeu32(state, 124, bxor(band(b1, b2), b0))
				writeu32(state, 132, bxor(bor(b2, b3), b1))
				writeu32(state, 156, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 140, bxor(bor(b3, b4), b2))
				writeu32(state, 148, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 16), readu32(rc, 16)), 31)
				local b1 = lrotate(bxor(readu32(other, 68), d31), 28)
				local b2 = lrotate(bxor(readu32(other, 116), d41), 20)
				local b3 = lrotate(bxor(readu32(other, 124), readu32(rc, 4)), 21)
				local b4 = lrotate(bxor(readu32(other, 168), readu32(rc, 8)), 1)
				writeu32(state, 176, bxor(band(b3, b4), b2))
				writeu32(state, 184, bxor(bor(b4, b0), b3))
				writeu32(state, 192, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(state, 160, bxor(band(b1, b2), b0))
				writeu32(state, 168, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(other, 20), readu32(rc, 20)), 31)
				local b1 = lrotate(bxor(readu32(other, 64), d30), 27)
				local b2 = lrotate(bxor(readu32(other, 112), d40), 19)
				local b3 = lrotate(bxor(readu32(other, 120), readu32(rc, 0)), 20)
				local b4 = lrotate(bxor(readu32(other, 172), readu32(rc, 12)), 1)
				writeu32(state, 180, bxor(band(b3, b4), b2))
				writeu32(state, 188, bxor(bor(b4, b0), b3))
				writeu32(state, 196, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(state, 164, bxor(band(b1, b2), b0))
				writeu32(state, 172, bxor(bor(b2, b3), b1))
			end
		end
	end
end

local function absorb(state: buffer, data: buffer, offset: number, length: number)
	for i = 0, length - 1, 8 do
		do
			local lo, hi = readu32(data, offset + i), readu32(data, offset + i + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, i, bxor(readu32(state, i), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, i + 4, bxor(readu32(state, i + 4), rshift(lo, 16), band(hi, 0xffff0000)))
		end
	end
	permute(state)
end

local function absorbBlocksBuffer(state: buffer, data: buffer, offset: number, length: number, rate: number)
	for pos = offset, offset + length - 1, rate do
		do
			local lo, hi = readu32(data, pos), readu32(data, pos + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 0, bxor(readu32(state, 0), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 4, bxor(readu32(state, 4), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 8), readu32(data, pos + 8 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 8, bxor(readu32(state, 8), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 12, bxor(readu32(state, 12), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 16), readu32(data, pos + 16 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 16, bxor(readu32(state, 16), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 20, bxor(readu32(state, 20), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 24), readu32(data, pos + 24 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 24, bxor(readu32(state, 24), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 28, bxor(readu32(state, 28), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 32), readu32(data, pos + 32 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 32, bxor(readu32(state, 32), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 36, bxor(readu32(state, 36), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 40), readu32(data, pos + 40 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 40, bxor(readu32(state, 40), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 44, bxor(readu32(state, 44), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 48), readu32(data, pos + 48 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 48, bxor(readu32(state, 48), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 52, bxor(readu32(state, 52), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 56), readu32(data, pos + 56 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 56, bxor(readu32(state, 56), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 60, bxor(readu32(state, 60), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 64), readu32(data, pos + 64 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, 64, bxor(readu32(state, 64), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, 68, bxor(readu32(state, 68), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		if rate >= 104 then
			do
				local lo, hi = readu32(data, pos + 72), readu32(data, pos + 72 + 4)
				local t
				t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
				writeu32(state, 72, bxor(readu32(state, 72), band(lo, 0xffff), lshift(hi, 16)))
				writeu32(state, 76, bxor(readu32(state, 76), rshift(lo, 16), band(hi, 0xffff0000)))
			end
			do
				local lo, hi = readu32(data, pos + 80), readu32(data, pos + 80 + 4)
				local t
				t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
				writeu32(state, 80, bxor(readu32(state, 80), band(lo, 0xffff), lshift(hi, 16)))
				writeu32(state, 84, bxor(readu32(state, 84), rshift(lo, 16), band(hi, 0xffff0000)))
			end
			do
				local lo, hi = readu32(data, pos + 88), readu32(data, pos + 88 + 4)
				local t
				t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
				writeu32(state, 88, bxor(readu32(state, 88), band(lo, 0xffff), lshift(hi, 16)))
				writeu32(state, 92, bxor(readu32(state, 92), rshift(lo, 16), band(hi, 0xffff0000)))
			end
			do
				local lo, hi = readu32(data, pos + 96), readu32(data, pos + 96 + 4)
				local t
				t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
				writeu32(state, 96, bxor(readu32(state, 96), band(lo, 0xffff), lshift(hi, 16)))
				writeu32(state, 100, bxor(readu32(state, 100), rshift(lo, 16), band(hi, 0xffff0000)))
			end
			if rate >= 136 then
				do
					local lo, hi = readu32(data, pos + 104), readu32(data, pos + 104 + 4)
					local t
					t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
					writeu32(state, 104, bxor(readu32(state, 104), band(lo, 0xffff), lshift(hi, 16)))
					writeu32(state, 108, bxor(readu32(state, 108), rshift(lo, 16), band(hi, 0xffff0000)))
				end
				do
					local lo, hi = readu32(data, pos + 112), readu32(data, pos + 112 + 4)
					local t
					t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
					writeu32(state, 112, bxor(readu32(state, 112), band(lo, 0xffff), lshift(hi, 16)))
					writeu32(state, 116, bxor(readu32(state, 116), rshift(lo, 16), band(hi, 0xffff0000)))
				end
				do
					local lo, hi = readu32(data, pos + 120), readu32(data, pos + 120 + 4)
					local t
					t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
					writeu32(state, 120, bxor(readu32(state, 120), band(lo, 0xffff), lshift(hi, 16)))
					writeu32(state, 124, bxor(readu32(state, 124), rshift(lo, 16), band(hi, 0xffff0000)))
				end
				do
					local lo, hi = readu32(data, pos + 128), readu32(data, pos + 128 + 4)
					local t
					t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
					writeu32(state, 128, bxor(readu32(state, 128), band(lo, 0xffff), lshift(hi, 16)))
					writeu32(state, 132, bxor(readu32(state, 132), rshift(lo, 16), band(hi, 0xffff0000)))
				end
				if rate >= 144 then
					do
						local lo, hi = readu32(data, pos + 136), readu32(data, pos + 136 + 4)
						local t
						t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
						writeu32(state, 136, bxor(readu32(state, 136), band(lo, 0xffff), lshift(hi, 16)))
						writeu32(state, 140, bxor(readu32(state, 140), rshift(lo, 16), band(hi, 0xffff0000)))
					end
					if rate >= 168 then
						do
							local lo, hi = readu32(data, pos + 144), readu32(data, pos + 144 + 4)
							local t
							t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
							writeu32(state, 144, bxor(readu32(state, 144), band(lo, 0xffff), lshift(hi, 16)))
							writeu32(state, 148, bxor(readu32(state, 148), rshift(lo, 16), band(hi, 0xffff0000)))
						end
						do
							local lo, hi = readu32(data, pos + 152), readu32(data, pos + 152 + 4)
							local t
							t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
							writeu32(state, 152, bxor(readu32(state, 152), band(lo, 0xffff), lshift(hi, 16)))
							writeu32(state, 156, bxor(readu32(state, 156), rshift(lo, 16), band(hi, 0xffff0000)))
						end
						do
							local lo, hi = readu32(data, pos + 160), readu32(data, pos + 160 + 4)
							local t
							t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
							writeu32(state, 160, bxor(readu32(state, 160), band(lo, 0xffff), lshift(hi, 16)))
							writeu32(state, 164, bxor(readu32(state, 164), rshift(lo, 16), band(hi, 0xffff0000)))
						end
					end
				end
			end
		end
		permuteBuffer(state)
	end
end

local function absorbTailBuffer(
	state: buffer,
	data: buffer,
	offset: number,
	count: number,
	rate: number,
	suffix: number
)
	local fullLanes = rshift(count, 3)
	local endOff = lshift(fullLanes, 3)
	local end4 = band(endOff, 0xffffffe0)
	local pos = offset
	local laneOff = 0
	while laneOff < end4 do
		do
			local lo, hi = readu32(data, pos), readu32(data, pos + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, laneOff, bxor(readu32(state, laneOff), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, laneOff + 4, bxor(readu32(state, laneOff + 4), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		do
			local lo, hi = readu32(data, pos + 8), readu32(data, pos + 8 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, laneOff + 8, bxor(readu32(state, laneOff + 8), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(
				state,
				laneOff + 8 + 4,
				bxor(readu32(state, laneOff + 8 + 4), rshift(lo, 16), band(hi, 0xffff0000))
			)
		end
		do
			local lo, hi = readu32(data, pos + 16), readu32(data, pos + 16 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, laneOff + 16, bxor(readu32(state, laneOff + 16), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(
				state,
				laneOff + 16 + 4,
				bxor(readu32(state, laneOff + 16 + 4), rshift(lo, 16), band(hi, 0xffff0000))
			)
		end
		do
			local lo, hi = readu32(data, pos + 24), readu32(data, pos + 24 + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, laneOff + 24, bxor(readu32(state, laneOff + 24), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(
				state,
				laneOff + 24 + 4,
				bxor(readu32(state, laneOff + 24 + 4), rshift(lo, 16), band(hi, 0xffff0000))
			)
		end
		pos += 32
		laneOff += 32
	end
	while laneOff < endOff do
		do
			local lo, hi = readu32(data, pos), readu32(data, pos + 4)
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
			writeu32(state, laneOff, bxor(readu32(state, laneOff), band(lo, 0xffff), lshift(hi, 16)))
			writeu32(state, laneOff + 4, bxor(readu32(state, laneOff + 4), rshift(lo, 16), band(hi, 0xffff0000)))
		end
		pos += 8
		laneOff += 8
	end
	local rem = count - endOff
	if rem == 0 then
		local domE, domO
		if suffix == 0x06 then
			domE, domO = 2, 1
		elseif suffix == 0x1f then
			domE, domO = 7, 3
		elseif suffix == 0x04 then
			domE, domO = 2, 0
		else
			local lo = suffix
			local t
			t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
			lo = bxor(lo, t, lshift(t, 1))
			t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
			lo = bxor(lo, t, lshift(t, 2))
			t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
			lo = bxor(lo, t, lshift(t, 4))
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
			lo = bxor(lo, t, lshift(t, 8))
			domE, domO = band(lo, 0xffff), rshift(lo, 16)
		end
		writeu32(state, laneOff, bxor(readu32(state, laneOff), domE))
		writeu32(state, laneOff + 4, bxor(readu32(state, laneOff + 4), domO))
	elseif rem >= 4 then
		local lo = readu32(data, pos)
		local hi = 0
		local shift = 0
		for idx = 4, rem - 1 do
			hi = bor(hi, lshift(buffer.readu8(data, pos + idx), shift))
			shift += 8
		end
		hi = bor(hi, lshift(suffix, shift))
		local t
		t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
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
		writeu32(state, laneOff, bxor(readu32(state, laneOff), band(lo, 0xffff), lshift(hi, 16)))
		writeu32(state, laneOff + 4, bxor(readu32(state, laneOff + 4), rshift(lo, 16), band(hi, 0xffff0000)))
	else
		local lo = 0
		local shift = 0
		for idx = 0, rem - 1 do
			lo = bor(lo, lshift(buffer.readu8(data, pos + idx), shift))
			shift += 8
		end
		lo = bor(lo, lshift(suffix, shift))
		local t
		t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
		lo = bxor(lo, t, lshift(t, 1))
		t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
		lo = bxor(lo, t, lshift(t, 2))
		t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
		lo = bxor(lo, t, lshift(t, 4))
		t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
		lo = bxor(lo, t, lshift(t, 8))
		writeu32(state, laneOff, bxor(readu32(state, laneOff), band(lo, 0xffff)))
		writeu32(state, laneOff + 4, bxor(readu32(state, laneOff + 4), rshift(lo, 16)))
	end
	local last = rate - 4
	writeu32(state, last, bxor(readu32(state, last), 0x80000000))
	permuteBuffer(state)
end

local function wipeOtherAndRc()
	buffer.writef64(OTHER, 0, 0)
	buffer.writef64(OTHER, 8, 0)
	buffer.writef64(OTHER, 16, 0)
	buffer.writef64(OTHER, 24, 0)
	buffer.writef64(OTHER, 32, 0)
	buffer.writef64(OTHER, 40, 0)
	buffer.writef64(OTHER, 48, 0)
	buffer.writef64(OTHER, 56, 0)
	buffer.writef64(OTHER, 64, 0)
	buffer.writef64(OTHER, 72, 0)
	buffer.writef64(OTHER, 80, 0)
	buffer.writef64(OTHER, 88, 0)
	buffer.writef64(OTHER, 96, 0)
	buffer.writef64(OTHER, 104, 0)
	buffer.writef64(OTHER, 112, 0)
	buffer.writef64(OTHER, 120, 0)
	buffer.writef64(OTHER, 128, 0)
	buffer.writef64(OTHER, 136, 0)
	buffer.writef64(OTHER, 144, 0)
	buffer.writef64(OTHER, 152, 0)
	buffer.writef64(OTHER, 160, 0)
	buffer.writef64(OTHER, 168, 0)
	buffer.writef64(OTHER, 176, 0)
	buffer.writef64(OTHER, 184, 0)
	buffer.writef64(OTHER, 192, 0)
	buffer.writef64(RC, 0, 0)
	buffer.writef64(RC, 8, 0)
	buffer.writef64(RC, 16, 0)
	buffer.writef64(RC, 24, 0)
	buffer.writef64(RC, 32, 0)
end

local function wipeScratch()
	buffer.writef64(WORK, 0, 0)
	buffer.writef64(WORK, 8, 0)
	buffer.writef64(WORK, 16, 0)
	buffer.writef64(WORK, 24, 0)
	buffer.writef64(WORK, 32, 0)
	buffer.writef64(WORK, 40, 0)
	buffer.writef64(WORK, 48, 0)
	buffer.writef64(WORK, 56, 0)
	buffer.writef64(WORK, 64, 0)
	buffer.writef64(WORK, 72, 0)
	buffer.writef64(WORK, 80, 0)
	buffer.writef64(WORK, 88, 0)
	buffer.writef64(WORK, 96, 0)
	buffer.writef64(WORK, 104, 0)
	buffer.writef64(WORK, 112, 0)
	buffer.writef64(WORK, 120, 0)
	buffer.writef64(WORK, 128, 0)
	buffer.writef64(WORK, 136, 0)
	buffer.writef64(WORK, 144, 0)
	buffer.writef64(WORK, 152, 0)
	buffer.writef64(WORK, 160, 0)
	buffer.writef64(WORK, 168, 0)
	buffer.writef64(WORK, 176, 0)
	buffer.writef64(WORK, 184, 0)
	buffer.writef64(WORK, 192, 0)
	buffer.writef64(OTHER, 0, 0)
	buffer.writef64(OTHER, 8, 0)
	buffer.writef64(OTHER, 16, 0)
	buffer.writef64(OTHER, 24, 0)
	buffer.writef64(OTHER, 32, 0)
	buffer.writef64(OTHER, 40, 0)
	buffer.writef64(OTHER, 48, 0)
	buffer.writef64(OTHER, 56, 0)
	buffer.writef64(OTHER, 64, 0)
	buffer.writef64(OTHER, 72, 0)
	buffer.writef64(OTHER, 80, 0)
	buffer.writef64(OTHER, 88, 0)
	buffer.writef64(OTHER, 96, 0)
	buffer.writef64(OTHER, 104, 0)
	buffer.writef64(OTHER, 112, 0)
	buffer.writef64(OTHER, 120, 0)
	buffer.writef64(OTHER, 128, 0)
	buffer.writef64(OTHER, 136, 0)
	buffer.writef64(OTHER, 144, 0)
	buffer.writef64(OTHER, 152, 0)
	buffer.writef64(OTHER, 160, 0)
	buffer.writef64(OTHER, 168, 0)
	buffer.writef64(OTHER, 176, 0)
	buffer.writef64(OTHER, 184, 0)
	buffer.writef64(OTHER, 192, 0)
	buffer.writef64(RC, 0, 0)
	buffer.writef64(RC, 8, 0)
	buffer.writef64(RC, 16, 0)
	buffer.writef64(RC, 24, 0)
	buffer.writef64(RC, 32, 0)
end

local function extractComplemented(state: buffer, out: buffer, offset: number, count: number)
	local fullLanes = rshift(count, 3)
	local doneLanes = 0
	if fullLanes >= 4 then
		do
			local e, o = readu32(state, 0), readu32(state, 4)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset, lo)
			writeu32(out, offset + 4, hi)
		end
		do
			local e, o = bnot(readu32(state, 8)), bnot(readu32(state, 12))
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 8, lo)
			writeu32(out, offset + 8 + 4, hi)
		end
		do
			local e, o = bnot(readu32(state, 16)), bnot(readu32(state, 20))
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 16, lo)
			writeu32(out, offset + 16 + 4, hi)
		end
		do
			local e, o = readu32(state, 24), readu32(state, 28)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 24, lo)
			writeu32(out, offset + 24 + 4, hi)
		end
		if count == 32 then
			return
		end
		doneLanes = 4
		if fullLanes >= 8 then
			do
				local e, o = readu32(state, 32), readu32(state, 36)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 32, lo)
				writeu32(out, offset + 32 + 4, hi)
			end
			do
				local e, o = readu32(state, 40), readu32(state, 44)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 40, lo)
				writeu32(out, offset + 40 + 4, hi)
			end
			do
				local e, o = readu32(state, 48), readu32(state, 52)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 48, lo)
				writeu32(out, offset + 48 + 4, hi)
			end
			do
				local e, o = readu32(state, 56), readu32(state, 60)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 56, lo)
				writeu32(out, offset + 56 + 4, hi)
			end
			if count == 64 then
				return
			end
			doneLanes = 8
			if fullLanes >= 16 then
				do
					local e, o = bnot(readu32(state, 64)), bnot(readu32(state, 68))
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 64, lo)
					writeu32(out, offset + 64 + 4, hi)
				end
				do
					local e, o = readu32(state, 72), readu32(state, 76)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 72, lo)
					writeu32(out, offset + 72 + 4, hi)
				end
				do
					local e, o = readu32(state, 80), readu32(state, 84)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 80, lo)
					writeu32(out, offset + 80 + 4, hi)
				end
				do
					local e, o = readu32(state, 88), readu32(state, 92)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 88, lo)
					writeu32(out, offset + 88 + 4, hi)
				end
				do
					local e, o = bnot(readu32(state, 96)), bnot(readu32(state, 100))
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 96, lo)
					writeu32(out, offset + 96 + 4, hi)
				end
				do
					local e, o = readu32(state, 104), readu32(state, 108)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 104, lo)
					writeu32(out, offset + 104 + 4, hi)
				end
				do
					local e, o = readu32(state, 112), readu32(state, 116)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 112, lo)
					writeu32(out, offset + 112 + 4, hi)
				end
				do
					local e, o = readu32(state, 120), readu32(state, 124)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 120, lo)
					writeu32(out, offset + 120 + 4, hi)
				end
				if count == 128 then
					return
				end
				doneLanes = 16
				if fullLanes >= 17 then
					do
						local e, o = readu32(state, 128), readu32(state, 132)
						local lo = bor(band(e, 0xffff), lshift(o, 16))
						local hi = bor(rshift(e, 16), band(o, 0xffff0000))
						local t
						t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
						writeu32(out, offset + 128, lo)
						writeu32(out, offset + 128 + 4, hi)
					end
					if count == 136 then
						return
					end
					doneLanes = 17
					if fullLanes >= 21 then
						do
							local e, o = bnot(readu32(state, 136)), bnot(readu32(state, 140))
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 136, lo)
							writeu32(out, offset + 136 + 4, hi)
						end
						do
							local e, o = readu32(state, 144), readu32(state, 148)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 144, lo)
							writeu32(out, offset + 144 + 4, hi)
						end
						do
							local e, o = readu32(state, 152), readu32(state, 156)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 152, lo)
							writeu32(out, offset + 152 + 4, hi)
						end
						do
							local e, o = bnot(readu32(state, 160)), bnot(readu32(state, 164))
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 160, lo)
							writeu32(out, offset + 160 + 4, hi)
						end
						if count == 168 then
							return
						end
						doneLanes = 21
					end
				end
			end
		end
	end
	local remaining = count - lshift(fullLanes, 3)
	local endLane = if remaining > 0 then fullLanes + 1 else fullLanes
	for lane = doneLanes, endLane - 1 do
		local stateOff = lshift(lane, 3)
		local outPos = offset + stateOff
		local mask = bit32.arshift(lshift(rshift(0x121106, lane), 31), 31)
		local e = bxor(readu32(state, stateOff), mask)
		local o = bxor(readu32(state, stateOff + 4), mask)
		local lo = bor(band(e, 0xffff), lshift(o, 16))
		local t
		t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
		lo = bxor(lo, t, lshift(t, 8))
		t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
		lo = bxor(lo, t, lshift(t, 4))
		t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
		lo = bxor(lo, t, lshift(t, 2))
		t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
		lo = bxor(lo, t, lshift(t, 1))
		local isFull = lane < fullLanes
		if isFull or remaining >= 4 then
			writeu32(out, outPos, lo)
			if isFull or remaining > 4 then
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				t = band(bxor(hi, rshift(hi, 8)), 0x0000ff00)
				hi = bxor(hi, t, lshift(t, 8))
				t = band(bxor(hi, rshift(hi, 4)), 0x00f000f0)
				hi = bxor(hi, t, lshift(t, 4))
				t = band(bxor(hi, rshift(hi, 2)), 0x0c0c0c0c)
				hi = bxor(hi, t, lshift(t, 2))
				t = band(bxor(hi, rshift(hi, 1)), 0x22222222)
				hi = bxor(hi, t, lshift(t, 1))
				if isFull then
					writeu32(out, outPos + 4, hi)
				else
					for idx = 0, remaining - 5 do
						buffer.writeu8(out, outPos + 4 + idx, rshift(hi, idx * 8))
					end
				end
			end
		else
			for idx = 0, remaining - 1 do
				buffer.writeu8(out, outPos + idx, rshift(lo, idx * 8))
			end
		end
	end
end

local function extractPlain(state: buffer, out: buffer, offset: number, count: number)
	local fullLanes = rshift(count, 3)
	local doneLanes = 0
	if fullLanes >= 4 then
		do
			local e, o = readu32(state, 0), readu32(state, 4)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset, lo)
			writeu32(out, offset + 4, hi)
		end
		do
			local e, o = readu32(state, 8), readu32(state, 12)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 8, lo)
			writeu32(out, offset + 8 + 4, hi)
		end
		do
			local e, o = readu32(state, 16), readu32(state, 20)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 16, lo)
			writeu32(out, offset + 16 + 4, hi)
		end
		do
			local e, o = readu32(state, 24), readu32(state, 28)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(out, offset + 24, lo)
			writeu32(out, offset + 24 + 4, hi)
		end
		if count == 32 then
			return
		end
		doneLanes = 4
		if fullLanes >= 8 then
			do
				local e, o = readu32(state, 32), readu32(state, 36)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 32, lo)
				writeu32(out, offset + 32 + 4, hi)
			end
			do
				local e, o = readu32(state, 40), readu32(state, 44)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 40, lo)
				writeu32(out, offset + 40 + 4, hi)
			end
			do
				local e, o = readu32(state, 48), readu32(state, 52)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 48, lo)
				writeu32(out, offset + 48 + 4, hi)
			end
			do
				local e, o = readu32(state, 56), readu32(state, 60)
				local lo = bor(band(e, 0xffff), lshift(o, 16))
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				local t
				t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
				writeu32(out, offset + 56, lo)
				writeu32(out, offset + 56 + 4, hi)
			end
			if count == 64 then
				return
			end
			doneLanes = 8
			if fullLanes >= 16 then
				do
					local e, o = readu32(state, 64), readu32(state, 68)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 64, lo)
					writeu32(out, offset + 64 + 4, hi)
				end
				do
					local e, o = readu32(state, 72), readu32(state, 76)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 72, lo)
					writeu32(out, offset + 72 + 4, hi)
				end
				do
					local e, o = readu32(state, 80), readu32(state, 84)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 80, lo)
					writeu32(out, offset + 80 + 4, hi)
				end
				do
					local e, o = readu32(state, 88), readu32(state, 92)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 88, lo)
					writeu32(out, offset + 88 + 4, hi)
				end
				do
					local e, o = readu32(state, 96), readu32(state, 100)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 96, lo)
					writeu32(out, offset + 96 + 4, hi)
				end
				do
					local e, o = readu32(state, 104), readu32(state, 108)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 104, lo)
					writeu32(out, offset + 104 + 4, hi)
				end
				do
					local e, o = readu32(state, 112), readu32(state, 116)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 112, lo)
					writeu32(out, offset + 112 + 4, hi)
				end
				do
					local e, o = readu32(state, 120), readu32(state, 124)
					local lo = bor(band(e, 0xffff), lshift(o, 16))
					local hi = bor(rshift(e, 16), band(o, 0xffff0000))
					local t
					t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
					writeu32(out, offset + 120, lo)
					writeu32(out, offset + 120 + 4, hi)
				end
				if count == 128 then
					return
				end
				doneLanes = 16
				if fullLanes >= 17 then
					do
						local e, o = readu32(state, 128), readu32(state, 132)
						local lo = bor(band(e, 0xffff), lshift(o, 16))
						local hi = bor(rshift(e, 16), band(o, 0xffff0000))
						local t
						t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
						writeu32(out, offset + 128, lo)
						writeu32(out, offset + 128 + 4, hi)
					end
					if count == 136 then
						return
					end
					doneLanes = 17
					if fullLanes >= 21 then
						do
							local e, o = readu32(state, 136), readu32(state, 140)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 136, lo)
							writeu32(out, offset + 136 + 4, hi)
						end
						do
							local e, o = readu32(state, 144), readu32(state, 148)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 144, lo)
							writeu32(out, offset + 144 + 4, hi)
						end
						do
							local e, o = readu32(state, 152), readu32(state, 156)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 152, lo)
							writeu32(out, offset + 152 + 4, hi)
						end
						do
							local e, o = readu32(state, 160), readu32(state, 164)
							local lo = bor(band(e, 0xffff), lshift(o, 16))
							local hi = bor(rshift(e, 16), band(o, 0xffff0000))
							local t
							t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
							writeu32(out, offset + 160, lo)
							writeu32(out, offset + 160 + 4, hi)
						end
						if count == 168 then
							return
						end
						doneLanes = 21
					end
				end
			end
		end
	end
	local remaining = count - lshift(fullLanes, 3)
	local endLane = if remaining > 0 then fullLanes + 1 else fullLanes
	for lane = doneLanes, endLane - 1 do
		local stateOff = lshift(lane, 3)
		local outPos = offset + stateOff
		local e, o = readu32(state, stateOff), readu32(state, stateOff + 4)
		local lo = bor(band(e, 0xffff), lshift(o, 16))
		local t
		t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
		lo = bxor(lo, t, lshift(t, 8))
		t = band(bxor(lo, rshift(lo, 4)), 0x00f000f0)
		lo = bxor(lo, t, lshift(t, 4))
		t = band(bxor(lo, rshift(lo, 2)), 0x0c0c0c0c)
		lo = bxor(lo, t, lshift(t, 2))
		t = band(bxor(lo, rshift(lo, 1)), 0x22222222)
		lo = bxor(lo, t, lshift(t, 1))
		local isFull = lane < fullLanes
		if isFull or remaining >= 4 then
			writeu32(out, outPos, lo)
			if isFull or remaining > 4 then
				local hi = bor(rshift(e, 16), band(o, 0xffff0000))
				t = band(bxor(hi, rshift(hi, 8)), 0x0000ff00)
				hi = bxor(hi, t, lshift(t, 8))
				t = band(bxor(hi, rshift(hi, 4)), 0x00f000f0)
				hi = bxor(hi, t, lshift(t, 4))
				t = band(bxor(hi, rshift(hi, 2)), 0x0c0c0c0c)
				hi = bxor(hi, t, lshift(t, 2))
				t = band(bxor(hi, rshift(hi, 1)), 0x22222222)
				hi = bxor(hi, t, lshift(t, 1))
				if isFull then
					writeu32(out, outPos + 4, hi)
				else
					for idx = 0, remaining - 5 do
						buffer.writeu8(out, outPos + 4 + idx, rshift(hi, idx * 8))
					end
				end
			end
		else
			for idx = 0, remaining - 1 do
				buffer.writeu8(out, outPos + idx, rshift(lo, idx * 8))
			end
		end
	end
end

local function squeeze(state: buffer, out: buffer, rate: number)
	local length = buffer.len(out)
	local tail = TAIL
	for offset = 0, length - 1, rate do
		if offset > 0 then
			complement(state)
			permute(state)
		end
		complement(state)
		local count = math.min(length - offset, rate)
		for i = 0, count - 1, 8 do
			local e, o = readu32(state, i), readu32(state, i + 4)
			local lo = bor(band(e, 0xffff), lshift(o, 16))
			local hi = bor(rshift(e, 16), band(o, 0xffff0000))
			local t
			t = band(bxor(lo, rshift(lo, 8)), 0x0000ff00)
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
			writeu32(tail, i, lo)
			writeu32(tail, i + 4, hi)
		end
		buffer.copy(out, offset, tail, 0, count)
	end
end
-- END GENERATED

-- The same permutation with the state in locals. The interpreter runs it about 1.6 times as
-- fast as `permuteBuffer`, and native code about 2.7 times as slow. Neither kernel branches on
-- or indexes by the state, and the choice changes only the speed, never a result.
local function permuteLocals(state: buffer)
	permuteInterpreted(state, RC)
end

local kernel: string? = nil

-- Seconds taken by two permutations of `probe`.
local function elapsed(run: (buffer) -> (), probe: buffer): number
	local start = os.clock()
	run(probe)
	run(probe)
	return os.clock() - start
end

-- Times both kernels on a scratch state, keeps the faster, and then permutes `state`. Roblox
-- compiles only servers' and some clients' code natively, and code over its native memory
-- limit runs interpreted, so the choice is measured rather than assumed. A tie keeps the
-- buffer kernel.
local function pick(state: buffer)
	local probe = buffer.create(STATE_SIZE)
	local bufferTime, localsTime = math.huge, math.huge
	for _ = 1, 3 do
		bufferTime = math.min(bufferTime, elapsed(permuteBuffer, probe))
		localsTime = math.min(localsTime, elapsed(permuteLocals, probe))
	end
	-- The probe never held a secret, but is cleared like any other. Every caller clears OTHER
	-- and the scratch in RC after permuting.
	buffer.fill(probe, 0, 0)
	if localsTime < bufferTime then
		kernel, permute = "locals", permuteLocals
	else
		kernel, permute = "buffer", permuteBuffer
	end
	permute(state)
end

permute = pick

local function finish(data: buffer, offset: number, count: number, rate: number, suffix: number, out: buffer): buffer
	if kernel == "buffer" then
		absorbTailBuffer(WORK, data, offset, count, rate, suffix)
		local length = buffer.len(out)
		if length > 0 then
			if length <= rate then
				extractComplemented(WORK, out, 0, length)
			else
				for outOff = 0, length - 1, rate do
					if outOff > 0 then
						permuteBuffer(WORK)
					end
					extractComplemented(WORK, out, outOff, math.min(length - outOff, rate))
				end
			end
		end
		wipeScratch()
		return out
	end
	-- Absorb through the lane containing the suffix. Later zero lanes have no effect.
	buffer.writef64(TAIL, band(count, 0xfffffff8), 0)
	buffer.copy(TAIL, 0, data, offset, count)
	buffer.writeu8(TAIL, count, suffix)
	-- Bit 63 of the last lane is bit 31 of its odd word, even when it shares
	-- a byte with the suffix. XOR it directly into the interleaved state.
	local last = rate - 4
	writeu32(WORK, last, bxor(readu32(WORK, last), 0x80000000))
	absorb(WORK, TAIL, 0, count + 1)
	squeeze(WORK, out, rate)
	buffer.fill(WORK, 0, 0)
	buffer.fill(OTHER, 0, 0)
	buffer.fill(RC, 0, 0, 40)
	buffer.fill(TAIL, 0, 0)
	return out
end

local function absorbBlocks(state: buffer, data: buffer, offset: number, length: number, rate: number)
	if kernel == "buffer" and (rate == 72 or rate == 104 or rate == 136 or rate == 144 or rate == 168) then
		absorbBlocksBuffer(state, data, offset, length, rate)
	else
		for pos = offset, offset + length - 1, rate do
			absorb(state, data, pos, rate)
		end
	end
end

local function sponge(data: buffer, rate: number, suffix: number, length: number): buffer
	local out = buffer.create(length)
	local size = buffer.len(data)
	local count, full
	if size < rate then
		count, full = size, 0
	else
		count = size % rate
		full = size - count
	end
	if kernel == "buffer" then
		-- WORK is all-zero at load and wiped by wipeScratch() on every return from sponge/digest.
		initComplementOnly(WORK)
		if full > 0 then
			if rate == 72 or rate == 104 or rate == 136 or rate == 144 or rate == 168 then
				absorbBlocksBuffer(WORK, data, 0, full, rate)
			else
				for pos = 0, full - 1, rate do
					absorb(WORK, data, pos, rate)
				end
			end
		end
		absorbTailBuffer(WORK, data, full, count, rate, suffix)
		if length > 0 then
			if length <= rate then
				extractComplemented(WORK, out, 0, length)
			else
				for outOff = 0, length - 1, rate do
					if outOff > 0 then
						permuteBuffer(WORK)
					end
					extractComplemented(WORK, out, outOff, math.min(length - outOff, rate))
				end
			end
		end
		wipeScratch()
		return out
	end
	initialize(WORK)
	if full > 0 then
		absorbBlocks(WORK, data, 0, full, rate)
	end
	return finish(data, full, count, rate, suffix, out)
end

-- Incremental squeezing, for ML-KEM's matrix sampling. `xofStart` absorbs and pads all of
-- `data` into a caller-owned 200-byte `state`. Each `xofSqueeze` then writes the next rate
-- block into `block`, which must be one rate long. `xofWipe` clears the state and the shared
-- scratch afterwards.
local function xofStart(state: buffer, data: buffer, rate: number, suffix: number)
	local size = buffer.len(data)
	local count, full
	if size < rate then
		count, full = size, 0
	else
		count = size % rate
		full = size - count
	end
	initialize(state)
	if full > 0 then
		absorbBlocks(state, data, 0, full, rate)
	end
	-- Keep TAIL used here so the cleanup mutation tests catch an omitted TAIL wipe in xofWipe
	-- under the buffer kernel. `sponge` and `finish` bypass TAIL on the native fast path.
	buffer.writef64(TAIL, band(count, 0xfffffff8), 0)
	buffer.copy(TAIL, 0, data, full, count)
	buffer.writeu8(TAIL, count, suffix)
	local last = rate - 4
	writeu32(state, last, bxor(readu32(state, last), 0x80000000))
	absorb(state, TAIL, 0, count + 1)
end

local function xofSqueeze(state: buffer, block: buffer, first: boolean)
	if kernel == "buffer" then
		if not first then
			complement(state)
			permuteBuffer(state)
		end
		complement(state)
		extractPlain(state, block, 0, buffer.len(block))
	else
		if not first then
			complement(state)
			permute(state)
		end
		squeeze(state, block, buffer.len(block))
	end
end

-- `xofSqueeze` for output that is public, as matrix sampling from a public seed is. With the
-- locals kernel, so in the interpreter, the bytes come from `unpackPublic`, which indexes a
-- table by them and takes about a quarter of the time. Never use it on output that is secret.
local function xofSqueezePublic(state: buffer, block: buffer, first: boolean)
	if kernel == "buffer" then
		if not first then
			complement(state)
			permuteBuffer(state)
		end
		complement(state)
		extractPlain(state, block, 0, buffer.len(block))
	elseif kernel == "locals" then
		if not first then
			complement(state)
			permuteLocals(state)
		end
		complement(state)
		unpackPublic(state, block)
	else
		if not first then
			complement(state)
			permute(state)
		end
		squeeze(state, block, buffer.len(block))
	end
end

local function xofWipe(state: buffer)
	buffer.fill(state, 0, 0)
	buffer.fill(OTHER, 0, 0)
	buffer.fill(RC, 0, 0, 40)
	buffer.fill(TAIL, 0, 0)
end

-- KMAC (NIST SP 800-185, section 4): cSHAKE with N = "KMAC" over
-- bytepad(encode_string(K), rate) || X || right_encode(L). cSHAKE is Keccak over
-- bytepad(encode_string(N) || encode_string(S), rate) followed by its input, with the domain
-- bits 00, which make the suffix 0x04. Lengths are public, and are encoded in bits.

-- The size of left_encode(value) or right_encode(value).
local function encodedLength(value: number): number
	local count = 1
	while value >= 256 ^ count do
		count += 1
	end
	return count + 1
end

-- Writes left_encode(value), or right_encode(value), at `at`. Returns the next offset.
local function encode(out: buffer, at: number, value: number, right: boolean): number
	local count = encodedLength(value) - 1
	local first = if right then at else at + 1
	for i = 0, count - 1 do
		buffer.writeu8(out, first + i, (value // 256 ^ (count - 1 - i)) % 256)
	end
	buffer.writeu8(out, if right then at + count else at, count)
	return at + count + 1
end

-- Writes encode_string(data) at `at`. Returns the next offset.
local function encodeString(out: buffer, at: number, data: buffer): number
	at = encode(out, at, buffer.len(data) * 8, false)
	buffer.copy(out, at, data)
	return at + buffer.len(data)
end

local function stringLength(data: buffer): number
	return encodedLength(buffer.len(data) * 8) + buffer.len(data)
end

local KMAC_NAME = buffer.fromstring("KMAC")

-- KMAC128 (rate 168) or KMAC256 (rate 136) of `data` under `key` with customization `custom`,
-- for `length` output bytes. A different length gives an unrelated tag, not a truncation.
local function kmac(rate: number, key: buffer, data: buffer, length: number, custom: buffer): buffer
	local size = buffer.len(data)
	local prefix = encodedLength(rate)
	local header = math.ceil((prefix + stringLength(KMAC_NAME) + stringLength(custom)) / rate) * rate
	local keyBlock = math.ceil((prefix + stringLength(key)) / rate) * rate
	local message = buffer.create(header + keyBlock + size + encodedLength(length * 8))
	encodeString(message, encodeString(message, encode(message, 0, rate, false), KMAC_NAME), custom)
	encodeString(message, encode(message, header, rate, false), key)
	buffer.copy(message, header + keyBlock, data)
	encode(message, header + keyBlock + size, length * 8, true)
	local out = sponge(message, rate, 0x04, length)
	buffer.fill(message, 0, 0)
	return out
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer,
	_pendingLength: number,
	_digestSize: number,
}
export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

function Hasher.update(self: Hasher, message: Input.Bytes)
	Input.method(self, Hasher, "Hasher:update")
	local data = Input.bytes(message, "Hasher:update", "data")
	local size = buffer.len(data)
	local pending, count = self._pending, self._pendingLength
	local rate = buffer.len(pending)
	local offset = 0
	if count > 0 then
		offset = math.min(rate - count, size)
		buffer.copy(pending, count, data, 0, offset)
		if count + offset < rate then
			self._pendingLength = count + offset
			return
		end
		absorb(self._state, pending, 0, rate)
	end
	local full = size - offset - (size - offset) % rate
	if full > 0 then
		absorbBlocks(self._state, data, offset, full, rate)
		offset += full
	end
	if offset > 0 then
		if kernel == "buffer" then
			wipeOtherAndRc()
		else
			buffer.fill(OTHER, 0, 0)
			buffer.fill(RC, 0, 0, 40)
		end
	end
	self._pendingLength = size - offset
	buffer.copy(pending, 0, data, offset, size - offset)
end

-- Pad and squeeze a copy so the caller can continue absorbing.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	local out = buffer.create(self._digestSize)
	buffer.copy(WORK, 0, self._state)
	return finish(self._pending, 0, self._pendingLength, buffer.len(self._pending), 0x06, out)
end

table.freeze(Hasher :: any)

local function new(rate: number, length: number): Hasher
	local state = buffer.create(STATE_SIZE)
	initialize(state)
	return setmetatable({
		_state = state,
		_pending = buffer.create(rate),
		_pendingLength = 0,
		_digestSize = length,
	}, Hasher)
end

local function new256(): Hasher
	return new(136, 32)
end

local function new512(): Hasher
	return new(72, 64)
end

-- Only for the specs: forces "buffer" or "locals", or with nil picks again on next use.
local function useKernel(name: string?)
	assert(name == nil or name == "buffer" or name == "locals", "unknown Keccak kernel")
	kernel = name
	permute = if name == "buffer" then permuteBuffer elseif name == "locals" then permuteLocals else pick
end

return table.freeze({
	XOF_LENGTH_LIMIT = 2 ^ 30,
	sponge = sponge,
	xofStart = xofStart,
	xofSqueeze = xofSqueeze,
	xofSqueezePublic = xofSqueezePublic,
	xofWipe = xofWipe,
	kmac = kmac,
	new256 = new256,
	new512 = new512,
	-- Only for the specs.
	useKernel = useKernel,
	kernel = function(): string?
		return kernel
	end,
	permute = function(state: buffer)
		permute(state)
	end,
})

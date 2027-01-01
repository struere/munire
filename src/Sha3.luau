--!strict
--!native
--!optimize 2

-- SHA-3 and SHAKE (FIPS 202). Each lane is two words, its even bits and its odd bits. A state
-- holds the even words of all 25 lanes, then their odd words. All 24 rounds use that
-- representation. Only absorption and squeezing convert bytes.
local Input = require("./Input")
local Interpreted = require("./KeccakInterpreted")
local permuteInterpreted, unpackPublic = Interpreted.permute, Interpreted.unpackPublic
local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local lshift, rshift, lrotate = bit32.lshift, bit32.rshift, bit32.lrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- No operation yields. An even number of rounds leaves the result in the input state.
local STATE_SIZE = 200
local WORK = buffer.create(STATE_SIZE)

-- The permutation in use: `pick` on first use, then whichever kernel it chose.
local permute: (state: buffer) -> ()
local kernel: string? = nil

-- BEGIN GENERATED: tools/gen_keccak.py
-- Theta's corrections (40 bytes), the state after odd rounds (200), 192 spare bytes that take
-- the stores of 0 below, then the 24 round constants.
local RC = buffer.create(624)
writeu32(RC, 432, 0x00000001)
writeu32(RC, 436, 0x00000000)
writeu32(RC, 440, 0x00000000)
writeu32(RC, 444, 0x00000089)
writeu32(RC, 448, 0x00000000)
writeu32(RC, 452, 0x8000008b)
writeu32(RC, 456, 0x00000000)
writeu32(RC, 460, 0x80008080)
writeu32(RC, 464, 0x00000001)
writeu32(RC, 468, 0x0000008b)
writeu32(RC, 472, 0x00000001)
writeu32(RC, 476, 0x00008000)
writeu32(RC, 480, 0x00000001)
writeu32(RC, 484, 0x80008088)
writeu32(RC, 488, 0x00000001)
writeu32(RC, 492, 0x80000082)
writeu32(RC, 496, 0x00000000)
writeu32(RC, 500, 0x0000000b)
writeu32(RC, 504, 0x00000000)
writeu32(RC, 508, 0x0000000a)
writeu32(RC, 512, 0x00000001)
writeu32(RC, 516, 0x00008082)
writeu32(RC, 520, 0x00000000)
writeu32(RC, 524, 0x00008003)
writeu32(RC, 528, 0x00000001)
writeu32(RC, 532, 0x0000808b)
writeu32(RC, 536, 0x00000001)
writeu32(RC, 540, 0x8000000b)
writeu32(RC, 544, 0x00000001)
writeu32(RC, 548, 0x8000008a)
writeu32(RC, 552, 0x00000001)
writeu32(RC, 556, 0x80000081)
writeu32(RC, 560, 0x00000000)
writeu32(RC, 564, 0x80000081)
writeu32(RC, 568, 0x00000000)
writeu32(RC, 572, 0x80000008)
writeu32(RC, 576, 0x00000000)
writeu32(RC, 580, 0x00000083)
writeu32(RC, 584, 0x00000000)
writeu32(RC, 588, 0x80008003)
writeu32(RC, 592, 0x00000001)
writeu32(RC, 596, 0x80008088)
writeu32(RC, 600, 0x00000000)
writeu32(RC, 604, 0x80000088)
writeu32(RC, 608, 0x00000001)
writeu32(RC, 612, 0x00008000)
writeu32(RC, 616, 0x00000000)
writeu32(RC, 620, 0x80008082)

-- Absorbing by XOR preserves the lane mask, so start with a complemented zero state.
local function initialize(state: buffer)
	writeu32(state, 0, 0)
	writeu32(state, 4, 0xffffffff)
	writeu32(state, 8, 0xffffffff)
	buffer.writef64(state, 12, 0)
	buffer.writef64(state, 20, 0)
	writeu32(state, 28, 0)
	writeu32(state, 32, 0xffffffff)
	buffer.writef64(state, 36, 0)
	writeu32(state, 44, 0)
	writeu32(state, 48, 0xffffffff)
	buffer.writef64(state, 52, 0)
	buffer.writef64(state, 60, 0)
	writeu32(state, 68, 0xffffffff)
	buffer.writef64(state, 72, 0)
	writeu32(state, 80, 0xffffffff)
	buffer.writef64(state, 84, 0)
	buffer.writef64(state, 92, 0)
	writeu32(state, 100, 0)
	writeu32(state, 104, 0xffffffff)
	writeu32(state, 108, 0xffffffff)
	buffer.writef64(state, 112, 0)
	buffer.writef64(state, 120, 0)
	writeu32(state, 128, 0)
	writeu32(state, 132, 0xffffffff)
	buffer.writef64(state, 136, 0)
	writeu32(state, 144, 0)
	writeu32(state, 148, 0xffffffff)
	buffer.writef64(state, 152, 0)
	buffer.writef64(state, 160, 0)
	writeu32(state, 168, 0xffffffff)
	buffer.writef64(state, 172, 0)
	writeu32(state, 180, 0xffffffff)
	buffer.writef64(state, 184, 0)
	buffer.writef64(state, 192, 0)
end

local function permuteBuffer(state: buffer)
	local rc = RC
	for round = 240, 416, 16 do
		do
			-- Theta column parities and corrections (nested 2-arg bxor keeps x64 inline).
			local c0 = bxor(
				bxor(bxor(bxor(readu32(state, 0), readu32(state, 20)), readu32(state, 40)), readu32(state, 60)),
				readu32(state, 80)
			)
			local c1 = bxor(
				bxor(bxor(bxor(readu32(state, 4), readu32(state, 24)), readu32(state, 44)), readu32(state, 64)),
				readu32(state, 84)
			)
			local c2 = bxor(
				bxor(bxor(bxor(readu32(state, 8), readu32(state, 28)), readu32(state, 48)), readu32(state, 68)),
				readu32(state, 88)
			)
			local c3 = bxor(
				bxor(bxor(bxor(readu32(state, 12), readu32(state, 32)), readu32(state, 52)), readu32(state, 72)),
				readu32(state, 92)
			)
			local c4 = bxor(
				bxor(bxor(bxor(readu32(state, 16), readu32(state, 36)), readu32(state, 56)), readu32(state, 76)),
				readu32(state, 96)
			)
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(state, 100), readu32(state, 120)), readu32(state, 140)), readu32(state, 160)),
					readu32(state, 180)
				)
				writeu32(rc, 16, bxor(lrotate(odd, 1), c3))
				writeu32(rc, 24, bxor(odd, c2))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(state, 104), readu32(state, 124)), readu32(state, 144)), readu32(state, 164)),
					readu32(state, 184)
				)
				writeu32(rc, 0, bxor(lrotate(odd, 1), c4))
				writeu32(rc, 28, bxor(odd, c3))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(state, 108), readu32(state, 128)), readu32(state, 148)), readu32(state, 168)),
					readu32(state, 188)
				)
				writeu32(rc, 4, bxor(lrotate(odd, 1), c0))
				writeu32(rc, 32, bxor(odd, c4))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(state, 112), readu32(state, 132)), readu32(state, 152)), readu32(state, 172)),
					readu32(state, 192)
				)
				writeu32(rc, 8, bxor(lrotate(odd, 1), c1))
				writeu32(rc, 36, bxor(odd, c0))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(state, 116), readu32(state, 136)), readu32(state, 156)), readu32(state, 176)),
					readu32(state, 196)
				)
				writeu32(rc, 12, bxor(lrotate(odd, 1), c2))
				writeu32(rc, 20, bxor(odd, c1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 192)
				local b0 = bxor(readu32(state, 0), readu32(rc, 0))
				local b1 = lrotate(bxor(readu32(state, 24), readu32(rc, 4)), 22)
				local b2 = lrotate(bxor(readu32(state, 148), readu32(rc, 28)), 22)
				local b3 = lrotate(bxor(readu32(state, 172), readu32(rc, 32)), 11)
				local b4 = lrotate(bxor(readu32(state, 96), readu32(rc, 16)), 7)
				writeu32(rc, 40, bxor(bor(b1, b2), b0, rcv))
				writeu32(rc, 48, bxor(band(b3, b4), b2))
				writeu32(rc, 52, bxor(bor(b4, b0), b3))
				writeu32(rc, 56, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(rc, 44, bxor(bor(b2, b3), b1))
			end
			do
				local rcv = readu32(rc, round + 196)
				local b0 = bxor(readu32(state, 100), readu32(rc, 20))
				local b1 = lrotate(bxor(readu32(state, 124), readu32(rc, 24)), 22)
				local b2 = lrotate(bxor(readu32(state, 48), readu32(rc, 8)), 21)
				local b3 = lrotate(bxor(readu32(state, 72), readu32(rc, 12)), 10)
				local b4 = lrotate(bxor(readu32(state, 196), readu32(rc, 36)), 7)
				writeu32(rc, 140, bxor(bor(b1, b2), b0, rcv))
				writeu32(rc, 148, bxor(band(b3, b4), b2))
				writeu32(rc, 152, bxor(bor(b4, b0), b3))
				writeu32(rc, 156, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(rc, 144, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 12), readu32(rc, 12)), 14)
				local b1 = lrotate(bxor(readu32(state, 36), readu32(rc, 16)), 10)
				local b2 = lrotate(bxor(readu32(state, 140), readu32(rc, 20)), 2)
				local b3 = lrotate(bxor(readu32(state, 164), readu32(rc, 24)), 23)
				local b4 = lrotate(bxor(readu32(state, 188), readu32(rc, 28)), 31)
				writeu32(rc, 60, bxor(bor(b1, b2), b0))
				writeu32(rc, 64, bxor(band(b2, b3), b1))
				writeu32(rc, 72, bxor(bor(b4, b0), b3))
				writeu32(rc, 76, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(rc, 68, bxor(bor(b3, b4), b2))
			end
			do
				local b0 = lrotate(bxor(readu32(state, 112), readu32(rc, 32)), 14)
				local b1 = lrotate(bxor(readu32(state, 136), readu32(rc, 36)), 10)
				local b2 = lrotate(bxor(readu32(state, 40), readu32(rc, 0)), 1)
				local b3 = lrotate(bxor(readu32(state, 64), readu32(rc, 4)), 22)
				local b4 = lrotate(bxor(readu32(state, 88), readu32(rc, 8)), 30)
				writeu32(rc, 160, bxor(bor(b1, b2), b0))
				writeu32(rc, 164, bxor(band(b2, b3), b1))
				writeu32(rc, 172, bxor(bor(b4, b0), b3))
				writeu32(rc, 176, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(rc, 168, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 104), readu32(rc, 24)), 1)
				local b1 = lrotate(bxor(readu32(state, 28), readu32(rc, 8)), 3)
				local b2 = lrotate(bxor(readu32(state, 152), readu32(rc, 32)), 13)
				local b3 = lrotate(bxor(readu32(state, 76), readu32(rc, 16)), 4)
				local b4 = lrotate(bxor(readu32(state, 80), readu32(rc, 0)), 9)
				writeu32(rc, 80, bxor(bor(b1, b2), b0))
				writeu32(rc, 84, bxor(band(b2, b3), b1))
				writeu32(rc, 96, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(rc, 88, bxor(band(b3, b4), b2))
				writeu32(rc, 92, bxor(bor(b4, b0), b3))
			end
			do
				local b0 = bxor(readu32(state, 4), readu32(rc, 4))
				local b1 = lrotate(bxor(readu32(state, 128), readu32(rc, 28)), 3)
				local b2 = lrotate(bxor(readu32(state, 52), readu32(rc, 12)), 12)
				local b3 = lrotate(bxor(readu32(state, 176), readu32(rc, 36)), 4)
				local b4 = lrotate(bxor(readu32(state, 180), readu32(rc, 20)), 9)
				writeu32(rc, 180, bxor(bor(b1, b2), b0))
				writeu32(rc, 184, bxor(band(b2, b3), b1))
				writeu32(rc, 196, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(rc, 188, bxor(band(b3, b4), b2))
				writeu32(rc, 192, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 116), readu32(rc, 36)), 14)
				local b1 = lrotate(bxor(readu32(state, 20), readu32(rc, 0)), 18)
				local b2 = lrotate(bxor(readu32(state, 44), readu32(rc, 4)), 5)
				local b3 = lrotate(bxor(readu32(state, 168), readu32(rc, 28)), 8)
				local b4 = lrotate(bxor(readu32(state, 92), readu32(rc, 12)), 28)
				writeu32(rc, 100, bxor(band(b1, b2), b0))
				writeu32(rc, 104, bxor(bor(b2, b3), b1))
				writeu32(rc, 116, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(rc, 108, bxor(bor(b3, b4), b2))
				writeu32(rc, 112, bxor(band(b4, b0), b3))
			end
			do
				local b0 = lrotate(bxor(readu32(state, 16), readu32(rc, 16)), 13)
				local b1 = lrotate(bxor(readu32(state, 120), readu32(rc, 20)), 18)
				local b2 = lrotate(bxor(readu32(state, 144), readu32(rc, 24)), 5)
				local b3 = lrotate(bxor(readu32(state, 68), readu32(rc, 8)), 7)
				local b4 = lrotate(bxor(readu32(state, 192), readu32(rc, 32)), 28)
				writeu32(rc, 200, bxor(band(b1, b2), b0))
				writeu32(rc, 204, bxor(bor(b2, b3), b1))
				writeu32(rc, 216, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(rc, 208, bxor(bor(b3, b4), b2))
				writeu32(rc, 212, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(state, 8), readu32(rc, 8)), 31)
				local b1 = lrotate(bxor(readu32(state, 132), readu32(rc, 32)), 28)
				local b2 = lrotate(bxor(readu32(state, 156), readu32(rc, 36)), 20)
				local b3 = lrotate(bxor(readu32(state, 160), readu32(rc, 20)), 21)
				local b4 = lrotate(bxor(readu32(state, 84), readu32(rc, 4)), 1)
				writeu32(rc, 128, bxor(band(b3, b4), b2))
				writeu32(rc, 132, bxor(bor(b4, b0), b3))
				writeu32(rc, 136, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(rc, 120, bxor(band(b1, b2), b0))
				writeu32(rc, 124, bxor(bor(b2, b3), b1))
			end
			do
				local b0 = lrotate(bxor(readu32(state, 108), readu32(rc, 28)), 31)
				local b1 = lrotate(bxor(readu32(state, 32), readu32(rc, 12)), 27)
				local b2 = lrotate(bxor(readu32(state, 56), readu32(rc, 16)), 19)
				local b3 = lrotate(bxor(readu32(state, 60), readu32(rc, 0)), 20)
				local b4 = lrotate(bxor(readu32(state, 184), readu32(rc, 24)), 1)
				writeu32(rc, 228, bxor(band(b3, b4), b2))
				writeu32(rc, 232, bxor(bor(b4, b0), b3))
				writeu32(rc, 236, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(rc, 220, bxor(band(b1, b2), b0))
				writeu32(rc, 224, bxor(bor(b2, b3), b1))
			end
		end
		buffer.writeu8(rc, round, 0)
		do
			-- Theta column parities and corrections (nested 2-arg bxor keeps x64 inline).
			local c0 = bxor(
				bxor(bxor(bxor(readu32(rc, 40), readu32(rc, 60)), readu32(rc, 80)), readu32(rc, 100)),
				readu32(rc, 120)
			)
			local c1 = bxor(
				bxor(bxor(bxor(readu32(rc, 44), readu32(rc, 64)), readu32(rc, 84)), readu32(rc, 104)),
				readu32(rc, 124)
			)
			local c2 = bxor(
				bxor(bxor(bxor(readu32(rc, 48), readu32(rc, 68)), readu32(rc, 88)), readu32(rc, 108)),
				readu32(rc, 128)
			)
			local c3 = bxor(
				bxor(bxor(bxor(readu32(rc, 52), readu32(rc, 72)), readu32(rc, 92)), readu32(rc, 112)),
				readu32(rc, 132)
			)
			local c4 = bxor(
				bxor(bxor(bxor(readu32(rc, 56), readu32(rc, 76)), readu32(rc, 96)), readu32(rc, 116)),
				readu32(rc, 136)
			)
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(rc, 140), readu32(rc, 160)), readu32(rc, 180)), readu32(rc, 200)),
					readu32(rc, 220)
				)
				writeu32(rc, 16, bxor(lrotate(odd, 1), c3))
				writeu32(rc, 24, bxor(odd, c2))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(rc, 144), readu32(rc, 164)), readu32(rc, 184)), readu32(rc, 204)),
					readu32(rc, 224)
				)
				writeu32(rc, 0, bxor(lrotate(odd, 1), c4))
				writeu32(rc, 28, bxor(odd, c3))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(rc, 148), readu32(rc, 168)), readu32(rc, 188)), readu32(rc, 208)),
					readu32(rc, 228)
				)
				writeu32(rc, 4, bxor(lrotate(odd, 1), c0))
				writeu32(rc, 32, bxor(odd, c4))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(rc, 152), readu32(rc, 172)), readu32(rc, 192)), readu32(rc, 212)),
					readu32(rc, 232)
				)
				writeu32(rc, 8, bxor(lrotate(odd, 1), c1))
				writeu32(rc, 36, bxor(odd, c0))
			end
			do
				local odd = bxor(
					bxor(bxor(bxor(readu32(rc, 156), readu32(rc, 176)), readu32(rc, 196)), readu32(rc, 216)),
					readu32(rc, 236)
				)
				writeu32(rc, 12, bxor(lrotate(odd, 1), c2))
				writeu32(rc, 20, bxor(odd, c1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local rcv = readu32(rc, round + 200)
				local b0 = bxor(readu32(rc, 40), readu32(rc, 0))
				local b1 = lrotate(bxor(readu32(rc, 64), readu32(rc, 4)), 22)
				local b2 = lrotate(bxor(readu32(rc, 188), readu32(rc, 28)), 22)
				local b3 = lrotate(bxor(readu32(rc, 212), readu32(rc, 32)), 11)
				local b4 = lrotate(bxor(readu32(rc, 136), readu32(rc, 16)), 7)
				writeu32(state, 0, bxor(bor(b1, b2), b0, rcv))
				writeu32(state, 8, bxor(band(b3, b4), b2))
				writeu32(state, 12, bxor(bor(b4, b0), b3))
				writeu32(state, 16, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(state, 4, bxor(bor(b2, b3), b1))
			end
			do
				local rcv = readu32(rc, round + 204)
				local b0 = bxor(readu32(rc, 140), readu32(rc, 20))
				local b1 = lrotate(bxor(readu32(rc, 164), readu32(rc, 24)), 22)
				local b2 = lrotate(bxor(readu32(rc, 88), readu32(rc, 8)), 21)
				local b3 = lrotate(bxor(readu32(rc, 112), readu32(rc, 12)), 10)
				local b4 = lrotate(bxor(readu32(rc, 236), readu32(rc, 36)), 7)
				writeu32(state, 100, bxor(bor(b1, b2), b0, rcv))
				writeu32(state, 108, bxor(band(b3, b4), b2))
				writeu32(state, 112, bxor(bor(b4, b0), b3))
				writeu32(state, 116, bxor(band(b0, b1), b4))
				b2 = bnot(b2)
				writeu32(state, 104, bxor(bor(b2, b3), b1))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(rc, 52), readu32(rc, 12)), 14)
				local b1 = lrotate(bxor(readu32(rc, 76), readu32(rc, 16)), 10)
				local b2 = lrotate(bxor(readu32(rc, 180), readu32(rc, 20)), 2)
				local b3 = lrotate(bxor(readu32(rc, 204), readu32(rc, 24)), 23)
				local b4 = lrotate(bxor(readu32(rc, 228), readu32(rc, 28)), 31)
				writeu32(state, 20, bxor(bor(b1, b2), b0))
				writeu32(state, 24, bxor(band(b2, b3), b1))
				writeu32(state, 32, bxor(bor(b4, b0), b3))
				writeu32(state, 36, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(state, 28, bxor(bor(b3, b4), b2))
			end
			do
				local b0 = lrotate(bxor(readu32(rc, 152), readu32(rc, 32)), 14)
				local b1 = lrotate(bxor(readu32(rc, 176), readu32(rc, 36)), 10)
				local b2 = lrotate(bxor(readu32(rc, 80), readu32(rc, 0)), 1)
				local b3 = lrotate(bxor(readu32(rc, 104), readu32(rc, 4)), 22)
				local b4 = lrotate(bxor(readu32(rc, 128), readu32(rc, 8)), 30)
				writeu32(state, 120, bxor(bor(b1, b2), b0))
				writeu32(state, 124, bxor(band(b2, b3), b1))
				writeu32(state, 132, bxor(bor(b4, b0), b3))
				writeu32(state, 136, bxor(band(b0, b1), b4))
				b4 = bnot(b4)
				writeu32(state, 128, bxor(bor(b3, b4), b2))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(rc, 144), readu32(rc, 24)), 1)
				local b1 = lrotate(bxor(readu32(rc, 68), readu32(rc, 8)), 3)
				local b2 = lrotate(bxor(readu32(rc, 192), readu32(rc, 32)), 13)
				local b3 = lrotate(bxor(readu32(rc, 116), readu32(rc, 16)), 4)
				local b4 = lrotate(bxor(readu32(rc, 120), readu32(rc, 0)), 9)
				writeu32(state, 40, bxor(bor(b1, b2), b0))
				writeu32(state, 44, bxor(band(b2, b3), b1))
				writeu32(state, 56, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 48, bxor(band(b3, b4), b2))
				writeu32(state, 52, bxor(bor(b4, b0), b3))
			end
			do
				local b0 = bxor(readu32(rc, 44), readu32(rc, 4))
				local b1 = lrotate(bxor(readu32(rc, 168), readu32(rc, 28)), 3)
				local b2 = lrotate(bxor(readu32(rc, 92), readu32(rc, 12)), 12)
				local b3 = lrotate(bxor(readu32(rc, 216), readu32(rc, 36)), 4)
				local b4 = lrotate(bxor(readu32(rc, 220), readu32(rc, 20)), 9)
				writeu32(state, 140, bxor(bor(b1, b2), b0))
				writeu32(state, 144, bxor(band(b2, b3), b1))
				writeu32(state, 156, bxor(band(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 148, bxor(band(b3, b4), b2))
				writeu32(state, 152, bxor(bor(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(rc, 156), readu32(rc, 36)), 14)
				local b1 = lrotate(bxor(readu32(rc, 60), readu32(rc, 0)), 18)
				local b2 = lrotate(bxor(readu32(rc, 84), readu32(rc, 4)), 5)
				local b3 = lrotate(bxor(readu32(rc, 208), readu32(rc, 28)), 8)
				local b4 = lrotate(bxor(readu32(rc, 132), readu32(rc, 12)), 28)
				writeu32(state, 60, bxor(band(b1, b2), b0))
				writeu32(state, 64, bxor(bor(b2, b3), b1))
				writeu32(state, 76, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 68, bxor(bor(b3, b4), b2))
				writeu32(state, 72, bxor(band(b4, b0), b3))
			end
			do
				local b0 = lrotate(bxor(readu32(rc, 56), readu32(rc, 16)), 13)
				local b1 = lrotate(bxor(readu32(rc, 160), readu32(rc, 20)), 18)
				local b2 = lrotate(bxor(readu32(rc, 184), readu32(rc, 24)), 5)
				local b3 = lrotate(bxor(readu32(rc, 108), readu32(rc, 8)), 7)
				local b4 = lrotate(bxor(readu32(rc, 232), readu32(rc, 32)), 28)
				writeu32(state, 160, bxor(band(b1, b2), b0))
				writeu32(state, 164, bxor(bor(b2, b3), b1))
				writeu32(state, 176, bxor(bor(b0, b1), b4))
				b3 = bnot(b3)
				writeu32(state, 168, bxor(bor(b3, b4), b2))
				writeu32(state, 172, bxor(band(b4, b0), b3))
			end
			buffer.writeu8(rc, round, 0)
			do
				local b0 = lrotate(bxor(readu32(rc, 48), readu32(rc, 8)), 31)
				local b1 = lrotate(bxor(readu32(rc, 172), readu32(rc, 32)), 28)
				local b2 = lrotate(bxor(readu32(rc, 196), readu32(rc, 36)), 20)
				local b3 = lrotate(bxor(readu32(rc, 200), readu32(rc, 20)), 21)
				local b4 = lrotate(bxor(readu32(rc, 124), readu32(rc, 4)), 1)
				writeu32(state, 88, bxor(band(b3, b4), b2))
				writeu32(state, 92, bxor(bor(b4, b0), b3))
				writeu32(state, 96, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(state, 80, bxor(band(b1, b2), b0))
				writeu32(state, 84, bxor(bor(b2, b3), b1))
			end
			do
				local b0 = lrotate(bxor(readu32(rc, 148), readu32(rc, 28)), 31)
				local b1 = lrotate(bxor(readu32(rc, 72), readu32(rc, 12)), 27)
				local b2 = lrotate(bxor(readu32(rc, 96), readu32(rc, 16)), 19)
				local b3 = lrotate(bxor(readu32(rc, 100), readu32(rc, 0)), 20)
				local b4 = lrotate(bxor(readu32(rc, 224), readu32(rc, 24)), 1)
				writeu32(state, 188, bxor(band(b3, b4), b2))
				writeu32(state, 192, bxor(bor(b4, b0), b3))
				writeu32(state, 196, bxor(band(b0, b1), b4))
				b1 = bnot(b1)
				writeu32(state, 180, bxor(band(b1, b2), b0))
				writeu32(state, 184, bxor(bor(b2, b3), b1))
			end
		end
	end
end

-- XORs blocks of `lanes` whole lanes, from data[offset] to the one that holds data[last], into
-- the state. Permutes after each block if `full`.
local function absorb(state: buffer, data: buffer, offset: number, last: number, lanes: number, full: boolean)
	for at = offset, last, 8 * lanes do
		local done = 0
		if lanes >= 4 then
			do
				local lo, hi, t = readu32(data, at + 0), readu32(data, at + 0 + 4), 0
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				writeu32(state, 0, bxor(readu32(state, 0), lo))
				writeu32(state, 100, bxor(readu32(state, 100), hi))
			end
			do
				local lo, hi, t = readu32(data, at + 8), readu32(data, at + 8 + 4), 0
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				writeu32(state, 4, bxor(readu32(state, 4), lo))
				writeu32(state, 104, bxor(readu32(state, 104), hi))
			end
			do
				local lo, hi, t = readu32(data, at + 16), readu32(data, at + 16 + 4), 0
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				writeu32(state, 8, bxor(readu32(state, 8), lo))
				writeu32(state, 108, bxor(readu32(state, 108), hi))
			end
			do
				local lo, hi, t = readu32(data, at + 24), readu32(data, at + 24 + 4), 0
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				writeu32(state, 12, bxor(readu32(state, 12), lo))
				writeu32(state, 112, bxor(readu32(state, 112), hi))
			end
			done = 4
			if lanes >= 8 then
				do
					local lo, hi, t = readu32(data, at + 32), readu32(data, at + 32 + 4), 0
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					writeu32(state, 16, bxor(readu32(state, 16), lo))
					writeu32(state, 116, bxor(readu32(state, 116), hi))
				end
				do
					local lo, hi, t = readu32(data, at + 40), readu32(data, at + 40 + 4), 0
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					writeu32(state, 20, bxor(readu32(state, 20), lo))
					writeu32(state, 120, bxor(readu32(state, 120), hi))
				end
				do
					local lo, hi, t = readu32(data, at + 48), readu32(data, at + 48 + 4), 0
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					writeu32(state, 24, bxor(readu32(state, 24), lo))
					writeu32(state, 124, bxor(readu32(state, 124), hi))
				end
				do
					local lo, hi, t = readu32(data, at + 56), readu32(data, at + 56 + 4), 0
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					writeu32(state, 28, bxor(readu32(state, 28), lo))
					writeu32(state, 128, bxor(readu32(state, 128), hi))
				end
				done = 8
				if lanes >= 9 then
					do
						local lo, hi, t = readu32(data, at + 64), readu32(data, at + 64 + 4), 0
						t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 16))
						t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 8))
						t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 4))
						t = band(bxor(rshift(lo, 2), hi), 0x33333333)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 2))
						t = band(bxor(rshift(lo, 1), hi), 0x55555555)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 1))
						writeu32(state, 32, bxor(readu32(state, 32), lo))
						writeu32(state, 132, bxor(readu32(state, 132), hi))
					end
					done = 9
					if lanes >= 13 then
						do
							local lo, hi, t = readu32(data, at + 72), readu32(data, at + 72 + 4), 0
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							writeu32(state, 36, bxor(readu32(state, 36), lo))
							writeu32(state, 136, bxor(readu32(state, 136), hi))
						end
						do
							local lo, hi, t = readu32(data, at + 80), readu32(data, at + 80 + 4), 0
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							writeu32(state, 40, bxor(readu32(state, 40), lo))
							writeu32(state, 140, bxor(readu32(state, 140), hi))
						end
						do
							local lo, hi, t = readu32(data, at + 88), readu32(data, at + 88 + 4), 0
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							writeu32(state, 44, bxor(readu32(state, 44), lo))
							writeu32(state, 144, bxor(readu32(state, 144), hi))
						end
						do
							local lo, hi, t = readu32(data, at + 96), readu32(data, at + 96 + 4), 0
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							writeu32(state, 48, bxor(readu32(state, 48), lo))
							writeu32(state, 148, bxor(readu32(state, 148), hi))
						end
						done = 13
						if lanes >= 17 then
							do
								local lo, hi, t = readu32(data, at + 104), readu32(data, at + 104 + 4), 0
								t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 16))
								t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 8))
								t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 4))
								t = band(bxor(rshift(lo, 2), hi), 0x33333333)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 2))
								t = band(bxor(rshift(lo, 1), hi), 0x55555555)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 1))
								writeu32(state, 52, bxor(readu32(state, 52), lo))
								writeu32(state, 152, bxor(readu32(state, 152), hi))
							end
							do
								local lo, hi, t = readu32(data, at + 112), readu32(data, at + 112 + 4), 0
								t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 16))
								t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 8))
								t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 4))
								t = band(bxor(rshift(lo, 2), hi), 0x33333333)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 2))
								t = band(bxor(rshift(lo, 1), hi), 0x55555555)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 1))
								writeu32(state, 56, bxor(readu32(state, 56), lo))
								writeu32(state, 156, bxor(readu32(state, 156), hi))
							end
							do
								local lo, hi, t = readu32(data, at + 120), readu32(data, at + 120 + 4), 0
								t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 16))
								t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 8))
								t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 4))
								t = band(bxor(rshift(lo, 2), hi), 0x33333333)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 2))
								t = band(bxor(rshift(lo, 1), hi), 0x55555555)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 1))
								writeu32(state, 60, bxor(readu32(state, 60), lo))
								writeu32(state, 160, bxor(readu32(state, 160), hi))
							end
							do
								local lo, hi, t = readu32(data, at + 128), readu32(data, at + 128 + 4), 0
								t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 16))
								t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 8))
								t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 4))
								t = band(bxor(rshift(lo, 2), hi), 0x33333333)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 2))
								t = band(bxor(rshift(lo, 1), hi), 0x55555555)
								hi = bxor(hi, t)
								lo = bxor(lo, lshift(t, 1))
								writeu32(state, 64, bxor(readu32(state, 64), lo))
								writeu32(state, 164, bxor(readu32(state, 164), hi))
							end
							done = 17
							if lanes >= 21 then
								do
									local lo, hi, t = readu32(data, at + 136), readu32(data, at + 136 + 4), 0
									t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 16))
									t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 8))
									t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 4))
									t = band(bxor(rshift(lo, 2), hi), 0x33333333)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 2))
									t = band(bxor(rshift(lo, 1), hi), 0x55555555)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 1))
									writeu32(state, 68, bxor(readu32(state, 68), lo))
									writeu32(state, 168, bxor(readu32(state, 168), hi))
								end
								do
									local lo, hi, t = readu32(data, at + 144), readu32(data, at + 144 + 4), 0
									t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 16))
									t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 8))
									t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 4))
									t = band(bxor(rshift(lo, 2), hi), 0x33333333)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 2))
									t = band(bxor(rshift(lo, 1), hi), 0x55555555)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 1))
									writeu32(state, 72, bxor(readu32(state, 72), lo))
									writeu32(state, 172, bxor(readu32(state, 172), hi))
								end
								do
									local lo, hi, t = readu32(data, at + 152), readu32(data, at + 152 + 4), 0
									t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 16))
									t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 8))
									t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 4))
									t = band(bxor(rshift(lo, 2), hi), 0x33333333)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 2))
									t = band(bxor(rshift(lo, 1), hi), 0x55555555)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 1))
									writeu32(state, 76, bxor(readu32(state, 76), lo))
									writeu32(state, 176, bxor(readu32(state, 176), hi))
								end
								do
									local lo, hi, t = readu32(data, at + 160), readu32(data, at + 160 + 4), 0
									t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 16))
									t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 8))
									t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 4))
									t = band(bxor(rshift(lo, 2), hi), 0x33333333)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 2))
									t = band(bxor(rshift(lo, 1), hi), 0x55555555)
									hi = bxor(hi, t)
									lo = bxor(lo, lshift(t, 1))
									writeu32(state, 80, bxor(readu32(state, 80), lo))
									writeu32(state, 180, bxor(readu32(state, 180), hi))
								end
								done = 21
							end
						end
					end
				end
			end
		end
		for lane = done, lanes - 1 do
			local from, to = at + 8 * lane, 4 * lane
			do
				local lo, hi, t = readu32(data, from), readu32(data, from + 4), 0
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				writeu32(state, to, bxor(readu32(state, to), lo))
				writeu32(state, to + 100, bxor(readu32(state, to + 100), hi))
			end
		end
		if full then
			permute(state)
		end
	end
end

-- Absorbs the last `count` bytes of a message, less than a rate, then the suffix and the final
-- bit, and permutes.
local function pad(state: buffer, data: buffer, offset: number, count: number, rate: number, suffix: number)
	local lanes = rshift(count, 3)
	local at = 8 * lanes
	if lanes > 0 then
		absorb(state, data, offset, offset, lanes, false)
	end
	local lo, hi, t = 0, 0, 0
	if count == at then
		lo = suffix
	else
		for i = at, count - 1 do
			local byte = lshift(buffer.readu8(data, offset + i), 8 * band(i, 3))
			if i < at + 4 then
				lo = bor(lo, byte)
			else
				hi = bor(hi, byte)
			end
		end
		if count < at + 4 then
			lo = bor(lo, lshift(suffix, 8 * band(count, 3)))
		else
			hi = bor(hi, lshift(suffix, 8 * band(count, 3)))
		end
	end
	t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 16))
	t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 8))
	t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 4))
	t = band(bxor(rshift(lo, 2), hi), 0x33333333)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 2))
	t = band(bxor(rshift(lo, 1), hi), 0x55555555)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 1))
	at = 4 * lanes
	writeu32(state, at, bxor(readu32(state, at), lo))
	writeu32(state, at + 100, bxor(readu32(state, at + 100), hi))
	-- Bit 63 of the last lane is bit 31 of its odd word, even when it shares a byte with the
	-- suffix. XOR it directly into the interleaved state.
	local last = rshift(rate, 1) + 96
	writeu32(state, last, bxor(readu32(state, last), 0x80000000))
	permute(state)
end

-- Copies a seed's state and adds the bytes after the `size` of the seed, then permutes. See
-- `xofSeed`.
local function xofFork(state: buffer, seeded: buffer, size: number, tail: number)
	local at = rshift(size, 1)
	buffer.copy(state, 0, seeded)
	local lo, hi, t = tail, 0, 0
	t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 16))
	t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 8))
	t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 4))
	t = band(bxor(rshift(lo, 2), hi), 0x33333333)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 2))
	t = band(bxor(rshift(lo, 1), hi), 0x55555555)
	hi = bxor(hi, t)
	lo = bxor(lo, lshift(t, 1))
	writeu32(state, at, bxor(readu32(state, at), lo))
	writeu32(state, at + 100, bxor(readu32(state, at + 100), hi))
	permute(state)
end

-- Writes the first `count` bytes of the state, at most a rate, to out[offset]. Takes the same
-- steps whatever the bytes are, and leaves the state as it is.
local function extract(state: buffer, out: buffer, offset: number, count: number)
	local lanes, done = rshift(count, 3), 0
	if lanes >= 4 then
		do
			local lo, hi, t = readu32(state, 0), readu32(state, 100), 0
			t = band(bxor(rshift(lo, 1), hi), 0x55555555)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 1))
			t = band(bxor(rshift(lo, 2), hi), 0x33333333)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 2))
			t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 4))
			t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 8))
			t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 16))
			writeu32(out, offset + 0, lo)
			writeu32(out, offset + 4, hi)
		end
		do
			local lo, hi, t = bnot(readu32(state, 4)), bnot(readu32(state, 104)), 0
			t = band(bxor(rshift(lo, 1), hi), 0x55555555)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 1))
			t = band(bxor(rshift(lo, 2), hi), 0x33333333)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 2))
			t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 4))
			t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 8))
			t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 16))
			writeu32(out, offset + 8, lo)
			writeu32(out, offset + 12, hi)
		end
		do
			local lo, hi, t = bnot(readu32(state, 8)), bnot(readu32(state, 108)), 0
			t = band(bxor(rshift(lo, 1), hi), 0x55555555)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 1))
			t = band(bxor(rshift(lo, 2), hi), 0x33333333)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 2))
			t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 4))
			t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 8))
			t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 16))
			writeu32(out, offset + 16, lo)
			writeu32(out, offset + 20, hi)
		end
		do
			local lo, hi, t = readu32(state, 12), readu32(state, 112), 0
			t = band(bxor(rshift(lo, 1), hi), 0x55555555)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 1))
			t = band(bxor(rshift(lo, 2), hi), 0x33333333)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 2))
			t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 4))
			t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 8))
			t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
			hi = bxor(hi, t)
			lo = bxor(lo, lshift(t, 16))
			writeu32(out, offset + 24, lo)
			writeu32(out, offset + 28, hi)
		end
		if count == 32 then
			return
		end
		done = 4
		if lanes >= 8 then
			do
				local lo, hi, t = readu32(state, 16), readu32(state, 116), 0
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				writeu32(out, offset + 32, lo)
				writeu32(out, offset + 36, hi)
			end
			do
				local lo, hi, t = readu32(state, 20), readu32(state, 120), 0
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				writeu32(out, offset + 40, lo)
				writeu32(out, offset + 44, hi)
			end
			do
				local lo, hi, t = readu32(state, 24), readu32(state, 124), 0
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				writeu32(out, offset + 48, lo)
				writeu32(out, offset + 52, hi)
			end
			do
				local lo, hi, t = readu32(state, 28), readu32(state, 128), 0
				t = band(bxor(rshift(lo, 1), hi), 0x55555555)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 1))
				t = band(bxor(rshift(lo, 2), hi), 0x33333333)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 2))
				t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 4))
				t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 8))
				t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
				hi = bxor(hi, t)
				lo = bxor(lo, lshift(t, 16))
				writeu32(out, offset + 56, lo)
				writeu32(out, offset + 60, hi)
			end
			if count == 64 then
				return
			end
			done = 8
			if lanes >= 16 then
				do
					local lo, hi, t = bnot(readu32(state, 32)), bnot(readu32(state, 132)), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 64, lo)
					writeu32(out, offset + 68, hi)
				end
				do
					local lo, hi, t = readu32(state, 36), readu32(state, 136), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 72, lo)
					writeu32(out, offset + 76, hi)
				end
				do
					local lo, hi, t = readu32(state, 40), readu32(state, 140), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 80, lo)
					writeu32(out, offset + 84, hi)
				end
				do
					local lo, hi, t = readu32(state, 44), readu32(state, 144), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 88, lo)
					writeu32(out, offset + 92, hi)
				end
				do
					local lo, hi, t = bnot(readu32(state, 48)), bnot(readu32(state, 148)), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 96, lo)
					writeu32(out, offset + 100, hi)
				end
				do
					local lo, hi, t = readu32(state, 52), readu32(state, 152), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 104, lo)
					writeu32(out, offset + 108, hi)
				end
				do
					local lo, hi, t = readu32(state, 56), readu32(state, 156), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 112, lo)
					writeu32(out, offset + 116, hi)
				end
				do
					local lo, hi, t = readu32(state, 60), readu32(state, 160), 0
					t = band(bxor(rshift(lo, 1), hi), 0x55555555)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 1))
					t = band(bxor(rshift(lo, 2), hi), 0x33333333)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 2))
					t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 4))
					t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 8))
					t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
					hi = bxor(hi, t)
					lo = bxor(lo, lshift(t, 16))
					writeu32(out, offset + 120, lo)
					writeu32(out, offset + 124, hi)
				end
				if count == 128 then
					return
				end
				done = 16
				if lanes >= 17 then
					do
						local lo, hi, t = readu32(state, 64), readu32(state, 164), 0
						t = band(bxor(rshift(lo, 1), hi), 0x55555555)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 1))
						t = band(bxor(rshift(lo, 2), hi), 0x33333333)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 2))
						t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 4))
						t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 8))
						t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
						hi = bxor(hi, t)
						lo = bxor(lo, lshift(t, 16))
						writeu32(out, offset + 128, lo)
						writeu32(out, offset + 132, hi)
					end
					if count == 136 then
						return
					end
					done = 17
					if lanes >= 21 then
						do
							local lo, hi, t = bnot(readu32(state, 68)), bnot(readu32(state, 168)), 0
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							writeu32(out, offset + 136, lo)
							writeu32(out, offset + 140, hi)
						end
						do
							local lo, hi, t = readu32(state, 72), readu32(state, 172), 0
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							writeu32(out, offset + 144, lo)
							writeu32(out, offset + 148, hi)
						end
						do
							local lo, hi, t = readu32(state, 76), readu32(state, 176), 0
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							writeu32(out, offset + 152, lo)
							writeu32(out, offset + 156, hi)
						end
						do
							local lo, hi, t = bnot(readu32(state, 80)), bnot(readu32(state, 180)), 0
							t = band(bxor(rshift(lo, 1), hi), 0x55555555)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 1))
							t = band(bxor(rshift(lo, 2), hi), 0x33333333)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 2))
							t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 4))
							t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 8))
							t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
							hi = bxor(hi, t)
							lo = bxor(lo, lshift(t, 16))
							writeu32(out, offset + 160, lo)
							writeu32(out, offset + 164, hi)
						end
						if count == 168 then
							return
						end
						done = 21
					end
				end
			end
		end
	end
	for lane = done, rshift(count + 7, 3) - 1 do
		local at = 8 * lane
		local mask = bit32.arshift(lshift(0x121106, 31 - lane), 31)
		local lo, hi, t = bxor(readu32(state, 4 * lane), mask), bxor(readu32(state, 4 * lane + 100), mask), 0
		t = band(bxor(rshift(lo, 1), hi), 0x55555555)
		hi = bxor(hi, t)
		lo = bxor(lo, lshift(t, 1))
		t = band(bxor(rshift(lo, 2), hi), 0x33333333)
		hi = bxor(hi, t)
		lo = bxor(lo, lshift(t, 2))
		t = band(bxor(rshift(lo, 4), hi), 0x0f0f0f0f)
		hi = bxor(hi, t)
		lo = bxor(lo, lshift(t, 4))
		t = band(bxor(rshift(lo, 8), hi), 0x00ff00ff)
		hi = bxor(hi, t)
		lo = bxor(lo, lshift(t, 8))
		t = band(bxor(rshift(lo, 16), hi), 0x0000ffff)
		hi = bxor(hi, t)
		lo = bxor(lo, lshift(t, 16))
		if lane < lanes then
			writeu32(out, offset + at, lo)
			writeu32(out, offset + at + 4, hi)
		else
			for i = 0, count - at - 1 do
				buffer.writeu8(out, offset + at + i, rshift(if i < 4 then lo else hi, 8 * band(i, 3)))
			end
		end
	end
end

-- Clears the shared state and what a permutation leaves behind. Each store costs the interpreter
-- as much as a whole fill, and native code far less than one.
local function wipeAll()
	if kernel == "buffer" then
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
		buffer.writef64(RC, 0, 0)
		buffer.writef64(RC, 8, 0)
		buffer.writef64(RC, 16, 0)
		buffer.writef64(RC, 24, 0)
		buffer.writef64(RC, 32, 0)
		buffer.writef64(RC, 40, 0)
		buffer.writef64(RC, 48, 0)
		buffer.writef64(RC, 56, 0)
		buffer.writef64(RC, 64, 0)
		buffer.writef64(RC, 72, 0)
		buffer.writef64(RC, 80, 0)
		buffer.writef64(RC, 88, 0)
		buffer.writef64(RC, 96, 0)
		buffer.writef64(RC, 104, 0)
		buffer.writef64(RC, 112, 0)
		buffer.writef64(RC, 120, 0)
		buffer.writef64(RC, 128, 0)
		buffer.writef64(RC, 136, 0)
		buffer.writef64(RC, 144, 0)
		buffer.writef64(RC, 152, 0)
		buffer.writef64(RC, 160, 0)
		buffer.writef64(RC, 168, 0)
		buffer.writef64(RC, 176, 0)
		buffer.writef64(RC, 184, 0)
		buffer.writef64(RC, 192, 0)
		buffer.writef64(RC, 200, 0)
		buffer.writef64(RC, 208, 0)
		buffer.writef64(RC, 216, 0)
		buffer.writef64(RC, 224, 0)
		buffer.writef64(RC, 232, 0)
	else
		buffer.fill(WORK, 0, 0)
	end
end
-- END GENERATED

-- The same permutation with the state in locals. The interpreter runs it about 1.6 times as
-- fast as `permuteBuffer`, and native code about 2.7 times as slow. Neither kernel branches on
-- or indexes by the state, and the choice changes only the speed, never a result.
local function permuteLocals(state: buffer)
	permuteInterpreted(state, RC)
end

-- Seconds taken by two permutations of `probe`.
local function elapsed(run: (buffer) -> (), probe: buffer): number
	local start = os.clock()
	run(probe)
	run(probe)
	return os.clock() - start
end

-- Times both kernels on a scratch state and keeps the faster. Roblox compiles only servers'
-- and some clients' code natively, and code over its native memory limit runs interpreted, so
-- the choice is measured rather than assumed. A tie keeps the buffer kernel.
local function choose()
	local probe = buffer.create(STATE_SIZE)
	local bufferTime, localsTime = math.huge, math.huge
	for _ = 1, 3 do
		bufferTime = math.min(bufferTime, elapsed(permuteBuffer, probe))
		localsTime = math.min(localsTime, elapsed(permuteLocals, probe))
	end
	-- The probe never held a secret, but is cleared like any other, and so is the scratch at the
	-- start of RC, which timing used. The constants after it stay. The kernel writes that scratch
	-- before reading it, so this is safe between two permutations too.
	buffer.fill(probe, 0, 0)
	buffer.fill(RC, 0, 0, 240)
	if localsTime < bufferTime then
		kernel, permute = "locals", permuteLocals
	else
		kernel, permute = "buffer", permuteBuffer
	end
end

local function pick(state: buffer)
	choose()
	permute(state)
end

permute = pick

-- Makes the choice now if it is still open. The probe allocates and reads the clock, either of
-- which could raise, so every entry point that puts data in shared scratch calls this first,
-- and ML-KEM and ML-DSA call it before they stage a secret. Afterwards nothing can fail part
-- way through a hash except an interruption.
local function readyKernel()
	if kernel == nil then
		choose()
	end
end

-- ML-KEM and ML-DSA call this before staging secrets. Even after an ordinary
-- hash has picked the locals kernel, the first public squeeze can still allocate.
local function ready()
	readyKernel()
	if kernel == "locals" then
		Interpreted.readyPublic()
	end
end

local function absorbBlocks(state: buffer, data: buffer, offset: number, length: number, rate: number)
	if length > 0 then
		absorb(state, data, offset, offset + length - 1, rshift(rate, 3), true)
	end
end

-- Writes `length` bytes to out[at] from a state that has just been permuted. Exported as
-- `xofInto`, for output that may be secret.
local function squeeze(state: buffer, out: buffer, at: number, length: number, rate: number)
	extract(state, out, at, math.min(length, rate))
	for done = rate, length - 1, rate do
		permute(state)
		extract(state, out, at + done, math.min(length - done, rate))
	end
end

-- Hashes `size` bytes at data[offset] to `length` bytes at out[at]. Nothing is copied elsewhere
-- or allocated. Sets every lane first, so a call that was interrupted (a Roblox script timeout
-- can stop a long hash anywhere) cannot leave state behind for the next one.
local function spongeInto(
	out: buffer,
	at: number,
	length: number,
	data: buffer,
	offset: number,
	size: number,
	rate: number,
	suffix: number
)
	readyKernel()
	initialize(WORK)
	if size >= rate then
		local full = size - size % rate
		absorbBlocks(WORK, data, offset, full, rate)
		offset += full
		size -= full
	end
	pad(WORK, data, offset, size, rate, suffix)
	if length > rate then
		squeeze(WORK, out, at, length, rate)
	else
		extract(WORK, out, at, length)
	end
	wipeAll()
end

local function sponge(data: buffer, rate: number, suffix: number, length: number): buffer
	local out = buffer.create(length)
	spongeInto(out, 0, length, data, 0, buffer.len(data), rate, suffix)
	return out
end

-- Incremental squeezing, for sampling in ML-KEM and ML-DSA. `xofStart` absorbs and pads all of
-- `data` into a caller-owned 200-byte `state`. Each `xofSqueeze` then writes the next rate
-- block into `block`, which must be one rate long, and leaves the state as the permutation gave
-- it. `xofWipe` clears the state and the shared scratch afterwards.
local function xofStart(state: buffer, data: buffer, rate: number, suffix: number)
	local size = buffer.len(data)
	local count = if size < rate then size else size % rate
	initialize(state)
	absorbBlocks(state, data, 0, size - count, rate)
	pad(state, data, size - count, count, rate, suffix)
end

local function xofSqueeze(state: buffer, block: buffer, first: boolean)
	if not first then
		permute(state)
	end
	extract(state, block, 0, buffer.len(block))
end

-- `xofSqueeze` for output that is public, as matrix sampling from a public seed is. With the
-- locals kernel, so in the interpreter, the bytes come from `unpackPublic`, which indexes a
-- table by them and takes about a third of the time. Never use it on output that is secret.
local function xofSqueezePublic(state: buffer, block: buffer, first: boolean)
	if not first then
		permute(state)
	end
	if kernel == "locals" then
		unpackPublic(state, block)
	else
		extract(state, block, 0, buffer.len(block))
	end
end

-- For many short outputs from one seed, as ML-KEM and ML-DSA sample polynomials: a hash of
-- the seed, one or two public index bytes and the padding, all in one block. `xofSeed` absorbs
-- the seed, 32 or 64 bytes at seed[at], and the final padding bit into `seeded`, a 200-byte
-- state of the caller's. `xofFork(state, seeded, size, tail)` copies that to `state`, adds `tail`,
-- the bytes after the seed ending in the suffix, and permutes, ready for the first squeeze.
-- The caller wipes both states, the working one with `xofWipe`.
local function xofSeed(seeded: buffer, seed: buffer, at: number, size: number, rate: number)
	initialize(seeded)
	absorb(seeded, seed, at, at, rshift(size, 3), false)
	local last = rshift(rate, 1) + 96
	writeu32(seeded, last, bxor(readu32(seeded, last), 0x80000000))
end

local function xofWipe(state: buffer)
	buffer.fill(state, 0, 0)
	buffer.fill(RC, 0, 0, 240)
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
	readyKernel()
	local size = buffer.len(data)
	local prefix = encodedLength(rate)
	local header = math.ceil((prefix + stringLength(KMAC_NAME) + stringLength(custom)) / rate) * rate
	local keyBlock = math.ceil((prefix + stringLength(key)) / rate) * rate
	local message = buffer.create(header + keyBlock + size + encodedLength(length * 8))
	local out = buffer.create(length)
	encodeString(message, encodeString(message, encode(message, 0, rate, false), KMAC_NAME), custom)
	encodeString(message, encode(message, header, rate, false), key)
	buffer.copy(message, header + keyBlock, data)
	encode(message, header + keyBlock + size, length * 8, true)
	spongeInto(out, 0, length, message, 0, buffer.len(message), rate, 0x04)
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
		absorbBlocks(self._state, pending, 0, rate, rate)
	end
	local full = size - offset - (size - offset) % rate
	if full > 0 then
		absorbBlocks(self._state, data, offset, full, rate)
		offset += full
	end
	if offset > 0 then
		wipeAll()
	end
	self._pendingLength = size - offset
	buffer.copy(pending, 0, data, offset, size - offset)
end

-- Pad and squeeze a copy so the caller can continue absorbing.
function Hasher.digest(self: Hasher): buffer
	Input.method(self, Hasher, "Hasher:digest")
	readyKernel()
	local out, rate = buffer.create(self._digestSize), buffer.len(self._pending)
	buffer.copy(WORK, 0, self._state)
	pad(WORK, self._pending, 0, self._pendingLength, rate, 0x06)
	squeeze(WORK, out, 0, self._digestSize, rate)
	wipeAll()
	return out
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
	spongeInto = spongeInto,
	xofStart = xofStart,
	xofSeed = xofSeed,
	xofFork = xofFork,
	xofInto = squeeze,
	xofSqueeze = xofSqueeze,
	xofSqueezePublic = xofSqueezePublic,
	xofWipe = xofWipe,
	ready = ready,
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

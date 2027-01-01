--!strict
--!optimize 2
-- Keccak-f[1600] for the interpreter, written by tools/gen_keccak.py. The state uses the
-- layout of src/Sha3.luau, with the same six lanes complemented. All 50 words stay in
-- locals for the 24 rounds, which saves about 150 buffer calls a round. Each such call
-- costs the interpreter a dispatch and a C call, but costs native code next to nothing,
-- and native code runs out of machine registers here. So this module is not marked
-- --!native, and src/Sha3.luau times both kernels on first use and keeps the faster.

local band, bor, bxor, bnot, lrotate = bit32.band, bit32.bor, bit32.bxor, bit32.bnot, bit32.lrotate
local lshift = bit32.lshift
local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32

-- `rc` is the round constant buffer of src/Sha3.luau: round r's words at 432 + 8r and
-- 436 + 8r.
local function permute(state: buffer, rc: buffer)
	local a000 = readu32(state, 0)
	local a001 = readu32(state, 100)
	local a100 = readu32(state, 4)
	local a101 = readu32(state, 104)
	local a200 = readu32(state, 8)
	local a201 = readu32(state, 108)
	local a300 = readu32(state, 12)
	local a301 = readu32(state, 112)
	local a400 = readu32(state, 16)
	local a401 = readu32(state, 116)
	local a010 = readu32(state, 20)
	local a011 = readu32(state, 120)
	local a110 = readu32(state, 24)
	local a111 = readu32(state, 124)
	local a210 = readu32(state, 28)
	local a211 = readu32(state, 128)
	local a310 = readu32(state, 32)
	local a311 = readu32(state, 132)
	local a410 = readu32(state, 36)
	local a411 = readu32(state, 136)
	local a020 = readu32(state, 40)
	local a021 = readu32(state, 140)
	local a120 = readu32(state, 44)
	local a121 = readu32(state, 144)
	local a220 = readu32(state, 48)
	local a221 = readu32(state, 148)
	local a320 = readu32(state, 52)
	local a321 = readu32(state, 152)
	local a420 = readu32(state, 56)
	local a421 = readu32(state, 156)
	local a030 = readu32(state, 60)
	local a031 = readu32(state, 160)
	local a130 = readu32(state, 64)
	local a131 = readu32(state, 164)
	local a230 = readu32(state, 68)
	local a231 = readu32(state, 168)
	local a330 = readu32(state, 72)
	local a331 = readu32(state, 172)
	local a430 = readu32(state, 76)
	local a431 = readu32(state, 176)
	local a040 = readu32(state, 80)
	local a041 = readu32(state, 180)
	local a140 = readu32(state, 84)
	local a141 = readu32(state, 184)
	local a240 = readu32(state, 88)
	local a241 = readu32(state, 188)
	local a340 = readu32(state, 92)
	local a341 = readu32(state, 192)
	local a440 = readu32(state, 96)
	local a441 = readu32(state, 196)
	for round = 432, 616, 8 do
		-- Theta column parities and corrections.
		local c00 = bxor(a000, a010, a020, a030, a040)
		local c01 = bxor(a001, a011, a021, a031, a041)
		local c10 = bxor(a100, a110, a120, a130, a140)
		local c11 = bxor(a101, a111, a121, a131, a141)
		local c20 = bxor(a200, a210, a220, a230, a240)
		local c21 = bxor(a201, a211, a221, a231, a241)
		local c30 = bxor(a300, a310, a320, a330, a340)
		local c31 = bxor(a301, a311, a321, a331, a341)
		local c40 = bxor(a400, a410, a420, a430, a440)
		local c41 = bxor(a401, a411, a421, a431, a441)
		local d00 = bxor(c40, lrotate(c11, 1))
		local d01 = bxor(c41, c10)
		local d10 = bxor(c00, lrotate(c21, 1))
		local d11 = bxor(c01, c20)
		local d20 = bxor(c10, lrotate(c31, 1))
		local d21 = bxor(c11, c30)
		local d30 = bxor(c20, lrotate(c41, 1))
		local d31 = bxor(c21, c40)
		local d40 = bxor(c30, lrotate(c01, 1))
		local d41 = bxor(c31, c00)
		-- Theta, rho and pi.
		local b000 = bxor(a000, d00)
		local b001 = bxor(a001, d01)
		local b100 = lrotate(bxor(a110, d10), 22)
		local b101 = lrotate(bxor(a111, d11), 22)
		local b200 = lrotate(bxor(a221, d21), 22)
		local b201 = lrotate(bxor(a220, d20), 21)
		local b300 = lrotate(bxor(a331, d31), 11)
		local b301 = lrotate(bxor(a330, d30), 10)
		local b400 = lrotate(bxor(a440, d40), 7)
		local b401 = lrotate(bxor(a441, d41), 7)
		local b010 = lrotate(bxor(a300, d30), 14)
		local b011 = lrotate(bxor(a301, d31), 14)
		local b110 = lrotate(bxor(a410, d40), 10)
		local b111 = lrotate(bxor(a411, d41), 10)
		local b210 = lrotate(bxor(a021, d01), 2)
		local b211 = lrotate(bxor(a020, d00), 1)
		local b310 = lrotate(bxor(a131, d11), 23)
		local b311 = lrotate(bxor(a130, d10), 22)
		local b410 = lrotate(bxor(a241, d21), 31)
		local b411 = lrotate(bxor(a240, d20), 30)
		local b020 = lrotate(bxor(a101, d11), 1)
		local b021 = bxor(a100, d10)
		local b120 = lrotate(bxor(a210, d20), 3)
		local b121 = lrotate(bxor(a211, d21), 3)
		local b220 = lrotate(bxor(a321, d31), 13)
		local b221 = lrotate(bxor(a320, d30), 12)
		local b320 = lrotate(bxor(a430, d40), 4)
		local b321 = lrotate(bxor(a431, d41), 4)
		local b420 = lrotate(bxor(a040, d00), 9)
		local b421 = lrotate(bxor(a041, d01), 9)
		local b030 = lrotate(bxor(a401, d41), 14)
		local b031 = lrotate(bxor(a400, d40), 13)
		local b130 = lrotate(bxor(a010, d00), 18)
		local b131 = lrotate(bxor(a011, d01), 18)
		local b230 = lrotate(bxor(a120, d10), 5)
		local b231 = lrotate(bxor(a121, d11), 5)
		local b330 = lrotate(bxor(a231, d21), 8)
		local b331 = lrotate(bxor(a230, d20), 7)
		local b430 = lrotate(bxor(a340, d30), 28)
		local b431 = lrotate(bxor(a341, d31), 28)
		local b040 = lrotate(bxor(a200, d20), 31)
		local b041 = lrotate(bxor(a201, d21), 31)
		local b140 = lrotate(bxor(a311, d31), 28)
		local b141 = lrotate(bxor(a310, d30), 27)
		local b240 = lrotate(bxor(a421, d41), 20)
		local b241 = lrotate(bxor(a420, d40), 19)
		local b340 = lrotate(bxor(a031, d01), 21)
		local b341 = lrotate(bxor(a030, d00), 20)
		local b440 = lrotate(bxor(a140, d10), 1)
		local b441 = lrotate(bxor(a141, d11), 1)
		-- Chi on complemented lanes, and iota on lane (0, 0).
		a000 = bxor(bxor(b000, bor(b100, b200)), readu32(rc, round))
		a001 = bxor(bxor(b001, bor(b101, b201)), readu32(rc, round + 4))
		a100 = bxor(b100, bor(bnot(b200), b300))
		a101 = bxor(b101, bor(bnot(b201), b301))
		a200 = bxor(b200, band(b300, b400))
		a201 = bxor(b201, band(b301, b401))
		a300 = bxor(b300, bor(b400, b000))
		a301 = bxor(b301, bor(b401, b001))
		a400 = bxor(b400, band(b000, b100))
		a401 = bxor(b401, band(b001, b101))
		a010 = bxor(b010, bor(b110, b210))
		a011 = bxor(b011, bor(b111, b211))
		a110 = bxor(b110, band(b210, b310))
		a111 = bxor(b111, band(b211, b311))
		a210 = bxor(b210, bor(b310, bnot(b410)))
		a211 = bxor(b211, bor(b311, bnot(b411)))
		a310 = bxor(b310, bor(b410, b010))
		a311 = bxor(b311, bor(b411, b011))
		a410 = bxor(b410, band(b010, b110))
		a411 = bxor(b411, band(b011, b111))
		a020 = bxor(b020, bor(b120, b220))
		a021 = bxor(b021, bor(b121, b221))
		a120 = bxor(b120, band(b220, b320))
		a121 = bxor(b121, band(b221, b321))
		a220 = bxor(b220, band(bnot(b320), b420))
		a221 = bxor(b221, band(bnot(b321), b421))
		a320 = bxor(bnot(b320), bor(b420, b020))
		a321 = bxor(bnot(b321), bor(b421, b021))
		a420 = bxor(b420, band(b020, b120))
		a421 = bxor(b421, band(b021, b121))
		a030 = bxor(b030, band(b130, b230))
		a031 = bxor(b031, band(b131, b231))
		a130 = bxor(b130, bor(b230, b330))
		a131 = bxor(b131, bor(b231, b331))
		a230 = bxor(b230, bor(bnot(b330), b430))
		a231 = bxor(b231, bor(bnot(b331), b431))
		a330 = bxor(bnot(b330), band(b430, b030))
		a331 = bxor(bnot(b331), band(b431, b031))
		a430 = bxor(b430, bor(b030, b130))
		a431 = bxor(b431, bor(b031, b131))
		a040 = bxor(b040, band(bnot(b140), b240))
		a041 = bxor(b041, band(bnot(b141), b241))
		a140 = bxor(bnot(b140), bor(b240, b340))
		a141 = bxor(bnot(b141), bor(b241, b341))
		a240 = bxor(b240, band(b340, b440))
		a241 = bxor(b241, band(b341, b441))
		a340 = bxor(b340, bor(b440, b040))
		a341 = bxor(b341, bor(b441, b041))
		a440 = bxor(b440, band(b040, b140))
		a441 = bxor(b441, band(b041, b141))
	end
	writeu32(state, 0, a000)
	writeu32(state, 100, a001)
	writeu32(state, 4, a100)
	writeu32(state, 104, a101)
	writeu32(state, 8, a200)
	writeu32(state, 108, a201)
	writeu32(state, 12, a300)
	writeu32(state, 112, a301)
	writeu32(state, 16, a400)
	writeu32(state, 116, a401)
	writeu32(state, 20, a010)
	writeu32(state, 120, a011)
	writeu32(state, 24, a110)
	writeu32(state, 124, a111)
	writeu32(state, 28, a210)
	writeu32(state, 128, a211)
	writeu32(state, 32, a310)
	writeu32(state, 132, a311)
	writeu32(state, 36, a410)
	writeu32(state, 136, a411)
	writeu32(state, 40, a020)
	writeu32(state, 140, a021)
	writeu32(state, 44, a120)
	writeu32(state, 144, a121)
	writeu32(state, 48, a220)
	writeu32(state, 148, a221)
	writeu32(state, 52, a320)
	writeu32(state, 152, a321)
	writeu32(state, 56, a420)
	writeu32(state, 156, a421)
	writeu32(state, 60, a030)
	writeu32(state, 160, a031)
	writeu32(state, 64, a130)
	writeu32(state, 164, a131)
	writeu32(state, 68, a230)
	writeu32(state, 168, a231)
	writeu32(state, 72, a330)
	writeu32(state, 172, a331)
	writeu32(state, 76, a430)
	writeu32(state, 176, a431)
	writeu32(state, 80, a040)
	writeu32(state, 180, a041)
	writeu32(state, 84, a140)
	writeu32(state, 184, a141)
	writeu32(state, 88, a240)
	writeu32(state, 188, a241)
	writeu32(state, 92, a340)
	writeu32(state, 192, a341)
	writeu32(state, 96, a440)
	writeu32(state, 196, a441)
end

-- Byte x spread to the even bits of 16 at index x + 1, and doubled at x + 257. Built on
-- first use, so a program whose Keccak runs as native code never pays for it.
local spread: { number }? = nil

local function build(): { number }
	local t = table.create(512, 0)
	for x = 0, 255 do
		local v = bor(band(x, 0x0f), lshift(band(x, 0xf0), 4))
		v = band(bor(v, lshift(v, 2)), 0x3333)
		v = band(bor(v, lshift(v, 1)), 0x5555)
		t[x + 1] = v
		t[x + 257] = 2 * v
	end
	spread = t
	return t
end

-- Allocate before a caller puts secrets in reusable sampling scratch.
local function readyPublic()
	if not spread then
		build()
	end
end

-- Writes the first 136 or 168 bytes of the state, as buffer.len(out) says, to `out`, as the
-- squeeze of src/Sha3.luau does. Byte k of a lane interleaves nibble k of its even word with
-- nibble k of its odd word, so each output halfword is two lookups. A complemented lane holds
-- 255 - x where another holds x, so its lookups count down. That takes the interpreter 10
-- library calls a lane instead of 34, but indexes a table by the output: use it only where
-- the output is public, as in matrix sampling for ML-KEM and ML-DSA.
local function unpackPublic(state: buffer, out: buffer)
	local s = spread or build()
	writeu32(
		out,
		0,
		s[readu8(state, 0) + 1]
			+ s[readu8(state, 100) + 257]
			+ 65536 * (s[readu8(state, 1) + 1] + s[readu8(state, 101) + 257])
	)
	writeu32(
		out,
		4,
		s[readu8(state, 2) + 1]
			+ s[readu8(state, 102) + 257]
			+ 65536 * (s[readu8(state, 3) + 1] + s[readu8(state, 103) + 257])
	)
	writeu32(
		out,
		8,
		s[256 - readu8(state, 4)]
			+ s[512 - readu8(state, 104)]
			+ 65536 * (s[256 - readu8(state, 5)] + s[512 - readu8(state, 105)])
	)
	writeu32(
		out,
		12,
		s[256 - readu8(state, 6)]
			+ s[512 - readu8(state, 106)]
			+ 65536 * (s[256 - readu8(state, 7)] + s[512 - readu8(state, 107)])
	)
	writeu32(
		out,
		16,
		s[256 - readu8(state, 8)]
			+ s[512 - readu8(state, 108)]
			+ 65536 * (s[256 - readu8(state, 9)] + s[512 - readu8(state, 109)])
	)
	writeu32(
		out,
		20,
		s[256 - readu8(state, 10)]
			+ s[512 - readu8(state, 110)]
			+ 65536 * (s[256 - readu8(state, 11)] + s[512 - readu8(state, 111)])
	)
	writeu32(
		out,
		24,
		s[readu8(state, 12) + 1]
			+ s[readu8(state, 112) + 257]
			+ 65536 * (s[readu8(state, 13) + 1] + s[readu8(state, 113) + 257])
	)
	writeu32(
		out,
		28,
		s[readu8(state, 14) + 1]
			+ s[readu8(state, 114) + 257]
			+ 65536 * (s[readu8(state, 15) + 1] + s[readu8(state, 115) + 257])
	)
	writeu32(
		out,
		32,
		s[readu8(state, 16) + 1]
			+ s[readu8(state, 116) + 257]
			+ 65536 * (s[readu8(state, 17) + 1] + s[readu8(state, 117) + 257])
	)
	writeu32(
		out,
		36,
		s[readu8(state, 18) + 1]
			+ s[readu8(state, 118) + 257]
			+ 65536 * (s[readu8(state, 19) + 1] + s[readu8(state, 119) + 257])
	)
	writeu32(
		out,
		40,
		s[readu8(state, 20) + 1]
			+ s[readu8(state, 120) + 257]
			+ 65536 * (s[readu8(state, 21) + 1] + s[readu8(state, 121) + 257])
	)
	writeu32(
		out,
		44,
		s[readu8(state, 22) + 1]
			+ s[readu8(state, 122) + 257]
			+ 65536 * (s[readu8(state, 23) + 1] + s[readu8(state, 123) + 257])
	)
	writeu32(
		out,
		48,
		s[readu8(state, 24) + 1]
			+ s[readu8(state, 124) + 257]
			+ 65536 * (s[readu8(state, 25) + 1] + s[readu8(state, 125) + 257])
	)
	writeu32(
		out,
		52,
		s[readu8(state, 26) + 1]
			+ s[readu8(state, 126) + 257]
			+ 65536 * (s[readu8(state, 27) + 1] + s[readu8(state, 127) + 257])
	)
	writeu32(
		out,
		56,
		s[readu8(state, 28) + 1]
			+ s[readu8(state, 128) + 257]
			+ 65536 * (s[readu8(state, 29) + 1] + s[readu8(state, 129) + 257])
	)
	writeu32(
		out,
		60,
		s[readu8(state, 30) + 1]
			+ s[readu8(state, 130) + 257]
			+ 65536 * (s[readu8(state, 31) + 1] + s[readu8(state, 131) + 257])
	)
	writeu32(
		out,
		64,
		s[256 - readu8(state, 32)]
			+ s[512 - readu8(state, 132)]
			+ 65536 * (s[256 - readu8(state, 33)] + s[512 - readu8(state, 133)])
	)
	writeu32(
		out,
		68,
		s[256 - readu8(state, 34)]
			+ s[512 - readu8(state, 134)]
			+ 65536 * (s[256 - readu8(state, 35)] + s[512 - readu8(state, 135)])
	)
	writeu32(
		out,
		72,
		s[readu8(state, 36) + 1]
			+ s[readu8(state, 136) + 257]
			+ 65536 * (s[readu8(state, 37) + 1] + s[readu8(state, 137) + 257])
	)
	writeu32(
		out,
		76,
		s[readu8(state, 38) + 1]
			+ s[readu8(state, 138) + 257]
			+ 65536 * (s[readu8(state, 39) + 1] + s[readu8(state, 139) + 257])
	)
	writeu32(
		out,
		80,
		s[readu8(state, 40) + 1]
			+ s[readu8(state, 140) + 257]
			+ 65536 * (s[readu8(state, 41) + 1] + s[readu8(state, 141) + 257])
	)
	writeu32(
		out,
		84,
		s[readu8(state, 42) + 1]
			+ s[readu8(state, 142) + 257]
			+ 65536 * (s[readu8(state, 43) + 1] + s[readu8(state, 143) + 257])
	)
	writeu32(
		out,
		88,
		s[readu8(state, 44) + 1]
			+ s[readu8(state, 144) + 257]
			+ 65536 * (s[readu8(state, 45) + 1] + s[readu8(state, 145) + 257])
	)
	writeu32(
		out,
		92,
		s[readu8(state, 46) + 1]
			+ s[readu8(state, 146) + 257]
			+ 65536 * (s[readu8(state, 47) + 1] + s[readu8(state, 147) + 257])
	)
	writeu32(
		out,
		96,
		s[256 - readu8(state, 48)]
			+ s[512 - readu8(state, 148)]
			+ 65536 * (s[256 - readu8(state, 49)] + s[512 - readu8(state, 149)])
	)
	writeu32(
		out,
		100,
		s[256 - readu8(state, 50)]
			+ s[512 - readu8(state, 150)]
			+ 65536 * (s[256 - readu8(state, 51)] + s[512 - readu8(state, 151)])
	)
	writeu32(
		out,
		104,
		s[readu8(state, 52) + 1]
			+ s[readu8(state, 152) + 257]
			+ 65536 * (s[readu8(state, 53) + 1] + s[readu8(state, 153) + 257])
	)
	writeu32(
		out,
		108,
		s[readu8(state, 54) + 1]
			+ s[readu8(state, 154) + 257]
			+ 65536 * (s[readu8(state, 55) + 1] + s[readu8(state, 155) + 257])
	)
	writeu32(
		out,
		112,
		s[readu8(state, 56) + 1]
			+ s[readu8(state, 156) + 257]
			+ 65536 * (s[readu8(state, 57) + 1] + s[readu8(state, 157) + 257])
	)
	writeu32(
		out,
		116,
		s[readu8(state, 58) + 1]
			+ s[readu8(state, 158) + 257]
			+ 65536 * (s[readu8(state, 59) + 1] + s[readu8(state, 159) + 257])
	)
	writeu32(
		out,
		120,
		s[readu8(state, 60) + 1]
			+ s[readu8(state, 160) + 257]
			+ 65536 * (s[readu8(state, 61) + 1] + s[readu8(state, 161) + 257])
	)
	writeu32(
		out,
		124,
		s[readu8(state, 62) + 1]
			+ s[readu8(state, 162) + 257]
			+ 65536 * (s[readu8(state, 63) + 1] + s[readu8(state, 163) + 257])
	)
	writeu32(
		out,
		128,
		s[readu8(state, 64) + 1]
			+ s[readu8(state, 164) + 257]
			+ 65536 * (s[readu8(state, 65) + 1] + s[readu8(state, 165) + 257])
	)
	writeu32(
		out,
		132,
		s[readu8(state, 66) + 1]
			+ s[readu8(state, 166) + 257]
			+ 65536 * (s[readu8(state, 67) + 1] + s[readu8(state, 167) + 257])
	)
	if buffer.len(out) == 136 then
		return
	end
	writeu32(
		out,
		136,
		s[256 - readu8(state, 68)]
			+ s[512 - readu8(state, 168)]
			+ 65536 * (s[256 - readu8(state, 69)] + s[512 - readu8(state, 169)])
	)
	writeu32(
		out,
		140,
		s[256 - readu8(state, 70)]
			+ s[512 - readu8(state, 170)]
			+ 65536 * (s[256 - readu8(state, 71)] + s[512 - readu8(state, 171)])
	)
	writeu32(
		out,
		144,
		s[readu8(state, 72) + 1]
			+ s[readu8(state, 172) + 257]
			+ 65536 * (s[readu8(state, 73) + 1] + s[readu8(state, 173) + 257])
	)
	writeu32(
		out,
		148,
		s[readu8(state, 74) + 1]
			+ s[readu8(state, 174) + 257]
			+ 65536 * (s[readu8(state, 75) + 1] + s[readu8(state, 175) + 257])
	)
	writeu32(
		out,
		152,
		s[readu8(state, 76) + 1]
			+ s[readu8(state, 176) + 257]
			+ 65536 * (s[readu8(state, 77) + 1] + s[readu8(state, 177) + 257])
	)
	writeu32(
		out,
		156,
		s[readu8(state, 78) + 1]
			+ s[readu8(state, 178) + 257]
			+ 65536 * (s[readu8(state, 79) + 1] + s[readu8(state, 179) + 257])
	)
	writeu32(
		out,
		160,
		s[256 - readu8(state, 80)]
			+ s[512 - readu8(state, 180)]
			+ 65536 * (s[256 - readu8(state, 81)] + s[512 - readu8(state, 181)])
	)
	writeu32(
		out,
		164,
		s[256 - readu8(state, 82)]
			+ s[512 - readu8(state, 182)]
			+ 65536 * (s[256 - readu8(state, 83)] + s[512 - readu8(state, 183)])
	)
end

return table.freeze({ permute = permute, unpackPublic = unpackPublic, readyPublic = readyPublic })

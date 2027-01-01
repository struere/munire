--!strict
--!optimize 2

-- AES-GCM CTR and GHASH kernels shaped for the Luau interpreter, written by tools/gen_aes.py
-- and tools/gen_ghash.py. Multi-argument bxor cuts VM dispatches and keeps page context in
-- locals, whereas Luau's x64 native compiler prefers nested 2-argument bxor and lower live
-- register pressure. This module owns no buffers and is not marked --!native, so it takes none
-- of Roblox's native code memory. src/AesGcm.luau times both kernels on load and keeps the faster.

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, byteswap = bit32.lshift, bit32.rshift, bit32.byteswap
local readu8, readu32, writeu32 = buffer.readu8, buffer.readu32, buffer.writeu32

-- BEGIN GENERATED: tools/gen_aes.py
local function xorBlocks128(
	w: buffer,
	t0: buffer,
	t1: buffer,
	t2: buffer,
	t3: buffer,
	sbox: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	blocks: number
)
	local l0, l1 = readu32(w, 192), readu32(w, 196)
	local l2, l3 = readu32(w, 200), readu32(w, 204)
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	local k3top = rshift(k3, 24)
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(w, 48)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(w, 52)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(w, 56)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(w, 60)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(w, 64)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(w, 68)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(w, 72)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(w, 76)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(k3top, low), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(w, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 80)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 84)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 88)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 92)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 96)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 100)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 104)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 108)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 112)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 116)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 120)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 124)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 128)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 132)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 136)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 140)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 144)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 148)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 152)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 156)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 160)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 164)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 168)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 172)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 176)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 180)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 184)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 188)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(w, 16)),
				lshift(readu8(sbox, readu8(w, 21)), 8),
				lshift(readu8(sbox, readu8(w, 26)), 16),
				lshift(readu8(sbox, readu8(w, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(w, 20)),
				lshift(readu8(sbox, readu8(w, 25)), 8),
				lshift(readu8(sbox, readu8(w, 30)), 16),
				lshift(readu8(sbox, readu8(w, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(w, 24)),
				lshift(readu8(sbox, readu8(w, 29)), 8),
				lshift(readu8(sbox, readu8(w, 18)), 16),
				lshift(readu8(sbox, readu8(w, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(w, 28)),
				lshift(readu8(sbox, readu8(w, 17)), 8),
				lshift(readu8(sbox, readu8(w, 22)), 16),
				lshift(readu8(sbox, readu8(w, 27)), 24)
			)
			writeu32(output, offset, bxor(readu32(input, offset), e0, l0))
			writeu32(output, offset + 4, bxor(readu32(input, offset + 4), e1, l1))
			writeu32(output, offset + 8, bxor(readu32(input, offset + 8), e2, l2))
			writeu32(output, offset + 12, bxor(readu32(input, offset + 12), e3, l3))
			offset += 16
		end
		block = pageEnd
	end
	buffer.fill(w, 0, 0, 32)
end

local function xorBlocks192(
	w: buffer,
	t0: buffer,
	t1: buffer,
	t2: buffer,
	t3: buffer,
	sbox: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	blocks: number
)
	local l0, l1 = readu32(w, 224), readu32(w, 228)
	local l2, l3 = readu32(w, 232), readu32(w, 236)
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	local k3top = rshift(k3, 24)
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(w, 48)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(w, 52)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(w, 56)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(w, 60)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(w, 64)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(w, 68)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(w, 72)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(w, 76)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(k3top, low), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(w, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 80)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 84)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 88)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 92)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 96)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 100)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 104)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 108)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 112)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 116)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 120)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 124)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 128)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 132)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 136)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 140)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 144)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 148)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 152)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 156)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 160)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 164)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 168)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 172)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 176)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 180)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 184)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 188)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 192)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 196)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 200)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 204)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 208)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 212)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 216)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 220)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(w, 16)),
				lshift(readu8(sbox, readu8(w, 21)), 8),
				lshift(readu8(sbox, readu8(w, 26)), 16),
				lshift(readu8(sbox, readu8(w, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(w, 20)),
				lshift(readu8(sbox, readu8(w, 25)), 8),
				lshift(readu8(sbox, readu8(w, 30)), 16),
				lshift(readu8(sbox, readu8(w, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(w, 24)),
				lshift(readu8(sbox, readu8(w, 29)), 8),
				lshift(readu8(sbox, readu8(w, 18)), 16),
				lshift(readu8(sbox, readu8(w, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(w, 28)),
				lshift(readu8(sbox, readu8(w, 17)), 8),
				lshift(readu8(sbox, readu8(w, 22)), 16),
				lshift(readu8(sbox, readu8(w, 27)), 24)
			)
			writeu32(output, offset, bxor(readu32(input, offset), e0, l0))
			writeu32(output, offset + 4, bxor(readu32(input, offset + 4), e1, l1))
			writeu32(output, offset + 8, bxor(readu32(input, offset + 8), e2, l2))
			writeu32(output, offset + 12, bxor(readu32(input, offset + 12), e3, l3))
			offset += 16
		end
		block = pageEnd
	end
	buffer.fill(w, 0, 0, 32)
end

local function xorBlocks256(
	w: buffer,
	t0: buffer,
	t1: buffer,
	t2: buffer,
	t3: buffer,
	sbox: buffer,
	nonce: buffer,
	counter: number,
	input: buffer,
	output: buffer,
	blocks: number
)
	local l0, l1 = readu32(w, 256), readu32(w, 260)
	local l2, l3 = readu32(w, 264), readu32(w, 268)
	local n0 = bxor(readu32(nonce, 0), readu32(w, 32))
	local n1 = bxor(readu32(nonce, 4), readu32(w, 36))
	local n2 = bxor(readu32(nonce, 8), readu32(w, 40))
	local k3 = readu32(w, 44)
	local k3top = rshift(k3, 24)
	local offset = 0
	local block = counter
	local stop = counter + blocks
	while block < stop do
		local pageTop = bor(block, 0xff) + 1
		local pageEnd = if pageTop < stop then pageTop else stop
		local s3p = bxor(k3, byteswap(band(block, 0xffffff00)))
		local p0base = bxor(
			readu32(t0, band(lshift(n0, 2), 0x3fc)),
			readu32(t1, band(rshift(n1, 6), 0x3fc)),
			readu32(t2, band(rshift(n2, 14), 0x3fc)),
			readu32(w, 48)
		)
		local p1 = bxor(
			readu32(t0, band(lshift(n1, 2), 0x3fc)),
			readu32(t1, band(rshift(n2, 6), 0x3fc)),
			readu32(t2, band(rshift(s3p, 14), 0x3fc)),
			readu32(t3, band(rshift(n0, 22), 0x3fc)),
			readu32(w, 52)
		)
		local p2 = bxor(
			readu32(t0, band(lshift(n2, 2), 0x3fc)),
			readu32(t1, band(rshift(s3p, 6), 0x3fc)),
			readu32(t2, band(rshift(n0, 14), 0x3fc)),
			readu32(t3, band(rshift(n1, 22), 0x3fc)),
			readu32(w, 56)
		)
		local p3 = bxor(
			readu32(t0, band(lshift(s3p, 2), 0x3fc)),
			readu32(t1, band(rshift(n0, 6), 0x3fc)),
			readu32(t2, band(rshift(n1, 14), 0x3fc)),
			readu32(t3, band(rshift(n2, 22), 0x3fc)),
			readu32(w, 60)
		)
		local q0base = bxor(
			readu32(t1, band(rshift(p1, 6), 0x3fc)),
			readu32(t2, band(rshift(p2, 14), 0x3fc)),
			readu32(t3, band(rshift(p3, 22), 0x3fc)),
			readu32(w, 64)
		)
		local q1base = bxor(
			readu32(t0, band(lshift(p1, 2), 0x3fc)),
			readu32(t1, band(rshift(p2, 6), 0x3fc)),
			readu32(t2, band(rshift(p3, 14), 0x3fc)),
			readu32(w, 68)
		)
		local q2base = bxor(
			readu32(t0, band(lshift(p2, 2), 0x3fc)),
			readu32(t1, band(rshift(p3, 6), 0x3fc)),
			readu32(t3, band(rshift(p1, 22), 0x3fc)),
			readu32(w, 72)
		)
		local q3base = bxor(
			readu32(t0, band(lshift(p3, 2), 0x3fc)),
			readu32(t2, band(rshift(p1, 14), 0x3fc)),
			readu32(t3, band(rshift(p2, 22), 0x3fc)),
			readu32(w, 76)
		)
		local lowStart = band(block, 0xff)
		local lowEnd = lowStart + (pageEnd - block) - 1
		for low = lowStart, lowEnd do
			local lo = lshift(bxor(k3top, low), 2)
			local r0 = bxor(p0base, readu32(t3, lo))
			writeu32(w, 0, bxor(q0base, readu32(t0, band(lshift(r0, 2), 0x3fc))))
			writeu32(w, 4, bxor(q1base, readu32(t3, band(rshift(r0, 22), 0x3fc))))
			writeu32(w, 8, bxor(q2base, readu32(t2, band(rshift(r0, 14), 0x3fc))))
			writeu32(w, 12, bxor(q3base, readu32(t1, band(rshift(r0, 6), 0x3fc))))
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 80)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 84)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 88)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 92)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 96)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 100)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 104)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 108)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 112)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 116)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 120)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 124)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 128)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 132)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 136)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 140)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 144)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 148)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 152)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 156)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 160)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 164)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 168)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 172)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 176)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 180)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 184)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 188)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 192)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 196)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 200)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 204)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 208)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 212)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 216)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 220)
				)
			)
			writeu32(
				w,
				0,
				bxor(
					readu32(t0, lshift(readu8(w, 16), 2)),
					readu32(t1, lshift(readu8(w, 21), 2)),
					readu32(t2, lshift(readu8(w, 26), 2)),
					readu32(t3, lshift(readu8(w, 31), 2)),
					readu32(w, 224)
				)
			)
			writeu32(
				w,
				4,
				bxor(
					readu32(t0, lshift(readu8(w, 20), 2)),
					readu32(t1, lshift(readu8(w, 25), 2)),
					readu32(t2, lshift(readu8(w, 30), 2)),
					readu32(t3, lshift(readu8(w, 19), 2)),
					readu32(w, 228)
				)
			)
			writeu32(
				w,
				8,
				bxor(
					readu32(t0, lshift(readu8(w, 24), 2)),
					readu32(t1, lshift(readu8(w, 29), 2)),
					readu32(t2, lshift(readu8(w, 18), 2)),
					readu32(t3, lshift(readu8(w, 23), 2)),
					readu32(w, 232)
				)
			)
			writeu32(
				w,
				12,
				bxor(
					readu32(t0, lshift(readu8(w, 28), 2)),
					readu32(t1, lshift(readu8(w, 17), 2)),
					readu32(t2, lshift(readu8(w, 22), 2)),
					readu32(t3, lshift(readu8(w, 27), 2)),
					readu32(w, 236)
				)
			)
			writeu32(
				w,
				16,
				bxor(
					readu32(t0, lshift(readu8(w, 0), 2)),
					readu32(t1, lshift(readu8(w, 5), 2)),
					readu32(t2, lshift(readu8(w, 10), 2)),
					readu32(t3, lshift(readu8(w, 15), 2)),
					readu32(w, 240)
				)
			)
			writeu32(
				w,
				20,
				bxor(
					readu32(t0, lshift(readu8(w, 4), 2)),
					readu32(t1, lshift(readu8(w, 9), 2)),
					readu32(t2, lshift(readu8(w, 14), 2)),
					readu32(t3, lshift(readu8(w, 3), 2)),
					readu32(w, 244)
				)
			)
			writeu32(
				w,
				24,
				bxor(
					readu32(t0, lshift(readu8(w, 8), 2)),
					readu32(t1, lshift(readu8(w, 13), 2)),
					readu32(t2, lshift(readu8(w, 2), 2)),
					readu32(t3, lshift(readu8(w, 7), 2)),
					readu32(w, 248)
				)
			)
			writeu32(
				w,
				28,
				bxor(
					readu32(t0, lshift(readu8(w, 12), 2)),
					readu32(t1, lshift(readu8(w, 1), 2)),
					readu32(t2, lshift(readu8(w, 6), 2)),
					readu32(t3, lshift(readu8(w, 11), 2)),
					readu32(w, 252)
				)
			)
			local e0 = bor(
				readu8(sbox, readu8(w, 16)),
				lshift(readu8(sbox, readu8(w, 21)), 8),
				lshift(readu8(sbox, readu8(w, 26)), 16),
				lshift(readu8(sbox, readu8(w, 31)), 24)
			)
			local e1 = bor(
				readu8(sbox, readu8(w, 20)),
				lshift(readu8(sbox, readu8(w, 25)), 8),
				lshift(readu8(sbox, readu8(w, 30)), 16),
				lshift(readu8(sbox, readu8(w, 19)), 24)
			)
			local e2 = bor(
				readu8(sbox, readu8(w, 24)),
				lshift(readu8(sbox, readu8(w, 29)), 8),
				lshift(readu8(sbox, readu8(w, 18)), 16),
				lshift(readu8(sbox, readu8(w, 23)), 24)
			)
			local e3 = bor(
				readu8(sbox, readu8(w, 28)),
				lshift(readu8(sbox, readu8(w, 17)), 8),
				lshift(readu8(sbox, readu8(w, 22)), 16),
				lshift(readu8(sbox, readu8(w, 27)), 24)
			)
			writeu32(output, offset, bxor(readu32(input, offset), e0, l0))
			writeu32(output, offset + 4, bxor(readu32(input, offset + 4), e1, l1))
			writeu32(output, offset + 8, bxor(readu32(input, offset + 8), e2, l2))
			writeu32(output, offset + 12, bxor(readu32(input, offset + 12), e3, l3))
			offset += 16
		end
		block = pageEnd
	end
	buffer.fill(w, 0, 0, 32)
end
-- END GENERATED

-- BEGIN GENERATED: tools/gen_ghash.py (nibbles)
local function absorbNibbles(st: buffer, p: buffer, data: buffer, offset: number, blocks: number)
	writeu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))
	writeu32(st, 4, bxor(readu32(st, 4), readu32(data, offset + 4)))
	writeu32(st, 8, bxor(readu32(st, 8), readu32(data, offset + 8)))
	writeu32(st, 12, bxor(readu32(st, 12), readu32(data, offset + 12)))
	for at = offset + 16, offset + (blocks - 1) * 16, 16 do
		local e0, e1, e2, e3 =
			band(readu8(st, 0), 0xf0),
			bor(lshift(band(readu8(st, 0), 0x0f), 4), 256),
			bor(band(readu8(st, 1), 0xf0), 512),
			bor(lshift(band(readu8(st, 1), 0x0f), 4), 768)
		local z0 = bxor(readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		local z1 = bxor(readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		local z2 = bxor(readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		local z3 = bxor(readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 2), 0xf0), 1024),
			bor(lshift(band(readu8(st, 2), 0x0f), 4), 1280),
			bor(band(readu8(st, 3), 0xf0), 1536),
			bor(lshift(band(readu8(st, 3), 0x0f), 4), 1792)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 4), 0xf0), 2048),
			bor(lshift(band(readu8(st, 4), 0x0f), 4), 2304),
			bor(band(readu8(st, 5), 0xf0), 2560),
			bor(lshift(band(readu8(st, 5), 0x0f), 4), 2816)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 6), 0xf0), 3072),
			bor(lshift(band(readu8(st, 6), 0x0f), 4), 3328),
			bor(band(readu8(st, 7), 0xf0), 3584),
			bor(lshift(band(readu8(st, 7), 0x0f), 4), 3840)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 8), 0xf0), 4096),
			bor(lshift(band(readu8(st, 8), 0x0f), 4), 4352),
			bor(band(readu8(st, 9), 0xf0), 4608),
			bor(lshift(band(readu8(st, 9), 0x0f), 4), 4864)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 10), 0xf0), 5120),
			bor(lshift(band(readu8(st, 10), 0x0f), 4), 5376),
			bor(band(readu8(st, 11), 0xf0), 5632),
			bor(lshift(band(readu8(st, 11), 0x0f), 4), 5888)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 12), 0xf0), 6144),
			bor(lshift(band(readu8(st, 12), 0x0f), 4), 6400),
			bor(band(readu8(st, 13), 0xf0), 6656),
			bor(lshift(band(readu8(st, 13), 0x0f), 4), 6912)
		z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
		z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
		z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
		z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
		e0, e1, e2, e3 =
			bor(band(readu8(st, 14), 0xf0), 7168),
			bor(lshift(band(readu8(st, 14), 0x0f), 4), 7424),
			bor(band(readu8(st, 15), 0xf0), 7680),
			bor(lshift(band(readu8(st, 15), 0x0f), 4), 7936)
		writeu32(st, 0, bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3), readu32(data, at)))
		writeu32(
			st,
			4,
			bxor(
				z1,
				readu32(p, e0 + 4),
				readu32(p, e1 + 4),
				readu32(p, e2 + 4),
				readu32(p, e3 + 4),
				readu32(data, at + 4)
			)
		)
		writeu32(
			st,
			8,
			bxor(
				z2,
				readu32(p, e0 + 8),
				readu32(p, e1 + 8),
				readu32(p, e2 + 8),
				readu32(p, e3 + 8),
				readu32(data, at + 8)
			)
		)
		writeu32(
			st,
			12,
			bxor(
				z3,
				readu32(p, e0 + 12),
				readu32(p, e1 + 12),
				readu32(p, e2 + 12),
				readu32(p, e3 + 12),
				readu32(data, at + 12)
			)
		)
	end
	local e0, e1, e2, e3 =
		band(readu8(st, 0), 0xf0),
		bor(lshift(band(readu8(st, 0), 0x0f), 4), 256),
		bor(band(readu8(st, 1), 0xf0), 512),
		bor(lshift(band(readu8(st, 1), 0x0f), 4), 768)
	local z0 = bxor(readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	local z1 = bxor(readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	local z2 = bxor(readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	local z3 = bxor(readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 2), 0xf0), 1024),
		bor(lshift(band(readu8(st, 2), 0x0f), 4), 1280),
		bor(band(readu8(st, 3), 0xf0), 1536),
		bor(lshift(band(readu8(st, 3), 0x0f), 4), 1792)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 4), 0xf0), 2048),
		bor(lshift(band(readu8(st, 4), 0x0f), 4), 2304),
		bor(band(readu8(st, 5), 0xf0), 2560),
		bor(lshift(band(readu8(st, 5), 0x0f), 4), 2816)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 6), 0xf0), 3072),
		bor(lshift(band(readu8(st, 6), 0x0f), 4), 3328),
		bor(band(readu8(st, 7), 0xf0), 3584),
		bor(lshift(band(readu8(st, 7), 0x0f), 4), 3840)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 8), 0xf0), 4096),
		bor(lshift(band(readu8(st, 8), 0x0f), 4), 4352),
		bor(band(readu8(st, 9), 0xf0), 4608),
		bor(lshift(band(readu8(st, 9), 0x0f), 4), 4864)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 10), 0xf0), 5120),
		bor(lshift(band(readu8(st, 10), 0x0f), 4), 5376),
		bor(band(readu8(st, 11), 0xf0), 5632),
		bor(lshift(band(readu8(st, 11), 0x0f), 4), 5888)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 12), 0xf0), 6144),
		bor(lshift(band(readu8(st, 12), 0x0f), 4), 6400),
		bor(band(readu8(st, 13), 0xf0), 6656),
		bor(lshift(band(readu8(st, 13), 0x0f), 4), 6912)
	z0 = bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3))
	z1 = bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4))
	z2 = bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8))
	z3 = bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12))
	e0, e1, e2, e3 =
		bor(band(readu8(st, 14), 0xf0), 7168),
		bor(lshift(band(readu8(st, 14), 0x0f), 4), 7424),
		bor(band(readu8(st, 15), 0xf0), 7680),
		bor(lshift(band(readu8(st, 15), 0x0f), 4), 7936)
	writeu32(st, 0, bxor(z0, readu32(p, e0), readu32(p, e1), readu32(p, e2), readu32(p, e3)))
	writeu32(st, 4, bxor(z1, readu32(p, e0 + 4), readu32(p, e1 + 4), readu32(p, e2 + 4), readu32(p, e3 + 4)))
	writeu32(st, 8, bxor(z2, readu32(p, e0 + 8), readu32(p, e1 + 8), readu32(p, e2 + 8), readu32(p, e3 + 8)))
	writeu32(st, 12, bxor(z3, readu32(p, e0 + 12), readu32(p, e1 + 12), readu32(p, e2 + 12), readu32(p, e3 + 12)))
end
-- END GENERATED: tools/gen_ghash.py (nibbles)

-- BEGIN GENERATED: tools/gen_ghash.py (half)
local function absorbHalfShoup(st: buffer, bytes: buffer, data: buffer, offset: number, blocks: number)
	writeu32(st, 0, bxor(readu32(st, 0), readu32(data, offset)))
	writeu32(st, 4, bxor(readu32(st, 4), readu32(data, offset + 4)))
	writeu32(st, 8, bxor(readu32(st, 8), readu32(data, offset + 8)))
	writeu32(st, 12, bxor(readu32(st, 12), readu32(data, offset + 12)))
	for at = offset + 16, offset + (blocks - 1) * 16, 16 do
		local e0, e1, e2, e3 =
			lshift(readu8(st, 8), 4),
			bor(lshift(readu8(st, 9), 4), 4096),
			bor(lshift(readu8(st, 10), 4), 8192),
			bor(lshift(readu8(st, 11), 4), 12288)
		local z0 = bxor(readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
		local z1 = bxor(readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
		local z2 = bxor(readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
		local z3 =
			bxor(readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
		e0, e1, e2, e3 =
			bor(lshift(readu8(st, 12), 4), 16384),
			bor(lshift(readu8(st, 13), 4), 20480),
			bor(lshift(readu8(st, 14), 4), 24576),
			bor(lshift(readu8(st, 15), 4), 28672)
		z0 = bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
		z1 = bxor(z1, readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
		z2 = bxor(z2, readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
		z3 =
			bxor(z3, readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
		local r2, r3 = byteswap(z2), byteswap(z3)
		z3 = z1
		z2 = bxor(z0, byteswap(bxor(lshift(r3, 31), lshift(r3, 30), lshift(r3, 25))))
		z1 = byteswap(
			bxor(r3, rshift(r3, 1), rshift(r3, 2), rshift(r3, 7), lshift(r2, 31), lshift(r2, 30), lshift(r2, 25))
		)
		z0 = byteswap(bxor(r2, rshift(r2, 1), rshift(r2, 2), rshift(r2, 7)))
		e0, e1, e2, e3 =
			lshift(readu8(st, 0), 4),
			bor(lshift(readu8(st, 1), 4), 4096),
			bor(lshift(readu8(st, 2), 4), 8192),
			bor(lshift(readu8(st, 3), 4), 12288)
		z0 = bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
		z1 = bxor(z1, readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
		z2 = bxor(z2, readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
		z3 =
			bxor(z3, readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
		e0, e1, e2, e3 =
			bor(lshift(readu8(st, 4), 4), 16384),
			bor(lshift(readu8(st, 5), 4), 20480),
			bor(lshift(readu8(st, 6), 4), 24576),
			bor(lshift(readu8(st, 7), 4), 28672)
		writeu32(
			st,
			0,
			bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3), readu32(data, at))
		)
		writeu32(
			st,
			4,
			bxor(
				z1,
				readu32(bytes, e0 + 4),
				readu32(bytes, e1 + 4),
				readu32(bytes, e2 + 4),
				readu32(bytes, e3 + 4),
				readu32(data, at + 4)
			)
		)
		writeu32(
			st,
			8,
			bxor(
				z2,
				readu32(bytes, e0 + 8),
				readu32(bytes, e1 + 8),
				readu32(bytes, e2 + 8),
				readu32(bytes, e3 + 8),
				readu32(data, at + 8)
			)
		)
		writeu32(
			st,
			12,
			bxor(
				z3,
				readu32(bytes, e0 + 12),
				readu32(bytes, e1 + 12),
				readu32(bytes, e2 + 12),
				readu32(bytes, e3 + 12),
				readu32(data, at + 12)
			)
		)
	end
	local e0, e1, e2, e3 =
		lshift(readu8(st, 8), 4),
		bor(lshift(readu8(st, 9), 4), 4096),
		bor(lshift(readu8(st, 10), 4), 8192),
		bor(lshift(readu8(st, 11), 4), 12288)
	local z0 = bxor(readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
	local z1 = bxor(readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
	local z2 = bxor(readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
	local z3 = bxor(readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
	e0, e1, e2, e3 =
		bor(lshift(readu8(st, 12), 4), 16384),
		bor(lshift(readu8(st, 13), 4), 20480),
		bor(lshift(readu8(st, 14), 4), 24576),
		bor(lshift(readu8(st, 15), 4), 28672)
	z0 = bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
	z1 = bxor(z1, readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
	z2 = bxor(z2, readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
	z3 = bxor(z3, readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
	local r2, r3 = byteswap(z2), byteswap(z3)
	z3 = z1
	z2 = bxor(z0, byteswap(bxor(lshift(r3, 31), lshift(r3, 30), lshift(r3, 25))))
	z1 = byteswap(bxor(r3, rshift(r3, 1), rshift(r3, 2), rshift(r3, 7), lshift(r2, 31), lshift(r2, 30), lshift(r2, 25)))
	z0 = byteswap(bxor(r2, rshift(r2, 1), rshift(r2, 2), rshift(r2, 7)))
	e0, e1, e2, e3 =
		lshift(readu8(st, 0), 4),
		bor(lshift(readu8(st, 1), 4), 4096),
		bor(lshift(readu8(st, 2), 4), 8192),
		bor(lshift(readu8(st, 3), 4), 12288)
	z0 = bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3))
	z1 = bxor(z1, readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
	z2 = bxor(z2, readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
	z3 = bxor(z3, readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
	e0, e1, e2, e3 =
		bor(lshift(readu8(st, 4), 4), 16384),
		bor(lshift(readu8(st, 5), 4), 20480),
		bor(lshift(readu8(st, 6), 4), 24576),
		bor(lshift(readu8(st, 7), 4), 28672)
	writeu32(st, 0, bxor(z0, readu32(bytes, e0), readu32(bytes, e1), readu32(bytes, e2), readu32(bytes, e3)))
	writeu32(
		st,
		4,
		bxor(z1, readu32(bytes, e0 + 4), readu32(bytes, e1 + 4), readu32(bytes, e2 + 4), readu32(bytes, e3 + 4))
	)
	writeu32(
		st,
		8,
		bxor(z2, readu32(bytes, e0 + 8), readu32(bytes, e1 + 8), readu32(bytes, e2 + 8), readu32(bytes, e3 + 8))
	)
	writeu32(
		st,
		12,
		bxor(z3, readu32(bytes, e0 + 12), readu32(bytes, e1 + 12), readu32(bytes, e2 + 12), readu32(bytes, e3 + 12))
	)
end
-- END GENERATED: tools/gen_ghash.py (half)

return table.freeze({
	xorBlocks128 = xorBlocks128,
	xorBlocks192 = xorBlocks192,
	xorBlocks256 = xorBlocks256,
	absorbNibbles = absorbNibbles,
	absorbHalfShoup = absorbHalfShoup,
})

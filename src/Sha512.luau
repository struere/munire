--!strict
--!native
--!optimize 2

-- SHA-512 (FIPS 180-4) over buffers, with incremental hashing.
-- Each 64-bit word is a pair of unsigned 32-bit halves, high half first.

local BLOCK_SIZE = 128
local DIGEST_SIZE = 64
local TWO_32 = 0x100000000

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local lshift, rshift, byteswap = bit32.lshift, bit32.rshift, bit32.byteswap
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- stylua: ignore
local K: { number } = {
	0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
	0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
	0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
	0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
	0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
	0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
	0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
	0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
	0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
	0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
	0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
	0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
	0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
	0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
	0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
	0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
	0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
	0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
	0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
	0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
}

-- stylua: ignore
local INITIAL_STATE: { number } = {
	0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
	0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
}

-- Message schedule scratch space. Shared safely because compression never yields.
local W: { number } = table.create(160, 0)

-- Compresses `blocks` consecutive blocks of `data`, starting at `offset`, into `state`.
-- Low halves are summed exactly, then their carry is added to the high halves.
local function compress(state: buffer, data: buffer, offset: number, blocks: number)
	local h0h, h0l = readu32(state, 0), readu32(state, 4)
	local h1h, h1l = readu32(state, 8), readu32(state, 12)
	local h2h, h2l = readu32(state, 16), readu32(state, 20)
	local h3h, h3l = readu32(state, 24), readu32(state, 28)
	local h4h, h4l = readu32(state, 32), readu32(state, 36)
	local h5h, h5l = readu32(state, 40), readu32(state, 44)
	local h6h, h6l = readu32(state, 48), readu32(state, 52)
	local h7h, h7l = readu32(state, 56), readu32(state, 60)

	for _ = 1, blocks do
		for i = 1, 32 do
			W[i] = byteswap(readu32(data, offset + (i - 1) * 4))
		end
		for i = 33, 159, 2 do
			local w15h, w15l = W[i - 30], W[i - 29]
			local w2h, w2l = W[i - 4], W[i - 3]
			local s0h =
				bxor(bor(rshift(w15h, 1), lshift(w15l, 31)), bor(rshift(w15h, 8), lshift(w15l, 24)), rshift(w15h, 7))
			local s0l = bxor(
				bor(rshift(w15l, 1), lshift(w15h, 31)),
				bor(rshift(w15l, 8), lshift(w15h, 24)),
				bor(rshift(w15l, 7), lshift(w15h, 25))
			)
			local s1h =
				bxor(bor(rshift(w2h, 19), lshift(w2l, 13)), bor(rshift(w2l, 29), lshift(w2h, 3)), rshift(w2h, 6))
			local s1l = bxor(
				bor(rshift(w2l, 19), lshift(w2h, 13)),
				bor(rshift(w2h, 29), lshift(w2l, 3)),
				bor(rshift(w2l, 6), lshift(w2h, 26))
			)
			local low = W[i - 31] + s0l + W[i - 13] + s1l
			W[i] = bor(W[i - 32] + s0h + W[i - 14] + s1h + low // TWO_32, 0)
			W[i + 1] = bor(low, 0)
		end

		local ah, al, bh, bl = h0h, h0l, h1h, h1l
		local ch, cl, dh, dl = h2h, h2l, h3h, h3l
		local eh, el, fh, fl = h4h, h4l, h5h, h5l
		local gh, gl, hh, hl = h6h, h6l, h7h, h7l
		for i = 1, 159, 2 do
			local s1h = bxor(
				bor(rshift(eh, 14), lshift(el, 18)),
				bor(rshift(eh, 18), lshift(el, 14)),
				bor(rshift(el, 9), lshift(eh, 23))
			)
			local s1l = bxor(
				bor(rshift(el, 14), lshift(eh, 18)),
				bor(rshift(el, 18), lshift(eh, 14)),
				bor(rshift(eh, 9), lshift(el, 23))
			)
			local chh = bxor(gh, band(eh, bxor(fh, gh)))
			local chl = bxor(gl, band(el, bxor(fl, gl)))
			local t1l = hl + s1l + chl + K[i + 1] + W[i + 1]
			local t1h = hh + s1h + chh + K[i] + W[i] + t1l // TWO_32
			t1l = bor(t1l, 0)

			local s0h = bxor(
				bor(rshift(ah, 28), lshift(al, 4)),
				bor(rshift(al, 2), lshift(ah, 30)),
				bor(rshift(al, 7), lshift(ah, 25))
			)
			local s0l = bxor(
				bor(rshift(al, 28), lshift(ah, 4)),
				bor(rshift(ah, 2), lshift(al, 30)),
				bor(rshift(ah, 7), lshift(al, 25))
			)
			local majh = bor(band(ah, bh), band(ch, bor(ah, bh)))
			local majl = bor(band(al, bl), band(cl, bor(al, bl)))

			hh, hl, gh, gl, fh, fl = gh, gl, fh, fl, eh, el
			local low = dl + t1l
			eh = bor(dh + t1h + low // TWO_32, 0)
			el = bor(low, 0)
			dh, dl, ch, cl, bh, bl = ch, cl, bh, bl, ah, al
			low = t1l + s0l + majl
			ah = bor(t1h + s0h + majh + low // TWO_32, 0)
			al = bor(low, 0)
		end

		local low = h0l + al
		h0h = bor(h0h + ah + low // TWO_32, 0)
		h0l = bor(low, 0)
		low = h1l + bl
		h1h = bor(h1h + bh + low // TWO_32, 0)
		h1l = bor(low, 0)
		low = h2l + cl
		h2h = bor(h2h + ch + low // TWO_32, 0)
		h2l = bor(low, 0)
		low = h3l + dl
		h3h = bor(h3h + dh + low // TWO_32, 0)
		h3l = bor(low, 0)
		low = h4l + el
		h4h = bor(h4h + eh + low // TWO_32, 0)
		h4l = bor(low, 0)
		low = h5l + fl
		h5h = bor(h5h + fh + low // TWO_32, 0)
		h5l = bor(low, 0)
		low = h6l + gl
		h6h = bor(h6h + gh + low // TWO_32, 0)
		h6l = bor(low, 0)
		low = h7l + hl
		h7h = bor(h7h + hh + low // TWO_32, 0)
		h7l = bor(low, 0)
		offset += BLOCK_SIZE
	end

	writeu32(state, 0, h0h)
	writeu32(state, 4, h0l)
	writeu32(state, 8, h1h)
	writeu32(state, 12, h1l)
	writeu32(state, 16, h2h)
	writeu32(state, 20, h2l)
	writeu32(state, 24, h3h)
	writeu32(state, 28, h3l)
	writeu32(state, 32, h4h)
	writeu32(state, 36, h4l)
	writeu32(state, 40, h5h)
	writeu32(state, 44, h5l)
	writeu32(state, 48, h6h)
	writeu32(state, 52, h6l)
	writeu32(state, 56, h7h)
	writeu32(state, 60, h7l)
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer, -- Input bytes not yet forming a whole block.
	_pendingLength: number, -- Always less than BLOCK_SIZE between calls.
	_length: number, -- Total bytes absorbed.
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs `data`. The buffer is not retained or modified.
function Hasher.update(self: Hasher, data: buffer)
	local size = buffer.len(data)
	local pendingLength = self._pendingLength
	local offset = 0
	self._length += size

	if pendingLength > 0 then
		local taken = math.min(BLOCK_SIZE - pendingLength, size)
		buffer.copy(self._pending, pendingLength, data, 0, taken)
		pendingLength += taken
		if pendingLength < BLOCK_SIZE then
			self._pendingLength = pendingLength
			return
		end
		compress(self._state, self._pending, 0, 1)
		offset = taken
	end

	local blocks = (size - offset) // BLOCK_SIZE
	if blocks > 0 then
		compress(self._state, data, offset, blocks)
		offset += blocks * BLOCK_SIZE
	end

	local remaining = size - offset
	buffer.copy(self._pending, 0, data, offset, remaining)
	self._pendingLength = remaining
end

-- Returns the 64-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	local pendingLength = self._pendingLength
	local blocks = if pendingLength < BLOCK_SIZE - 16 then 1 else 2
	local tail = buffer.create(blocks * BLOCK_SIZE)
	buffer.copy(tail, 0, self._pending, 0, pendingLength)
	buffer.writeu8(tail, pendingLength, 0x80)

	-- 128-bit big-endian bit length. Byte counts are exact integers below 2^53, so the
	-- upper 64 bits stay zero. The rest is split so each half stays an exact integer.
	local lengthOffset = blocks * BLOCK_SIZE - 8
	writeu32(tail, lengthOffset, byteswap(self._length // 0x20000000))
	writeu32(tail, lengthOffset + 4, byteswap((self._length % 0x20000000) * 8))

	local result = buffer.create(DIGEST_SIZE)
	buffer.copy(result, 0, self._state)
	compress(result, tail, 0, blocks)
	for offset = 0, DIGEST_SIZE - 4, 4 do
		writeu32(result, offset, byteswap(readu32(result, offset)))
	end
	return result
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Sha512 = {}

-- Creates an empty incremental hasher.
function Sha512.new(): Hasher
	local state = buffer.create(DIGEST_SIZE)
	for i, word in INITIAL_STATE do
		writeu32(state, (i - 1) * 4, word)
	end
	return setmetatable({
		_state = state,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_length = 0,
	}, Hasher)
end

-- Hashes `data` in one call, returning the 64-byte digest.
function Sha512.hash(data: buffer): buffer
	local hasher = Sha512.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Sha512)

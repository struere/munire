--!strict
--!native
--!optimize 2

-- SHA-256 (FIPS 180-4) over buffers, with incremental hashing.

local BLOCK_SIZE = 64
local DIGEST_SIZE = 32

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local rrotate, rshift, byteswap = bit32.rrotate, bit32.rshift, bit32.byteswap
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- stylua: ignore
local K: { number } = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

-- stylua: ignore
local INITIAL_STATE: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

-- Message schedule scratch space. Shared safely because compression never yields.
local W: { number } = table.create(64, 0)

-- Compresses `blocks` consecutive blocks of `data`, starting at `offset`, into `state`.
local function compress(state: buffer, data: buffer, offset: number, blocks: number)
	local h0, h1, h2, h3 = readu32(state, 0), readu32(state, 4), readu32(state, 8), readu32(state, 12)
	local h4, h5, h6, h7 = readu32(state, 16), readu32(state, 20), readu32(state, 24), readu32(state, 28)

	for _ = 1, blocks do
		for i = 1, 16 do
			W[i] = byteswap(readu32(data, offset + (i - 1) * 4))
		end
		for i = 17, 64 do
			local w15, w2 = W[i - 15], W[i - 2]
			local s0 = bxor(rrotate(w15, 7), rrotate(w15, 18), rshift(w15, 3))
			local s1 = bxor(rrotate(w2, 17), rrotate(w2, 19), rshift(w2, 10))
			W[i] = bor(W[i - 16] + s0 + W[i - 7] + s1, 0)
		end

		local a, b, c, d = h0, h1, h2, h3
		local e, f, g, h = h4, h5, h6, h7
		for i = 1, 64 do
			local s1 = bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))
			local choice = bxor(g, band(e, bxor(f, g)))
			local t1 = h + s1 + choice + K[i] + W[i]
			local s0 = bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))
			local majority = bor(band(a, b), band(c, bor(a, b)))

			h, g, f = g, f, e
			e = bor(d + t1, 0)
			d, c, b = c, b, a
			a = bor(t1 + s0 + majority, 0)
		end

		h0 = bor(h0 + a, 0)
		h1 = bor(h1 + b, 0)
		h2 = bor(h2 + c, 0)
		h3 = bor(h3 + d, 0)
		h4 = bor(h4 + e, 0)
		h5 = bor(h5 + f, 0)
		h6 = bor(h6 + g, 0)
		h7 = bor(h7 + h, 0)
		offset += BLOCK_SIZE
	end

	writeu32(state, 0, h0)
	writeu32(state, 4, h1)
	writeu32(state, 8, h2)
	writeu32(state, 12, h3)
	writeu32(state, 16, h4)
	writeu32(state, 20, h5)
	writeu32(state, 24, h6)
	writeu32(state, 28, h7)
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

-- Returns the 32-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	local pendingLength = self._pendingLength
	local blocks = if pendingLength < BLOCK_SIZE - 8 then 1 else 2
	local tail = buffer.create(blocks * BLOCK_SIZE)
	buffer.copy(tail, 0, self._pending, 0, pendingLength)
	buffer.writeu8(tail, pendingLength, 0x80)

	-- 64-bit big-endian bit length, split so each half stays an exact integer.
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

local Sha256 = {}

-- Creates an empty incremental hasher.
function Sha256.new(): Hasher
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

-- Hashes `data` in one call, returning the 32-byte digest.
function Sha256.hash(data: buffer): buffer
	local hasher = Sha256.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Sha256)

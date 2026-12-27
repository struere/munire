--!strict
--!native
--!optimize 2

-- Unkeyed BLAKE2s-256 (RFC 7693) over buffers, with incremental hashing.

local BLOCK_SIZE = 64
local DIGEST_SIZE = 32
-- Parameter block word 0: digest length 32, no key, fanout 1, depth 1.
local PARAMETERS = 0x01010020

local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
local rrotate = bit32.rrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- stylua: ignore
local IV: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

-- Message word permutations, one row per round, as 1-based indices.
-- stylua: ignore
local SIGMA: { number } = {
	 1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16,
	15, 11,  5,  9, 10, 16, 14,  7,  2, 13,  1,  3, 12,  8,  6,  4,
	12,  9, 13,  1,  6,  3, 16, 14, 11, 15,  4,  7,  8,  2, 10,  5,
	 8, 10,  4,  2, 14, 13, 12, 15,  3,  7,  6, 11,  5,  1, 16,  9,
	10,  1,  6,  8,  3,  5, 11, 16, 15,  2, 12, 13,  7,  9,  4, 14,
	 3, 13,  7, 11,  1, 12,  9,  4,  5, 14,  8,  6, 16, 15,  2, 10,
	13,  6,  2, 16, 15, 14,  5, 11,  1,  8,  7,  4, 10,  3,  9, 12,
	14, 12,  8, 15, 13,  2,  4, 10,  6,  1, 16,  5,  9,  7,  3, 11,
	 7, 16, 15, 10, 12,  4,  1,  9, 13,  3, 14,  8,  2,  5, 11,  6,
	11,  3,  9,  5,  8,  7,  2,  6, 16, 12, 10, 15,  4, 13, 14,  1,
}

-- Message block scratch space. Shared safely because compression never yields.
local M: { number } = table.create(16, 0)

local function mix(a: number, b: number, c: number, d: number, x: number, y: number): (number, number, number, number)
	a = bor(a + b + x, 0)
	d = rrotate(bxor(d, a), 16)
	c = bor(c + d, 0)
	b = rrotate(bxor(b, c), 12)
	a = bor(a + b + y, 0)
	d = rrotate(bxor(d, a), 8)
	c = bor(c + d, 0)
	b = rrotate(bxor(b, c), 7)
	return a, b, c, d
end

-- Compresses the block of `data` at `offset` into `state`. `counter` is the
-- number of message bytes up to and including this block, excluding padding.
local function compress(state: buffer, data: buffer, offset: number, counter: number, final: boolean)
	for i = 1, 16 do
		M[i] = readu32(data, offset + (i - 1) * 4)
	end

	local h0, h1, h2, h3 = readu32(state, 0), readu32(state, 4), readu32(state, 8), readu32(state, 12)
	local h4, h5, h6, h7 = readu32(state, 16), readu32(state, 20), readu32(state, 24), readu32(state, 28)

	local v0, v1, v2, v3, v4, v5, v6, v7 = h0, h1, h2, h3, h4, h5, h6, h7
	local v8, v9, v10, v11 = IV[1], IV[2], IV[3], IV[4]
	local v12 = bxor(IV[5], band(counter, 0xffffffff))
	local v13 = bxor(IV[6], counter // 0x100000000)
	local v14 = if final then bnot(IV[7]) else IV[7]
	local v15 = IV[8]

	for round = 0, 144, 16 do
		-- Columns.
		v0, v4, v8, v12 = mix(v0, v4, v8, v12, M[SIGMA[round + 1]], M[SIGMA[round + 2]])
		v1, v5, v9, v13 = mix(v1, v5, v9, v13, M[SIGMA[round + 3]], M[SIGMA[round + 4]])
		v2, v6, v10, v14 = mix(v2, v6, v10, v14, M[SIGMA[round + 5]], M[SIGMA[round + 6]])
		v3, v7, v11, v15 = mix(v3, v7, v11, v15, M[SIGMA[round + 7]], M[SIGMA[round + 8]])
		-- Diagonals.
		v0, v5, v10, v15 = mix(v0, v5, v10, v15, M[SIGMA[round + 9]], M[SIGMA[round + 10]])
		v1, v6, v11, v12 = mix(v1, v6, v11, v12, M[SIGMA[round + 11]], M[SIGMA[round + 12]])
		v2, v7, v8, v13 = mix(v2, v7, v8, v13, M[SIGMA[round + 13]], M[SIGMA[round + 14]])
		v3, v4, v9, v14 = mix(v3, v4, v9, v14, M[SIGMA[round + 15]], M[SIGMA[round + 16]])
	end

	writeu32(state, 0, bxor(h0, v0, v8))
	writeu32(state, 4, bxor(h1, v1, v9))
	writeu32(state, 8, bxor(h2, v2, v10))
	writeu32(state, 12, bxor(h3, v3, v11))
	writeu32(state, 16, bxor(h4, v4, v12))
	writeu32(state, 20, bxor(h5, v5, v13))
	writeu32(state, 24, bxor(h6, v6, v14))
	writeu32(state, 28, bxor(h7, v7, v15))
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_state: buffer,
	_pending: buffer, -- Input bytes not yet compressed.
	_pendingLength: number, -- At most BLOCK_SIZE; a full block waits in case it is the last.
	_length: number, -- Total bytes absorbed.
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Absorbs `data`. The buffer is not retained or modified.
function Hasher.update(self: Hasher, data: buffer)
	local size = buffer.len(data)
	local pendingLength = self._pendingLength
	local compressed = self._length - pendingLength
	local offset = 0
	self._length += size

	-- The final block needs a flag, so only compress once more input follows it.
	if pendingLength + size <= BLOCK_SIZE then
		buffer.copy(self._pending, pendingLength, data)
		self._pendingLength = pendingLength + size
		return
	end

	if pendingLength > 0 then
		offset = BLOCK_SIZE - pendingLength
		buffer.copy(self._pending, pendingLength, data, 0, offset)
		compressed += BLOCK_SIZE
		compress(self._state, self._pending, 0, compressed, false)
	end

	while size - offset > BLOCK_SIZE do
		compressed += BLOCK_SIZE
		compress(self._state, data, offset, compressed, false)
		offset += BLOCK_SIZE
	end

	local remaining = size - offset
	buffer.copy(self._pending, 0, data, offset, remaining)
	self._pendingLength = remaining
end

-- Returns the 32-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	local tail = buffer.create(BLOCK_SIZE)
	buffer.copy(tail, 0, self._pending, 0, self._pendingLength)

	local result = buffer.create(DIGEST_SIZE)
	buffer.copy(result, 0, self._state)
	compress(result, tail, 0, self._length, true)
	return result
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Blake2s = {}

-- Creates an empty incremental hasher.
function Blake2s.new(): Hasher
	local state = buffer.create(DIGEST_SIZE)
	for i, word in IV do
		writeu32(state, (i - 1) * 4, word)
	end
	writeu32(state, 0, bxor(IV[1], PARAMETERS))
	return setmetatable({
		_state = state,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_length = 0,
	}, Hasher)
end

-- Hashes `data` in one call, returning the 32-byte digest.
function Blake2s.hash(data: buffer): buffer
	local hasher = Blake2s.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Blake2s)

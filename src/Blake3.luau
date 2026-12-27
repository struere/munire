--!strict
--!native
--!optimize 2

-- Unkeyed BLAKE3-256 over buffers, with incremental hashing.

local BLOCK_SIZE = 64
local CHUNK_BLOCKS = 16
local DIGEST_SIZE = 32
-- Chaining values held for completed subtrees; enough for 2^64 bytes.
local MAX_DEPTH = 54

local CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8

local band, bor, bxor = bit32.band, bit32.bor, bit32.bxor
local rrotate = bit32.rrotate
local readu32, writeu32 = buffer.readu32, buffer.writeu32

-- stylua: ignore
local IV: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

local IV_BUFFER = buffer.create(DIGEST_SIZE)
for i, word in IV do
	writeu32(IV_BUFFER, (i - 1) * 4, word)
end

local PARENT_BLOCK = buffer.create(BLOCK_SIZE)

-- Compresses the block of `data` at `offset` with the chaining value `cv`, and
-- writes the resulting chaining value to the start of `out`, which may be `cv`.
local function compress(
	cv: buffer,
	data: buffer,
	offset: number,
	counter: number,
	blockLength: number,
	flags: number,
	out: buffer
)
	local m0 = readu32(data, offset + 0)
	local m1 = readu32(data, offset + 4)
	local m2 = readu32(data, offset + 8)
	local m3 = readu32(data, offset + 12)
	local m4 = readu32(data, offset + 16)
	local m5 = readu32(data, offset + 20)
	local m6 = readu32(data, offset + 24)
	local m7 = readu32(data, offset + 28)
	local m8 = readu32(data, offset + 32)
	local m9 = readu32(data, offset + 36)
	local m10 = readu32(data, offset + 40)
	local m11 = readu32(data, offset + 44)
	local m12 = readu32(data, offset + 48)
	local m13 = readu32(data, offset + 52)
	local m14 = readu32(data, offset + 56)
	local m15 = readu32(data, offset + 60)

	local v0, v1, v2, v3 = readu32(cv, 0), readu32(cv, 4), readu32(cv, 8), readu32(cv, 12)
	local v4, v5, v6, v7 = readu32(cv, 16), readu32(cv, 20), readu32(cv, 24), readu32(cv, 28)
	local v8, v9, v10, v11 = IV[1], IV[2], IV[3], IV[4]
	local v12 = band(counter, 0xffffffff)
	local v13 = counter // 0x100000000
	local v14 = blockLength
	local v15 = flags

	-- Keep all eight mixes in the round local to avoid 56 calls per block.
	-- Each accumulator sums at most 57 unsigned words per compression.
	-- The sums are exact in a double. XOR consumes only their low 32 bits.
	for _ = 1, 7 do
		-- Columns.
		v0 = v0 + v4 + m0
		v12 = rrotate(bxor(v12, v0), 16)
		v8 = v8 + v12
		v4 = rrotate(bxor(v4, v8), 12)
		v0 = v0 + v4 + m1
		v12 = rrotate(bxor(v12, v0), 8)
		v8 = v8 + v12
		v4 = rrotate(bxor(v4, v8), 7)
		v1 = v1 + v5 + m2
		v13 = rrotate(bxor(v13, v1), 16)
		v9 = v9 + v13
		v5 = rrotate(bxor(v5, v9), 12)
		v1 = v1 + v5 + m3
		v13 = rrotate(bxor(v13, v1), 8)
		v9 = v9 + v13
		v5 = rrotate(bxor(v5, v9), 7)
		v2 = v2 + v6 + m4
		v14 = rrotate(bxor(v14, v2), 16)
		v10 = v10 + v14
		v6 = rrotate(bxor(v6, v10), 12)
		v2 = v2 + v6 + m5
		v14 = rrotate(bxor(v14, v2), 8)
		v10 = v10 + v14
		v6 = rrotate(bxor(v6, v10), 7)
		v3 = v3 + v7 + m6
		v15 = rrotate(bxor(v15, v3), 16)
		v11 = v11 + v15
		v7 = rrotate(bxor(v7, v11), 12)
		v3 = v3 + v7 + m7
		v15 = rrotate(bxor(v15, v3), 8)
		v11 = v11 + v15
		v7 = rrotate(bxor(v7, v11), 7)
		-- Diagonals.
		v0 = v0 + v5 + m8
		v15 = rrotate(bxor(v15, v0), 16)
		v10 = v10 + v15
		v5 = rrotate(bxor(v5, v10), 12)
		v0 = v0 + v5 + m9
		v15 = rrotate(bxor(v15, v0), 8)
		v10 = v10 + v15
		v5 = rrotate(bxor(v5, v10), 7)
		v1 = v1 + v6 + m10
		v12 = rrotate(bxor(v12, v1), 16)
		v11 = v11 + v12
		v6 = rrotate(bxor(v6, v11), 12)
		v1 = v1 + v6 + m11
		v12 = rrotate(bxor(v12, v1), 8)
		v11 = v11 + v12
		v6 = rrotate(bxor(v6, v11), 7)
		v2 = v2 + v7 + m12
		v13 = rrotate(bxor(v13, v2), 16)
		v8 = v8 + v13
		v7 = rrotate(bxor(v7, v8), 12)
		v2 = v2 + v7 + m13
		v13 = rrotate(bxor(v13, v2), 8)
		v8 = v8 + v13
		v7 = rrotate(bxor(v7, v8), 7)
		v3 = v3 + v4 + m14
		v14 = rrotate(bxor(v14, v3), 16)
		v9 = v9 + v14
		v4 = rrotate(bxor(v4, v9), 12)
		v3 = v3 + v4 + m15
		v14 = rrotate(bxor(v14, v3), 8)
		v9 = v9 + v14
		v4 = rrotate(bxor(v4, v9), 7)
		-- Apply the BLAKE3 message permutation between rounds.
		m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 =
			m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8
	end

	writeu32(out, 0, bxor(v0, v8))
	writeu32(out, 4, bxor(v1, v9))
	writeu32(out, 8, bxor(v2, v10))
	writeu32(out, 12, bxor(v3, v11))
	writeu32(out, 16, bxor(v4, v12))
	writeu32(out, 20, bxor(v5, v13))
	writeu32(out, 24, bxor(v6, v14))
	writeu32(out, 28, bxor(v7, v15))
end

local Hasher = {}
Hasher.__index = Hasher

type HasherData = {
	_cv: buffer, -- Chaining value of the current chunk.
	_pending: buffer, -- Input bytes of the current chunk not yet compressed.
	_pendingLength: number, -- At most BLOCK_SIZE; a full block waits in case it is the last.
	_blocks: number, -- Blocks compressed in the current chunk.
	_chunk: number, -- Index of the current chunk.
	_stack: buffer, -- Chaining values of completed subtrees, largest first.
	_depth: number,
}

export type Hasher = typeof(setmetatable({} :: HasherData, Hasher))

-- Closes the current, full chunk once more input is known to follow it.
local function finishChunk(self: Hasher)
	local cv, stack = self._cv, self._stack
	local depth = self._depth
	compress(cv, self._pending, 0, self._chunk, BLOCK_SIZE, CHUNK_END, cv)

	-- Each trailing zero bit of the chunk count completes one subtree.
	local total = self._chunk + 1
	while total % 2 == 0 do
		depth -= 1
		buffer.copy(PARENT_BLOCK, 0, stack, depth * DIGEST_SIZE, DIGEST_SIZE)
		buffer.copy(PARENT_BLOCK, DIGEST_SIZE, cv)
		compress(IV_BUFFER, PARENT_BLOCK, 0, 0, BLOCK_SIZE, PARENT, cv)
		total //= 2
	end

	buffer.copy(stack, depth * DIGEST_SIZE, cv)
	self._depth = depth + 1
	self._chunk += 1
	self._blocks = 0
	self._pendingLength = 0
	buffer.copy(cv, 0, IV_BUFFER)
end

-- Absorbs `data`. The buffer is not retained or modified.
function Hasher.update(self: Hasher, data: buffer)
	local size = buffer.len(data)
	local offset = 0

	while offset < size do
		-- The final block needs a flag, so only compress once more input follows it.
		if self._pendingLength == BLOCK_SIZE then
			if self._blocks == CHUNK_BLOCKS - 1 then
				finishChunk(self)
			else
				local flags = if self._blocks == 0 then CHUNK_START else 0
				compress(self._cv, self._pending, 0, self._chunk, BLOCK_SIZE, flags, self._cv)
				self._blocks += 1
				self._pendingLength = 0
			end
		end

		-- Compress directly from the input while the block cannot be the chunk's last.
		if self._pendingLength == 0 then
			while self._blocks < CHUNK_BLOCKS - 1 and size - offset > BLOCK_SIZE do
				local flags = if self._blocks == 0 then CHUNK_START else 0
				compress(self._cv, data, offset, self._chunk, BLOCK_SIZE, flags, self._cv)
				self._blocks += 1
				offset += BLOCK_SIZE
			end
		end

		local count = math.min(BLOCK_SIZE - self._pendingLength, size - offset)
		buffer.copy(self._pending, self._pendingLength, data, offset, count)
		self._pendingLength += count
		offset += count
	end
end

-- Returns the 32-byte digest of everything absorbed so far. Does not alter the
-- hasher, so it may be called repeatedly and followed by further updates.
function Hasher.digest(self: Hasher): buffer
	local block = buffer.create(BLOCK_SIZE)
	buffer.copy(block, 0, self._pending, 0, self._pendingLength)

	-- The node that may become the root: initially the current chunk's last block.
	local cv = self._cv
	local counter = self._chunk
	local blockLength = self._pendingLength
	local flags = bor(CHUNK_END, if self._blocks == 0 then CHUNK_START else 0)
	local result = buffer.create(DIGEST_SIZE)

	for depth = self._depth - 1, 0, -1 do
		compress(cv, block, 0, counter, blockLength, flags, result)
		buffer.copy(block, 0, self._stack, depth * DIGEST_SIZE, DIGEST_SIZE)
		buffer.copy(block, DIGEST_SIZE, result)
		cv, counter, blockLength, flags = IV_BUFFER, 0, BLOCK_SIZE, PARENT
	end

	compress(cv, block, 0, counter, blockLength, bor(flags, ROOT), result)
	return result
end

-- Cast so freezing does not refine Hasher into a type distinct from the exported one.
table.freeze(Hasher :: any)

local Blake3 = {}

-- Creates an empty incremental hasher.
function Blake3.new(): Hasher
	local cv = buffer.create(DIGEST_SIZE)
	buffer.copy(cv, 0, IV_BUFFER)
	return setmetatable({
		_cv = cv,
		_pending = buffer.create(BLOCK_SIZE),
		_pendingLength = 0,
		_blocks = 0,
		_chunk = 0,
		_stack = buffer.create(MAX_DEPTH * DIGEST_SIZE),
		_depth = 0,
	}, Hasher)
end

-- Hashes `data` in one call, returning the 32-byte digest.
function Blake3.hash(data: buffer): buffer
	local length = buffer.len(data)
	-- A single chunk never needs the tree stack or a streaming snapshot.
	if length <= BLOCK_SIZE * CHUNK_BLOCKS then
		local out = buffer.create(DIGEST_SIZE)
		local cv = IV_BUFFER
		local offset = 0
		local flags = CHUNK_START
		while length - offset > BLOCK_SIZE do
			compress(cv, data, offset, 0, BLOCK_SIZE, flags, out)
			cv = out
			offset += BLOCK_SIZE
			flags = 0
		end
		local remaining = length - offset
		if remaining < BLOCK_SIZE then
			local tail = buffer.create(BLOCK_SIZE)
			buffer.copy(tail, 0, data, offset, remaining)
			data, offset = tail, 0
		end
		compress(cv, data, offset, 0, remaining, bor(flags, CHUNK_END, ROOT), out)
		return out
	end
	local hasher = Blake3.new()
	hasher:update(data)
	return hasher:digest()
end

return table.freeze(Blake3)

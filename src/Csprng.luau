--!strict
--!native
--!optimize 2

-- ChaCha20 with fast key erasure. See docs/DESIGN.md for the byte layout.
local Blake3 = require("./Blake3")
local ChaCha20Poly1305 = require("./ChaCha20Poly1305")
local Input = require("./Input")
local Native = require("./Native")

type Bytes = Input.Bytes
type Provider = () -> Bytes
type Draws = {
	nextBytes: (n: number) -> buffer,
	nextInteger: (min: number, max: number) -> number,
	nextNumber: () -> number,
	shuffle: <T>(array: { T }) -> (),
	wipe: () -> (),
}
export type Random = Draws & { reseed: (entropy: Bytes) -> () }
export type SystemRandom = Draws & {
	reseed: (extra: Bytes?) -> (),
	addEntropyProvider: (fn: Provider) -> (),
	fromSeed: (seed: Bytes) -> Random,
}

local LABEL = "munire csprng v1"
local KEY = 32
local BLOCK = 1024
local POOL = BLOCK - KEY
local RESEED_INTERVAL = 4096
local ZERO_NONCE = buffer.create(12)
local ZEROS = buffer.create(BLOCK)
local xor20 = ChaCha20Poly1305.xor20

-- Only for the internal specs. A reader captures the live buffers and cursor,
-- without retaining the public generator used as its weak key.
type Reader = () -> (buffer, buffer, number)
local readers = setmetatable({} :: { [Random | SystemRandom]: Reader }, { __mode = "k" })
local function inspect(generator: Random | SystemRandom): (buffer, buffer, number)
	return readers[generator]()
end

local function condition(key: buffer, parts: { buffer })
	local length = #LABEL + KEY
	for _, part in parts do
		length += 4 + buffer.len(part)
	end
	local message = buffer.create(length)
	buffer.writestring(message, 0, LABEL)
	buffer.copy(message, #LABEL, key)
	local offset = #LABEL + KEY
	for _, part in parts do
		local size = buffer.len(part)
		buffer.writeu32(message, offset, size)
		buffer.copy(message, offset + 4, part)
		offset += 4 + size
	end
	local digest = Blake3.hash(message)
	buffer.fill(message, 0, 0)
	buffer.copy(key, 0, digest)
	buffer.fill(digest, 0, 0)
end

-- Best effort only. Neither Roblox GUIDs nor clock jitter promise secret randomness.
local function defaults(): buffer
	local ids = {}
	for _ = 1, 4 do
		table.insert(ids, Native.guid() or "")
	end
	local prefix = table.concat(ids)
	local suffix = (Native.jobId() or "") .. tostring({}) .. tostring({})
	local blob = buffer.create(#prefix + 24 + 64 * 8 + #suffix)
	buffer.writestring(blob, 0, prefix)
	buffer.writef64(blob, #prefix, Native.millis() or 0)
	buffer.writef64(blob, #prefix + 8, os.clock())
	buffer.writef64(blob, #prefix + 16, os.time())
	for i = 0, 63 do
		local start = os.clock()
		local _scratch = buffer.create(64 + i)
		buffer.writef64(blob, #prefix + 24 + i * 8, os.clock() - start)
	end
	buffer.writestring(blob, #prefix + 24 + 64 * 8, suffix)
	return blob
end

-- A provider that yields must not suspend a draw. Take a snapshot before calling
-- the next provider, which might reuse the same buffer.
local function sample(provider: Provider): buffer?
	local thread = coroutine.create(provider)
	local ok, value = coroutine.resume(thread)
	if coroutine.status(thread) ~= "dead" then
		coroutine.close(thread)
	elseif ok then
		if type(value) == "string" then
			return buffer.fromstring(value)
		elseif type(value) == "buffer" then
			local copy = buffer.create(buffer.len(value))
			buffer.copy(copy, 0, value)
			return copy
		end
	end
	return nil
end

local function create(seed: buffer?): Random | SystemRandom
	local key = buffer.create(KEY)
	local pool = buffer.create(POOL)
	local position = POOL
	local blocked: string? = nil
	local providers: { Provider }? = if seed then nil else {}
	local seeded = false
	local refills = 0

	local function read(): (buffer, buffer, number)
		return key, pool, position
	end

	local function discard()
		buffer.fill(pool, position, 0)
		position = POOL
	end

	local function reseed(parts: { buffer })
		condition(key, parts)
		discard()
		refills = 0
		seeded = true
	end

	local function reseedSystem(extra: buffer?)
		local parts = { defaults() }
		blocked = "an entropy provider cannot call the system generator"
		for _, provider in providers :: { Provider } do
			local part = sample(provider)
			if part then
				table.insert(parts, part)
			end
		end
		blocked = nil
		local owned = #parts
		if extra then
			table.insert(parts, extra)
		end
		reseed(parts)
		for i = 1, owned do
			buffer.fill(parts[i], 0, 0)
		end
	end

	-- Generates the next 1,024-byte block and moves its first 32 bytes into `key`. The caller
	-- takes the other 992 and wipes the block.
	local function advance(): buffer
		if providers then
			if not seeded or refills == RESEED_INTERVAL then
				reseedSystem(nil)
			end
			refills += 1
		end
		local stream = xor20(key, ZERO_NONCE, ZEROS, 0)
		buffer.copy(key, 0, stream, 0, KEY)
		return stream
	end

	local function refill()
		local stream = advance()
		buffer.copy(pool, 0, stream, KEY, POOL)
		buffer.fill(stream, 0, 0)
		position = 0
	end

	-- Refills an empty pool (all zero, `position == POOL`), writing the first `take` bytes
	-- (1..POOL) straight to `out` and keeping only the unread rest in the pool.
	local function refillInto(out: buffer, offset: number, take: number)
		local stream = advance()
		buffer.copy(out, offset, stream, KEY, take)
		if take < POOL then
			buffer.copy(pool, take, stream, KEY + take, POOL - take)
			position = take
		end
		buffer.fill(stream, 0, 0)
	end

	local function nextBytes(n: number): buffer
		if blocked then
			error(`Munire.csprng.nextBytes: {blocked}`, 2)
		end
		if type(n) ~= "number" or not (n >= 0 and n <= 2 ^ 30 and math.floor(n) == n) then
			error(`Munire.csprng.nextBytes: n must be an integer from 0 to 2^30, got {n}`, 2)
		end
		local out = buffer.create(n)
		local rem = POOL - position
		if n <= rem then
			if n > 0 then
				buffer.copy(out, 0, pool, position, n)
				buffer.fill(pool, position, 0, n)
				position += n
			end
			return out
		end
		local offset = 0
		if rem > 0 then
			buffer.copy(out, 0, pool, position, rem)
			discard()
			offset = rem
			n -= rem
		end
		while n >= POOL do
			refillInto(out, offset, POOL)
			offset += POOL
			n -= POOL
		end
		if n > 0 then
			refillInto(out, offset, n)
		end
		return out
	end

	-- A word never straddles two pools.
	local function word(width: number): (number, number)
		if position > POOL - width then
			discard()
			refill()
		end
		local offset = position
		local lo = buffer.readu32(pool, offset)
		buffer.writeu32(pool, offset, 0)
		local hi = 0
		if width == 8 then
			hi = buffer.readu32(pool, offset + 4)
			buffer.writeu32(pool, offset + 4, 0)
		end
		position = offset + width
		return lo, hi
	end

	local function nextNumber(): number
		if blocked then
			error(`Munire.csprng.nextNumber: {blocked}`, 2)
		end
		local lo, hi = word(8)
		return (bit32.rshift(hi, 11) * 2 ^ 32 + lo) * 2 ^ -53
	end

	local function nextInteger(min: number, max: number): number
		if blocked then
			error(`Munire.csprng.nextInteger: {blocked}`, 2)
		end
		if type(min) ~= "number" or not (min >= -(2 ^ 53) and min <= 2 ^ 53 and math.floor(min) == min) then
			error(`Munire.csprng.nextInteger: min must be an integer from -2^53 to 2^53, got {min}`, 2)
		end
		if type(max) ~= "number" or not (max >= -(2 ^ 53) and max <= 2 ^ 53 and math.floor(max) == max) then
			error(`Munire.csprng.nextInteger: max must be an integer from -2^53 to 2^53, got {max}`, 2)
		end
		if max < min then
			error(`Munire.csprng.nextInteger: max must be at least min ({min}), got {max}`, 2)
		end
		if max - min >= 2 ^ 53 then
			error(`Munire.csprng.nextInteger: max - min must be less than 2^53, got {max - min}`, 2)
		end
		local range = max - min + 1
		if range == 1 then
			return min
		elseif range <= 2 ^ 21 then
			-- Lemire's multiply and reject. The product fits in 53 bits.
			while true do
				local product = word(4) * range
				local high = math.floor(product * 2 ^ -32)
				local low = product - high * 2 ^ 32
				if low >= range or low >= 2 ^ 32 % range then
					return min + high
				end
			end
		elseif range <= 2 ^ 32 then
			local mask = bit32.rshift(0xffffffff, bit32.countlz(range - 1))
			local value
			repeat
				value = bit32.band(word(4), mask)
			until value < range
			return min + value
		else
			local top = math.floor((range - 1) * 2 ^ -32)
			local mask = bit32.rshift(0xffffffff, bit32.countlz(top))
			local value
			repeat
				local lo, hi = word(8)
				value = bit32.band(hi, mask) * 2 ^ 32 + lo
			until value < range
			return min + value
		end
	end

	local function shuffle<T>(array: { T })
		if blocked then
			error(`Munire.csprng.shuffle: {blocked}`, 2)
		end
		if type(array) ~= "table" or table.isfrozen(array) then
			error("Munire.csprng.shuffle: array must be a mutable table", 2)
		end
		local count = #array
		if type(count) ~= "number" or count % 1 ~= 0 then
			error("Munire.csprng.shuffle: array must have a whole number of elements", 2)
		end
		for i = count, 2, -1 do
			local j = nextInteger(1, i)
			array[i], array[j] = array[j], array[i]
		end
	end

	local function wipe()
		if providers and blocked then
			error(`Munire.csprng.wipe: {blocked}`, 2)
		end
		buffer.fill(key, 0, 0)
		discard()
		seeded = false
		if not providers then
			blocked = "generator has been wiped"
		end
	end

	if seed then
		reseed({ seed })
		local generator: Random = {
			nextBytes = nextBytes,
			nextInteger = nextInteger,
			nextNumber = nextNumber,
			shuffle = shuffle,
			wipe = wipe,
			reseed = function(entropy: Bytes)
				if blocked then
					error(`Munire.csprng.reseed: {blocked}`, 2)
				end
				local part = Input.bytes(entropy, "csprng.reseed", "entropy")
				reseed({ part })
				if type(entropy) == "string" then
					buffer.fill(part, 0, 0)
				end
			end,
		}
		readers[generator] = read
		table.freeze(generator)
		return generator
	end

	local system: SystemRandom = {
		nextBytes = nextBytes,
		nextInteger = nextInteger,
		nextNumber = nextNumber,
		shuffle = shuffle,
		wipe = wipe,
		fromSeed = function(input: Bytes): Random
			local data = Input.bytes(input, "csprng.fromSeed", "seed")
			local generator = create(data) :: Random
			if type(input) == "string" then
				buffer.fill(data, 0, 0)
			end
			return generator
		end,
		reseed = function(extra: Bytes?)
			if blocked then
				error(`Munire.csprng.reseed: {blocked}`, 2)
			end
			local part = if extra == nil then nil else Input.bytes(extra, "csprng.reseed", "extra")
			reseedSystem(part)
			if part and type(extra) == "string" then
				buffer.fill(part, 0, 0)
			end
		end,
		addEntropyProvider = function(fn: Provider)
			if blocked then
				error(`Munire.csprng.addEntropyProvider: {blocked}`, 2)
			end
			if type(fn) ~= "function" then
				error(`Munire.csprng.addEntropyProvider: fn must be a function, got {type(fn)}`, 2)
			end
			table.insert(providers :: { Provider }, fn)
			if seeded then
				reseedSystem(nil)
			end
		end,
	}
	readers[system] = read
	table.freeze(system)
	return system
end

return table.freeze({ system = create(nil) :: SystemRandom, inspect = inspect })

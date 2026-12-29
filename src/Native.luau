--!strict

-- Roblox engine calls that can stand in for portable code. Outside Roblox, or whenever a
-- call is missing, fails or returns the wrong kind of value, the portable code runs.
--
-- The engine is trusted beyond that: a call that agreed with the portable result at load
-- could still be wrong later without being noticed. None of these calls yield.

type Engine = {
	sha256: ((buffer) -> any)?,
	blake3: ((buffer) -> any)?,
	base64: ((buffer) -> any)?,
	guid: (() -> any)?,
	millis: (() -> any)?,
	jobId: (() -> any)?,
}

local engine: Engine = {}

if game ~= nil then
	local function attempt<T>(get: () -> T): T?
		local ok, value = pcall(get)
		return if ok then value else nil
	end

	local encoding: any = attempt(function(): any
		return game:GetService("EncodingService")
	end)
	local http: any = attempt(function(): any
		return game:GetService("HttpService")
	end)
	local sha256: any = attempt(function(): any
		return Enum.HashAlgorithm.Sha256
	end)
	local blake3: any = attempt(function(): any
		return (Enum.HashAlgorithm :: any).Blake3
	end)

	if encoding and sha256 then
		engine.sha256 = function(data: buffer): any
			return encoding:ComputeBufferHash(data, sha256)
		end
	end
	if encoding and blake3 then
		engine.blake3 = function(data: buffer): any
			return encoding:ComputeBufferHash(data, blake3)
		end
	end
	if encoding then
		engine.base64 = function(data: buffer): any
			return buffer.tostring(encoding:Base64Encode(data))
		end
	end
	engine.millis = function(): any
		return DateTime.now().UnixTimestampMillis
	end
	engine.jobId = function(): any
		return game.JobId
	end
	if http then
		engine.guid = function(): any
			return http:GenerateGUID(false)
		end
	end
end

-- Returns a function that gives the same results as `portable`, through `call` if it works.
-- `isValid` tells whether a value could be a result for `data`.
local function prefer<T>(
	call: ((buffer) -> any)?,
	portable: (buffer) -> T,
	isValid: (value: any, data: buffer) -> boolean
): (buffer) -> T
	if not call then
		return portable
	end
	local function attempt(data: buffer): any
		local ok, value = pcall(call, data)
		return if ok and isValid(value, data) then value else nil
	end

	-- Use the engine only if it reproduces a known result.
	local function content(value: any): any
		return if type(value) == "buffer" then buffer.tostring(value) else value
	end
	local sample = buffer.fromstring("Munire")
	if content(attempt(sample)) ~= content(portable(sample)) then
		return portable
	end
	return function(data: buffer): T
		local value = attempt(data)
		return if value ~= nil then value else portable(data)
	end
end

local function isDigest(value: any): boolean
	return type(value) == "buffer" and buffer.len(value) == 32
end

local function isBase64(value: any, data: buffer): boolean
	return type(value) == "string" and #value == math.ceil(buffer.len(data) / 3) * 4
end

local function readString(call: (() -> any)?): string?
	if call then
		local ok, value = pcall(call)
		if ok and type(value) == "string" then
			return value
		end
	end
	return nil
end

local function guid(): string?
	return readString(engine.guid)
end

local function jobId(): string?
	return readString(engine.jobId)
end

local function millis(): number?
	if engine.millis then
		local ok, value = pcall(engine.millis)
		if ok and type(value) == "number" then
			return value
		end
	end
	return nil
end

-- Returns bytes that are unlikely to repeat. They are not secret or random.
local count = 0
local function uniqueSalt(): buffer
	count += 1
	local id = guid() or ""
	local salt = buffer.create(24 + #id)
	buffer.writef64(salt, 0, os.time())
	buffer.writef64(salt, 8, os.clock())
	buffer.writef64(salt, 16, count)
	buffer.writestring(salt, 24, id)
	return salt
end

return table.freeze({
	sha256 = function(portable: (buffer) -> buffer): (buffer) -> buffer
		return prefer(engine.sha256, portable, isDigest)
	end,
	blake3 = function(portable: (buffer) -> buffer): (buffer) -> buffer
		return prefer(engine.blake3, portable, isDigest)
	end,
	base64 = function(portable: (buffer) -> string): (buffer) -> string
		return prefer(engine.base64, portable, isBase64)
	end,
	guid = guid,
	millis = millis,
	jobId = jobId,
	uniqueSalt = uniqueSalt,
})

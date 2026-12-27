--!strict

-- Argument checks for the public API. Modules behind it assume valid input.

export type Bytes = string | buffer

-- Returns `value` as a buffer, or raises an error at the line that called `api`, which must
-- call this directly. Strings are copied byte for byte. Buffers are returned as they are.
local function bytes(value: unknown, api: string, name: string, size: number?): buffer
	local data: buffer
	if type(value) == "buffer" then
		data = value
	elseif type(value) == "string" then
		data = buffer.fromstring(value)
	else
		error(`Munire.{api}: {name} must be a string or buffer, got {type(value)}`, 3)
	end
	if size and buffer.len(data) ~= size then
		error(`Munire.{api}: {name} must be {size} bytes, got {buffer.len(data)}`, 3)
	end
	return data
end

-- Returns `value` if it is a string, or raises an error like `bytes`.
local function text(value: unknown, api: string): string
	if type(value) ~= "string" then
		error(`Munire.{api}: text must be a string, got {type(value)}`, 3)
	end
	return value
end

-- Checks that the method `api` was called on an instance of `class`, with a colon.
local function method(self: unknown, class: unknown, api: string)
	if type(self) ~= "table" or getmetatable(self :: any) ~= class then
		error(`Munire.{api}: must be called on a hasher with a colon, as in hasher:{string.match(api, "%w+$")}()`, 3)
	end
end

return table.freeze({ bytes = bytes, text = text, method = method })

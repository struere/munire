--!strict
-- Only use algorithms whose output format matches the portable API.
local native: {
	sha256: ((buffer) -> buffer)?,
	base64: ((buffer) -> string)?,
} = {}

if game ~= nil and Enum ~= nil then
	local ok, service, algorithm = pcall(function()
		return game:GetService("EncodingService"), Enum.HashAlgorithm.Sha256
	end)
	if ok and service and algorithm then
		native.sha256 = function(data: buffer): buffer
			return service:ComputeBufferHash(data, algorithm)
		end
		native.base64 = function(data: buffer): string
			return buffer.tostring(service:Base64Encode(data))
		end
	end
end

return table.freeze(native)

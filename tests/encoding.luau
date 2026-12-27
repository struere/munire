--!strict
return function(Encoding: any)
	local function bytes(text: string): buffer
		return buffer.fromstring(text)
	end

	local function same(actual: buffer, expected: string)
		assert(buffer.tostring(actual) == expected, "decoded bytes differ")
	end

	local function fails(decoder: (string) -> buffer, text: string)
		assert(not pcall(decoder, text), `expected error for {string.format("%q", text)}`)
	end

	assert(table.isfrozen(Encoding))

	-- plain, hex, base64, base64url (RFC 4648 section 10 plus alphabet cases)
	local vectors = {
		{ "", "", "", "" },
		{ "f", "66", "Zg==", "Zg" },
		{ "fo", "666f", "Zm8=", "Zm8" },
		{ "foo", "666f6f", "Zm9v", "Zm9v" },
		{ "foob", "666f6f62", "Zm9vYg==", "Zm9vYg" },
		{ "fooba", "666f6f6261", "Zm9vYmE=", "Zm9vYmE" },
		{ "foobar", "666f6f626172", "Zm9vYmFy", "Zm9vYmFy" },
		{ "\251\255\191", "fbffbf", "+/+/", "-_-_" },
		{ "\0\0", "0000", "AAA=", "AAA" },
		{ "\255", "ff", "/w==", "_w" },
	}
	for _, vector in vectors do
		local plain = vector[1]
		assert(Encoding.hex(bytes(plain)) == vector[2])
		assert(Encoding.base64(bytes(plain)) == vector[3])
		assert(Encoding.base64url(bytes(plain)) == vector[4])
		same(Encoding.unhex(vector[2]), plain)
		same(Encoding.unbase64(vector[3]), plain)
		same(Encoding.unbase64url(vector[4]), plain)
	end
	same(Encoding.unhex("FbFfBf"), "\251\255\191")

	-- round trips over every byte value and every length remainder
	for length = 0, 260 do
		local data = buffer.create(length)
		for i = 0, length - 1 do
			buffer.writeu8(data, i, (i * 7 + length) % 256)
		end
		local plain = buffer.tostring(data)
		same(Encoding.unhex(Encoding.hex(data)), plain)
		same(Encoding.unbase64(Encoding.base64(data)), plain)
		same(Encoding.unbase64url(Encoding.base64url(data)), plain)
	end

	for _, text in { "a", "abc", "0g", "g0", "00 ", " 0", "0x00" } do
		fails(Encoding.unhex, text)
	end
	for _, text in
		{
			"Z",
			"Zg",
			"Zg=",
			"Zm8",
			"=",
			"====",
			"Z===",
			"Zg==Zg==",
			"Zm=v",
			"=m9v",
			"Zg= ",
			"Zm9v\n",
			"Zm9v====",
			"-_-_",
			"Zh==",
			"Zv==",
			"Zm9=",
			"AAB=",
		}
	do
		fails(Encoding.unbase64, text)
	end
	for _, text in { "Z", "Zm9vY", "Zg==", "Zm8=", "+/+/", "Zm 9", "Zm9v\n", "Zh", "Zv", "Zm9", "AAB" } do
		fails(Encoding.unbase64url, text)
	end
end

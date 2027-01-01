--!strict
-- The generated ML-DSA kernels against plain definitions with exact remainders, on the edges of
-- their input ranges and on random values: bit packing and unpacking at every width, Decompose,
-- Power2Round, the rows of signing, the norm check, the products and the bit count. They are
-- private, so they are exposed in a copy of the source held in memory. Every buffer has guard
-- bytes on both sides, which must not change.
local fs = require("@lune/fs")
local scratch = require("../../tests/Harness/MlDsaScratch")

local NAMES = {
	"ntt",
	"inttFirst",
	"inttSecond",
	"splitRow",
	"subtractRow",
	"hintRow",
	"pack",
	"unpack",
	"unpackS12Eta2",
	"unpackS12Eta4",
	"decompose",
	"power2Round",
	"countBits",
	"multiply",
	"multiplyAdd",
	"multiplySubtract",
	"matrixRow",
	"matrixTransposed",
	"preparedMatrix",
	"highBits88",
	"highBits32",
	"unpackZ18",
	"unpackZ20",
}
local exposed = ""
for _, name in NAMES do
	exposed ..= `{name} = {name}, `
end
local source, changes = string.gsub(fs.readFile("src/MlDsa.luau"), "%-%- Only for the specs%.\n", exposed .. "\n")
assert(changes == 1)
local dsa = scratch.load("src", { MlDsa = source }).module

local Q, HALF = 8380417, 4190208
local readf64, writef64 = buffer.readf64, buffer.writef64
local seed = 20261231
local function random(n: number): number
	seed = (seed * 1103515245 + 12345) % 2147483648
	return (seed // 128) % n
end
local function between(low: number, high: number): number
	return low + random(high - low + 1)
end
local function negative(flag: number): boolean
	return bit32.btest(flag, 0x80000000)
end

local GUARD = 1 / 3
local function guarded(size: number): buffer
	local data = buffer.create(size + 16)
	writef64(data, 0, GUARD)
	writef64(data, size + 8, GUARD)
	return data
end
local function intact(...: buffer)
	for _, data in { ... } do
		assert(readf64(data, 0) == GUARD and readf64(data, buffer.len(data) - 8) == GUARD, "a guard changed")
	end
end
local cases = 0

-- Four consecutive groups of 64 equal inputs give independent unreduced sums in
-- c0, c4, c8 and c12. Exercise every sign combination and check the reduction
-- precondition itself, even when a larger value happens to round correctly.
do
	local checked, sites = string.gsub(source, "(%w+) %-= %(%1 %* QINV", function(name)
		return `assert(math.abs({name}) < 2^50, "{name} outside reduction range")\n{name} -= ({name} * QINV`
	end)
	assert(sites > 0)
	local bounded = scratch.load("src", { MlDsa = checked }).module
	for signs = 0, 15 do
		local f = guarded(2048)
		for i = 0, 255 do
			writef64(f, 8 + i * 8, if bit32.extract(signs, i // 64) == 1 then HALF else -HALF)
		end
		bounded.inttFirst(f, 8)
		bounded.inttSecond(f, 8)
		bounded.ntt(f, 8)
		for i = 0, 255 do
			assert(readf64(f, 8 + i * 8) == (if bit32.extract(signs, i // 64) == 1 then HALF else -HALF))
		end
		intact(f)
		cases += 1
	end
end

for _, bits in { 3, 4, 6, 10, 13, 18, 20 } do
	for trial = 0, 7 do
		local top = 2 ^ bits - 1
		local offset, sign = 2 ^ (bits - 1), if trial % 2 == 0 then -1 else 1
		local f, out, back = guarded(2048), guarded(32 * bits), guarded(2048)
		for i = 0, 255 do
			local value = if trial < 2 then top elseif trial < 4 then (i % 2) * top else random(top + 1)
			writef64(f, 8 + i * 8, sign * value - sign * offset)
		end
		dsa.pack(bits, out, 8, f, 8, offset, sign)
		for i = 0, 255 do
			assert(buffer.readbits(out, 64 + i * bits, bits) == offset + sign * readf64(f, 8 + i * 8), `pack {bits}`)
		end
		dsa.unpack(bits, back, 8, out, 8, sign * -offset, sign)
		assert(buffer.tostring(back) == buffer.tostring(f), `unpack {bits}`)
		-- Unpacking the last bytes of a buffer reads none past its end.
		local exact = buffer.create(32 * bits)
		buffer.copy(exact, 0, out, 8, 32 * bits)
		dsa.unpack(bits, back, 8, exact, 0, sign * -offset, sign)
		assert(buffer.tostring(back) == buffer.tostring(f))
		intact(f, out, back)
		cases += 1
	end
end

-- The last group ends at the key buffer's boundary. Every pair of legal
-- encoded coefficients occurs, including opposite extremes in both orders.
for _, eta in { 2, 4 } do
	local bits = if eta == 2 then 3 else 4
	local size, radix = 32 * bits, 2 * eta + 1
	local sk, f = buffer.create(2 * size), guarded(2048)
	for i = 0, 255 do
		buffer.writebits(sk, bits * i, bits, i % radix)
		buffer.writebits(sk, 8 * size + bits * i, bits, (i // radix) % radix)
	end
	dsa[`unpackS12Eta{eta}`](f, 8, sk, 0, size)
	for i = 0, 255 do
		local s1, s2 = eta - i % radix, eta - (i // radix) % radix
		assert(readf64(f, 8 + i * 8) == s1 + 1024 * s2, `unpack eta {eta} at {i}`)
	end
	intact(f)
	cases += 1
end

local function definition(x: number, gamma2: number): (number, number)
	local r = x % Q
	local low = r % (2 * gamma2)
	low = if low > gamma2 then low - 2 * gamma2 else low
	if r - low == Q - 1 then
		return 0, low - 1
	end
	return (r - low) // (2 * gamma2), low
end

for _, set in { dsa.ML_DSA_44, dsa.ML_DSA_65, dsa.ML_DSA_87 } do
	local gamma1, gamma2, beta = set.gamma1, set.gamma2, set.beta
	-- Every multiple of gamma2 and its neighbours, then random residues.
	local residues = { -HALF, 1 - HALF, HALF - 1, HALF }
	for step = -(HALF // gamma2), HALF // gamma2 do
		for near = -2, 2 do
			if math.abs(step * gamma2 + near) <= HALF then
				table.insert(residues, step * gamma2 + near)
			end
		end
	end
	for trial = 0, 15 do
		local f, out = guarded(2048), guarded(32 * set.w1Bits)
		for i = 0, 255 do
			writef64(f, 8 + i * 8, residues[trial * 256 + i + 1] or between(-HALF, HALF))
		end
		local before = buffer.create(2064)
		buffer.copy(before, 0, f)
		dsa.decompose(f, 8, out, 8, gamma2)
		for i = 0, 255 do
			local high, low = definition(readf64(before, 8 + i * 8), gamma2)
			assert(buffer.readbits(out, 64 + i * set.w1Bits, set.w1Bits) == high)
			assert(readf64(f, 8 + i * 8) == 4 * low - (if high ~= 0 then 1 else 0))
		end
		intact(f, out)
		cases += 1
	end

	-- One row of signing from its parts. Each trial puts at most one value on the far side of one
	-- of the four bounds, so that every flag is seen both raised and not.
	local zTop, wTop = gamma1 - beta - 1, 4 * (gamma2 - beta) - 2
	local m = (Q - 1) // (2 * gamma2)
	for trial = 0, 95 do
		local over, spot, sign = trial % 6, random(256), if random(2) == 0 then -1 else 1
		-- Polynomials: product, y, z, w, then the hint bits.
		local f = guarded(4 * 2048 + 32)
		local want: { { [string]: number } } = {}
		local withFirst = trial % 12 < 6
		for i = 0, 255 do
			local cs1, cs2 = between(-beta, beta), between(-beta, beta)
			local z = between(-zTop, zTop)
			local r0 = between(-(gamma2 - beta - 1), gamma2 - beta - 1)
			local ct0 = between(-(gamma2 - 1), gamma2 - 1)
			local high = random(m)
			if i % 16 == 0 then
				cs1, cs2, z = beta, -beta, zTop
				r0 = gamma2 - beta - 1
				ct0 = beta + 1
			elseif i % 16 == 1 then
				r0, ct0, high = -(gamma2 - beta - 1), -beta - 1, i // 128
			elseif i % 16 == 2 then
				r0, ct0, high = -(gamma2 - beta - 1), -beta - 2, i // 128
			end
			if i == spot then
				if over == 1 then
					z = sign * (zTop + 1)
				elseif over == 2 then
					r0 = sign * (gamma2 - beta)
				elseif over == 3 then
					ct0 = sign * gamma2
				end
			end
			if not withFirst then
				cs1 = 0
			end
			want[i] = { cs2 = cs2, z = z, r0 = r0, ct0 = ct0, high = high }
			writef64(f, 8 + i * 8, if withFirst then cs1 + 1024 * cs2 else cs2)
			writef64(f, 8 + 2048 + i * 8, z - cs1)
			writef64(f, 8 + 3 * 2048 + i * 8, 4 * (r0 + cs2) - (if high ~= 0 then 1 else 0))
		end
		local flag
		if withFirst then
			flag = dsa.splitRow(f, 8, 8 + 2048, 8 + 2 * 2048, 8 + 3 * 2048, zTop, wTop)
			assert(negative(flag) == (over == 1 or over == 2), `split row flag, trial {trial}`)
		else
			flag = dsa.subtractRow(f, 8, 8 + 3 * 2048, wTop)
			assert(negative(flag) == (over == 2), `row flag, trial {trial}`)
		end
		for i = 0, 255 do
			assert(not withFirst or readf64(f, 8 + 2 * 2048 + i * 8) == want[i].z)
			assert(readf64(f, 8 + 3 * 2048 + i * 8) == 4 * want[i].r0 - (if want[i].high ~= 0 then 1 else 0))
			writef64(f, 8 + i * 8, want[i].ct0)
		end
		flag = dsa.hintRow(f, 8, 8 + 3 * 2048, 8 + 4 * 2048, gamma2)
		assert(negative(flag) == (over == 3), `hint row flag, trial {trial}`)
		local count = 0
		for i = 0, 255 do
			local row = want[i]
			local r = row.high * 2 * gamma2 + row.r0
			local hint = if (definition(r, gamma2)) ~= definition(r + row.ct0, gamma2) then 1 else 0
			if math.abs(row.r0) < gamma2 then
				assert(buffer.readbits(f, (8 + 4 * 2048) * 8 + i, 1) == hint, `hint {i}, trial {trial}`)
			end
			count += buffer.readbits(f, (8 + 4 * 2048) * 8 + i, 1)
		end
		assert(dsa.countBits(f, 8 + 4 * 2048, 8) == count)
		intact(f)
		cases += 1
	end
end

for trial = 0, 15 do
	local f, pk, sk = guarded(2 * 2048), guarded(320), guarded(416)
	local edges = { -HALF, HALF, 0, -1, 1, 4095, 4096, 4097, -4095, -4096, -4097, 8191, 8192, 8193, -4, 4 }
	for i = 0, 255 do
		writef64(f, 8 + i * 8, if trial < 9 and i < #edges then edges[i + 1] else between(-HALF, HALF))
		writef64(f, 8 + 2048 + i * 8, if trial < 9 then trial - 4 else between(-4, 4))
	end
	dsa.power2Round(f, 8, 8 + 2048, pk, 8, sk, 8)
	for i = 0, 255 do
		local r = (readf64(f, 8 + i * 8) + readf64(f, 8 + 2048 + i * 8)) % Q
		local low = r % 8192
		low = if low > 4096 then low - 8192 else low
		assert(buffer.readbits(pk, 64 + i * 10, 10) == (r - low) // 8192)
		assert(buffer.readbits(sk, 64 + i * 13, 13) == 4096 - low)
	end
	intact(f, pk, sk)
	cases += 1
end

-- Products at the largest magnitudes and at random ones, summed with exact doubles.
for _, l in { 4, 5, 7 } do
	for trial = 0, 3 do
		-- The row, the challenge, t1, l matrix entries, then l vector entries.
		local f = guarded((3 + 2 * l) * 2048)
		local row, c, t1, a = 8, 8 + 2048, 8 + 2 * 2048, 8 + 3 * 2048
		local vec = a + l * 2048
		for o = 0, 2040, 8 do
			writef64(f, c + o, if trial == 0 then -HALF else between(-HALF, HALF))
			writef64(f, t1 + o, if trial == 0 then HALF else between(-HALF, HALF))
			for j = 0, l - 1 do
				writef64(f, a + j * 2048 + o, if trial == 0 then Q - 1 else random(Q))
				writef64(f, vec + j * 2048 + o, if trial == 0 then HALF else between(-HALF, HALF))
			end
		end
		local sums, whole = {}, {}
		for o = 0, 2040, 8 do
			local sum = 0
			for j = 0, l - 1 do
				sum += readf64(f, a + j * 2048 + o) * readf64(f, vec + j * 2048 + o)
			end
			sums[o] = sum
			whole[o] = sum - readf64(f, c + o) * readf64(f, t1 + o)
		end
		local function check(expected: { [number]: number }, what: string)
			for o = 0, 2040, 8 do
				assert(readf64(f, row + o) == expected[o], `{what}, l = {l}, trial {trial}`)
			end
			intact(f)
			cases += 1
		end
		dsa.matrixRow(f, row, a, vec, l)
		check(sums, "matrixRow")
		dsa.multiply(f, row, a, vec)
		for j = 1, l - 1 do
			dsa.multiplyAdd(f, row, a + j * 2048, vec + j * 2048)
		end
		check(sums, "multiplyAdd")
		dsa.multiplySubtract(f, row, c, t1)
		check(whole, "multiplySubtract")
	end
end

-- Transposed matrix-vector products for (4,4), (6,5), and (8,7) against exact double sums.
for _, dims in { { 4, 4 }, { 6, 5 }, { 8, 7 } } do
	local k, l = dims[1], dims[2]
	local f = guarded((k + k * l + l) * 2048)
	local out, a, vec = 8, 8 + k * 2048, 8 + (k + k * l) * 2048
	for o = 0, 2040, 8 do
		for j = 0, l - 1 do
			writef64(f, vec + j * 2048 + o, if o == 0 then HALF elseif o == 8 then -HALF else between(-HALF, HALF))
		end
		for i = 0, k - 1 do
			for j = 0, l - 1 do
				writef64(f, a + o * k * l + (i * l + j) * 8, if o <= 8 then Q - 1 else random(Q))
			end
		end
	end
	dsa.matrixTransposed(f, out, a, vec, l)
	for o = 0, 2040, 8 do
		for i = 0, k - 1 do
			local sum = 0
			for j = 0, l - 1 do
				sum += readf64(f, a + o * k * l + (i * l + j) * 8) * readf64(f, vec + j * 2048 + o)
			end
			assert(readf64(f, out + i * 2048 + o) == sum, `matrixTransposed {k}x{l}`)
		end
	end
	intact(f)
	cases += 1
end

-- The prepared product uses coefficient-major float32 matrix entries and row-major t1.
-- Guard the output and force every coefficient to replace junk in the accumulator.
for _, dims in { { 4, 4 }, { 6, 5 }, { 8, 7 } } do
	local k, l = dims[1], dims[2]
	local f, key = guarded((l + 1 + k) * 2048), buffer.create((k * l + k) * 1024 + 64)
	local vec, c = 8, 8 + l * 2048
	local out = c + 2048
	buffer.fill(f, out, 0xff, k * 2048)
	for i = 0, 255 do
		for col = 0, l - 1 do
			writef64(f, vec + col * 2048 + i * 8, if i < 2 then HALF else between(-HALF, HALF))
		end
		writef64(f, c + i * 8, if i < 2 then -HALF else between(-HALF, HALF))
		for row = 0, k - 1 do
			for col = 0, l - 1 do
				buffer.writef32(key, 4 * (i * k * l + row * l + col), if i < 2 then Q - 1 else random(Q))
			end
			buffer.writef32(key, (k * l + row) * 1024 + i * 4, if i < 2 then HALF else between(-HALF, HALF))
		end
	end
	local saved = buffer.tostring(key)
	dsa.preparedMatrix(f, out, vec, c, key, l)
	for i = 0, 255 do
		for row = 0, k - 1 do
			local sum = 0
			for col = 0, l - 1 do
				sum += buffer.readf32(key, 4 * (i * k * l + row * l + col)) * readf64(f, vec + col * 2048 + i * 8)
			end
			sum -= readf64(f, c + i * 8) * buffer.readf32(key, (k * l + row) * 1024 + i * 4)
			assert(readf64(f, out + row * 2048 + i * 8) == sum, `preparedMatrix {k}x{l}, coefficient {i}`)
		end
	end
	assert(buffer.tostring(key) == saved)
	intact(f)
	cases += 1
end

-- Compare high-only packing with Decompose at the rounding boundaries as well as random inputs.
for _, width in { 4, 6 } do
	local gamma2 = (Q - 1) // (if width == 4 then 32 else 88)
	local highBits = if width == 4 then dsa.highBits32 else dsa.highBits88
	local f, actual, expected = guarded(2048), guarded(32 * width), guarded(32 * width)
	for trial = 0, 7 do
		for i = 0, 255 do
			local boundary = (2 * (i % 44) - 43) * gamma2
			if boundary < -HALF or boundary > HALF then
				boundary = between(-HALF, HALF)
			end
			writef64(
				f,
				8 + i * 8,
				if trial < 3 then math.clamp(boundary + trial - 1, -HALF, HALF) else between(-HALF, HALF)
			)
		end
		local saved = buffer.tostring(f)
		highBits(f, 8, actual, 8)
		assert(buffer.tostring(f) == saved)
		dsa.decompose(f, 8, expected, 8, gamma2)
		assert(buffer.tostring(actual) == buffer.tostring(expected))
		intact(f, actual, expected)
		cases += 1
	end
end

-- A single out-of-range field at every position must set the sign bit, and the decoded
-- output must match the generic unpacker even on rejection.
for _, set in { { 18, 78 }, { 20, 196 }, { 20, 120 } } do
	local width, beta = set[1], set[2]
	local gamma1 = 2 ^ (width - 1)
	local top = gamma1 - beta - 1
	local f, expected, packed = guarded(2048), guarded(2048), guarded(32 * width)
	local unpackZ = if width == 18 then dsa.unpackZ18 else dsa.unpackZ20
	for i = 0, 255 do
		buffer.writebits(packed, 64 + i * width, width, if i % 2 == 0 then gamma1 - top else gamma1 + top)
	end
	assert(not negative(unpackZ(f, 8, packed, 8, top)))
	for i = 0, 255 do
		local at = 64 + i * width
		local held = buffer.readbits(packed, at, width)
		for _, value in { gamma1 - top - 1, gamma1 + top + 1 } do
			buffer.writebits(packed, at, width, value)
			assert(negative(unpackZ(f, 8, packed, 8, top)))
			dsa.unpack(width, expected, 8, packed, 8, gamma1, -1)
			assert(buffer.tostring(f) == buffer.tostring(expected))
		end
		buffer.writebits(packed, at, width, held)
		cases += 1
	end
	intact(f, expected, packed)
end
print(`mldsa kernels passed ({cases} cases)`)

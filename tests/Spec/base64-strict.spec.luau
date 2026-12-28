--!strict
-- Adversarial RFC 4648 strictness suite for encoding.base64 / unbase64 and
-- encoding.base64url / unbase64url. Standalone (no Lune imports).
--
-- Documented policy (docs/API.md#encoding, src/Encoding.luau):
--   * encoding.unbase64: RFC 4648 section 4 Base64, padding required.
--   * encoding.unbase64url: RFC 4648 section 5 URL-safe Base64, no padding.
--   * Decoders reject whitespace, the other variant's alphabet, wrong padding,
--     impossible lengths, and non-zero trailing bits.
--   * Exact error messages:
--       Munire.encoding.<name>: bad length
--       Munire.encoding.<name>: bad character at position <1-based index>
--       Munire.encoding.<name>: noncanonical trailing bits

local Munire = require("../../src")
local E = Munire.encoding

local ALPHA_CORE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
local STD_ALPHA = ALPHA_CORE .. "+/"
local URL_ALPHA = ALPHA_CORE .. "-_"

local function isInAlphabet(alpha: string): { [number]: boolean }
	local set: { [number]: boolean } = {}
	for i = 1, #alpha do
		set[string.byte(alpha, i)] = true
	end
	return set
end

local STD_SET = isInAlphabet(STD_ALPHA)
local URL_SET = isInAlphabet(URL_ALPHA)

local function invalidBytes(validSet: { [number]: boolean }): { number }
	local out: { number } = {}
	for b = 0, 255 do
		if not validSet[b] then
			table.insert(out, b)
		end
	end
	return out
end

local STD_INVALID = invalidBytes(STD_SET)
local URL_INVALID = invalidBytes(URL_SET)

local function stripLocation(err: unknown): string
	local text = tostring(err)
	local stripped = string.match(text, "^.+:%d+:%s*(.*)$")
	return if stripped then stripped else text
end

local function expectError(name: string, decode: (string) -> buffer, text: string, problem: string, label: string?)
	local ok, err = pcall(decode, text)
	local expected = `Munire.encoding.{name}: {problem}`
	assert(not ok, `{label or name}: expected error "{expected}", got success`)
	local body = stripLocation(err)
	assert(body == expected, `{label or name}: expected "{expected}", got "{body}"`)
end

local function mutateAt(s: string, pos: number, byteVal: number): string
	return string.sub(s, 1, pos - 1) .. string.char(byteVal) .. string.sub(s, pos + 1)
end

-- 1. Empty and 1-, 2-, 3-byte payload round trips ------------------------------------------
do
	local cases: { { raw: string, b64: string, b64u: string } } = {
		{ raw = "", b64 = "", b64u = "" },
		{ raw = "\x00", b64 = "AA==", b64u = "AA" },
		{ raw = "\xff", b64 = "/w==", b64u = "_w" },
		{ raw = "f", b64 = "Zg==", b64u = "Zg" },
		{ raw = "\x00\x00", b64 = "AAA=", b64u = "AAA" },
		{ raw = "\xff\xff", b64 = "//8=", b64u = "__8" },
		{ raw = "\xfb\xef", b64 = "++8=", b64u = "--8" },
		{ raw = "fo", b64 = "Zm8=", b64u = "Zm8" },
		{ raw = "\x00\x00\x00", b64 = "AAAA", b64u = "AAAA" },
		{ raw = "\xff\xff\xff", b64 = "////", b64u = "____" },
		{ raw = "\xfb\xef\xbf", b64 = "+++/", b64u = "---_" },
		{ raw = "\xfb\xff\xbe", b64 = "+/++", b64u = "-_--" },
		{ raw = "foo", b64 = "Zm9v", b64u = "Zm9v" },
	}
	for _, c in cases do
		assert(E.base64(c.raw) == c.b64, `base64({#c.raw} bytes)`)
		assert(buffer.tostring(E.unbase64(c.b64)) == c.raw, `unbase64({c.b64})`)
		assert(E.base64url(c.raw) == c.b64u, `base64url({#c.raw} bytes)`)
		assert(buffer.tostring(E.unbase64url(c.b64u)) == c.raw, `unbase64url({c.b64u})`)
	end
end

-- 2. Every invalid byte (0..255) at every position of 4-, 8-, 12-, 16-char inputs ----------
do
	-- Full unpadded inputs (all alphabet chars).
	-- Expected bytes from Python's base64.b64decode, not from Munire.
	local DECODED =
		{ [4] = "001083", [8] = "001083105187", [12] = "00108310518720928b", [16] = "00108310518720928b30d38f" }
	for _, len in { 4, 8, 12, 16 } do
		local sample = string.sub("ABCDEFGHIJKLMNOP", 1, len)
		assert(Munire.encoding.hex(E.unbase64(sample)) == DECODED[len], `unbase64 {sample}: wrong bytes`)
		assert(Munire.encoding.hex(E.unbase64url(sample)) == DECODED[len], `unbase64url {sample}: wrong bytes`)

		-- Standard Base64: '=' at the final byte is parsed as padding, checked separately below.
		for pos = 1, len do
			for _, bad in STD_INVALID do
				if not (pos == len and bad == 61) then
					expectError(
						"unbase64",
						E.unbase64,
						mutateAt(sample, pos, bad),
						`bad character at position {pos}`,
						`unbase64 len={len} pos={pos} byte={bad}`
					)
				end
			end
		end
		-- '=' at final byte of len-char string ending in 'D'(3)/'H'(7)/'L'(11)/'P'(15): all have
		-- non-zero lower 2 bits except index 0,4,8,...; here last-1 char is 'C'(2)/'G'(6)/'K'(10)/'O'(14),
		-- all of which have (idx % 4 == 2) != 0, so replacing the last char with '=' is noncanonical.
		expectError(
			"unbase64",
			E.unbase64,
			mutateAt(sample, len, 61),
			"noncanonical trailing bits",
			`unbase64 len={len} trailing = noncanonical`
		)

		-- Base64url: every non-alphabet byte (including '=') is rejected at every position.
		for pos = 1, len do
			for _, bad in URL_INVALID do
				expectError(
					"unbase64url",
					E.unbase64url,
					mutateAt(sample, pos, bad),
					`bad character at position {pos}`,
					`unbase64url len={len} pos={pos} byte={bad}`
				)
			end
		end
	end

	-- Padded 4-, 8-, 12-, 16-char standard Base64 inputs (both 1-'=' and 2-'=' forms).
	for _, len in { 4, 8, 12, 16 } do
		local prefix = string.rep("A", len - 4)
		for _, tail in { "AAA=", "AA==" } do
			local sample = prefix .. tail
			local dataLen = if string.sub(tail, -2) == "==" then len - 2 else len - 1
			assert(buffer.len(E.unbase64(sample)) == dataLen * 3 // 4)
			for pos = 1, dataLen do
				for _, bad in STD_INVALID do
					-- Replacing the last data char of a 1-'=' input with '=' turns it into valid 2-'=' padding.
					if not (tail == "AAA=" and pos == dataLen and bad == 61) then
						expectError(
							"unbase64",
							E.unbase64,
							mutateAt(sample, pos, bad),
							`bad character at position {pos}`,
							`unbase64 padded len={len} tail={tail} pos={pos} byte={bad}`
						)
					end
				end
			end
			-- Also verify invalid non-'=' bytes at the padding positions themselves.
			-- When the final '=' of a '==' tail is replaced, the preceding '=' becomes
			-- the first bad character (left-to-right scan).
			for pos = dataLen + 1, len do
				local expectedPos = if tail == "AA==" and pos == len then len - 1 else pos
				for _, bad in STD_INVALID do
					if bad ~= 61 then
						expectError(
							"unbase64",
							E.unbase64,
							mutateAt(sample, pos, bad),
							`bad character at position {expectedPos}`,
							`unbase64 pad-pos len={len} tail={tail} pos={pos} byte={bad}`
						)
					end
				end
			end
		end
	end

	-- Unpadded tail lengths for Base64url (2, 3, 6, 7, 10, 11, 14, 15).
	for _, len in { 2, 3, 6, 7, 10, 11, 14, 15 } do
		local sample = string.rep("A", len)
		assert(buffer.len(E.unbase64url(sample)) == len * 3 // 4)
		for pos = 1, len do
			for _, bad in URL_INVALID do
				expectError(
					"unbase64url",
					E.unbase64url,
					mutateAt(sample, pos, bad),
					`bad character at position {pos}`,
					`unbase64url tail len={len} pos={pos} byte={bad}`
				)
			end
		end
	end
end

-- 3. Lengths not a multiple of 4 -----------------------------------------------------------
do
	for len = 1, 33 do
		if len % 4 ~= 0 then
			local s = string.rep("A", len)
			expectError("unbase64", E.unbase64, s, "bad length", `unbase64 len={len}`)
		end
		if len % 4 == 1 then
			local s = string.rep("A", len)
			expectError("unbase64url", E.unbase64url, s, "bad length", `unbase64url len={len}`)
		end
	end
end

-- 4. Padding violations: '=' in non-final positions, '=' followed by data, 3+ '=' ----------
do
	local padErrors: { { text: string, problem: string } } = {
		-- Non-final '='
		{ text = "=AAA", problem = "bad character at position 1" },
		{ text = "A=AA", problem = "bad character at position 2" },
		{ text = "AA=A", problem = "bad character at position 3" },
		{ text = "A==A", problem = "bad character at position 2" },
		{ text = "==AA", problem = "bad character at position 1" },
		{ text = "=AA=", problem = "bad character at position 1" },
		{ text = "A=A=", problem = "bad character at position 2" },
		{ text = "=A==", problem = "bad character at position 1" },
		-- '=' followed by data
		{ text = "AA==AAAA", problem = "bad character at position 3" },
		{ text = "AAA=AAAA", problem = "bad character at position 4" },
		{ text = "AA==AA==", problem = "bad character at position 3" },
		{ text = "AAA=AAA=", problem = "bad character at position 4" },
		{ text = "AAAA=AAA", problem = "bad character at position 5" },
		{ text = "AAAA==AA", problem = "bad character at position 5" },
		{ text = "AAAAAAAAA=AA", problem = "bad character at position 10" },
		-- Three or more '='
		{ text = "A===", problem = "bad character at position 2" },
		{ text = "====", problem = "bad character at position 1" },
		{ text = "AAAAA===", problem = "bad character at position 6" },
		{ text = "AAAA====", problem = "bad character at position 5" },
		{ text = "AA===", problem = "bad length" },
		{ text = "AA====", problem = "bad length" },
		{ text = "AAA==", problem = "bad length" },
		{ text = "========", problem = "bad character at position 1" },
		-- Wrong padding count (valid length 4, too little or too much)
		{ text = "Zg", problem = "bad length" },
		{ text = "Zg=", problem = "bad length" },
		{ text = "Zm8", problem = "bad length" },
		{ text = "Zm9v=", problem = "bad length" },
		{ text = "Zm9v==", problem = "bad length" },
	}
	for _, tc in padErrors do
		expectError("unbase64", E.unbase64, tc.text, tc.problem, `unbase64 pad "{tc.text}"`)
	end

	-- Base64url rejects any '=' padding anywhere.
	for _, text in { "Zg=", "Zg==", "Zm8=", "AA==", "AAA=", "AAAA=", "A===", "====", "=AAA", "AA=A", "AA==AAAA" } do
		local expectedProblem = if #text % 4 == 1
			then "bad length"
			else `bad character at position {string.find(text, "=", 1, true)}`
		expectError("unbase64url", E.unbase64url, text, expectedProblem, `unbase64url pad "{text}"`)
	end
end

-- 5. Exhaustive non-zero trailing pad bits (1-'=' and 2-'=' forms, and url equivalents) ----
do
	-- Two-'=' form (2 data chars): bits 0..3 of the 2nd char must be 0 (value % 16 == 0).
	for i = 1, 64 do
		local ch = string.sub(STD_ALPHA, i, i)
		local uch = string.sub(URL_ALPHA, i, i)
		local val = i - 1
		local b64 = "A" .. ch .. "=="
		local b64u = "A" .. uch
		if val % 16 == 0 then
			local d = E.unbase64(b64)
			local du = E.unbase64url(b64u)
			assert(buffer.len(d) == 1 and buffer.readu8(d, 0) == val // 16)
			assert(buffer.len(du) == 1 and buffer.readu8(du, 0) == val // 16)
		else
			expectError("unbase64", E.unbase64, b64, "noncanonical trailing bits", `2-pad val={val}`)
			expectError("unbase64url", E.unbase64url, b64u, "noncanonical trailing bits", `url-2 val={val}`)
		end
		-- Same check after 16-byte unrolled block boundary.
		local prefix = string.rep("A", 16)
		if val % 16 ~= 0 then
			expectError("unbase64", E.unbase64, prefix .. b64, "noncanonical trailing bits", `2-pad+16 val={val}`)
			expectError(
				"unbase64url",
				E.unbase64url,
				prefix .. b64u,
				"noncanonical trailing bits",
				`url-2+16 val={val}`
			)
		end
	end

	-- One-'=' form (3 data chars): bits 0..1 of the 3rd char must be 0 (value % 4 == 0).
	for i = 1, 64 do
		local ch = string.sub(STD_ALPHA, i, i)
		local uch = string.sub(URL_ALPHA, i, i)
		local val = i - 1
		local b64 = "AA" .. ch .. "="
		local b64u = "AA" .. uch
		if val % 4 == 0 then
			local d = E.unbase64(b64)
			local du = E.unbase64url(b64u)
			assert(buffer.len(d) == 2 and buffer.readu8(d, 0) == 0 and buffer.readu8(d, 1) == val // 4)
			assert(buffer.len(du) == 2 and buffer.readu8(du, 0) == 0 and buffer.readu8(du, 1) == val // 4)
		else
			expectError("unbase64", E.unbase64, b64, "noncanonical trailing bits", `1-pad val={val}`)
			expectError("unbase64url", E.unbase64url, b64u, "noncanonical trailing bits", `url-1 val={val}`)
		end
		local prefix = string.rep("A", 16)
		if val % 4 ~= 0 then
			expectError("unbase64", E.unbase64, prefix .. b64, "noncanonical trailing bits", `1-pad+16 val={val}`)
			expectError(
				"unbase64url",
				E.unbase64url,
				prefix .. b64u,
				"noncanonical trailing bits",
				`url-1+16 val={val}`
			)
		end
	end
end

-- 6. Cross-alphabet, whitespace, and NUL (including at block boundaries) -------------------
do
	for _, ch in { "-", "_" } do
		for pos = 1, 4 do
			expectError(
				"unbase64",
				E.unbase64,
				mutateAt("AAAA", pos, string.byte(ch)),
				`bad character at position {pos}`,
				`unbase64 rejects '{ch}' at {pos}`
			)
		end
	end
	for _, ch in { "+", "/" } do
		for pos = 1, 4 do
			expectError(
				"unbase64url",
				E.unbase64url,
				mutateAt("AAAA", pos, string.byte(ch)),
				`bad character at position {pos}`,
				`unbase64url rejects '{ch}' at {pos}`
			)
		end
	end
	local wsAndNul = { " ", "\t", "\r", "\n", "\v", "\f", "\0" }
	for _, ch in wsAndNul do
		local b = string.byte(ch)
		expectError("unbase64", E.unbase64, ch .. "AAAA", "bad length")
		expectError("unbase64", E.unbase64, "AAAA" .. ch, "bad length")
		expectError("unbase64", E.unbase64, "AA" .. ch .. "A", "bad character at position 3")
		expectError(
			"unbase64",
			E.unbase64,
			"AAAAAAAAAAAAAAAA" .. mutateAt("AAAA", 2, b),
			"bad character at position 18"
		)
		expectError("unbase64url", E.unbase64url, ch .. "AAAA", "bad length")
		expectError("unbase64url", E.unbase64url, "AAAA" .. ch, "bad length")
		expectError("unbase64url", E.unbase64url, "AA" .. ch .. "A", "bad character at position 3")
		expectError(
			"unbase64url",
			E.unbase64url,
			"AAAAAAAAAAAAAAAA" .. mutateAt("AAAA", 2, b),
			"bad character at position 18"
		)
	end
end

-- 7. Error precedence: bad character reported before noncanonical trailing bits ------------
do
	expectError("unbase64", E.unbase64, "!B==", "bad character at position 1")
	expectError("unbase64", E.unbase64, "A!B=", "bad character at position 2")
	expectError("unbase64", E.unbase64, "AAAAAAAAAAAAAAAA!AA=", "bad character at position 17")
	expectError("unbase64url", E.unbase64url, "!B", "bad character at position 1")
	expectError("unbase64url", E.unbase64url, "A!B", "bad character at position 2")
	expectError("unbase64url", E.unbase64url, "AAAAAAAAAAAAAAAA!AA", "bad character at position 17")
end

print("base64-strict spec passed")

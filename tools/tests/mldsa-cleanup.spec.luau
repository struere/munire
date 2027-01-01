--!strict
-- Shows that tests/Spec/mldsa-cleanup.spec.luau would catch a missing wipe. Every line of
-- src/MlDsa.luau that calls `buffer.fill` or `xofWipe`, and every line of `xofWipe` in
-- src/Sha3.luau, is blanked in turn in a disposable copy held in memory, and the cleanup
-- check must then fail. So is the check in `sign` that raises on short `rnd` before any secret
-- is written. These run with SHA-3's buffer kernel, the only one that uses its
-- OTHER buffer and the scratch in RC. The wipe of the probe in Sha3's `pick` runs with the
-- kernel picked on first use, as it is only reached then.

local fs = require("@lune/fs")

local MlDsa = require("../../src/MlDsa")
local MlDsaScratch = require("../../tests/Harness/MlDsaScratch")

local function split(path: string): { string }
	return string.split((string.gsub(fs.readFile(path), "\r\n", "\n")), "\n")
end

local sources = { MlDsa = split("src/MlDsa.luau"), Sha3 = split("src/Sha3.luau") }

local function texts(override: string?, lines: { string }?): { [string]: string }
	local out = {}
	for name, list in sources do
		out[name] = table.concat(if name == override then lines :: { string } else list, "\n")
	end
	return out
end

type Site = { module: string, index: number, kernel: string? }
local list: { Site } = {}
for index, line in sources.MlDsa do
	local code = string.gsub(line, "%-%-.*$", "")
	if
		string.find(code, "buffer.fill(", 1, true)
		or string.find(code, "xofWipe(", 1, true)
		or string.find(code, "buffer.copy(SEEDS, 0, rnd, 32, 0)", 1, true)
	then
		table.insert(list, { module = "MlDsa", index = index, kernel = "buffer" })
	end
end
local inside = false
for index, line in sources.Sha3 do
	if string.match(line, "^local function xofWipe%(") then
		inside = true
	elseif inside and line == "end" then
		inside = false
	elseif inside then
		assert(string.find(line, "buffer.fill(", 1, true), `src/Sha3.luau:{index} in xofWipe is not a wipe`)
		table.insert(list, { module = "Sha3", index = index, kernel = "buffer" })
	end
end
local picking = false
for index, line in sources.Sha3 do
	if string.match(line, "^local function choose%(") then
		picking = true
	elseif picking and line == "end" then
		picking = false
	elseif picking and string.find(line, "buffer.fill(", 1, true) then
		table.insert(list, { module = "Sha3", index = index })
	end
end
assert(#list >= 30, `found only {#list} cleanup sites; has the module changed shape?`)

for _, kernel in { "buffer", "pick" } do
	local clean = MlDsaScratch.run(MlDsaScratch.load("src", texts(), if kernel == "pick" then nil else kernel), MlDsa)
	assert(#clean == 0, `the unmodified module fails its own cleanup check:\n  {table.concat(clean, "\n  ")}`)
end

-- Force exhaustion in both private samplers without a public test hook.
local function exhaustion(src: { [string]: string }, kernel: string?): { string }
	-- No word of accepted nibbles ever fills up, for either value of eta, and no position of a
	-- challenge is accepted, by the private sampler or the public one.
	local code, n = string.gsub(src.MlDsa, "local full = arshift[^\n]+", "local full = 0")
	assert(n == 6)
	code, n = string.gsub(code, "local live = arshift[^\n]+", "local live = 0")
	assert(n == 8)
	code, n = string.gsub(code, "if j <= i then", "if false then")
	assert(n == 1)
	local load = MlDsaScratch.load("src", { MlDsa = code, Sha3 = src.Sha3 }, kernel)
	local pk, sk = MlDsa.keyPair(MlDsa.ML_DSA_65, buffer.create(32))
	local sig = MlDsa.sign(MlDsa.ML_DSA_65, sk, buffer.create(0), buffer.create(0), buffer.create(32))
	local issues = {}
	local function check(label: string, call: () -> ...any)
		local ran = false
		local problems = load.check(label, function()
			local ok, err = pcall(call)
			ran = not ok and string.find(tostring(err), "sampling limit reached", 1, true) ~= nil
		end)
		assert(ran, label)
		for _, problem in problems do
			table.insert(issues, problem)
		end
	end
	for _, name in { "mldsa44", "mldsa65" } do
		local dsa = load.dsas[name]
		check(`{name} random key exhaustion`, dsa.generateKeyPair)
		check(`{name} seed exhaustion`, function()
			return dsa.keyPairFromSeed(string.rep("s", 32))
		end)
	end
	check("challenge exhaustion", function()
		return load.dsas.mldsa65.sign(buffer.tostring(sk), "message")
	end)
	assert(not load.dsas.mldsa65.verify(pk, "", sig))
	return issues
end

-- Force the 512-byte fallback for every polynomial (succeeding) and verify cleanup and exact keys.
local function forcedFallback(src: { [string]: string }, kernel: string?): { string }
	local code, n = string.gsub(src.MlDsa, "if first ~= 0xffffffff then", "if true then")
	assert(n == 2)
	local load = MlDsaScratch.load("src", { MlDsa = code, Sha3 = src.Sha3 }, kernel)
	local seed = string.rep("s", 32)
	local seedBuf = buffer.fromstring(seed)
	local issues = {}
	for _, pair in
		{
			{ "mldsa44", MlDsa.ML_DSA_44 },
			{ "mldsa65", MlDsa.ML_DSA_65 },
			{ "mldsa87", MlDsa.ML_DSA_87 },
		} :: { { any } }
	do
		local name: string, set: any = pair[1], pair[2]
		local wantPk, wantSk = MlDsa.keyPair(set, seedBuf)
		local matched = false
		local problems = load.check(`{name} forced fallback`, function()
			local gotPk, gotSk = load.dsas[name].keyPairFromSeed(seed)
			assert(buffer.tostring(gotPk) == buffer.tostring(wantPk), `{name} fallback pk mismatch`)
			assert(buffer.tostring(gotSk) == buffer.tostring(wantSk), `{name} fallback sk mismatch`)
			matched = true
			return gotPk, gotSk
		end)
		-- check catches errors to inspect scratch on failure. Require success here too.
		assert(matched, `{name} forced fallback did not return the expected keys`)
		for _, problem in problems do
			table.insert(issues, problem)
		end
		for _, problem in
			load.starved(`{name} forced fallback`, function()
				return load.module.keyPair(set, seedBuf)
			end)
		do
			table.insert(issues, problem)
		end
	end
	return issues
end
assert(#exhaustion(texts(), "buffer") == 0)
assert(#forcedFallback(texts(), "buffer") == 0)
assert(#forcedFallback(texts(), "locals") == 0)

for _, site in list do
	local lines = table.clone(sources[site.module])
	local text = string.match(lines[site.index], "^%s*(.-)%s*$")
	lines[site.index] = ""
	local ok, failures = pcall(function()
		local src = texts(site.module, lines)
		local issues = MlDsaScratch.run(MlDsaScratch.load("src", src, site.kernel), MlDsa, true)
		if #issues == 0 then
			issues = exhaustion(src, site.kernel)
		end
		return if #issues == 0 then forcedFallback(src, site.kernel) else issues
	end)
	assert(not ok or #failures > 0, `removing "{text}" (src/{site.module}.luau:{site.index}) went unnoticed`)
end

print(`mldsa cleanup mutants passed ({#list} omitted wipes caught)`)

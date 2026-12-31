--!strict
-- The release gate, run the same way locally and in CI:
--   lune run tools/verify.luau            (from the repository root)
-- Tooling specs, generated code, source specs, other implementations, native code and type
-- checks, then Darklua, both Argon models (checked module by module) and every spec again
-- against the minified source.
-- Removes build/Munire.rbxm and build/Munire-source.rbxm first and writes them
-- again only when all of it passes. Each run gets its own staging folder under
-- build/release/.
-- Needs the tools pinned in rokit.toml, Python 3.10+ and Node.js 22+.

local fs = require("@lune/fs")
local process = require("@lune/process")
local task = require("@lune/task")

local Native = require("./lib/native")
local Release = require("./lib/release")
local Toolchain = require("./lib/toolchain")

local PROJECT = "default.project.json"
local MODELS = { "Munire-source.rbxm", "Munire.rbxm" }
local PYTHON = if process.os == "windows" then "python" else "python3"

local PARALLEL = 6

local function step(title: string)
	print(`\n== {title}`)
end

type Job = { program: string, arguments: { string }, cwd: string? }

-- Runs every job in its own process, a few at a time, then reports them in order.
local function runAll(jobs: { Job })
	local results: { [number]: Toolchain.Result } = {}
	local started, running, finished = 0, 0, 0
	while finished < #jobs do
		while running < PARALLEL and started < #jobs do
			started += 1
			running += 1
			local index, job = started, jobs[started]
			task.spawn(function()
				local ok, result = pcall(Toolchain.run, job.program, job.arguments, job.cwd)
				results[index] = if ok
					then result
					else { ok = false, code = -1, stdout = "", stderr = tostring(result) }
				running -= 1
				finished += 1
			end)
		end
		task.wait(0.02)
	end

	local failed = 0
	for index, job in jobs do
		local result, label = results[index], `{job.program} {table.concat(job.arguments, " ")}`
		if result.ok then
			local lines = string.split((string.gsub(result.stdout, "%s+$", "")), "\n")
			print(`ok   {label}: {lines[#lines]}`)
		else
			failed += 1
			print(`FAIL {label} (exit {result.code})\n{result.stdout}{result.stderr}`)
		end
	end
	assert(failed == 0, `{failed} of {#jobs} run(s) failed`)
end

-- Whether a spec needs nothing from Lune.
local function isStandalone(spec: string): boolean
	local source = fs.readFile(spec)
	return not string.find(source, "@lune/", 1, true) and not string.find(source, "Harness/", 1, true)
end

-- Runs each spec under Lune. Specs that need nothing from Lune also run in standalone Luau,
-- interpreted and as native code.
local function runSpecs(specs: { string }, cwd: string?)
	assert(#specs > 0, "no specs found")
	local jobs: { Job } = {}
	for _, spec in specs do
		table.insert(jobs, { program = "lune", arguments = { "run", spec }, cwd = cwd })
		if isStandalone(if cwd then `{cwd}/{spec}` else spec) then
			table.insert(jobs, { program = "luau", arguments = { "-O2", spec }, cwd = cwd })
			table.insert(jobs, { program = "luau", arguments = { "--codegen", "-O2", spec }, cwd = cwd })
		end
	end
	runAll(jobs)
end

-- Runs the generators on a copy of src/ and requires the same files back.
local function checkGenerated(stage: string)
	fs.copy("src", `{stage}/generated/src`)
	fs.writeDir(`{stage}/generated/tools`)
	for _, file in fs.readDir("tools") do
		if string.match(file, "^gen_%w+%.py$") then
			fs.copy(`tools/{file}`, `{stage}/generated/tools/{file}`)
		end
	end
	for _, file in fs.readDir(`{stage}/generated/tools`) do
		local result = Toolchain.check(PYTHON, { `{stage}/generated/tools/{file}` })
		print(`ok   {file} {string.gsub(result.stdout, "%s+$", "")}`)
	end
	Toolchain.check("stylua", { `{stage}/generated/src` })
	for _, file in Release.files("src") do
		assert(
			Release.normalize(fs.readFile(`src/{file}`))
				== Release.normalize(fs.readFile(`{stage}/generated/src/{file}`)),
			`src/{file} does not match its generator; see tools/gen_*.py`
		)
	end
	fs.removeDir(`{stage}/generated`)
end

local function buildModel(project: string, source: string, output: string)
	Toolchain.check("argon", { "build", project, "-o", output })
	assert(fs.isFile(output), `argon wrote no {output}`)
	local failures = Release.compareModel(output, Release.expectedTree(source, "Munire"))
	assert(#failures == 0, `{output} does not match {source}:\n  {table.concat(failures, "\n  ")}`)
	print(`ok   {output} matches {source}`)
end

local function main()
	assert(#process.args == 0, "usage: lune run tools/verify.luau")
	assert(fs.isFile("rokit.toml") and fs.isDir("src"), "run from the repository root")

	-- A failed run must not leave an earlier run's models looking current.
	for _, model in MODELS do
		if fs.isFile(`build/{model}`) then
			fs.removeFile(`build/{model}`)
		end
	end

	local STAGE = Toolchain.scratch("build/release")
	print(`Staging in {STAGE}`)

	step("toolchain")
	-- Standalone Luau has no version option.
	for _, tool in { "lune", "darklua", "argon", "stylua" } do
		print(`{tool} {Toolchain.requireVersion(tool)}`)
	end

	step("tooling specs")
	local tooling: { Job } = {}
	for _, spec in Release.specs("tools/tests") do
		table.insert(tooling, { program = "lune", arguments = { "run", spec } })
	end
	table.insert(tooling, { program = "lune", arguments = { "run", "tools/site/fixtures/record.luau", "--check" } })
	-- The site shows only published data, so it must match the accepted runs it lists.
	table.insert(tooling, { program = PYTHON, arguments = { "benchmarks/publish.py", "--check" } })
	runAll(tooling)

	step("generated code and formatting")
	checkGenerated(STAGE)
	Toolchain.check("stylua", { "--check", "src", "tests", "tools", "benchmarks" })
	print("ok   formatting")

	step("source specs")
	runSpecs(Release.specs("tests"))

	step("other implementations")
	runAll({
		{ program = PYTHON, arguments = { "tests/Interop/hashes.py" } },
		{ program = PYTHON, arguments = { "tools/convert_wycheproof.py", "--check" } },
		{ program = PYTHON, arguments = { "tools/check_quartic.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/edge_hashes.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/chaskey.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/chacha.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/xoodyak.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/sparkle.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/csprng.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/blake3_modes.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/pbkdf2.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/sha3.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/mlkem.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/mldsa.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/hashes2.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/hashes2.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/blake2b.py" } },
		{ program = PYTHON, arguments = { "tests/Interop/blake2b.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/kmac.py" } },
		{ program = PYTHON, arguments = { "tools/convert_mlkem_vectors.py", "--check" } },
		{ program = PYTHON, arguments = { "tools/convert_mldsa_vectors.py", "--check" } },
		{ program = PYTHON, arguments = { "tests/Interop/xoodyak.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/sparkle.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/csprng.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/blake3_modes.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/pbkdf2.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/sha3.py", "luau", "--codegen", "-O2" } },
		{ program = PYTHON, arguments = { "tests/Interop/ascon_interop.py" } },
		{ program = "node", arguments = { "tests/Interop/aead.mjs" } },
		{ program = "node", arguments = { "tests/Interop/edge_aead.mjs" } },
		{ program = "node", arguments = { "tests/Interop/curves.mjs" } },
		{ program = "node", arguments = { "tests/Interop/pbkdf2.mjs" } },
	})

	step("native code")
	for _, line in Native.check() do
		print(`ok   {line}`)
	end

	step("type check")
	local typecheck = Toolchain.run("lune", { "run", "tools/typecheck.luau" })
	print(typecheck.stdout .. typecheck.stderr)
	assert(typecheck.ok, "type check failed")
	local analyzed = { "analyze", "--platform=standard", "src", "benchmarks", "tests/Interop" }
	for _, spec in Release.specs("tests") do
		if isStandalone(spec) then
			table.insert(analyzed, spec)
		end
	end
	Toolchain.check("luau-lsp", analyzed)
	print("ok   standalone analysis")

	step("minify")
	Toolchain.check("darklua", { "process", "src", `{STAGE}/src`, "-c", ".darklua.json5" })
	local sources, minified = Release.files("src"), Release.files(`{STAGE}/src`)
	assert(
		table.concat(sources, "\n") == table.concat(minified, "\n"),
		`darklua output does not hold the same files as src/:\n{table.concat(minified, "\n")}`
	)
	print(`ok   {#minified} files`)

	step("models")
	fs.copy(PROJECT, `{STAGE}/{PROJECT}`)
	buildModel(PROJECT, "src", `{STAGE}/Munire-source.rbxm`)
	buildModel(`{STAGE}/{PROJECT}`, `{STAGE}/src`, `{STAGE}/Munire.rbxm`)

	step("minified specs")
	-- The stage holds only the minified src/ and a copy of tests/, so a spec run
	-- from it cannot reach the original source. This also proves that Darklua kept the
	-- floating point constants it folded exact.
	fs.copy("tests", `{STAGE}/tests`)
	local staged = {}
	for _, spec in Release.specs(`{STAGE}/tests`) do
		table.insert(staged, string.sub(spec, #STAGE + 2))
	end
	runSpecs(staged, STAGE)

	for _, model in MODELS do
		fs.move(`{STAGE}/{model}`, `build/{model}`, true)
	end
	fs.removeDir(STAGE)
	print("\nrelease verification passed: build/Munire.rbxm, build/Munire-source.rbxm")
end

local ran, problem = pcall(main)
if not ran then
	print(`\nrelease verification FAILED: {problem}`)
	process.exit(1)
end

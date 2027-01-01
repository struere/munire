--!strict
-- If the build of a prepared key's comb, or of the base point's, stops partway, the next
-- verification must be able to finish it. Arguments: "prepared" or "cold base" for one of them,
-- and "all" to fail every allocation instead of a sample.
local Interrupt = require("../Harness/Interrupt")
local Encoding = require("../../src/Encoding")
local process = require("@lune/process")

local public = assert(Encoding.unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
local signature = assert(
	Encoding.unhex(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
			.. "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	)
)
local message = buffer.create(0)
local badMessage = buffer.fromstring("wrong message")

local clean = Interrupt.new("clean").load("Ed25519")
for _, invalid in { buffer.create(63), buffer.fromstring(string.rep("\255", 64)) } do
	local prepared = assert(clean.prepare(public))
	assert(not clean.verifyPrepared(prepared, message, invalid))
	assert(not prepared.verified and prepared.comb == nil, "invalid signature marked the prepared key verified")
	assert(clean.verifyPrepared(prepared, message, signature))
	assert(prepared.verified and prepared.comb == nil, "first valid signature built the comb")
	assert(clean.verifyPrepared(prepared, message, signature))
	assert(prepared.comb and not prepared.point, "second valid signature did not install the comb")
end

-- The decoded point is public and buildComb reads it without changing it.
local verified = assert(clean.prepare(public))
assert(clean.verifyPrepared(verified, message, signature))
local withComb = table.clone(verified)
assert(clean.verifyPrepared(withComb, message, signature))

local cap = if process.args[2] == "all" then math.huge else 250

local function sweep(which: string, mode: "allocation"?): number
	local warm = Interrupt.new(mode)
	local warmEd = warm.load("Ed25519")
	assert(warmEd.verifyPrepared(table.clone(withComb), message, signature))

	local function fixture()
		if which == "prepared" then
			return warm, warmEd, table.clone(verified)
		end
		local fresh = Interrupt.new(mode)
		return fresh, fresh.load("Ed25519"), table.clone(withComb)
	end

	local meter, ed, prepared = fixture()
	meter.begin(0)
	assert(ed.verifyPrepared(prepared, message, signature))
	local total = meter.finish()
	assert(total > 0)
	-- The allocations mark the steps of the build, and the rest of it runs at native speed.
	local points = Interrupt.points(total, if mode then cap else 120)

	local checked = 0
	for _, k in points do
		local probe, victim, key = fixture()
		probe.begin(k, mode == nil and k % 2 == 0)
		local ok, err = pcall(victim.verifyPrepared, key, message, signature)
		local _, call = probe.finish()
		assert(not ok and err == Interrupt.STOP, string.format("%s comb: missed interruption %d/%d", which, k, total))
		local valid, result = pcall(victim.verifyPrepared, key, message, signature)
		assert(
			valid and result == true and not victim.verifyPrepared(key, badMessage, signature),
			string.format(
				"%s comb: verification changed after %s at %d/%d (%s)",
				which,
				call,
				k,
				total,
				tostring(result)
			)
		)
		checked += 1
	end
	print(string.format("%s comb: %d interruptions across %d %s", which, checked, total, mode or "buffer calls"))
	return checked
end

local checked = 0
for _, which in { "prepared", "cold base" } do
	if not process.args[1] or process.args[1] == which then
		checked += sweep(which)
		checked += sweep(which, "allocation")
	end
end
print(string.format("prepared Ed25519 interruption spec passed (%d interruptions)", checked))

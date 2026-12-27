local fs = require("@lune/fs")
local roblox = require("@lune/roblox")
local roots = roblox.deserializeModel(fs.readFile("build/Munire.rbxm"))
assert(#roots == 1 and roots[1].Name == "Munire")
local root = roots[1]
local function check(module, path)
	assert(module:IsA("ModuleScript"))
	assert(module.Source:gsub("\r\n", "\n") == fs.readFile(path):gsub("\r\n", "\n"), path)
end
check(root, "src/init.luau")
assert(#root:GetChildren() == 8)
for _, name in { "Sha256", "Sha512", "Blake2s", "Blake3", "ChaCha20Poly1305", "Native", "Encoding", "Checksum" } do
	check(root:FindFirstChild(name), "src/" .. name .. ".luau")
end
print("Munire model contains all nine source modules")

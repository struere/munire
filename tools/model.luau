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
local children = 0
for _, name in fs.readDir("src") do
	if name ~= "init.luau" and name:match("%.luau$") then
		check(root:FindFirstChild(name:sub(1, -6)), "src/" .. name)
		children += 1
	end
end
assert(#root:GetChildren() == children)
print(`Munire model contains all {children + 1} source modules`)

--!strict
-- Loads src/ under Lune with extra globals, such as a fake `game`, so that code which only
-- runs in Roblox can be tested. Each loader has its own require() cache.
-- Custom environments turn off fast calls and native code, so never time anything here.

local fs = require("@lune/fs")
local luau = require("@lune/luau")

local Loader = {}

function Loader.new(globals: { [string]: any }, onLoad: ((string) -> ())?): (string) -> any
	local cache: { [string]: any } = {}
	local function load(name: string): any
		if cache[name] == nil then
			if onLoad then
				onLoad(name)
			end
			local path = `src/{name}.luau`
			local environment: { [string]: any } = table.clone(globals)
			environment.require = function(target: string): any
				local child = string.match(target, "^@self/(%w+)$") or string.match(target, "^%./(%w+)$")
				assert(child, `Loader: cannot require {target} from {path}`)
				return load(child :: string)
			end
			cache[name] = luau.load(fs.readFile(path), { debugName = path, environment = environment })()
		end
		return cache[name]
	end
	return load
end

return Loader

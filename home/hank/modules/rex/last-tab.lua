-- Run with `rex do last-tab.lua --all`: remembers each session's previously
-- active window in a file that init.lua's tab_last action reads. init.lua
-- itself is never sent events, so it cannot track this on its own.
local path = assert(rex.args.state, "pass state=<file>")

local function load()
  local file = io.open(path)
  if not file then return {} end
  local ok, state = pcall(rex.json.decode, file:read("*a"))
  file:close()
  return ok and type(state) == "table" and state or {}
end

local previous = load()
local current = {}

local function save()
  local file = assert(io.open(path .. ".tmp", "w"))
  file:write(rex.json.encode(previous))
  file:close()
  assert(os.rename(path .. ".tmp", path))
end

local sessions = rex.call("session.list") or {}
for _, session in ipairs(sessions.sessions or {}) do
  -- A script may only read sessions it is attached to; --all keeps the events.
  rex.session.attach{ session_id = session.session_id }
  local view = rex.session.view{ session_id = session.session_id }
  if view then current[session.session_id] = view.active_window_id end
end

rex.on("active_window_changed", function(ctx, ev)
  local id = ev.session_id or ctx.session_id
  if not id or not ev.window_id or current[id] == ev.window_id then return end
  previous[id], current[id] = current[id], ev.window_id
  save()
end)

rex.on("session_destroyed", function(_, ev)
  current[ev.session_id] = nil
  if previous[ev.session_id] then
    previous[ev.session_id] = nil
    save()
  end
end)

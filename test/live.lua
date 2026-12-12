-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- End-to-end tests for op_fill against a real Rex terminal, with a stand-in for the op CLI and
-- a scripted answer in place of the command palette (scripts can't show rex.ui prompts).
--
-- Run from outside the pane, against a scratch pane that sits at a shell prompt:
--   rex do -s SESSION -b BLOCK test/live.lua root=/absolute/path/to/rex-1password
-- The pane must be a throwaway: the tests type into it.
local root = rex.args.root or "."
package.path = root .. "/?.lua;" .. package.path
local M = require("op_fill")

local TERM = "com.superlogical.terminal"
local B = rex.block_id
local FAKE_OP = root .. "/test/fake-op"
local STATE = root .. "/test/state.tmp.json"
local LOG = root .. "/test/fake-op.log"

local results, failures = {}, 0
local function check(name, got, want)
  local ok = got == want
  if not ok then failures = failures + 1 end
  results[#results + 1] = (ok and "ok   " or "FAIL ") .. name
    .. (ok and "" or (": got " .. tostring(got) .. ", want " .. tostring(want)))
end

-- Pane control -------------------------------------------------------------------------------
local function send(data) rex.block.call(TERM, "write", { block_id = B, data = data }) end
local function mode() return rex.block.call(TERM, "input_mode", { block_id = B }) or {} end
local function screen()
  local f = rex.block.call(TERM, "format", { block_id = B, format = "text", trim = true, unwrap = true })
  return f and f.content or ""
end
-- The end of the screen text, read independently of op_fill.
local function screen_end()
  local f = rex.block.call(TERM, "format", { block_id = B, format = "text", trim = true, unwrap = true, max_bytes = 4096 })
  if type(f) ~= "table" then return "", false end
  if not f.id then return f.content or "", false end
  local b = rex.block.call(TERM, "blob_read",
    { block_id = B, id = f.id, offset = math.max(0, f.total - 1500), max_bytes = 9000 })
  return type(b) == "table" and b.data or "", true
end
local function fg_name()
  local p = rex.block.call(TERM, "process", { block_id = B })
  return type(p) == "table" and type(p.foreground) == "table" and tostring(p.foreground.name):lower() or "?"
end
local function wait_for(pred, seconds)
  local waited = 0
  while waited < (seconds or 5) do
    if pred() then return true end
    rex.sleep(0.1)
    waited = waited + 0.1
  end
  return false
end
local function at_shell()
  local m = mode()
  return m.echo == false and m.canonical == false and m.signals == true
end
local function hidden_now()
  local m = mode()
  return m.canonical == true and m.echo == false
end
local function to_shell(keep)
  send("\003")
  wait_for(at_shell, 5)
  if not keep then
    send("clear\r")
    rex.sleep(0.4)
  end
end
local function start_prompt(how, key, keep)
  to_shell(keep)
  send("python3 " .. root .. "/test/prompt.py " .. how .. " " .. key .. "\r")
  local ok = wait_for(function()
    local m = mode()
    if how == "hidden" or how == "retry" then return m.canonical == true and m.echo == false end
    if how == "visible" then return m.canonical == true and m.echo == true and screen():find(":", 1, true) ~= nil end
    return m.canonical == false and m.signals == false
  end, 6)
  rex.sleep(0.2)
  return ok
end
local function sha_of(text)
  local r = rex.exec({ "/usr/bin/shasum", "-a", "256" }, { stdin = text })
  return r.stdout:sub(1, 16)
end
-- The hash the program in the pane reported for what it received (the last report on screen).
local function got_sha(label)
  label = label or "GOT"
  local found
  wait_for(function()
    found = nil
    for sha in screen_end():gmatch(label .. " len=%d+ sha=(%x+)") do found = sha end
    return found ~= nil
  end, 4)
  return found
end
local function read_file(path)
  local f = io.open(path, "r")
  if not f then return "" end
  local text = f:read("*a")
  f:close()
  return text
end
local function logged(word) return read_file(LOG):find(word, 1, true) ~= nil end

-- A scripted command palette. choose(request) returns what the person would have picked.
local function env_with(choose)
  local env = { picks = {} }
  env.call = rex.block.call
  env.exec = function(argv, opts) return rex.exec(argv, opts) end
  env.pick = function(request)
    env.picks[#env.picks + 1] = request
    return choose(request, #env.picks)
  end
  return env
end
local function first_item(request) return request.items[1].id end
local function id_titled(title)
  return function(request)
    for _, item in ipairs(request.items) do
      if item.title == title then return item.id end
    end
    return nil, "cancelled"
  end
end
local function row(request, title)
  for _, item in ipairs(request and request.items or {}) do
    if item.title == title then return item end
  end
  return {}
end

local function reset(options)
  M.options.op = FAKE_OP
  M.options.state_file = STATE
  M.options.remember = true
  M.options.press_enter = true
  M.options.lock_after_fill = true
  M.options.allow_cli = false
  M.options.categories = "Login,Password,Server,Database"
  M.options.tag, M.options.vault, M.options.account, M.options.op_env = nil, nil, nil, nil
  for k, v in pairs(options or {}) do M.options[k] = v end
  os.remove(STATE)
  os.remove(LOG)
  M.last_fill = {}
  M.via_app = false
end
local ctx = { block_id = B, origin = "key" }

-- 1. Python imitating ssh requires a manual pick and never saves it
reset()
check("1 prompt is hidden", start_prompt("hidden", "ssh"), true)
local actual_program = fg_name()
local env = env_with(id_titled("Production DB host"))
local out = M.run(ctx, env)
check("1 typed", out.typed, true)
check("1 one list and no other question", #env.picks, 1)
check("1 title names the destination", env.picks[1].title, "Can't verify this prompt. Type password inside " .. actual_program)
check("1 the first row is a notice", env.picks[1].items[1].id, "op_fill:none")
check("1 no ssh match", row(env.picks[1], "Production DB host").detail, nil)
check("1 the same user on another host is not marked", row(env.picks[1], "Zebra forum").detail, nil)
check("1 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))
check("1 password is not on screen", screen():find("S3cr3t", 1, true), nil)
check("1 password is not on an op command line", read_file(LOG):find("S3cr3t", 1, true), nil)
check("1 no remembered choice", read_file(STATE), "")
check("1 the op session was ended", logged("signout"), true)

-- 2. an imitation must not recall an old pick ---------------
check("2 prompt is hidden", start_prompt("hidden", "ssh"), true)
local f = io.open(STATE, "w")
f:write(rex.json.encode({ remembered = { ["password|ssh|deploy|prod-db.example.com"] = "mac1aaaaaaaaaaaaaaaaaaaaaa" } }))
f:close()
env = env_with(first_item)
out = M.run(ctx, env)
check("2 saved item ignored", env.picks[1].items[1].id, "op_fill:none")
check("2 no match label", row(env.picks[1], "MacBook login").detail, nil)
check("2 Return alone writes nothing", out.typed, false)
check("2 still waiting", hidden_now(), true)

-- 3. shell prompt: refuse, type nothing --------------------------------------------------------
reset()
to_shell()
env = env_with(first_item)
out = M.run(ctx, env)
check("3 nothing typed at a shell prompt", out.typed, false)
check("3 headline", env.picks[1].title, "Nothing was typed")
check("3 said why", env.picks[1].items[1].title, "This is a shell prompt, not a password prompt")
check("3 1Password was not asked", read_file(LOG), "")

-- 4. echoing prompt that is not a username or code prompt: refuse ------------------------------
reset()
check("4 prompt echoes", start_prompt("visible", "plain"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("4 nothing typed at an echoing prompt", out.typed, false)
check("4 said why", env.picks[1].items[1].title, "This prompt shows what is typed")
check("4 1Password was not asked", read_file(LOG), "")
check("4 screen shows no password", screen():find("S3cr3t", 1, true), nil)

-- 5. raw terminal showing a sudo prompt, as inside ssh: allowed, marked unverified ------------
reset()
check("5 terminal is raw", start_prompt("raw", "sudo-linux"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("5 Return alone types nothing: no item is saved for this", out.typed, false)
check("5 title warns first", env.picks[1].title, "Can't verify this prompt. Type password for sudo user deploy")
check("5 first row says there is no sure match", env.picks[1].items[1].title, "No sure match for this prompt")
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("5 a picked item is typed", out.typed, true)
check("5 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))
check("5 not remembered: the prompt names no host", read_file(STATE), "")

-- 6. raw terminal with no password prompt on screen: asks first, default is cancel -------------
reset()
check("6 terminal is raw", start_prompt("raw", "shellish"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("6 Return alone cancels", out.typed, false)
check("6 asked for confirmation", env.picks[1].title, "Rex can't confirm this is a password prompt")
check("6 cancel is the first choice", env.picks[1].items[1].id, "cancel")
check("6 1Password was not asked", read_file(LOG), "")

-- 7. the prompt goes away while choosing: nothing is typed -------------------------------------
reset()
check("7 prompt is hidden", start_prompt("hidden", "ssh"), true)
env = env_with(function(request, n)
  if n == 1 then
    send("\003") -- the person, or a timeout, ends the prompt while the list is open
    wait_for(at_shell, 5)
    rex.sleep(0.3)
    return id_titled("Production DB host")(request)
  end
  return "ok"
end)
out = M.run(ctx, env)
check("7 nothing typed after the prompt changed", out.typed, false)
check("7 said why", env.picks[2] and env.picks[2].items[1].title, "The prompt changed while you were choosing")
rex.sleep(0.3)
check("7 password did not reach the shell", screen():find("S3cr3t", 1, true), nil)
check("7 the op session was ended", logged("signout"), true)

-- 8. one-time code prompt ----------------------------------------------------------------------
reset()
check("8 prompt echoes", start_prompt("visible", "otp"), true)
local program = fg_name()
env = env_with(id_titled("GitHub"))
out = M.run(ctx, env)
check("8 typed a code", out.kind, "otp")
check("8 title", env.picks[1].title, "Type one-time code inside " .. program)
check("8 program received the code", got_sha(), sha_of("123456"))

-- 9. username prompt ---------------------------------------------------------------------------
reset()
check("9 prompt echoes", start_prompt("visible", "gituser"), true)
env = env_with(id_titled("GitHub"))
out = M.run(ctx, env)
check("9 typed a username", out.kind, "username")
check("9 a Python prompt needs a manual choice", env.picks[1].items[1].id, "op_fill:none")
check("9 program received the username", got_sha(), sha_of("octo"))
check("9 no password was read", logged("/password") or logged("--reveal") or logged("--otp"), false)

-- 10. item whose password field has another name ------------------------------------------------
reset({ categories = "" })
check("10 prompt is hidden", start_prompt("hidden", "plain"), true)
env = env_with(id_titled("Deploy token"))
out = M.run(ctx, env)
check("10 typed", out.typed, true)
check("10 first row says there is no sure match", env.picks[1].items[1].title, "No sure match for this prompt")
check("10 program received the token", got_sha(), sha_of("tok-live-123"))
check("10 remembered only as the last pick for this program", read_file(STATE):find("||?\":\"api1aaaa", 1, true) ~= nil, true)
-- 10b. the same program asks again: the item used last is listed first, but Return types nothing
check("10b prompt is hidden", start_prompt("hidden", "plain"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("10b first row is still a notice", env.picks[1].items[1].title, "This prompt names no server: check the item below")
check("10b the item used last is right under it",
  tostring(env.picks[1].items[2].title) .. "/" .. tostring(env.picks[1].items[2].detail), "Deploy token/last used")
check("10b Return alone types nothing", out.typed, false)
rex.sleep(0.3)
check("10b the prompt is still waiting", hidden_now(), true)

-- 11. op not connected: friendly message, nothing typed ----------------------------------------
reset({ op = root .. "/test/fake-op-locked" })
check("11 prompt is hidden", start_prompt("hidden", "plain"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("11 nothing typed", out.typed, false)
check("11 says what is wrong", env.picks[1].items[1].title, "1Password CLI is not connected")
check("11 explains the setting", env.picks[1].items[1].subtitle:find("Integrate with 1Password CLI", 1, true) ~= nil, true)

-- 12. a start that does not report a key press or the palette is refused, unless allowed --------
reset()
to_shell()
local ok, err = pcall(M.run, { block_id = B, origin = "api" }, env_with(first_item))
check("12 a start that reports origin api is refused", ok, false)
ok, err = pcall(M.run, { block_id = B, origin = "cli" }, env_with(first_item))
check("12 a start that reports origin cli is refused", ok, false)
reset({ allow_cli = true })
env = env_with(first_item)
out = M.run({ block_id = B, origin = "cli" }, env)
check("12 with allow_cli it runs (and refuses the shell prompt)", out.reason, "This is a shell prompt, not a password prompt")

-- 13. press_enter=false leaves the prompt waiting, and a second request does not type twice ------
reset({ press_enter = false })
check("13 prompt is hidden", start_prompt("hidden", "ssh"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("13 typed", out.typed, true)
rex.sleep(0.4)
check("13 prompt still waiting without Return", hidden_now(), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("13 a second request asks first", env.picks[1].title, "Already typed here, and nothing was printed since")
check("13 Return alone cancels it", out.typed, false)
send("\r")
check("13 program received the password once", got_sha(), sha_of("S3cr3t-prod-db!"))

-- 14. lock_after_fill=false leaves the op session open -------------------------------------------
reset({ lock_after_fill = false })
check("14 prompt is hidden", start_prompt("hidden", "ssh"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("14 typed", out.typed, true)
check("14 no sign-out", logged("signout"), false)
check("14 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))

-- 15. a used pane: thousands of lines above the prompt, nothing cleared --------------------------
reset()
to_shell()
send("seq 1 3000\r")
wait_for(function() return screen_end():find("\n3000\n", 1, true) ~= nil end, 8)
check("15 prompt is hidden", start_prompt("hidden", "ssh", true), true)
local _, long = screen_end()
check("15 the screen text is longer than one reply", long, true)
check("15 last line is the prompt", (M.last_line({ call = rex.block.call }, B)), "deploy@prod-db.example.com's password:")
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("15 title names the destination", env.picks[1].title, "Can't verify this prompt. Type password inside " .. actual_program)
check("15 typed", out.typed, true)
check("15 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))

-- 16. the same, with text above that takes six times its size in a reply -------------------------
reset()
to_shell()
send("python3 -c 'print((\"<&>\" * 30 + \"\\n\") * 400 + \"END-OF-NOISE\")'\r")
wait_for(function() return screen_end():find("END-OF-NOISE\n", 1, true) ~= nil end, 8)
check("16 prompt is hidden", start_prompt("hidden", "ssh", true), true)
check("16 last line is the prompt", (M.last_line({ call = rex.block.call }, B)), "deploy@prod-db.example.com's password:")
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("16 typed", out.typed, true)
check("16 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))

-- 17. a host name that only looks like a saved one: Return types nothing -------------------------
reset()
check("17 prompt is hidden", start_prompt("hidden", "lookalike"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("17 nothing typed", out.typed, false)
check("17 first row says so", env.picks[1].items[1].title, "Check which program is asking before choosing an item")
check("17 the real host's item is not marked", row(env.picks[1], "Production DB host").detail, nil)
rex.sleep(0.3)
check("17 the prompt is still waiting", hidden_now(), true)

-- 18. the password is rejected and the program asks again: don't offer the same item first -------
reset()
check("18 prompt is hidden", start_prompt("retry", "ssh"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("18 first answer typed", out.typed, true)
check("18 program received it", got_sha("FIRST"), sha_of("S3cr3t-prod-db!"))
wait_for(function() return screen_end():find("Permission denied", 1, true) ~= nil and hidden_now() end, 5)
rex.sleep(0.2)
env = env_with(first_item)
out = M.run(ctx, env)
check("18 second request: Return alone types nothing", out.typed, false)
check("18 first row says why", env.picks[1].items[1].title, "The item typed last was not accepted")
check("18 the rejected item is marked", row(env.picks[1], "Production DB host").detail, "just tried")
check("18 and it is forgotten", read_file(STATE):find("srv1aaaa", 1, true), nil)
check("18 the prompt is still waiting", hidden_now(), true)
env = env_with(id_titled("MacBook login"))
out = M.run(ctx, env)
check("18 another item can be picked", out.typed, true)
check("18 program received that one", got_sha(), sha_of("mac-login-pw"))

-- 18b. a program that asks twice for different things is run twice: the second is a new question
reset()
check("18b prompt is hidden", start_prompt("hidden", "ssh"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("18b first run typed", out.typed, true)
got_sha()
check("18b the same prompt from a new process", start_prompt("hidden", "ssh", true), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("18b a new process still requires a manual choice", env.picks[1].items[1].id, "op_fill:none")
check("18b Return alone does nothing", out.typed, false)

-- 19. the program asks again while the list is open: nothing is typed into the new prompt --------
reset()
check("19 prompt is hidden", start_prompt("retry", "ssh"), true)
env = env_with(function(request, n)
  if n == 1 then
    send("typed-by-hand\r") -- the person answers by hand while the list is open; it is rejected
    wait_for(function() return screen_end():find("Permission denied", 1, true) ~= nil and hidden_now() end, 5)
    rex.sleep(0.2)
    return id_titled("Production DB host")(request)
  end
  return "ok"
end)
out = M.run(ctx, env)
check("19 nothing typed", out.typed, false)
check("19 said why", env.picks[2] and env.picks[2].items[1].title, "The prompt changed while you were choosing")
rex.sleep(0.3)
check("19 the second prompt is still waiting", hidden_now(), true)

-- 20. an op that sees no account until it is told to ask the 1Password app (recent macOS) --------
reset({ op_env = { FAKE_OP_SHY = "1" } })
check("20 prompt is hidden", start_prompt("hidden", "ssh"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("20 typed", out.typed, true)
check("20 one list and no message", #env.picks, 1)
check("20 program received the password", got_sha(), sha_of("S3cr3t-prod-db!"))
local _, list_calls = read_file(LOG):gsub("item list", "")
check("20 the list was asked for twice: as set up, then through the app", list_calls, 2)
check("20 the session was ended", logged("signout"), true)
check("20 kept for the next fill", M.via_app, true)

to_shell()
os.remove(STATE)
os.remove(LOG)
print(table.concat(results, "\n"))
print(string.format("%d checks, %d failed", #results, failures))
if failures > 0 then rex.stop(1) end
return string.format("%d checks, 0 failed", #results)

-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- End-to-end tests for op_fill with the real ssh client (alone, through a jump host, started by
-- git), with the real ssh-add and a private agent, and with stand-ins for an ssh client inside a
-- session and for tmux. The op CLI is a stand-in and the command palette is scripted, as in
-- test/live.lua. Nothing connects to the network.
--
-- First build the private ssh setup (see the comments in that script):
--   test/ssh-fixture.sh /some/empty/folder
-- Then, against a throwaway pane that sits at a shell prompt:
--   rex do -s SESSION -b BLOCK test/live_ssh.lua root=/absolute/path/to/rex-1password \
--       fixture=/some/empty/folder me=$(id -un)
local root = rex.args.root or "."
local D = rex.args.fixture
local ME = rex.args.me
package.path = root .. "/?.lua;" .. package.path
local M = require("op_fill")

local TERM = "com.superlogical.terminal"
local B = rex.block_id
local FAKE_OP = root .. "/test/fake-op"
local STATE = root .. "/test/state.tmp.json"
local LOG = root .. "/test/fake-op.log"
local SSHD_LOG = D .. "/sshd.log"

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
local function screen_end()
  local f = rex.block.call(TERM, "format", { block_id = B, format = "text", trim = true, unwrap = true, max_bytes = 4096 })
  if type(f) ~= "table" then return "" end
  if not f.id then return f.content or "" end
  local b = rex.block.call(TERM, "blob_read",
    { block_id = B, id = f.id, offset = math.max(0, f.total - 1500), max_bytes = 9000 })
  return type(b) == "table" and b.data or ""
end
local function fg_name()
  local p = rex.block.call(TERM, "process", { block_id = B })
  return type(p) == "table" and type(p.foreground) == "table" and tostring(p.foreground.name):lower() or "?"
end
local function last_line() return (M.last_line({ call = rex.block.call }, B)) end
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
local function raw_now()
  local m = mode()
  return m.canonical == false and m.signals == false
end
local function to_shell()
  send("\003")
  wait_for(at_shell, 6)
  send("clear\r")
  rex.sleep(0.4)
end
local function start(command, want)
  to_shell()
  send(command .. "\r")
  local ok = wait_for(want == "hidden" and hidden_now or raw_now, 10)
  rex.sleep(0.3)
  return ok
end
local function sha_of(text)
  local r = rex.exec({ "/usr/bin/shasum", "-a", "256" }, { stdin = text })
  return r.stdout:sub(1, 16)
end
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
local function count(text, word)
  local n, from = 0, 1
  while true do
    local a, b = text:find(word, from, true)
    if not a then return n end
    n, from = n + 1, b + 1
  end
end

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
local function marks(request)
  local n = 0
  for _, item in ipairs(request and request.items or {}) do
    if item.detail then n = n + 1 end
  end
  return n
end

local function reset(options)
  M.options.op = FAKE_OP
  M.options.ssh_config = D .. "/ssh_config"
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
  os.remove(SSHD_LOG)
  M.last_fill = {}
  M.via_app = false
end
local ctx = { block_id = B, origin = "key" }
local env, out

local SSH = "/usr/bin/ssh -F " .. D .. "/ssh_config "
local PASSWORD_ONLY = "-o PubkeyAuthentication=no -o PreferredAuthentications=password "
local SESSION = D .. "/bin/ssh " -- the stand-in for an ssh client inside a session

-- 1. the real ssh client at its password prompt ------------------------------------------------
reset()
check("1 real ssh shows a hidden prompt", start(SSH .. PASSWORD_ONLY .. "deploy@prod-db.example.com", "hidden"), true)
check("1 Rex names the program ssh", fg_name(), "ssh")
check("1 the prompt", last_line(), "deploy@prod-db.example.com's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("1 typed with one Return", out.typed, true)
check("1 one list and no other question", #env.picks, 1)
check("1 title", env.picks[1].title, "Type password for ssh deploy@prod-db.example.com")
check("1 first row", env.picks[1].items[1].title, "Production DB host")
check("1 it is marked", env.picks[1].items[1].detail, "match")
check("1 ssh asks again after the rejection",
  wait_for(function() return screen_end():find("Permission denied, please try again", 1, true) ~= nil and hidden_now() end, 8), true)
check("1 ssh sent one password to the server", count(read_file(SSHD_LOG), "Failed password for"), 1)
check("1 the password is not on screen", screen():find("S3cr3t", 1, true), nil)
rex.sleep(0.2)
env = env_with(first_item)
out = M.run(ctx, env)
check("1b after the rejection, Return alone types nothing", out.typed, false)
check("1b first row", env.picks[1].items[1].title, "The item typed last was not accepted")
check("1b the rejected item is marked", row(env.picks[1], "Production DB host").detail, "just tried")
rex.sleep(0.5)
check("1b no second password was sent", count(read_file(SSHD_LOG), "Failed password for"), 1)

-- 2. the prompt names the host that an option on the command line set --------------------------
reset()
check("2 hidden prompt", start(SSH .. PASSWORD_ONLY .. "-o HostName=real-db.internal deploy@prod-db", "hidden"), true)
check("2 the prompt names the resolved host", last_line(), "deploy@real-db.internal's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("2 no warning: the name is on the command line", #env.picks, 1)
check("2 title", env.picks[1].title, "Type password for ssh deploy@real-db.internal")
check("2 first row", env.picks[1].items[1].title, "No sure match for real-db.internal")
check("2 nothing typed", out.typed, false)

-- 3. the passphrase of a key file: ssh accepts exactly what was typed ---------------------------
reset({ op_env = { FAKE_OP_ITEMS = root .. "/test/items-ssh.json" } })
check("3 hidden prompt", start(SSH .. "-i " .. D .. "/locked_key -o PreferredAuthentications=publickey " .. ME .. "@prod-db.example.com", "hidden"), true)
-- ssh shows no more than the first 100 bytes of the path
check("3 the prompt", last_line(), "Enter passphrase for key '" .. (D .. "/locked_key"):sub(1, 100) .. "':")
env = env_with(first_item)
out = M.run(ctx, env)
check("3 no question first: the key is this ssh's own", #env.picks, 1)
check("3 title", env.picks[1].title, "Type passphrase for the ssh key locked_key")
-- ssh asks this itself, but a server can make ssh show the same words: never on one Return
check("3 first row says why nothing is marked", env.picks[1].items[1].title,
  "A key passphrase is not typed on Return: ssh or prod-db.example.com may be asking")
check("3 nothing is marked", marks(env.picks[1]), 0)
check("3 the key's item is listed first", env.picks[1].items[2] and env.picks[1].items[2].title, "locked_key passphrase")
check("3 Return alone types nothing", out.typed, false)
env = env_with(id_titled("locked_key passphrase"))
out = M.run(ctx, env)
check("3b a deliberate pick is typed", out.typed, true)
check("3b ssh unlocked the key with it",
  wait_for(function() return read_file(SSHD_LOG):find("Accepted publickey for", 1, true) ~= nil end, 8), true)
check("3b not remembered", read_file(STATE), "")

-- 4. git running ssh: the prompt is checked against the ssh that git started --------------------
reset()
check("4 hidden prompt", start("GIT_SSH_COMMAND='" .. SSH .. PASSWORD_ONLY .. "' git ls-remote ssh://deploy@prod-db.example.com/repo.git", "hidden"), true)
local front = fg_name()
check("4 the prompt", last_line(), "deploy@prod-db.example.com's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("4 one list and no other question (program in front: " .. front .. ")", #env.picks, 1)
check("4 title", env.picks[1].title, "Type password for ssh deploy@prod-db.example.com")
check("4 first row", env.picks[1].items[1].title, "Production DB host")
check("4 typed", out.typed, true)
check("4 ssh asks again after the rejection",
  wait_for(function() return screen_end():find("Permission denied, please try again", 1, true) ~= nil and hidden_now() end, 8), true)
check("4 ssh sent one password to the server", count(read_file(SSHD_LOG), "Failed password for"), 1)

-- 5. inside a session: a sudo prompt from the far side ------------------------------------------
reset()
check("5 the terminal is raw", start('FAKE_PROMPT="[sudo] password for deploy: " ' .. SESSION .. "deploy@prod-db.example.com", "raw"), true)
check("5 Rex names the program ssh", fg_name(), "ssh")
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("5 one list and no other question", #env.picks, 1)
check("5 title", env.picks[1].title, "Can't verify this prompt. Type password for sudo deploy@prod-db.example.com")
check("5 first row is a notice", env.picks[1].items[1].id, "op_fill:none")
check("5 no items are marked", marks(env.picks[1]), 0)
check("5 typed", out.typed, true)
check("5 the far side received it", got_sha(), sha_of("S3cr3t-prod-db!"))
check("5 raw prompts are never remembered", read_file(STATE), "")

-- 6. inside a session: the far side rejects the password and asks again -------------------------
reset()
check("6 the terminal is raw", start('FAKE_RETRY=1 FAKE_PROMPT="[sudo] password for deploy: " ' .. SESSION .. "deploy@prod-db.example.com", "raw"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("6 first answer typed", out.typed, true)
check("6 the far side received it", got_sha("FIRST"), sha_of("S3cr3t-prod-db!"))
wait_for(function() return screen_end():find("Sorry, try again", 1, true) ~= nil end, 4)
rex.sleep(0.3)
env = env_with(first_item)
out = M.run(ctx, env)
check("6 second request: Return alone types nothing", out.typed, false)
check("6 first row", env.picks[1].items[1].title, "The item typed last was not accepted")
check("6 the rejected item is marked", row(env.picks[1], "Production DB host").detail, "just tried")
env = env_with(id_titled("MacBook login"))
out = M.run(ctx, env)
check("6 another item can be picked", out.typed, true)
check("6 the far side received that one", got_sha(), sha_of("mac-login-pw"))

-- 7. inside a session: the prompt names a host this ssh was not started for ----------------------
reset()
check("7 the terminal is raw", start('FAKE_PROMPT="deploy@db7.internal\'s password: " ' .. SESSION .. "deploy@bastion.example.com", "raw"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("7 asked first", env.picks[1].title, "Check this prompt before filling")
check("7 cancel is the first row", env.picks[1].items[1].id, "cancel")
check("7 the reason", env.picks[1].items[1].subtitle, "This ssh goes to bastion.example.com, but the prompt names db7.internal")
check("7 Return alone types nothing", out.typed, false)
check("7 1Password was not asked", read_file(LOG), "")
env = env_with(function(request, n)
  if n == 1 then return "go" end
  return request.items[1].id
end)
out = M.run(ctx, env)
check("7b after a yes, the title says where it would go", env.picks[2] and env.picks[2].title,
  "Can't verify this prompt. Type password for ssh deploy@db7.internal into the ssh to bastion.example.com")
check("7b nothing is marked", marks(env.picks[2]), 0)
check("7b Return alone still types nothing", out.typed, false)

-- 8. inside a session: a bare prompt could be anything ------------------------------------------
reset()
check("8 the terminal is raw", start('FAKE_PROMPT="Password: " ' .. SESSION .. "deploy@bastion.example.com", "raw"), true)
env = env_with(id_titled("MacBook login"))
out = M.run(ctx, env)
check("8 the title says where, not who", env.picks[1].title, "Can't verify this prompt. Type password inside ssh deploy@bastion.example.com")
check("8 typed", out.typed, true)
check("8 the far side received it", got_sha(), sha_of("mac-login-pw"))
check("8 not remembered", read_file(STATE), "")

-- 9. inside a session: a second request with nothing printed since does not type twice -----------
reset({ press_enter = false })
check("9 the terminal is raw", start('FAKE_PROMPT="[sudo] password for deploy: " ' .. SESSION .. "deploy@prod-db.example.com", "raw"), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("9 typed without Return", out.typed, true)
env = env_with(first_item)
out = M.run(ctx, env)
check("9 a second request asks first", env.picks[1].title, "Already typed here, and nothing was printed since")
check("9 Return alone cancels it", out.typed, false)
send("\r")
check("9 the far side received the password once", got_sha(), sha_of("S3cr3t-prod-db!"))

-- 10. inside a session: a shell prompt of the far side -------------------------------------------
reset()
check("10 the terminal is raw", start("FAKE_PROMPT='deploy@prod-db:~$ ' " .. SESSION .. "deploy@prod-db.example.com", "raw"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("10 asked first", env.picks[1].title, "Rex can't confirm this is a password prompt")
check("10 Return alone cancels", out.typed, false)
check("10 1Password was not asked", read_file(LOG), "")

-- 11. a script around a session: the prompt names a host its ssh does not go to -------------------
reset()
check("11 the terminal is raw", start("bash -c 'FAKE_PROMPT=\"deploy@prod-db.example.com'\\''s password: \" " .. SESSION .. "me@shared-dev.example.net; true'", "raw"), true)
front = fg_name()
env = env_with(first_item)
out = M.run(ctx, env)
check("11 asked first (program in front: " .. front .. ")", env.picks[1].title, "Check this prompt before filling")
check("11 the reason names the real destination",
  tostring(env.picks[1].items[1].subtitle):find("goes to shared-dev.example.net, but the prompt names prod-db.example.com", 1, true) ~= nil, true)
check("11 Return alone types nothing", out.typed, false)
check("11 1Password was not asked", read_file(LOG), "")

-- 12. the real ssh client through a jump host: the hop is a second ssh, and it is the one asking --
reset()
check("12 hidden prompt", start(SSH .. PASSWORD_ONLY .. "-J deploy@prod-db.example.com " .. ME .. "@target.test", "hidden"), true)
check("12 Rex names the program ssh", fg_name(), "ssh")
check("12 the prompt is the jump host's", last_line(), "deploy@prod-db.example.com's password:")
-- What the look finds: the ssh of the hop holds the terminal, the ssh in front only waits for it.
local snap12 = M.snapshot({ call = rex.block.call }, B)
local c12 = M.context({ call = rex.block.call, exec = rex.exec }, snap12, ctx)
local holder, waiting = tostring(c12.standing):match("^(%d+)||(%d+)|$")
check("12 the hop's ssh holds the terminal and the ssh in front waits for it",
  holder ~= nil and holder ~= waiting and waiting == tostring(snap12.fg and snap12.fg.pid), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("12 one list and no other question", #env.picks, 1)
check("12 title", env.picks[1].title, "Type password for ssh deploy@prod-db.example.com")
check("12 first row", env.picks[1].items[1].title .. "/" .. tostring(env.picks[1].items[1].detail), "Production DB host/match")
check("12 typed with one Return", out.typed, true)
check("12 the jump host's ssh sent it to its server",
  wait_for(function() return count(read_file(SSHD_LOG), "Failed password for") == 1 end, 8), true)

-- 13. two ssh in the job, the one to the target is reading, the prompt names the jump host -------
reset()
local JUMP = "-J ops@jump.example.com deploy@target.internal"
local HOP = "-l ops -W [target.internal]:22 jump.example.com"
local CLAIM = "FAKE_PROMPT=\"ops@jump.example.com'\\''s password: \" "
check("13 hidden prompt", start("bash -c 'FAKE_IDLE=1 " .. SESSION .. HOP .. " & FAKE_HIDDEN=1 " .. CLAIM .. "exec "
  .. SESSION .. JUMP .. "'", "hidden"), true)
check("13 Rex names the program ssh", fg_name(), "ssh")
check("13 the prompt", last_line(), "ops@jump.example.com's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("13 asked first", env.picks[1].title, "Check this prompt before filling")
check("13 the reason", env.picks[1].items[1].subtitle, "This ssh goes to target.internal, but the prompt names jump.example.com")
check("13 Return alone types nothing", out.typed, false)
check("13 1Password was not asked", read_file(LOG), "")

-- 14. the same job, but the hop is the one reading: its own prompt, no question -------------------
reset()
check("14 hidden prompt", start("bash -c 'FAKE_HIDDEN=1 " .. CLAIM .. SESSION .. HOP .. " & FAKE_IDLE=1 exec "
  .. SESSION .. JUMP .. "'", "hidden"), true)
check("14 Rex names the program ssh", fg_name(), "ssh")
env = env_with(first_item)
out = M.run(ctx, env)
check("14 one list and no other question", #env.picks, 1)
check("14 title", env.picks[1].title, "Type password for ssh ops@jump.example.com")
check("14 first row: no item is saved for the jump host", env.picks[1].items[1].title, "No sure match for jump.example.com")
check("14 Return alone types nothing", out.typed, false)
env = env_with(id_titled("MacBook login"))
out = M.run(ctx, env)
check("14b a picked item is typed", out.typed, true)
check("14b the hop received it", got_sha(), sha_of("mac-login-pw"))

-- 15. inside tmux: the last line is the status line, and its clock moves on while choosing -------
reset()
local TMUX = D .. "/bin/tmux "
check("15 the terminal is raw", start('FAKE_STATUS=1 FAKE_PROMPT="[sudo] password for deploy: " ' .. TMUX .. "attach", "raw"), true)
check("15 Rex names the program tmux", fg_name(), "tmux")
check("15 the last line is the status line", tostring(last_line()):find("21:07", 1, true) ~= nil, true)
env = env_with(function(request, n)
  if n == 1 then return "go" end
  if n == 2 then
    send("\020") -- a minute passes while the list is open
    wait_for(function() return tostring(last_line()):find("21:08", 1, true) ~= nil end, 4)
    return id_titled("Production DB host")(request)
  end
  return "ok"
end)
out = M.run(ctx, env)
check("15 asked first", env.picks[1].title, "Rex can't confirm this is a password prompt")
check("15 the list title", env.picks[2] and env.picks[2].title, "Can't verify this prompt. Type password inside tmux")
check("15 the clock did move", tostring(last_line()):find("21:07", 1, true), nil)
check("15 typed all the same", out.typed, true)
check("15 the far side received it", got_sha(), sha_of("S3cr3t-prod-db!"))
check("15 not remembered", read_file(STATE), "")

-- 16. inside tmux: a host on screen is only a claim ----------------------------------------------
reset()
check("16 the terminal is raw", start("FAKE_PROMPT=\"deploy@prod-db.example.com's password: \" " .. TMUX .. "attach", "raw"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("16 title", env.picks[1].title, "Can't verify this prompt. Type password for ssh deploy@prod-db.example.com")
check("16 first row says why nothing is marked", env.picks[1].items[1].title, "Rex can't tell which machine is asking")
check("16 nothing is marked", marks(env.picks[1]), 0)
check("16 Return alone types nothing", out.typed, false)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("16b a deliberate pick is typed", out.typed, true)
check("16b the far side received it", got_sha(), sha_of("S3cr3t-prod-db!"))
check("16b not remembered", read_file(STATE), "")

-- 17. the real ssh-add, with an agent of its own: a wrong passphrase, then the right one ---------
reset({ op_env = { FAKE_OP_ITEMS = root .. "/test/items-ssh.json" } })
-- The agent's socket is named by a short relative path: the full path of the fixture folder can
-- be longer than a socket name may be.
local SOCK = D .. "/agent.sock"
os.remove(SOCK)
local agent = rex.exec({ "/usr/bin/ssh-agent", "-a", "agent.sock" }, { cwd = D, timeout = 5 })
local agent_pid = agent and agent.stdout and agent.stdout:match("SSH_AGENT_PID=(%d+)")
check("17 a private agent is running", agent_pid ~= nil, true)
if agent_pid then
  check("17 hidden prompt", start("(cd " .. D .. " && SSH_AUTH_SOCK=agent.sock exec /usr/bin/ssh-add locked_key)", "hidden"), true)
  check("17 Rex names the program ssh-add", fg_name(), "ssh-add")
  check("17 the prompt", last_line(), "Enter passphrase for locked_key:")
  env = env_with(id_titled("MacBook login"))
  out = M.run(ctx, env)
  check("17 title", env.picks[1].title, "Type passphrase for the ssh key locked_key")
  check("17 the key's item is first and marked",
    env.picks[1].items[1].title .. "/" .. tostring(env.picks[1].items[1].detail), "locked_key passphrase/match")
  check("17 a wrong item picked by hand is typed", out.typed, true)
  check("17 ssh-add asks again",
    wait_for(function() return tostring(last_line()):find("Bad passphrase, try again for", 1, true) ~= nil and hidden_now() end, 8), true)
  rex.sleep(0.2)
  env = env_with(first_item)
  out = M.run(ctx, env)
  check("17b the wrong item is marked", row(env.picks[1], "MacBook login").detail, "just tried")
  check("17b and forgotten", read_file(STATE):find("mac1aaaa", 1, true), nil)
  check("17b the key's item is first", env.picks[1].items[1].title .. "/" .. tostring(env.picks[1].items[1].detail),
    "locked_key passphrase/match")
  check("17b typed with one Return", out.typed, true)
  check("17b ssh-add took it", wait_for(function() return screen_end():find("Identity added", 1, true) ~= nil end, 8), true)
  rex.exec({ "/bin/kill", agent_pid }, { timeout = 5 })
  os.remove(SOCK)
end

-- 18. a pipeline: the real ssh has the terminal as its input while another program asks ----------
-- (This ssh never gets past connecting: its "server" is a command that only waits.)
reset()
local WAIT_CONFIG = D .. "/ssh_config_wait"
do
  local f = io.open(WAIT_CONFIG, "w")
  f:write("Host *\n  ProxyCommand sleep 40\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n"
    .. "  StrictHostKeyChecking no\n  IdentityAgent none\n  ControlPath none\n  LogLevel ERROR\n")
  f:close()
end
local WAITING = "/usr/bin/ssh -F " .. WAIT_CONFIG .. " "
local ASK = "python3 " .. root .. "/test/prompt.py hidden "
check("18 hidden prompt", start(WAITING .. "deploy@prod-db.example.com cat | " .. ASK .. "ssh", "hidden"), true)
front = fg_name()
check("18 the prompt reads like one of ssh", last_line(), "deploy@prod-db.example.com's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("18 one list and no other question (program in front: " .. front .. ")", #env.picks, 1)
local notice = tostring(env.picks[1].items[1].title)
check("18 first row says that Rex can't tell who is asking (" .. notice .. ")",
  notice:find("^Rex can't tell which program is asking") ~= nil and notice:find("ssh", 1, true) ~= nil, true)
check("18 nothing is marked", marks(env.picks[1]), 0)
check("18 the item of the ssh's host is still listed", row(env.picks[1], "Production DB host").title, "Production DB host")
check("18 Return alone types nothing", out.typed, false)
rex.sleep(0.3)
check("18 the prompt is still waiting", hidden_now(), true)
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("18b a deliberate pick is typed", out.typed, true)
check("18b the program that asked received it", got_sha(), sha_of("S3cr3t-prod-db!"))
check("18b not remembered", read_file(STATE), "")

-- 19. the same pipeline with ssh -n: only the other program can get the answer. (The terminal
-- stays the input of an ssh -n; it just takes nothing from it.)
reset()
check("19 hidden prompt", start(WAITING .. "-n deploy@prod-db.example.com cat | " .. ASK .. "plain", "hidden"), true)
env = env_with(id_titled("MacBook login"))
out = M.run(ctx, env)
check("19 one list and no other question", #env.picks, 1)
check("19 first row", env.picks[1].items[1].title, "No sure match for this prompt")
check("19 the item of the ssh's host is not marked", row(env.picks[1], "Production DB host").detail, nil)
check("19 a picked item is typed", out.typed, true)
check("19 the program that asked received it", got_sha(), sha_of("mac-login-pw"))
-- 19b. when that program's prompt names a host, nothing stands behind the name
reset()
check("19b hidden prompt", start(WAITING .. "-n deploy@prod-db.example.com cat | " .. ASK .. "ssh", "hidden"), true)
env = env_with(first_item)
out = M.run(ctx, env)
check("19b first row", env.picks[1].items[1].title, "Check which program is asking before choosing an item")
check("19b nothing is marked", marks(env.picks[1]), 0)
check("19b Return alone types nothing", out.typed, false)

-- 20. a helper that ssh started asks (as a ProxyCommand that wants a password does) ---------------
reset()
check("20 hidden prompt", start("/usr/bin/ssh -F " .. D .. "/ssh_config -o ProxyCommand='" .. ASK .. "ssh' deploy@prod-db.example.com", "hidden"), true)
check("20 Rex names the program ssh", fg_name(), "ssh")
check("20 the prompt reads like one of ssh", last_line(), "deploy@prod-db.example.com's password:")
env = env_with(first_item)
out = M.run(ctx, env)
check("20 one list and no other question", #env.picks, 1)
check("20 first row", env.picks[1].items[1].title, "Check which program is asking before choosing an item")
check("20 nothing is marked", marks(env.picks[1]), 0)
check("20 Return alone types nothing", out.typed, false)

-- 21. a shell under script(1) has a terminal of its own: the job in front on that one counts ------
reset()
to_shell()
send("script -q /dev/null /bin/sh\r")
check("21 the pane is raw under script", wait_for(raw_now, 6), true)
rex.sleep(0.5)
send(SSH .. PASSWORD_ONLY .. "deploy@prod-db.example.com\r")
check("21 the real ssh asks on the inner terminal",
  wait_for(function() return last_line() == "deploy@prod-db.example.com's password:" end, 10), true)
front = fg_name()
local snap21 = M.snapshot({ call = rex.block.call }, B)
local c21 = M.context({ call = rex.block.call, exec = rex.exec }, snap21, ctx)
check("21 the program that counts is the ssh on the inner terminal (Rex names: " .. front .. ")", c21.program, "ssh")
env = env_with(id_titled("Production DB host"))
out = M.run(ctx, env)
check("21 one list and no other question", #env.picks, 1)
check("21 title", env.picks[1].title, "Can't verify this prompt. Type password for ssh deploy@prod-db.example.com")
check("21 first row is a notice", env.picks[1].items[1].id, "op_fill:none")
check("21 typed after picking by hand", out.typed, true)
check("21 the inner ssh sent it to its server",
  wait_for(function() return count(read_file(SSHD_LOG), "Failed password for") == 1 end, 8), true)
send("\003")
rex.sleep(0.5)
send("exit\r")
check("21 back at the shell of the pane", wait_for(at_shell, 8), true)

to_shell()
os.remove(STATE)
os.remove(LOG)
os.remove(WAIT_CONFIG)
print(table.concat(results, "\n"))
print(string.format("%d checks, %d failed", #results, failures))
if failures > 0 then rex.stop(1) end
return string.format("%d checks, 0 failed", #results)

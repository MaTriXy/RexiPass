-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- Checks how the real 1Password CLI behaves when Rex starts it, which is what op_fill relies on.
--
-- It reads no passwords and prints no titles, user names or addresses. It asks 1Password how
-- many vaults and items it would list, times the calls, counts what the rows look like (so the
-- matching rules can be checked against real data), and checks that signing out really ends the
-- approval.
--
-- 1Password will ask you to approve once. Near the end a second prompt can flash up for a few
-- seconds: leave that one alone (it is the check that signing out worked).
--
-- Before running: in 1Password, Settings > Developer > turn on "Integrate with 1Password CLI".
-- Run:  rex do test/op-check.lua            (or: rex do test/op-check.lua op=/path/to/op)
local op = rex.args.op
if not op then
  for _, path in ipairs({ "/opt/homebrew/bin/op", "/usr/local/bin/op", "/usr/bin/op" }) do
    local f = io.open(path, "r")
    if f then
      f:close()
      op = path
      break
    end
  end
end
if not op then return "The 1Password CLI (op) was not found. Install it, or pass op=/path/to/op." end

local extra = {} -- set below when op has to be told to ask the 1Password app
local lines = {}
local function say(text) lines[#lines + 1] = text end

local function run(argv, timeout)
  local started = os.clock()
  local r, err = rex.exec(argv, { stdin = "", timeout = timeout, env = extra })
  return r, err, os.clock() - started
end
local function first_line(r, err)
  if r == nil then return tostring(err) end
  if r.timed_out then return "no answer in time" end
  return ((r.stderr or ""):match("([^\n]+)") or "no message"):sub(1, 200)
end
local function decoded(json)
  local ok, value = pcall(rex.json.decode, json)
  return ok and type(value) == "table" and value or nil
end

local r, err, took = run({ op, "--version" }, 10)
say("1Password CLI version: " .. (r and r.ok and r.stdout:gsub("%s+$", "") or ("could not run (" .. first_line(r, err) .. ")")))

-- 1. The first request. 1Password asks for approval here.
r, err, took = run({ op, "vault", "list", "--format", "json" }, 25)
if r and not r.ok and not r.timed_out and (r.stderr or ""):lower():find("no accounts configured", 1, true) then
  say("1. op sees no account by itself (\"No accounts configured\"), as on recent versions of macOS.")
  say("   Asking again with OP_BIOMETRIC_UNLOCK_ENABLED=true, which is what op_fill does too.")
  extra = { OP_BIOMETRIC_UNLOCK_ENABLED = "true" }
  r, err, took = run({ op, "vault", "list", "--format", "json" }, 25)
end
local vaults = r and r.ok and decoded(r.stdout) or nil
if not vaults then
  say("1. 1Password did NOT answer Rex: " .. first_line(r, err))
  say("   Is 1Password running and unlocked, with \"Integrate with 1Password CLI\" turned on?")
  say("   On macOS, also look in System Settings > Privacy & Security for anything that names Rex.")
  return table.concat(lines, "\n")
end
say(string.format("1. 1Password answered Rex: %d vault(s), after %.1f s (this includes your approval).", #vaults, took))

-- 2. The list op_fill asks for.
local wanted = "Login,Password,Server,Database,API Credential"
r, err, took = run({ op, "item", "list", "--format", "json", "--categories", wanted }, 25)
if r and not r.ok and not r.timed_out and (r.stderr or ""):lower():find("categor", 1, true) then
  say("2. This version of op does not take the kind \"API Credential\" (" .. first_line(r, err) .. ").")
  say("   op_fill then asks for Login, Password, Server and Database by itself.")
  r, err, took = run({ op, "item", "list", "--format", "json", "--categories", "Login,Password,Server,Database" }, 25)
end
local items = r and r.ok and decoded(r.stdout) or nil
if items then
  -- What the line under each title looks like, per kind of item. op_fill reads it as a user name
  -- only when it is one plain word. Counted here, never printed.
  local kinds, order = {}, {}
  for _, item in ipairs(items) do
    if type(item) == "table" then
      local kind = tostring(item.category or "?")
      local k = kinds[kind]
      if not k then
        k = { n = 0, url = 0, plain = 0, email = 0, empty = 0, other = 0 }
        kinds[kind] = k
        order[#order + 1] = kind
      end
      k.n = k.n + 1
      if type(item.urls) == "table" and #item.urls > 0 then k.url = k.url + 1 end
      local info = item.additional_information
      if type(info) ~= "string" or info == "" then
        k.empty = k.empty + 1
      elseif info:find("^[%w%._%-+\\]+$") and info:find("%a") then
        k.plain = k.plain + 1
      elseif info:find("^[^%s@]+@[^%s@]+$") then
        k.email = k.email + 1
      else
        k.other = k.other + 1
      end
    end
  end
  say(string.format("2. Item list: %d item(s) in %.1f s. (No titles, names or passwords are shown here.)", #items, took))
  table.sort(order)
  for _, kind in ipairs(order) do
    local k = kinds[kind]
    say(string.format("   %-15s %4d item(s): %d with an address; line under the title: %d one word, %d e-mail, %d other, %d empty",
      kind, k.n, k.url, k.plain, k.email, k.other, k.empty))
  end
  if #items > 1999 then say("   More than a list can show: set the vault or tag option of op_fill.") end
  if took > 20 then say("   That is slow: op_fill gives the list 22 seconds.") end
else
  say("2. The item list failed: " .. first_line(r, err))
end

-- 3. A second request right after the approved one: it should need no new approval. Its time is
-- how long a request takes when nobody has to approve anything.
r, err, took = run({ op, "vault", "list", "--format", "json" }, 10)
local shared = r and r.ok or false
local plain_time = took
say(shared and string.format("3. A second request needed no new approval (%.1f s).", took)
  or ("3. A second request did not get through (" .. first_line(r, err) .. ")."))

-- 4. Does signing out end the approval? This is what lock_after_fill relies on. After the
-- sign-out one more request is made and given only a little longer than a request without an
-- approval takes: an answer in that time means no approval was needed.
r, err, took = run({ op, "signout" }, 8)
say("4. Sign out: " .. (r and r.ok and string.format("done (%.1f s).", took) or ("failed (" .. first_line(r, err) .. ").")))
if shared then
  r, err, took = run({ op, "vault", "list", "--format", "json" }, math.max(2.5, plain_time + 1.5))
  if r and r.ok then
    say(string.format("   After signing out, 1Password STILL answered without asking (%.1f s).", took))
    say("   lock_after_fill would not protect you here. Please report this.")
  elseif r and r.timed_out then
    say("   After signing out, the next request waited for a new approval. Good: that is what lock_after_fill needs.")
  else
    say("   After signing out, the next request was refused (" .. first_line(r, err) .. "). Good: no approval is left open.")
  end
  run({ op, "signout" }, 8) -- in case that last prompt was approved after all
else
  say("   Could not check whether signing out ends the approval, because the second request failed.")
end

return table.concat(lines, "\n")

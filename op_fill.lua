-- RexiPass (op_fill.lua)
-- Type a password, one-time code or username from 1Password into the focused Rex terminal.
-- https://github.com/MaTriXy/RexiPass
--
-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
--
-- Setup
--   1. Install the 1Password command-line tool: brew install 1password-cli
--   2. In 1Password: Settings > Developer > turn on "Integrate with 1Password CLI".
--   3. Put this file next to ~/.config/rex/init.lua (or clone the repository there as a folder
--      called op_fill) and add this line to init.lua:
--          require("op_fill").setup{}
--   4. Run: rex config reload
-- Then press the key (default ctrl+cmd+p) at a password prompt, or pick
-- "RexiPass: Fill Password…" in the command palette.
--
-- How it works
--   The list uses item metadata. Return fills a suggested item or does nothing on a notice.
--   Check the destination and account before selecting. A saved choice is only a hint.
--   When Rex cannot verify a prompt, choose manually. Typed text may be visible there.
--   After selection, the plugin reads the requested field and rechecks the terminal.
--   For a missing password field it may read the whole selected item. It refuses to guess
--   between multiple concealed fields. It does not copy the value to the clipboard.
--
-- Trust boundary
--   Programs with Rex access can invoke actions and answer the list. Connected clients can
--   receive the list. A CLI approval can remain valid until sign-out, including while choosing.
--   Keep lock_after_fill enabled. If sign-out fails, lock 1Password yourself.
--   See README.md and SECURITY.md before use, especially in shared or automated sessions.
--
-- Tested with Rex server 1.0.1 (rex.block.call, rex.exec, rex.ui.pick).

local M = {}

local TERM = "com.superlogical.terminal"

M.options = {
  key             = "ctrl+cmd+p", -- the shortcut; false binds nothing
  op              = nil,          -- path of the op binary; found automatically when nil
  ssh_config      = nil,          -- trusted absolute -F path, if needed
  op_env          = nil,          -- extra environment for op, such as { OP_CONFIG_DIR = "/some/folder" }
  account         = nil,          -- passed to op as --account
  vault           = nil,          -- only offer items from this vault
  tag             = nil,          -- only offer items that carry this tag
  categories      = "Login,Password,Server,Database,API Credential", -- the kinds of item on offer; an
                                  -- item of another kind is not listed and can't be found by searching
  press_enter     = true,         -- press Return after typing
  remember        = true,         -- remember which item you picked for a prompt: saves what was asked
                                  -- (password or code), the service or program, the user and the host
                                  -- next to the item id (never a secret)
  lock_after_fill = true,         -- request CLI sign-out after each use
  allow_cli       = false,        -- false refuses a plain "rex do op_fill". A guard against accidents, not
                                  -- a lock: the caller reports its own origin ("rex do --origin key" passes)
  state_file      = nil,          -- defaults to ~/.config/rex/op_fill_state.json
}

local OP_PATHS = { "/opt/homebrew/bin/op", "/usr/local/bin/op", "/usr/bin/op" }
local DEFAULT_CATEGORIES = M.options.categories
local BASIC_CATEGORIES = "Login,Password,Server,Database"

-- An item counts as a match for a host at this much host evidence: one of its URLs names
-- exactly that host (60), or its title has the whole host name as a word (50).
M.MATCH = 50

local NONE = "op_fill:none" -- the id of the row that says there is no sure match
local MAX_SECRET = 1000     -- a terminal line takes at most 1023 bytes on macOS
local FULLWIDTH_COLON = "\239\188\154"

local function set(words)
  local t = {}
  for w in words:gmatch("%S+") do t[w] = true end
  return t
end

local SHELLS     = set("zsh bash fish sh dash ksh tcsh csh nu xonsh elvish pwsh ash")
local SSH_FAMILY = set("ssh scp sftp slogin mosh autossh ssh-copy-id rsync")
local DB_CLIENTS = {}
for service, programs in pairs({
  postgres = "psql pgcli pg_dump pg_dumpall pg_restore pg_basebackup createdb dropdb createuser dropuser vacuumdb",
  mysql    = "mysql mariadb mycli mysqldump mysqladmin mysqlshow mysqlimport mysqlcheck mariadb-dump mariadb-admin",
  mongodb  = "mongosh mongo mongodump mongorestore mongoexport mongoimport",
  redis    = "redis-cli",
}) do
  for program in programs:gmatch("%S+") do DB_CLIENTS[program] = service end
end
local OTHER_SERVICES = set("sudo su doas docker git npm gh")
-- Programs that ask for a password themselves and then only wait for the command they started.
local SUDO_LIKE = set("sudo su doas")
-- Multiplexers: the last line on screen is their status line, with a clock that moves by itself.
local MULTIPLEXERS = set("tmux screen")

-- Words that mean "password" in a prompt, lowercase. They count only as whole words.
local PASSWORD_WORDS = { "password", "passphrase", "pass phrase", "passwort", "kennwort", "mot de passe",
                         "contrase", "contrasena", "senha", "wachtwoord", "пароль", "סיסמה", "密码",
                         "パスワード" }
local OTP_WORDS = { "verification code", "one-time", "one time", "otp", "totp", "hotp", "2fa", "two-factor",
                    "passcode", "authenticator", "mfa code", "security code",
                    "bestätigungscode", "verifizierungscode", "einmalcode", "código de verificación",
                    "codigo de verificacion", "code de vérification", "確認コード",
                    "認証コード", "קוד אימות" }
-- Words that ask for a user name at the start of a prompt, other than the English ones.
local USERNAME_WORDS = { "benutzername", "anmeldename", "usuario", "nombre de usuario", "nom d'utilisateur", "utilisateur",
                         "ユーザー名", "שם משתמש" }
-- Hidden prompts that want something other than a login password (a security key, a smart card).
local PIN_WORDS = { "pin", "pkcs#11" }

-- Small helpers ------------------------------------------------------------------------------

local function lower(s)
  return type(s) == "string" and s:lower() or ""
end

local function trim(s)
  s = s:gsub("^%s+", "")
  s = s:gsub("%s+$", "")
  return s
end

local function ends_with(s, suffix)
  return #suffix <= #s and s:sub(-#suffix) == suffix
end

-- True when s has one of the words as a whole word: "otp" is found in "Enter OTP:", not in
-- "hotpot.key", and "password" is not found in "db_password:".
local function contains_word(s, words)
  for _, w in ipairs(words) do
    local from = 1
    while true do
      local a, b = s:find(w, from, true)
      if not a then break end
      if not s:sub(a - 1, a - 1):find("[%w_]") and not s:sub(b + 1, b + 1):find("[%w_]") then return true end
      from = a + 1
    end
  end
  return false
end

-- A host name or address, as opposed to a port number, a file name or a misread option.
local function plausible_host(h)
  return type(h) == "string" and h:find("^[%w%[:][%w%.%-_:%%%[%]]*$") ~= nil and not h:find("^%d+$")
end

-- "https://user@host:22/path" -> "user", "host". Works without a scheme too.
function M.split_url(url)
  local rest = tostring(url or "")
  rest = rest:gsub("^%a[%w+.-]*://", "")
  rest = rest:gsub("[/?#].*$", "")
  local user, host = rest:match("^(.*)@([^@]*)$")
  host = host or rest
  if user then user = user:gsub(":.*$", "") end
  -- A port follows a single colon ("host:22") or a closing bracket ("[::1]:22"). The last group
  -- of a bare IPv6 address ("2001:db8::1") is not a port.
  local inner = host:match("^%[(.*)%]:?%d*$")
  if inner then
    host = inner
  elseif not host:find(":.*:") then
    host = host:gsub(":%d+$", "")
  end
  if user == "" then user = nil end
  if host == "" then host = nil end
  return user, host and host:lower() or nil
end

local function url_port(url)
  local host = tostring(url or ""):gsub("^%a[%w+.-]*://", ""):gsub("[/?#].*$", ""):gsub("^.*@", "")
  return host:match("^%[[^%]]+%]:(%d+)$") or host:match("^[^:]+:(%d+)$")
end

-- Reading the prompt -------------------------------------------------------------------------

-- "Save password to keyring? [y/N]:" asks about a password; it does not ask for one.
local function is_question(l)
  l = l:gsub("^%[?%?%]?%s*", "")                    -- some programs start every prompt with "? " or "[?] "
  return l:find("?", 1, true) ~= nil                -- a question mark anywhere else
    or l:find("[%(%[]%s*y%a*%s*[/|]%s*n") ~= nil    -- (y/n) [Y/n] (yes/no) (y|n)
    or l:find("[%(%[]yn[%)%]]") ~= nil              -- [yN]
end

-- The prompt line may have been written by the far side of an ssh session. A user or host read
-- from it is kept only if it looks like a name; anything else is treated as not named.
local function name_like(s, extra, longest)
  if type(s) ~= "string" or s == "" or #s > longest then return nil end
  if s:find("[^%w%._%-" .. extra .. "]") then return nil end
  return s
end

local function host_name(h)
  h = h:lower():gsub("^%[(.*)%]$", "%1")
  return h
end

local classify_line
classify_line = function(line, inner)
  local c = {}
  if type(line) ~= "string" then return c end
  line = trim(line)
  local l = line:lower()
  -- A credential prompt ends with a colon. Lines that end in ">", "$" or "?" are shells and yes/no
  -- questions. The full-width colon is three bytes, so it can't sit in a [] class.
  if not (ends_with(l, ":") or ends_with(l, FULLWIDTH_COLON)) then return c end

  -- ssh starts every prompt it shows for a server with "(user@host) "; the server chooses the rest
  -- ("Password:", "Verification code:", "Passwort:"). The start says which ssh is asking, the rest
  -- only what is asked for. A second host named by the rest is kept apart: it is the server's word.
  if not inner then
    local ssh_user, ssh_host, rest = line:match("^%(([%w%._%-]+)@([%w%._%-:%[%]]+)%) (.+)$")
    if ssh_user then
      local asked = classify_line(rest, true)
      c.kind, c.other = asked.kind, asked.other
      c.service, c.user, c.host = "ssh", ssh_user, host_name(ssh_host)
      if asked.host and asked.host ~= c.host then c.second = asked.host end
      return c
    end
  end
  if is_question(l) then return c end

  local user, host = line:match("^doas %(([^@%)]+)@([^%)]+)%) password:%s*$")
  if user then
    c.kind, c.service, c.user, c.host = "password", "doas", user, host_name(host)
    return c
  end

  user, host = line:match("([%w%._%-]+)@([%w%._%-:%[%]]+)'s [Pp]assword:%s*$")
  if not user then user, host = line:match("%(([%w%._%-]+)@([%w%._%-:%[%]]+)%) [Pp]assword:%s*$") end
  if user then
    c.kind, c.service, c.user, c.host = "password", "ssh", user, host_name(host)
    return c
  end

  user = line:match("%[sudo%] password for ([^:]+):%s*$")
  if user then
    c.kind, c.service, c.user = "password", "sudo", trim(user)
    return c
  end

  local url = line:match("[Pp]assword for '(%a[%w+.-]*://[^']+)':%s*$")
  if url then
    c.kind, c.service = "password", "git"
    c.user, c.host = M.split_url(url)
    c.port = url_port(url)
    return c
  end

  url = line:match("[Uu]sername for '(%a[%w+.-]*://[^']+)':%s*$")
  if url then
    c.kind, c.service = "username", "git"
    c.user, c.host = M.split_url(url)
    c.port = url_port(url)
    return c
  end

  -- git words these two in the language of the system ("Passwort f\195\188r 'https://...': ",
  -- "Benutzername f\195\188r 'https://...': "; in Japanese the address comes first). The address in
  -- quotes reads the same in all of them, and a password word says which of the two it is.
  url = line:match("'(https?://[^']+)'")
  if url then
    c.kind = contains_word(l, PASSWORD_WORDS) and "password" or "username"
    c.service = "git"
    c.user, c.host = M.split_url(url)
    c.port = url_port(url)
    return c
  end

  -- psql asks "Password for user app: ", and so does wget. curl asks "Enter host password for user
  -- 'bob':". The words don't say which program is asking; the program in front does.
  user = line:match("[Pp]assword for user ([^:]+):%s*$")
  if user then
    c.kind, c.user = "password", user:match("^['\"]([^'\"]+)['\"]") or trim(user)
    return c
  end

  user, host = line:match("[Pp]assword for ([^@%s:]+)@([^:%s]+):%s*$")
  if user then
    c.kind, c.user, c.host = "password", user, host_name(host)
    return c
  end

  local key = line:match("^[Ee]nter passphrase for key '([^']+)':%s*$")
  if key then
    c.kind, c.service, c.host = "password", "ssh-key", (key:match("([^/]+)$") or key):lower()
    c.key = key
    return c
  end

  if contains_word(l, PIN_WORDS) then
    c.kind, c.other = "password", "PIN"
    return c
  end

  if contains_word(l, OTP_WORDS) then
    c.kind = "otp"
    return c
  end

  if contains_word(l, PASSWORD_WORDS) then
    c.kind = "password" -- mysql, mongosh and zip all ask "Enter password:": the words name no program
    return c
  end

  if l:find("^user ?name[%s:]") or l:find("^login[%s:]") or l:find("^user[%s:]") or l:find("^e%-?mail[%s:]")
     or l:find("^[%w%._%-]+ login:$") then
    c.kind = "username"
    return c
  end
  for _, word in ipairs(USERNAME_WORDS) do
    if l:sub(1, #word) == word then
      c.kind = "username"
      return c
    end
  end

  return c
end

-- Works out what a prompt line is asking for.
-- Returns { kind = "password" | "otp" | "username" | nil, user, host, service }.
function M.classify(line)
  local c = classify_line(line)
  c.user = name_like(c.user, "@\\+%$", 64)
  c.host = name_like(c.host, ":", 255)
  c.second = name_like(c.second, ":", 255)
  return c
end

-- Splits the words of a command line into options and the rest, the way getopt does: a cluster
-- such as -tp 2222 is read letter by letter, and takes_value lists the letters that carry a value.
-- ps prints the words without their quotes, so -o "Key value" arrives as three words.
-- With limit set, reading stops at word number limit + 1 (for ssh: where the remote command starts).
-- Returns the words, the options with their values, and the letters that were given without one.
local function scan(toks, takes_value, limit)
  local words, opts, flags = {}, {}, {}
  local i = 1
  while i <= #toks do
    local t = toks[i]
    if limit and #words >= limit and t:sub(1, 1) ~= "-" then break end
    if t == "--" then
      for j = i + 1, #toks do words[#words + 1] = toks[j] end
      break
    elseif t:sub(1, 1) == "-" and #t >= 2 and t:sub(1, 2) ~= "--" then
      for j = 2, #t do
        local flag = t:sub(j, j)
        if takes_value:find(flag, 1, true) then
          local value = t:sub(j + 1)
          if value == "" then
            i = i + 1
            value = toks[i] or ""
          end
          if flag == "o" and not value:find("=", 1, true) then
            i = i + 1
            value = value .. "=" .. (toks[i] or "")
          end
          opts[#opts + 1] = { flag, value }
          break
        end
        flags[flag] = true
      end
    elseif t:sub(1, 1) ~= "-" then
      words[#words + 1] = t
    end
    i = i + 1
  end
  return words, opts, flags
end

-- The command shown by ps loses quoting. Don't guess which
-- of two destination settings takes effect, or resolve a tagged session without its tag.
local function ambiguous_ssh_options(opts, transfer)
  local direct = { F = "config", J = "proxyjump", P = transfer and "port" or "tag" }
  if not transfer then direct.l, direct.p = "user", "port" end
  local seen = {}
  for _, opt in ipairs(opts) do
    local key, value = direct[opt[1]], opt[2]
    if opt[1] == "o" then
      key, value = value:match("^([^=]+)=(.+)$")
      if not key then return true end
      key = lower(key)
    end
    if key == "tag" or key == "canonicalizehostname" then return true end
    if key == "hostname" or key == "port" or key == "user" or key == "proxyjump"
       or key == "config" or key == "hostkeyalias" then
      if seen[key] and seen[key] ~= value then return true end
      seen[key] = value
    end
  end
  return false
end

local function conflicting_destination(out, user, port)
  return (out.user and user and out.user ~= user) or (out.port and port and out.port ~= port)
end

-- Pulls the user and host out of the command line of the program that is asking.
-- name is the program's file name, argline its full command line. Only the user and host are
-- kept: a command line can hold secrets (mysql -pSECRET), so nothing else leaves this function.
-- For ssh it also returns hostname and key_alias (the -o HostName and -o HostKeyAlias values, which
-- ssh puts in its prompts), keys (the key files named with -i), forward (true for the -W ssh
-- that carries a connection through a jump host and never holds a session of its own) and
-- no_input (true for ssh -n and ssh -f, which pass nothing that is typed on to the far side).
function M.parse_command(name, argline)
  local out = {}
  local toks = {}
  for t in tostring(argline or ""):gmatch("%S+") do toks[#toks + 1] = t end
  if #toks == 0 then return out end
  table.remove(toks, 1)

  if name == "ssh" or name == "slogin" or name == "autossh" or name == "mosh" or name == "ssh-copy-id" then
    -- mosh starts its ssh with "-o ProxyCommand=<mosh> --family=... --fake-proxy -- %h %p". That
    -- helper only passes the connection on to the host ssh was given, so its words are dropped
    -- and the rest is read like any other ssh command line.
    for j = 2, #toks - 3 do
      if toks[j] == "--fake-proxy" and toks[j + 1] == "--" and toks[j + 2] == "%h" and toks[j + 3] == "%p" then
        for s = j - 1, math.max(1, j - 8), -1 do
          local joined = toks[s]:find("^%-o[Pp]roxy[Cc]ommand=") ~= nil
          if joined or (toks[s]:find("^[Pp]roxy[Cc]ommand=") and toks[s - 1] == "-o") then
            for _ = (joined and s or s - 1), j + 3 do table.remove(toks, joined and s or s - 1) end
            break
          end
        end
        break
      end
    end
    local words, opts, flags = scan(toks, "BbcDEeFIiJLlmOoPpQRSWw" .. (name == "autossh" and "M" or ""), 1)
    if ambiguous_ssh_options(opts, false) then return {} end
    local function host_value(v)
      local _, h = M.split_url(v)
      return (h and plausible_host(h)) and h or nil
    end
    local function key_file(path)
      out.keys = out.keys or {}
      -- ssh expands a leading "~/" itself when the shell left it alone (-o IdentityFile=~/.ssh/key)
      out.keys[#out.keys + 1] = (path:gsub("^~/", function() return (os.getenv("HOME") or "") .. "/" end))
    end
    for _, opt in ipairs(opts) do
      local flag, value = opt[1], opt[2]
      if flag == "F" then out.config = value end
      if flag == "J" then out.jump = value end
      if flag == "l" then out.user = value end
      if flag == "p" then out.port = value end
      if flag == "i" then key_file(value) end
      if flag == "W" then out.forward = true end
      if flag == "o" then
        local k, v = value:match("^([^=]*)=(.*)$")
        k, v = lower(k), v or ""
        if k == "user" and v ~= "" then out.user = v end
        if k == "port" and v ~= "" then out.port = v end
        if k == "identityfile" and v ~= "" then key_file(v) end
        if k == "hostname" then
          out.hostname = host_value(v)
          if not out.hostname or out.hostname ~= lower(v) then return {} end
        end
        if k == "proxyjump" then out.jump = v end
        if k == "hostkeyalias" then out.key_alias = host_value(v) end
        -- A command given as an option has spaces in it, and ps can't show where it ends. "none"
        -- is one word and means no command: scp starts its ssh with -oRemoteCommand=none.
        if (k == "proxycommand" or k == "localcommand" or k == "remotecommand" or k == "knownhostscommand")
           and lower(v) ~= "none" then
          return {}
        end
      end
    end
    -- With -n or -f, ssh takes the input of its session from nowhere, although the terminal stays
    -- its standard input. (-W passes its input on whatever else is set; for mosh, -n is another
    -- option.)
    if (name == "ssh" or name == "slogin") and (flags.n or flags.f) and not out.forward then out.no_input = true end
    if words[1] then
      local user, host = M.split_url(words[1])
      local port = url_port(words[1])
      if conflicting_destination(out, user, port) then return {} end
      out.user = out.user or user
      out.host = host
      out.port = out.port or port
    end
  elseif SSH_FAMILY[name] then -- scp, sftp, rsync: [user@]host:path, or a scheme://[user@]host URI
    local values = name == "sftp" and "BbcDFiJloPRSsX" or name == "scp" and "cDFiJloPSX" or "eBTfM"
    local words, opts = scan(toks, values)
    if name == "sftp" or name == "scp" then
      if ambiguous_ssh_options(opts, true) then return {} end
      for _, opt in ipairs(opts) do
        local flag, value = opt[1], opt[2]
        if flag == "P" then out.port = value end
        if flag == "F" then out.config = value end
        if flag == "J" then out.jump = value end
        if flag == "o" then
          local key, v = value:match("^([^=]+)=(.+)$")
          key = lower(key)
          if key == "port" then out.port = v
          elseif key == "user" then out.user = v
          elseif key == "hostname" then out.hostname = lower(v)
          elseif key == "proxyjump" then out.jump = v
          elseif key == "proxycommand" then return {} end
        end
      end
    end
    for _, t in ipairs(words) do
      local user, host
      if t:find("^%a[%w+.-]*://") then
        user, host = M.split_url(t)
      else
        -- an IPv6 address is written in brackets here: deploy@[2001:db8::1]:/tmp/
        user, host = t:match("^([^@:/]+)@%[([^%]]+)%]:")
        if not host then host = t:match("^%[([^%]]+)%]:") end
        if not host and name == "sftp" then
          user, host = t:match("^([^@:/]+)@%[([^%]]+)%]$")
          if not host then host = t:match("^%[([^%]]+)%]$") end
        end
        if not host then user, host = t:match("^([^@:/]+)@([^:/]+):") end
        if not host then host = t:match("^([^@:/%.][^@:/]*):") end
        if not host and name == "sftp" and not t:find("/", 1, true) then user, host = M.split_url(t) end
      end
      if host and plausible_host(host:lower()) then
        local port = t:find("^%a[%w+.-]*://") and url_port(t)
        if conflicting_destination(out, user, port) then return {} end
        out.user, out.host = out.user or user, host:lower()
        out.port = out.port or port
        break
      end
    end
  elseif DB_CLIENTS[name] then
    local kind = DB_CLIENTS[name]
    -- The user option is -U for the PostgreSQL programs and -u for the others (mysql -U is a
    -- switch that takes no value). pgcli knows both.
    local user_flags = { [kind == "postgres" and "-U" or "-u"] = true }
    if name == "pgcli" then user_flags["-u"] = true end
    -- "db4:27017" and mongosh's "rs0/db4:27017,db5:27017" name the host db4. A value that starts
    -- with a slash is the folder of a socket (psql -h /var/run/postgresql): it gives no host.
    local function host_of(v)
      v = tostring(v or "")
      if kind == "mongodb" then v = v:gsub("^[%w_%-]+/", ""):gsub(",.*$", "") end
      out.port = out.port or url_port(v)
      local _, h = M.split_url(v)
      return h
    end
    local i = 1
    while i <= #toks do
      local t = toks[i]
      t = t:match("^%-%-dbname=(%a[%w+.-]*://.+)$") or t:match("^%-%-uri=(%a[%w+.-]*://.+)$") or t
      local k, v = t:match("^%-%-([%w%-]+)=(.*)$")
      local port_flag = kind == "mysql" and "-P" or (kind ~= "mongodb" and "-p" or nil)
      if k then
        if k == "host" then out.host = host_of(v) end
        if k == "user" or k == "username" then out.user = v end
        if k == "port" then out.port = v:match("^%d+$") end
      elseif t == "--port" or (port_flag and t == port_flag) then
        out.port = (toks[i + 1] or ""):match("^%d+$")
        i = i + 1
      elseif port_flag and t:sub(1, 2) == port_flag and t:find("^%-%a%d+$") then
        out.port = t:sub(3)
      elseif t == "-h" or t == "--host" then
        out.host = host_of(toks[i + 1])
        i = i + 1
      elseif user_flags[t] or t == "--user" or t == "--username" then
        -- redis-cli -u takes a URI, which the next round reads; everywhere else this is the user
        if not (toks[i + 1] or ""):find("^%a[%w+.-]*://") then
          out.user = toks[i + 1]
          i = i + 1
        end
      elseif t:match("^%-h.") then
        out.host = host_of(t:sub(3))
      elseif user_flags[t:sub(1, 2)] and #t > 2 then
        out.user = t:sub(3)
      elseif t:match("^%a[%w+.-]*://") then
        local user, host = M.split_url(t)
        out.user, out.host = out.user or user, out.host or host
        out.port = out.port or url_port(t)
      elseif kind == "postgres" then -- psql "host=db1 user=app dbname=x" arrives as separate words
        local ck, cv = t:match("^(%l+)=(.+)$")
        if ck == "port" then out.port = cv:match("^%d+$") end
        if ck == "host" then out.host = out.host or cv:lower() end
        if ck == "user" then out.user = out.user or cv end
      elseif kind == "mongodb" and not out.address and t:sub(1, 1) ~= "-" then
        -- mongosh db4.example.com:27017/admin, or db4.example.com/admin: the address without
        -- its scheme. A bare word is the name of a database, and a path is a script.
        if t:find("^[%w%.%-]+:%d+$") or t:find("^[%w%.%-]+:%d+/[%w_%-]*$") or t:find("^[%w%-]+%.[%w%.%-]+/[%w_%-]+$") then
          out.address = host_of((t:gsub("/.*$", "")))
        end
      end
      i = i + 1
    end
    out.host, out.address = out.host or out.address, nil
  elseif name == "su" then
    out.user = "root"
    local i = 1
    while i <= #toks do
      local t = toks[i]
      if t == "-c" or t == "--command" or t:find("^%-%-command=") then
        out.user = nil -- what follows is a command with its quotes gone; the user can't be told from it
        break
      elseif t == "-s" or t == "-g" or t == "-G" or t == "-w" then
        i = i + 1
      elseif t:sub(1, 1) ~= "-" then
        out.user = t
        break
      end
      i = i + 1
    end
  elseif name == "docker" then
    local seen_login = false
    local i = 1
    while i <= #toks do
      local t = toks[i]
      if not seen_login then
        if t == "login" then
          seen_login = true
        elseif t == "--config" or t == "--context" or t == "-c" or t == "--host" or t == "-H"
            or t == "--log-level" or t == "-l" then
          i = i + 1 -- a global option and its value
        elseif t:sub(1, 1) ~= "-" then
          break -- another subcommand: "docker run -it login" is not a login
        end
      elseif t == "-u" or t == "--username" then
        out.user = toks[i + 1]
        i = i + 1
      elseif t == "-p" or t == "--password" then
        i = i + 1 -- its value is a secret, not a registry
      elseif t:match("^%-%-username=") then
        out.user = t:match("=(.*)$")
      elseif t:sub(1, 1) ~= "-" then
        local _, registry = M.split_url(t) -- drops https://, the path and the port
        out.host, out.port = registry, url_port(t)
      end
      i = i + 1
    end
    -- No registry, or one of Docker Hub's own names: the login is for Docker Hub, whose saved
    -- item may sit under any docker.com address (hub.docker.com, login.docker.com).
    if seen_login and (not out.host or out.host == "docker.io" or out.host == "index.docker.io"
                       or out.host == "registry-1.docker.io") then
      out.host, out.hub = "docker.com", true
    end
  end
  -- A port number, a path or a misread option is not a host: better no host than a wrong one.
  if out.host and not plausible_host(out.host) then out.host = nil end
  return out
end

-- Looking at the terminal --------------------------------------------------------------------

-- The last line with text on it, which is where a prompt sits. Also returns the line above it,
-- the end of the screen text (to tell later whether anything was printed since), the end of the
-- screen text without its last line (see M.same_prompt), and all that was read above the last
-- line (about 2,000 bytes: see answer_to_fill).
-- Returns nothing when the end of the screen can't be read for certain.
function M.last_line(env, block_id)
  local window = 2048
  local f = env.call(TERM, "format",
    { block_id = block_id, format = "text", trim = true, unwrap = true, max_bytes = window })
  if type(f) ~= "table" then return nil end
  local text = f.content or ""
  if f.id then -- there is more than fits in one reply: read only the end
    local total = tonumber(f.total)
    if not total then return nil end
    -- max_bytes is counted on the JSON form of the text, where a line break takes 2 bytes and "<"
    -- takes 6. Six times the window means the reply can't stop before the end of the screen, and
    -- a reply that says it did stop short is not trusted.
    local b = env.call(TERM, "blob_read",
      { block_id = block_id, id = f.id, offset = math.max(0, total - window), max_bytes = window * 6 })
    if type(b) ~= "table" or type(b.data) ~= "string" or b.eof ~= true then return nil end
    text = b.data
  end
  if type(text) ~= "string" then return nil end
  -- The last two lines with text, and where the text of each one stops.
  local last, above, last_stop, above_stop, last_from
  local from = 1
  while from <= #text do
    local nl = text:find("\n", from, true) or (#text + 1)
    local l = text:sub(from, nl - 1)
    local _, e = l:find(".*%S")
    if e then
      above, above_stop = last, last_stop
      last, last_stop, last_from = l, from + e - 1, from
    end
    from = nl + 1
  end
  local function tail_at(stop)
    return stop and text:sub(math.max(1, stop - 511), stop) or ""
  end
  return last and trim(last) or nil, above and trim(above) or nil, tail_at(last_stop), tail_at(above_stop),
    last_from and text:sub(1, last_from - 1) or ""
end

-- How the terminal treats typing right now:
--   hidden  a program reads a line with echo off, as getpass does (sudo, ssh, psql...)
--   echo    typed text shows on screen
--   shell   a shell is at its own prompt
--   raw     a program handles every key itself, so Rex can't tell (ssh sessions, editors, mysql)
--   unknown the terminal couldn't say (for example a Windows host)
function M.tier(mode, fg)
  if type(mode) ~= "table" then return "unknown" end
  if mode.echo then return "echo" end
  if mode.canonical then return "hidden" end
  -- A shell at its own prompt still reacts to Ctrl-C itself. With that off too, the shell is only
  -- the script around a program that took over the terminal, such as an ssh session.
  if SHELLS[lower(fg and fg.name)] and mode.signals ~= false then return "shell" end
  return "raw"
end

function M.snapshot(env, block_id)
  local snap = { block_id = block_id }
  local before = env.left and env.left() or nil
  snap.mode = env.call(TERM, "input_mode", { block_id = block_id })
  -- A pane on a Rex server that does not answer fails every call after a long wait. One such
  -- wait is enough: three of them would use up all the time this action has.
  if snap.mode == nil and before and before - env.left() > 3 then
    snap.tier = "unknown"
    return snap
  end
  local p = env.call(TERM, "process", { block_id = block_id })
  if type(p) == "table" then
    snap.fg = type(p.foreground) == "table" and p.foreground or nil
    snap.ancestors = type(p.ancestors) == "table" and p.ancestors or nil
  end
  snap.line, snap.above, snap.tail, snap.tail_above, snap.upper = M.last_line(env, block_id)
  snap.tier = M.tier(snap.mode, snap.fg)
  return snap
end

-- The same program showing the same prompt line (also true for a second try after a wrong answer).
function M.same_asker(a, b)
  local pid_a, pid_b = a.fg and a.fg.pid, b.fg and b.fg.pid
  return a.tier == b.tier and pid_a == pid_b and a.line == b.line
end

-- The same prompt, with nothing printed in between.
-- tmux and screen draw a status line with a clock that moves on by itself. With the status line at
-- the top it is part of the text above the prompt, so inside them a change of digits there is let
-- through; the prompt line itself must be unchanged.
-- around: the last line on screen was not a prompt and the person said to type all the same (the
-- status line at the bottom). Then the digits on that one line may differ, and everything above it
-- must still be the same.
function M.same_prompt(a, b, around)
  if (a.fg and a.fg.name) ~= (b.fg and b.fg.name) then return false end
  local function no_digits(s) return (tostring(s or ""):gsub("%d", "#")) end
  if not around then
    if not M.same_asker(a, b) then return false end
    if a.tail == b.tail then return true end
    return a.tier == "raw" and MULTIPLEXERS[lower(a.fg and a.fg.name)] == true and a.tail ~= nil and b.tail ~= nil
      and no_digits(a.tail) == no_digits(b.tail)
  end
  local pid_a, pid_b = a.fg and a.fg.pid, b.fg and b.fg.pid
  return a.tier == b.tier and pid_a == pid_b and a.tail_above ~= nil and a.tail_above == b.tail_above
    and no_digits(a.line) == no_digits(b.line)
end

local function server_name(ctx)
  local s = ctx and ctx.server
  if type(s) == "table" then return tostring(s.label or s.name or s.id or "remote") end
  if s ~= nil then return tostring(s) end
  return nil
end

-- The file name of the program a command line starts with. ps shows "(ssh)" for a process whose
-- command line it can't read and "-zsh" for a login shell: those are ssh and zsh.
local function program_name(args)
  local stop = args:find("%s")
  local first = args:sub(1, (stop or (#args + 1)) - 1):sub(-256)
  local name = first:match("([^/]+)$") or ""
  name = name:gsub("^%((.*)%)$", "%1"):gsub("^%-", "")
  return lower(name)
end

-- The program in front, by the name this file knows it under. Rex's name is the file that runs:
-- "docker-tools" for a docker command that is a link to that file, "python" or "node" for a tool
-- written as a script. For the tools whose command line is read here, the name the program was
-- started under (invoked_path, argv0) or the script it runs (script) says which one it is.
local function front_name(fg)
  local name = lower(fg and fg.name)
  if type(fg) ~= "table" or DB_CLIENTS[name] or SSH_FAMILY[name] or OTHER_SERVICES[name] or SHELLS[name]
     or MULTIPLEXERS[name] then
    return name
  end
  -- argv0 can be a whole line ("npm run dev"): its first word is the program.
  for _, path in ipairs({ fg.script or false, fg.invoked_path or false, fg.argv0 or false }) do
    local first = type(path) == "string" and path:match("^(%S+)") or ""
    local alt = lower(first:match("([^/]+)$"))
    if DB_CLIENTS[alt] or alt == "docker" or alt == "npm" or alt == "gh" then return alt end
  end
  return name
end

-- The processes of the job in front: the program Rex names first, then the rest of its process
-- group, each as { pid, ppid, name, args }. A program such as git, rsync or a deploy script shows
-- ssh's prompts while ssh runs as its child, so the ssh that is asking is not always the one Rex
-- names. Command lines can hold secrets: they are read here, searched for hosts, and go nowhere
-- else. Returns nothing unless the whole job could be listed.
--
-- A shell started through sudo -s or script runs on a terminal of its own, and Rex keeps naming
-- that shell whatever runs inside it. ps knows which job is in front on that inner terminal; when
-- it is not the shell's own, that job is listed and job.inner is set (its first entry is then the
-- leader of that job, not the process Rex named).
--
-- The lines of ps can be a megabyte long (rm with every file of a folder), so they are cut up
-- with plain searches: a pattern that has to swallow such a line fails or takes seconds.
local function job_processes(env, pid, name)
  pid = tonumber(pid)
  local r = env.exec({ "/bin/ps", "-o", "pgid=,tpgid=,args=", "-p", tostring(pid) }, { timeout = 3 })
  if not (r and r.ok and type(r.stdout) == "string") then return nil end
  local first_line = r.stdout:sub(1, (r.stdout:find("\n", 1, true) or (#r.stdout + 1)) - 1)
  local _, stop, group, front_group = first_line:find("^%s*(%d+)%s+(%-?%d+)%s*")
  if not group then return nil end
  local own_args = first_line:sub(stop + 1)
  local inner = front_group ~= group and tonumber(front_group) and tonumber(front_group) > 0 or false
  local wanted = inner and front_group or group
  local g = env.exec({ "/bin/ps", "-o", "pid=,ppid=,stat=,args=", "-g", wanted }, { timeout = 3 })
  if not (g and g.ok and type(g.stdout) == "string") then return nil end
  local job, front = {}, nil
  local from, text = 1, g.stdout
  while from <= #text do
    local nl = text:find("\n", from, true) or (#text + 1)
    local line = text:sub(from, nl - 1)
    from = nl + 1
    local _, e, p, parent, state = line:find("^%s*(%d+)%s+(%d+)%s+(%S+)%s*")
    -- A process that has ended and waits to be collected (state Z) holds nothing and asks nothing.
    if p and state:sub(1, 1) ~= "Z" then
      local rest = line:sub(e + 1)
      local entry = { pid = tonumber(p), ppid = tonumber(parent), name = program_name(rest), args = rest }
      if not inner and entry.pid == pid then
        entry.name, entry.args = name, own_args
        front = entry
      elseif inner and entry.pid == tonumber(wanted) then
        front = entry
      else
        job[#job + 1] = entry
      end
    end
  end
  if not front then
    if not inner then
      front = { pid = pid, name = name, args = own_args } -- it ended between the two looks, or changed group
    else
      front = table.remove(job, 1)
      if not front then return nil end
    end
  end
  table.insert(job, 1, front)
  job.inner = inner and true or nil
  return job
end

-- Who can get what is typed? One look with lsof at every process of the job:
--   holds  the processes that have the terminal open under its own name, /dev/tty. A program
--          that asks for a secret opens it for the question and closes it after: ssh while it
--          reads a password, a passphrase or a code, and at no other time; getpass does the same.
--   input  the processes whose standard input is a terminal. An ssh session passes on what is
--          typed, so such an ssh can take a line that was meant for another program.
--   seen   the processes lsof could look into. It can't for the ones another account runs
--          (sudo, and what sudo starts), so for them nothing is known.
-- ran is false when lsof gave no answer; then nothing is known about any of them.
local LOOK_LIMIT = 48 -- more processes than this in one job: no look, and nothing is known
local function tty_look(env, job)
  local look = { ran = false, holds = {}, input = {}, seen = {} }
  if #job > LOOK_LIMIT then return look end
  local list = {}
  for _, p in ipairs(job) do list[#list + 1] = tostring(p.pid) end
  local r = env.exec({ "/usr/sbin/lsof", "-a", "-p", table.concat(list, ","), "-d", "^txt", "-Fpfn" }, { timeout = 3 })
  if not r or r.timed_out or type(r.stdout) ~= "string" then return look end
  look.ran = true
  local pid, fd = nil, nil
  for line in r.stdout:gmatch("[^\n]+") do
    local kind, value = line:sub(1, 1), line:sub(2)
    if kind == "p" then
      pid, fd = tonumber(value), nil
      if pid then look.seen[pid] = true end
    elseif kind == "f" then
      fd = value
    elseif kind == "n" and pid then
      if value == "/dev/tty" then look.holds[pid] = true end
      if fd == "0" and (value:find("^/dev/tty") or value:find("^/dev/pts/")) then look.input[pid] = true end
    end
  end
  return look
end

-- Sorts the processes of a job by what the look found:
--   holders  have the terminal open as /dev/tty
--   unseen   lsof could not look into them. sudo, su and doas run as root, where lsof can't look,
--            but once they have started their command they only wait for it: those are left out.
--   inputs   ssh-family programs lsof could look into that hold nothing and have the terminal as
--            their input (not ssh -n and ssh -f: they read nothing from it)
--   readers  other programs that hold nothing, have the terminal as their input and have started
--            nothing that still runs (a program waits for what it started). They count only
--            when nobody holds the terminal: a program can also ask on its plain input.
-- Only these can get a line that is typed (see M.context).
local function sort_job(job, look)
  local holders, unseen, inputs, readers = {}, {}, {}, {}
  local is_parent = {}
  for _, p in ipairs(job) do
    if p.ppid then is_parent[p.ppid] = true end
  end
  for _, p in ipairs(job) do
    if look.holds[p.pid] then
      holders[#holders + 1] = p
    elseif not look.seen[p.pid] then
      if not (SUDO_LIKE[p.name] and is_parent[p.pid]) then unseen[#unseen + 1] = p end
    elseif look.input[p.pid] then
      if SSH_FAMILY[p.name] then
        if not M.parse_command(p.name, p.args).no_input then inputs[#inputs + 1] = p end
      elseif not is_parent[p.pid] then
        readers[#readers + 1] = p
      end
    end
  end
  if #holders > 0 then readers = {} end
  return holders, unseen, inputs, readers
end

-- The job in front and the look at it, plus a short text that stays the same as long as the same
-- processes can get what is typed: "-" when no look was needed, "?" when it could not be made.
-- Nothing for a pane on another machine or a shell at its prompt.
local function job_and_look(env, snap, name, remote)
  local pid = snap.fg and snap.fg.pid
  if remote or not pid or snap.tier == "shell" then return nil end
  local job = job_processes(env, pid, name)
  if not job then return nil end
  local look = nil
  local has_ssh = false
  for _, p in ipairs(job) do
    if SSH_FAMILY[p.name] then has_ssh = true end
  end
  -- One process that is not ssh asks for itself: there is nothing to tell apart.
  if (snap.tier == "hidden" or snap.tier == "echo") and (#job > 1 or has_ssh) then look = tty_look(env, job) end
  -- Where nothing is looked at, a job on an inner terminal (see job_processes) is still known by
  -- its leader: Rex names the shell around it, which stays when the job changes.
  local standing = not look and ("-" .. (job.inner and tostring(job[1].pid) or "")) or "?"
  if look and look.ran then
    local parts = {}
    for i, group in ipairs({ sort_job(job, look) }) do
      local pids = {}
      for _, p in ipairs(group) do pids[#pids + 1] = tostring(p.pid) end
      table.sort(pids)
      parts[i] = table.concat(pids, ",")
    end
    standing = table.concat(parts, "|")
  end
  return job, look, standing
end

-- An exec can preserve the pid, prompt and descriptors. Compare the parsed targets
-- in memory only. Never keep the full command line, which may contain a password.
local function job_targets(job)
  local targets = {}
  for _, p in ipairs(job or {}) do
    if SSH_FAMILY[p.name] or DB_CLIENTS[p.name] or p.name == "docker" or p.name == "su" then
      local a = M.parse_command(p.name, p.args)
      targets[#targets + 1] = table.concat({ p.pid, p.name, a.host or "", a.hostname or "",
        a.user or "", a.port or "", a.config or "", a.jump or "", a.key_alias or "",
        tostring(a.forward), tostring(a.no_input), table.concat(a.keys or {}, "\0") }, "\0")
    end
  end
  table.sort(targets)
  return table.concat(targets, "\0\0")
end

-- Who can get what is typed right now, as the text M.context keeps in c.standing.
function M.standing(env, snap, ctx)
  local job, _, standing = job_and_look(env, snap, front_name(snap.fg), server_name(ctx))
  return standing, job_targets(job)
end

-- What the command line of one ssh-family program says about where it goes: the name it was given
-- (arg), the host that name resolves to (dest), the names it uses for that host in its own
-- prompts (names: those two and its HostKeyAlias), its key files, and whether it only carries a
-- connection through a jump host (forward). "ssh -G" only prints the settings ssh would use for a
-- name, as the running ssh already did; it does not connect.
-- Returns nothing when the command line names no host. asked keeps the answers of "ssh -G" for
-- one run, so twenty copies to one host cost one question; past MAX_LOOKUPS different names the
-- rest stay unread, and the caller then says that it can't tell.
local MAX_LOOKUPS = 6
local function ssh_facts(env, name, args, asked)
  local a = M.parse_command(name, args)
  if not a.host or not a.host:find("^[%w%[:]") then return nil end
  local f = { arg = a.host, dest = a.host, user = a.user, names = { [a.host] = true }, keys = {},
              forward = a.forward and true or false }
  for _, k in ipairs(a.keys or {}) do f.keys[k] = true end
  local argv = { "/usr/bin/ssh", "-G" }
  local function option(flag, value)
    if value then argv[#argv + 1] = flag; argv[#argv + 1] = value end
  end
  -- Match exec can run commands while loading a config file. Only evaluate
  -- the user's default config, a disabled config, or an explicitly trusted file.
  if a.config and a.config ~= "none" and a.config ~= "/dev/null"
      and (a.config ~= M.options.ssh_config or not a.config:match("^/")) then return nil end
  if not plausible_host(a.host) or (a.hostname and not plausible_host(a.hostname)) or (a.user and not a.user:match("^[%w_.@+-]+$"))
      or (a.port and not a.port:match("^%d+$")) or (a.jump and not a.jump:match("^[%w_.@,:+%[%]%-]+$")) then return nil end
  option("-F", a.config)
  option("-l", a.user)
  option("-p", a.port)
  option("-J", a.jump)
  option("-o", a.hostname and ("HostName=" .. a.hostname))
  option("--", a.host)
  local cache_key = table.concat(argv, "\0")
  local settings = asked.answers[cache_key]
  if settings == nil then
    if asked.count >= MAX_LOOKUPS then return nil end
    asked.count = asked.count + 1
    local g = env.exec(argv, { timeout = 3 })
    settings = (g and g.ok and type(g.stdout) == "string") and g.stdout or false
    asked.answers[cache_key] = settings
  end
  if not settings then return nil end
  do
    local function setting(key)
      return settings:match("\n" .. key .. " ([^\n]+)") or settings:match("^" .. key .. " ([^\n]+)")
    end
    local hostname = setting("hostname")
    if not hostname or not plausible_host(hostname:lower()) then return nil end
    f.dest = hostname:lower()
    f.port = setting("port")
    f.config_user = setting("user")
    local key_alias = setting("hostkeyalias")
    if key_alias then f.names[key_alias:lower()] = true end
    local home = os.getenv("HOME") or ""
    for k in ("\n" .. settings):gmatch("\nidentityfile ([^\n]+)") do
      f.keys[(k:gsub("^~/", function() return home .. "/" end))] = true
    end
  end
  -- What the command line says wins over the settings file, as it does for ssh itself.
  if a.hostname then f.dest = a.hostname end
  if a.key_alias then f.names[a.key_alias] = true end
  f.names[f.dest] = true
  if a.port then f.port = a.port end
  if not tostring(f.port or ""):find("^%d+$") or f.port == "22" then f.port = nil end
  return f
end

-- Everything known about who is asking: prompt text first, then the processes of the job.
--
-- The words of a prompt are a claim. A server chooses the text of the prompts ssh shows for it
-- (line breaks included, so it can make the last line read like anything), and inside a session
-- anything can print a line. What counts is which program gets what is typed:
--   at a prompt that reads a line (hidden or echo), the process that holds the terminal, found
--   by a look at every process of the job (see tty_look);
--   inside a session (raw or unknown), the ssh in front.
-- When that is an ssh, the host is the one that ssh was started for, and a host the prompt names
-- must be one of that ssh's own names: if not, c.conflict says why and the person is asked before
-- anything is offered. When it is another program of a job that also has an ssh in it (ssh host
-- pg_dump | psql ...), that program asks for itself and the ssh has no say. When Rex can't tell
-- who gets the answer, or can't stand behind the host for another reason, c.doubt says so: items
-- are still listed, but none is marked, none is typed on one Return and nothing is remembered.
function M.context(env, snap, ctx)
  local c = M.classify(snap.line)
  -- Did the prompt's own words say who is asking? Everything added below comes from the program in
  -- front, which inside an ssh session is not the program that is asking.
  c.named = (c.service or c.host) and true or false
  local fg = snap.fg or {}
  local name = front_name(fg)
  local remote = server_name(ctx)
  local function conflict(why)
    c.conflict = c.conflict or why
  end
  local function doubt(why)
    c.doubt = c.doubt or why
  end
  if c.other then conflict("The prompt asks for a " .. c.other .. ", not a login password") end

  -- hidden and echo: a program on this machine reads a line. raw and unknown: a session passes
  -- every key on, and nothing about the far side can be verified.
  local local_read = snap.tier == "hidden" or snap.tier == "echo"

  -- Command lines can only be read for a session on this machine. (At a shell's own prompt nothing
  -- is typed anyway.)
  local job, look, standing = job_and_look(env, snap, name, remote)
  if job and job.inner then name = job[1].name end
  c.program = name ~= "" and name or nil
  -- kinit words its prompt like ssh does: "user@REALM's password:".
  if name == "kinit" and c.service == "ssh" then c.service = "kerberos" end

  -- own: the program named above asks for itself, so what its name and command line say counts.
  -- unsure: Rex can't tell which program of the job is asking.
  local own, unsure = true, false
  if job then
    c.standing, c.targets = standing, job_targets(job)
    -- Which processes make up the job, so a later run can tell the same program asking again
    -- from another program of the same script showing the same line.
    local pids, by_pid = {}, {}
    for _, p in ipairs(job) do
      pids[#pids + 1] = tostring(p.pid)
      by_pid[p.pid] = p
    end
    table.sort(pids)
    c.job_key = table.concat(pids, ",")
    -- A shell alone in its job is at its own prompt, whatever its line editor did to the terminal
    -- (ksh, nu, xonsh and pwsh turn Ctrl-C handling off while they read a line).
    if SHELLS[name] and #job == 1 then c.shell_alone = true end

    local function started_by(p, q) -- q started p, directly or through others of the job
      local steps = 0
      while p and p.ppid and steps < 32 do
        if p.ppid == q.pid then return true end
        p, steps = by_pid[p.ppid], steps + 1
      end
      return false
    end
    local function has_child(q)
      for _, p in ipairs(job) do
        if p.ppid == q.pid then return true end
      end
      return false
    end
    -- sudo, su and doas run as root, where lsof can't look. Once they have started their command
    -- they only wait for it, so then nothing needs to be known about them.
    local function only_waits(p)
      return SUDO_LIKE[p.name] and has_child(p)
    end

    local sshs = {}
    for _, p in ipairs(job) do
      if SSH_FAMILY[p.name] then sshs[#sshs + 1] = p end
    end
    local front_is_ssh = SSH_FAMILY[name] and true or false
    local asked = { answers = {}, count = 0 }
    local function facts(p)
      if p.facts == nil then
        local f = ssh_facts(env, p.name, p.args, asked)
        if f then f.pid = p.pid end
        p.facts = f or false
      end
      return p.facts or nil
    end
    local looked = look ~= nil and look.ran

    -- The program that asks when it is not an ssh: the one in front, unless the look says otherwise.
    local asking = job[1]

    if #sshs > 0 then
      -- 1. Which ssh gets what is typed, if any?
      --    settled: Rex knows where the answer goes. asker: the ssh it goes to, when its command
      --    line could be read. reads: that ssh was seen holding the terminal. may_guess: a prompt
      --    that names nobody may be taken as its question. pool: the ssh that may be the one.
      --    outsider: a program that is not ssh gets the answer, or may get it.
      local asker, reads, settled, may_guess = nil, false, false, false
      local pool, outsider = sshs, nil
      local which = nil -- the programs that may be asking, for the notice
      local seen_holding = false -- every process that may get the answer was seen holding the terminal

      if local_read and looked then
        local holders, unseen, inputs, readers = sort_job(job, look)
        local takers = {}
        for _, p in ipairs(holders) do takers[#takers + 1] = p end
        for _, p in ipairs(unseen) do takers[#takers + 1] = p end
        -- An ssh session passes on what is typed. So an ssh that has the terminal as its input can
        -- take the line too, unless it only waits for the ones above (in a jump chain the ssh in
        -- front waits for the ssh of its hop).
        for _, p in ipairs(inputs) do
          local waits = #holders + #unseen > 0
          for _, t in ipairs(holders) do
            if not started_by(t, p) then waits = false end
          end
          for _, t in ipairs(unseen) do
            if not started_by(t, p) then waits = false end
          end
          if not waits then takers[#takers + 1] = p end
        end
        for _, p in ipairs(readers) do takers[#takers + 1] = p end
        seen_holding = #holders > 0 and #holders == #takers

        if #takers == 1 and (look.seen[takers[1].pid] or takers[1] == job[1]) then
          -- Exactly one process can get the answer.
          local t = takers[1]
          if SSH_FAMILY[t.name] then
            asker, settled, may_guess = facts(t), true, true
            reads = look.holds[t.pid] == true
          else
            outsider, asking = t, t
          end
        elseif #takers == 0 then
          -- Nobody holds the terminal: a program reads it as its plain input (a script with
          -- "read -s"). No ssh gets that. If an ssh is the program in front, Rex can't tell who does.
          outsider = job[1]
          if front_is_ssh then unsure = true end
        else
          pool = {}
          local names, listed = {}, {}
          for _, t in ipairs(takers) do
            if SSH_FAMILY[t.name] then
              pool[#pool + 1] = t
            else
              outsider, unsure = t, true
            end
            if not listed[t.name] and #t.name <= 32 and t.name:find("^[%w%._%-+]+$") then
              listed[t.name] = true
              names[#names + 1] = t.name
            end
          end
          if unsure and (#names == 2 or #names == 3) then which = ": " .. table.concat(names, " or ") end
        end
      elseif not local_read then
        if front_is_ssh then
          asker, settled, may_guess = facts(job[1]), true, true -- inside its session, every key goes to it
          if asker and asker.forward then
            -- An ssh that only carries a connection for another one holds no session of its own.
            asker, settled, may_guess = nil, false, false
          end
        end
        if not settled then
          -- A script around a session: the only ssh of the job that can hold one. Under a program
          -- that is not ssh, a prompt that names nobody stays nobody's.
          local n, all = 0, true
          for _, p in ipairs(sshs) do
            local f = facts(p)
            if not f then
              all = false
            elseif not f.forward then
              asker, n = f, n + 1
            end
          end
          settled = all and n == 1
          if not settled then asker = nil end
        end
      end

      -- Not settled by the above. When every ssh that may get the answer goes to the same host,
      -- the answer can only go there. Otherwise Rex can't tell.
      local undecided, all_read, where = false, true, {}
      if not settled and not outsider then
        local places = {}
        for _, p in ipairs(pool) do
          local f = facts(p)
          if not f then
            all_read = false
          elseif not places[f.dest .. "|" .. (f.port or "")] then
            places[f.dest .. "|" .. (f.port or "")] = true
            where[#where + 1] = f.dest
          end
        end
        if all_read and #where == 1 then
          settled = true
          local front_in_pool = false
          for _, p in ipairs(pool) do
            if p == job[1] then front_in_pool = true end
            if not asker and c.host and facts(p).names[c.host] then asker = facts(p) end
          end
          asker = asker or (front_in_pool and facts(job[1])) or facts(pool[1])
          if not local_read then
            may_guess = front_is_ssh
          elseif looked then
            may_guess = (front_is_ssh and front_in_pool) or seen_holding
          else
            -- No look was possible. Only a job made of nothing but ssh (and the sudo that started
            -- it) leaves no other program that could be the one asking.
            may_guess = front_is_ssh
            for _, p in ipairs(job) do
              if not SSH_FAMILY[p.name] and not only_waits(p) then may_guess = false end
            end
          end
        else
          undecided = true
        end
      end

      local function the_ssh(f)
        local front = front_is_ssh and facts(job[1]) or nil
        if front_is_ssh and (f == nil or f == front) then return "This ssh" end
        if front_is_ssh then return "The ssh that is asking" end
        return "The ssh that " .. (c.program or "this program") .. " started"
      end
      if asker then c.dest = asker.dest end

      -- 2. Does what the prompt says agree with it?
      if outsider then
        -- A program that is not ssh asks, or may be asking: see below.
        if unsure then
          asking = nil
          if DB_CLIENTS[outsider.name] then
            -- Only to order the list: while in doubt nothing is marked or remembered.
            local a = M.parse_command(outsider.name, outsider.args)
            c.host, c.user = c.host or a.host, c.user or a.user
          end
        end
      elseif c.service == "ssh-key" then
        asking = nil
        -- A key passphrase belongs to the key file, not to the user and host ssh is connecting
        -- to. It can only be ssh's own question if ssh is reading it itself, for one of its keys.
        -- ssh shows no more than the first 100 bytes of the path.
        local keys, every = {}, true
        if reads and asker then
          for k in pairs(asker.keys) do keys[k] = true end
        else
          for _, p in ipairs(pool) do
            local f = facts(p)
            if not f then every = false end
            for k in pairs(f and f.keys or {}) do keys[k] = true end
          end
        end
        local mine = 0
        if snap.tier == "hidden" and c.key then
          for k in pairs(keys) do
            if k == c.key or (#c.key == 100 and k:sub(1, 100) == c.key) then
              mine = mine + 1
              c.host = (k:match("([^/]+)$") or k):lower()
            end
          end
        end
        if mine == 0 then
          conflict(every and "The prompt names a key file this ssh was not started with"
            or "Rex can't tell which key files this ssh was started with")
        else
          if mine > 1 then c.host = nil end -- several of its keys start with what the prompt shows
          -- ssh asks this itself, but a server can make ssh show the very same words, and then
          -- the answer goes to the server. Nothing Rex can see tells the two apart.
          doubt("Check who requested the key passphrase. It could be ssh or " .. (c.dest or "the server"))
        end
      elseif undecided then
        asking = nil
        local fits = false
        for _, p in ipairs(pool) do
          local f = facts(p)
          if f and c.host and f.names[c.host] then fits = true end
        end
        if c.host and not fits and all_read then
          conflict("No ssh in this job goes to " .. c.host .. ", which the prompt names")
        else
          doubt("Rex can't tell which host is asking"
            .. ((all_read and #where >= 2 and #where <= 3) and (": " .. table.concat(where, " or ")) or ""))
        end
      elseif asker then
        asking = nil
        local other = (c.host and not asker.names[c.host] and c.host)
          or (c.second and not asker.names[c.second] and c.second) or nil
        if other then
          conflict(the_ssh(asker) .. " goes to " .. asker.dest .. ", but the prompt names " .. other)
        elseif c.host or may_guess then
          c.alias, c.host, c.port = asker.arg, asker.dest, asker.port
          local login = asker.user or asker.config_user
          if not local_read and not c.named then c.prompt_user, c.session_user = c.user, login end
          if local_read and c.user and login and c.user ~= login then doubt("The prompt names a different ssh user") end
          c.user = (local_read and login) or c.user or login
          c.vouched = true
          c.service = c.service or "ssh"
        elseif local_read then
          -- An ssh of the job may be asking, or the program around it: nothing tells which.
          unsure = true
        end
      else
        asking = nil
        -- The ssh the answer goes to has a command line Rex could not read to a host.
        if c.host then
          conflict("Rex can't tell where this ssh goes, but the prompt names " .. c.host)
        else
          doubt("Rex can't tell where this ssh goes")
        end
      end
      -- An ssh is reading the answer, but the words are another program's.
      if snap.tier == "hidden" and not outsider and (reads or (not looked and front_is_ssh)) and c.service
         and c.service ~= "ssh" and c.service ~= "ssh-key" then
        conflict(the_ssh(reads and asker or nil) .. " is asking, but the prompt reads like " .. c.service)
      end
      if unsure then doubt("Rex can't tell which program is asking" .. (which or "")) end
    elseif looked then
      -- No ssh in the job. Under make or a script, a database client or ssh-add that alone holds
      -- the terminal is the one that asks, and its own command line says for which host.
      local holders, unseen = sort_job(job, look)
      local h = holders[1]
      if #unseen == 0 and #holders == 1 and h ~= job[1] and (DB_CLIENTS[h.name] or h.name == "ssh-add") then asking = h end
    end

    own = asking ~= nil
    if asking and asking ~= job[1] then
      name = asking.name
      c.program = name
    end
    if local_read and asking and ((c.service == "ssh" and not SSH_FAMILY[name])
        or (c.service == "doas" and name ~= "doas")
        or (c.service == "ssh-key" and name ~= "ssh-add")
        or (c.service == "git" and not (name == "git" or name:match("^git%-remote%-https?$")))
        or (c.host and not c.service and not c.vouched)) then
      c.unverified, c.service, c.named = true, nil, false
      c.host, c.user, c.port = nil, nil, nil
      doubt("Check which program is asking before choosing an item")
    end
    if asking then
      if DB_CLIENTS[name] or name == "su" or name == "docker" then
        local a = M.parse_command(name, asking.args)
        if not c.host and a.host then
          c.host, c.vouched = a.host, true -- read from this program's own command line
          c.port = a.port
          if a.hub then c.wide, c.place = { "docker.com", "docker.io" }, "Docker Hub" end
        end
        c.user = c.user or a.user
      elseif name == "ssh-add" and snap.tier == "hidden" and not c.service then
        -- "Enter passphrase for KEY: " and, after a wrong one, "Bad passphrase, try again for KEY: ".
        -- ssh-add talks to no server, so these words are its own.
        local key = type(snap.line) == "string" and snap.line:match(" for (.-):?%s*$") or nil
        key = key and key:gsub(" %(will confirm each use%)$", "")
        local file = key and key:match("([^/]+)$")
        if file and file ~= "" and not file:find("%s") then
          c.service, c.key, c.host, c.named, c.vouched = "ssh-key", key, file:lower(), true, true
        end
      end
      -- With an ssh in the job, a server can print a line through it while another program asks.
      -- So a host that only the prompt names was checked by nothing.
      if #sshs > 0 and c.host and not c.vouched then doubt("Rex can't check the host this prompt names") end
    end
  elseif snap.tier ~= "shell" and c.host then
    -- The job could not be read (a pane of another Rex server, or ps gave no answer), so nothing
    -- the prompt says about a host was checked.
    if SSH_FAMILY[name] or c.service == "ssh" or c.service == "ssh-key" then
      conflict(c.service == "ssh-key" and "Rex can't check the key file this prompt names"
        or ("Rex can't see where this ssh goes, but the prompt names " .. c.host))
    else
      doubt("Rex can't check which program is asking in this pane")
    end
  end

  if not c.service and not unsure then
    if SSH_FAMILY[name] then
      c.service = "ssh"
    elseif DB_CLIENTS[name] then
      c.service = DB_CLIENTS[name]
    elseif OTHER_SERVICES[name] then
      c.service = name
    end
  end

  if own and (name == "sudo" or name == "doas") then
    -- sudo and doas ask for the password of whoever ran them, on the machine they run on.
    local parent = snap.ancestors and snap.ancestors[1]
    c.user = c.user or (type(parent) == "table" and parent.user or nil)
    if not c.host then c.host, c.vouched = remote or "this-mac", true end
  elseif own and name == "su" then
    if not c.host then c.host, c.vouched = remote or "this-mac", true end
    -- su asks for the password of the user it switches to. Without that name (a pane on another
    -- machine, or su -c) an item of any user of this machine would pass for the answer.
    if not c.user then
      doubt("Rex can't see which user su is switching to" .. (remote and (" on " .. remote) or ""))
    end
  end

  -- In a terminal Rex can't verify, a host read from the screen is the word of whatever printed
  -- it (under tmux, screen, mosh or telnet nothing says where the typing goes). It counts only
  -- when Rex itself knows that this is where the typing goes.
  if (snap.tier == "raw" or snap.tier == "unknown") and c.host and not c.vouched and not c.conflict
     and not c.doubt then
    doubt("Rex can't tell which machine is asking")
  end
  return c
end

-- Matching items -----------------------------------------------------------------------------

local LOOPBACK = set("localhost localhost.localdomain ip6-localhost 127.0.0.1 ::1 0.0.0.0")
-- A name for "this machine" that every local service, container and tunnel shares.
local function is_loopback(name)
  name = type(name) == "string" and name:lower():gsub("%.$", "") or ""
  return LOOPBACK[name] == true or ends_with(name, ".localhost") or name:find("^127%.[%d.]+$") ~= nil
    or name:find("^::ffff:127%.") ~= nil or name == "0:0:0:0:0:0:0:1"
end

local function is_address(host)
  return host:find("^%d+%.%d+%.%d+%.%d+$") ~= nil or host:find(":", 1, true) ~= nil
end

local function first_label(host)
  return host:match("^([^.]+)") or host
end

-- The words of a title. Letters, digits, dots, hyphens and underscores stay together, so
-- "web1.example.com" and "192.168.1.50" are one word each and "pi" is not a word of "Capital".
local function title_words(title)
  local words = {}
  for w in title:gmatch("[%w%.%-_\128-\255]+") do
    w = w:gsub("^[%.%-_]+", ""):gsub("[%.%-_]+$", "")
    if w ~= "" then words[w] = true end
  end
  return words
end

-- How closely the host of a saved URL is related to the host being asked for.
local function relation(name, h)
  if h == name then return 60 end
  if is_address(name) or is_address(h) then return 0 end -- addresses only match exactly
  local name_dotted, h_dotted = name:find(".", 1, true) ~= nil, h:find(".", 1, true) ~= nil
  if name_dotted and ends_with(h, "." .. name) then return 40 end -- h is inside the domain name
  if h_dotted and ends_with(name, "." .. h) then return 40 end    -- name is inside the domain h
  -- A bare name against a full one: "web1" and "web1.example.com". Two full names that only
  -- share the first label ("db1.dev.internal", "db1.prod.internal") are different machines.
  if name_dotted ~= h_dotted and first_label(name) == first_label(h) then return 25 end
  return 0
end

-- How well a 1Password item fits the prompt. The number only orders the list.
-- The second result says whether the item is a match for the host that is asking (see M.MATCH).
-- The third is set for an item that fits the host but is saved under another user name: that name.
-- Only that earns the "match" label and a place above the rest: a shared username, part of a
-- name, a service word or a category moves an item up, but none of them says the item belongs
-- to this host. tried is a set of item ids that were just typed here and rejected.
function M.score(item, c, remembered_id, tried)
  local s = 0
  local words = title_words(lower(item.title))
  local item_user = lower(item.additional_information)
  local user = type(c.user) == "string" and c.user:lower() or ""
  local is_db = c.service == "postgres" or c.service == "mysql" or c.service == "redis" or c.service == "mongodb"
  local account_sensitive = is_db or c.service == "ssh" or c.service == "su" or c.service == "sudo" or c.service == "doas"
  local same_user = item_user == user and (not account_sensitive or item.additional_information == c.user)
  if user ~= "" and same_user then s = s + 40 end

  -- The names to look for: the host, and the name that was typed for it. Once ssh has resolved a
  -- typed name to something else, that name is only a nickname ("gitlab" for gitlab.corp.example)
  -- and says nothing about a web address that merely starts with the same word (gitlab.com).
  -- "localhost" and 127.0.0.1 are shared by every service on this machine (a database in a
  -- container, a tunnel to another host, a web page under development), so an item saved under
  -- such a name says nothing about which of them is asking.
  local function usable(name)
    name = type(name) == "string" and name:lower() or ""
    if name == "" or name == "this-mac" or is_loopback(name) then return nil end
    return name
  end
  local host, alias = usable(c.host), usable(c.alias)
  if is_loopback(c.host) then alias = nil end
  local names = {}
  if host then names[#names + 1] = { name = host } end
  if alias and alias ~= host then names[#names + 1] = { name = alias, nickname = host ~= nil } end

  -- A key passphrase prompt names a key file, not a host. The file name is never compared with
  -- a URL, and an item with a web address of its own is a login, not the passphrase of a key.
  local is_key = c.service == "ssh-key"

  -- What the item's own URLs say.
  local best, named_url, url_hosts = 0, false, {}
  local default = ({ ssh = "22", postgres = "5432", mysql = "3306", redis = "6379", mongodb = "27017" })[c.service]
  local target_port = c.port or default
  local wrong_port, right_port, wrong_login = false, false, false
  for _, u in ipairs(type(item.urls) == "table" and item.urls or {}) do
    local login, h = M.split_url(type(u) == "table" and u.href or nil)
    if h then
      url_hosts[h] = true
      if h:find(".", 1, true) and not is_address(h) then named_url = true end
      -- Asked for by address: an item saved under another address is for another machine.
      if not is_key and host and is_address(host) and is_address(h) and h ~= host then named_url = true end
      local port = url_port(u.href) or default
      if not is_key and (h == host or h == alias) then
        if port ~= target_port then
          wrong_port = true
        else
          right_port = true
          if account_sensitive and login and user ~= "" and login ~= c.user then wrong_login = true end
        end
      end
      if not is_key and port == target_port then
        for _, n in ipairs(names) do
          local r = relation(n.name, h)
          if n.nickname and r < 60 then r = 0 end
          best = math.max(best, r)
        end
        -- c.wide: the login may be saved under any address of these domains (Docker Hub).
        for _, domain in ipairs(type(c.wide) == "table" and c.wide or {}) do
          if h == domain or ends_with(h, "." .. domain) then best = 60 end
        end
      end
    end
  end

  -- What the title says. The full host name or address as a word always counts. A single
  -- label ("web", or the "github" of "github.evil.example") is ignored when the item's own
  -- URLs name some other host.
  local elsewhere = named_url and best == 0
  -- exact: one of the item's own addresses is this host, or its title has the host's name.
  -- The short name typed for ssh as a word of the title ("mail" for "ssh mail") is weaker: it
  -- can help order the list, but does not justify preselection.
  local exact = best >= 60
  -- An API key is not the login of a machine. "Stripe prod API key" is not the item for "ssh prod":
  -- only a full host name or address in its title counts.
  local token = lower(item.category) == "api_credential"
  for _, n in ipairs(names) do
    local name = n.name
    local address = is_address(name)
    local full = (address or name:find(".", 1, true) ~= nil) and not is_key
    local short = first_label(name)
    if words[name] and (full or not (elsewhere or token)) then
      best = math.max(best, 50)
      if full or (not n.nickname and (is_key or c.service ~= "ssh")) then exact = true end
    elseif words[name] and is_key then
      best = math.max(best, 30) -- named after the key file, but with a web address of its own, or an API key
    elseif full and not address and #short >= 3 and words[short] and not elsewhere then
      best = math.max(best, 30)
    elseif not full and not is_key and not elsewhere then
      -- A bare name against a title that has the full name ("web1" and "web1.example.com"):
      -- close, as it is for a saved address (see relation), but not a match.
      for w in pairs(words) do
        if w:sub(1, #name + 1) == name .. "." then best = math.max(best, 25) end
      end
    end
  end
  -- A title or an earlier choice cannot override the item's own destination.
  local wrong_host = host and not is_key and next(url_hosts) and not right_port and best < 60
  local incompatible = wrong_login or wrong_host or (not right_port and (wrong_port or (c.port and c.port ~= default)))
  if incompatible then best, exact = math.min(best, 25), false end
  s = s + best

  if type(c.service) == "string" and c.service ~= "" then
    if words[c.service] then s = s + 15 end
    local category = lower(item.category)
    if is_db and category == "database" then s = s + 10 end
    if (c.service == "ssh" or c.service == "sudo" or c.service == "su") and category == "server" then s = s + 10 end
  end
  if item.favorite then s = s + 1 end

  local match = best >= M.MATCH and exact
  local how = exact and "exact" or (best >= M.MATCH and "word") or nil
  -- Login metadata is a username, including email addresses and names with spaces.
  local other_user = nil
  local account = item.category == "SERVER" or item.category == "DATABASE"
  local named = item.category == "LOGIN" or ((account or item_user:find("[%a@]"))
      and item_user ~= "-" and item_user ~= "—" and not item_user:find(", %d%d%d%d$")
      and not url_hosts[item_user] and item_user ~= host and item_user ~= alias)
  if user ~= "" and item_user ~= "" and not same_user and named then
    if match then
      match, other_user = false, item.additional_information
    elseif host or account or item.category == "LOGIN" then
      incompatible = true
    end
  end
  if match then s = s + 200 end
  if tried and tried[item.id] then
    s = math.min(s, 49)
  elseif remembered_id and item.id == remembered_id and not (other_user or incompatible) then
    s = s + 120
  end
  return s, match, other_user, how, incompatible
end

function M.rank(items, c, remembered_id, tried)
  local ranked = {}
  for i, item in ipairs(items) do
    if type(item) == "table" and type(item.id) == "string" then
      local score, match, other_user, how, incompatible = M.score(item, c, remembered_id, tried)
      ranked[#ranked + 1] = { item = item, score = score, match = match, other_user = other_user, order = i,
                              how = how, incompatible = incompatible }
    end
  end
  table.sort(ranked, function(a, b)
    if a.score ~= b.score then return a.score > b.score end
    local ta, tb = lower(a.item.title), lower(b.item.title)
    if ta ~= tb then return ta < tb end
    return a.order < b.order
  end)
  return ranked
end

-- A prompt is only remembered when it names a host, so a bare "Password:" never brings back
-- an item picked somewhere else.
function M.signature(c, kind)
  if type(c.host) ~= "string" or c.host == "" then return nil end
  if is_loopback(c.host) then return nil end
  -- Older keys folded user names and sometimes omitted ports. Never reuse them.
  if c.host:find("|", 1, true) then return nil end
  local user = type(c.user) == "string" and c.user:gsub("%%", "%%25"):gsub("|", "%%7C") or ""
  -- Different ports can reach different machines behind a single address.
  local host = c.host:lower() .. (c.port and ("|port=" .. tostring(c.port)) or "")
  return table.concat({ "v2", kind or "password", c.service or "", user, host }, "|")
end

-- Who the prompt is for, in a few words: "ssh deploy@prod-db", "sudo user sam", "Docker Hub".
-- The second result is the same without the service: "deploy@prod-db", "user sam".
function M.describe(c)
  if c.place then
    local place = (c.user and (c.user .. " at ") or "") .. c.place
    return place, place
  end
  local host = c.host ~= "this-mac" and c.host or nil
  if host and c.port then host = host .. ":" .. c.port end
  local who = (c.user and host) and (c.user .. "@" .. host) or host or (c.user and ("user " .. c.user)) or nil
  if c.service and who then return c.service .. " " .. who, who end
  return c.service or who, who
end

function M.title(kind, c, unverified)
  local what = kind == "otp" and "one-time code" or kind == "username" and "username"
    or (c.other == "PIN" and "PIN") or "password"
  local who, whom = M.describe(c)
  if c.service == "ssh-key" and what == "password" then
    what, who = "passphrase", c.host and ("the ssh key " .. c.host) or "an ssh key"
  end
  if c.service == "git" and kind == "username" and whom then who = "Git at " .. whom end
  local t = "Type " .. what
  if c.service and unverified and not c.named then
    -- Only the program in front is known. It is where the prompt is, not who is asking. For an
    -- ssh that is the session the prompt is in; another program was started for that user.
    local program = c.program or c.service
    if c.service == "ssh" or not whom then
      if not whom and c.service ~= "ssh" then who = program end
      if c.service == "ssh" and c.prompt_user and c.host then
        t = t .. " for user " .. c.prompt_user
        who = "ssh " .. (c.session_user and (c.session_user .. "@") or "to ") .. c.host
          .. (c.port and (":" .. c.port) or "")
      end
      t = t .. " inside " .. who
    else
      t = t .. " for " .. whom .. " inside " .. program
    end
  else
    if who then t = t .. " for " .. who end
    -- Nobody known is asking: say which program the prompt is in (make, tmux, a script).
    if not c.service and c.program then t = t .. " inside " .. c.program end
  end
  if c.conflict and c.dest and c.dest ~= c.host then t = t .. " into the ssh to " .. c.dest end
  -- The warning comes first: nothing read from the screen stands in front of it.
  if unverified then t = "Can't verify this prompt. " .. t end
  return t
end

local ICONS = { SERVER = "server", DATABASE = "database", LOGIN = "globe", PASSWORD = "person" }

-- Talking to 1Password -----------------------------------------------------------------------

function M.find_op()
  local candidates = M.options.op and { M.options.op } or OP_PATHS
  for _, path in ipairs(candidates) do
    local f = io.open(path, "r")
    if f then
      f:close()
      return path
    end
  end
  return nil, "The 1Password CLI (op) was not found", "Install it, or set the op option to its path."
end

-- What a failed op run says about 1Password itself, as opposed to the item that was asked for.
-- "isn't a field in the ... item" is about the item, and it quotes the item's name, which can
-- hold any word, so it is ruled out first.
local function op_trouble(r)
  local e = lower(r.stderr)
  -- These quote a name (of an item, of a vault), which can hold any word.
  if e:find("isn't a field", 1, true) or e:find("isn't a vault", 1, true) or e:find("isn't an item", 1, true) then
    return nil
  end
  -- No account was chosen, or the account option names none. 1Password was not asked for anything.
  if e:find("multiple accounts for filter", 1, true) or e:find("multiple accounts found matching", 1, true)
      or e:find("more than one account", 1, true) then return "ambiguous" end
  if e:find("multiple accounts found", 1, true) then return "accounts" end
  if e:find("accounts for filter", 1, true) or e:find("account found for filter", 1, true)
     or e:find("aren't saved on this device", 1, true) then
    return "account"
  end
  if e:find("authorization timeout", 1, true) or e:find("authorization took too long", 1, true) then return "slow" end
  if e:find("dismissed", 1, true) or e:find("denied", 1, true) or e:find("cancel", 1, true)
     or e:find("authorization", 1, true) then
    return "refused"
  end
  if e:find("signed in", 1, true) or e:find("sign in", 1, true) or e:find("signin", 1, true)
     or e:find("no account", 1, true) or e:find("connecting to desktop app", 1, true)
     or e:find("integration", 1, true) or e:find("locked", 1, true) or e:find("unlock", 1, true) then
    return "disconnected"
  end
  return nil
end

-- Turns a failed op run into a short message and a hint. Never includes what op printed on stdout.
function M.op_error(r, err)
  if r == nil then return "Could not run the 1Password CLI", tostring(err) end
  if r.out_of_time then return "That took too long", "Press the key again." end
  if r.timed_out then return "1Password did not answer in time", "Unlock 1Password and try again." end
  local trouble = op_trouble(r)
  if trouble == "slow" then return "1Password approval was not given in time", "Press the key again." end
  if trouble == "refused" then return "1Password approval was cancelled" end
  if trouble == "ambiguous" then
    return "More than one 1Password account fits the account option", "Set the account option of op_fill to the ID of the one to use."
  end
  if trouble == "accounts" then
    return "1Password has more than one account", "Set the account option of op_fill to the sign-in address or ID of the one to use."
  end
  if trouble == "account" then
    return "1Password has no account by that name", "Check the account option of op_fill."
  end
  if trouble == "disconnected" then
    -- 1Password's own help page: on macOS 27 this answer can also mean that macOS keeps the
    -- program from reading the app's data, although the integration is turned on.
    if lower(r.stderr):find("no accounts configured", 1, true) then
      return "1Password CLI is not connected",
        'In 1Password: Settings > Developer > turn on "Integrate with 1Password CLI".',
        { "If it is on, check System Settings > Privacy & Security > Files & Folders",
          'Turn on "Data shared by 1Password" for Rex there, then restart Rex.' }
    end
    return "1Password CLI is not connected",
      "Unlock 1Password. In its Settings > Developer, turn on \"Integrate with 1Password CLI\"."
  end
  local first = (r.stderr or ""):match("([^\n]+)") or "unknown error"
  return "1Password CLI failed", first:sub(1, 200)
end

-- On recent versions of macOS, op often can't see that the 1Password app is set up for it, and
-- answers "No accounts configured" although "Integrate with 1Password CLI" is turned on. The
-- variable OP_BIOMETRIC_UNLOCK_ENABLED tells it to ask the app all the same. So after that answer
-- the command is run once more with the variable set, and the variable stays set for the commands
-- that follow. An op_env that sets the variable itself is left alone.
M.via_app = false -- true once op had to be told to ask the 1Password app

local function op_run(env, argv, timeout)
  if M.options.account then
    argv[#argv + 1] = "--account"
    argv[#argv + 1] = M.options.account
  end
  local function run()
    local vars = M.options.op_env
    if M.via_app then
      vars = { OP_BIOMETRIC_UNLOCK_ENABLED = "true" }
      for k, v in pairs(M.options.op_env or {}) do vars[k] = v end
    end
    -- An empty standard input: op can never sit waiting for the answer to a question of its own.
    return env.exec(argv, { timeout = timeout, stdin = "", env = vars })
  end
  local r, err = run()
  local decided = type(M.options.op_env) == "table" and M.options.op_env.OP_BIOMETRIC_UNLOCK_ENABLED ~= nil
  if r and not r.ok and not r.timed_out and not M.via_app and not decided
     and lower(r.stderr):find("no accounts configured", 1, true) then
    M.via_app = true
    r, err = run()
  end
  return r, err
end

local function decode(text)
  local ok, value = pcall(rex.json.decode, text)
  if ok and type(value) == "table" then return value end
  return nil
end

-- Titles, usernames and URLs of the items on offer. No secrets are read here.
-- When it fails: nothing, a message, a hint, and whether 1Password may have been approved before
-- the failure (so that a session can be open).
function M.list_items(env, op)
  local o = M.options
  local function list(categories)
    local argv = { op, "item", "list", "--format", "json" }
    if categories and categories ~= "" then
      argv[#argv + 1] = "--categories"
      argv[#argv + 1] = categories
    end
    if o.tag then
      argv[#argv + 1] = "--tags"
      argv[#argv + 1] = o.tag
    end
    if o.vault then
      argv[#argv + 1] = "--vault"
      argv[#argv + 1] = o.vault
    end
    return op_run(env, argv, 22)
  end
  local r, err = list(o.categories)
  -- An op that does not know one of the default category names says so at once. Ask again for
  -- the four that every version knows.
  if r and not r.ok and not r.timed_out and o.categories == DEFAULT_CATEGORIES
     and lower(r.stderr):find("categor", 1, true) then
    r, err = list(BASIC_CATEGORIES)
  end
  if not (r and r.ok) then
    local message, hint, more = M.op_error(r, err)
    -- Never run, not approved or not connected: no session was opened. Anything else (cut off
    -- by time, another error) can have come after the approval.
    return nil, message, hint, r ~= nil and op_trouble(r) == nil, more
  end
  local items = decode(r.stdout)
  if not items then return nil, "The 1Password CLI answered with something unexpected", nil, true end
  return items
end

-- Reads the one value to type. Returns it, or nil, a message and a hint saying why not.
function M.read_secret(env, op, item, kind)
  local vault = type(item.vault) == "table" and item.vault.id or nil
  local value
  local nothing = kind == "username" and "That item has no username"
    or kind == "otp" and "That item has no one-time code" or "That item has no password"

  if kind == "username" then
    -- The list shows the username of a Login item. For other kinds of item, ask for the field.
    if item.category == "LOGIN" and type(item.additional_information) == "string"
       and item.additional_information ~= "" then
      value = item.additional_information
    elseif vault then
      local r, err = op_run(env, { op, "read", "--no-newline", "op://" .. vault .. "/" .. item.id .. "/username" }, 12)
      if r == nil or r.timed_out or (not r.ok and op_trouble(r)) then return nil, M.op_error(r, err) end
      if r.ok then value = r.stdout end
    end
  elseif kind == "otp" then
    local r, err = op_run(env, { op, "item", "get", item.id, "--otp" }, 12)
    if r and not r.ok and not r.timed_out and lower(r.stderr):find("contain any otp-type", 1, true) then
      return nil, nothing
    end
    if not (r and r.ok) then return nil, M.op_error(r, err) end
    value = r.stdout
  else
    local r, err
    if vault then
      r, err = op_run(env, { op, "read", "--no-newline", "op://" .. vault .. "/" .. item.id .. "/password" }, 12)
      -- Stop here unless the answer is "this item has no field called password": asking again
      -- after a refused approval would only raise a second approval.
      if r == nil or r.timed_out or (not r.ok and not lower(r.stderr):find("isn't a field", 1, true)) then
        return nil, M.op_error(r, err)
      end
    end
    if r and r.ok then
      value = r.stdout
    else
      -- No field called "password": use the item's password field, whatever it is called.
      local j, jerr = op_run(env, { op, "item", "get", item.id, "--format", "json", "--reveal" }, 12)
      if not (j and j.ok) then return nil, M.op_error(j, jerr) end
      local full = decode(j.stdout)
      local labels, fallback, passwords = {}, nil, 0
      for _, field in ipairs(full and type(full.fields) == "table" and full.fields or {}) do
        if type(field) == "table" then
          if field.purpose == "PASSWORD" then
            passwords, value = passwords + 1, field.value
          elseif field.type == "CONCEALED" then
            labels[#labels + 1] = type(field.label) == "string" and field.label:gsub("%c", " "):sub(1, 48) or "unnamed"
            fallback = field.value
          end
        end
      end
      if passwords > 1 or (passwords == 0 and #labels > 1) then
        return nil, "That item has several possible passwords",
          passwords > 1 and "Choose an item with one password." or ("Check these fields in 1Password: " .. table.concat(labels, ", "):sub(1, 180))
      end
      if passwords == 0 then value = fallback end
    end
  end

  if type(value) ~= "string" then return nil, nothing end
  value = value:gsub("\r?\n$", "")
  if value == "" then return nil, nothing end
  -- What is typed must be one line of ordinary characters: a control character in it would act
  -- as a key press (Ctrl-C, Return) in whatever reads the terminal next. The same for the 8-bit
  -- control characters (U+0080 to U+009F), the line and paragraph separators and the characters
  -- that turn the direction of text around (U+2028 to U+202E).
  if value:find("[%z\1-\31\127]") or value:find("\194[\128-\159]") or value:find("\226\128[\168-\174]") then
    return nil, "That value has characters that can't be typed into a terminal"
  end
  if #value > MAX_SECRET then return nil, "That value is too long to type at a terminal prompt" end
  return value
end

-- Ends the op session, so the next use needs a new approval. True when op says it did.
function M.sign_out(env, op)
  local r = op_run(env, { op, "signout" }, 8)
  return r ~= nil and r.ok == true
end

-- Remembered picks ---------------------------------------------------------------------------

function M.state_path()
  if M.options.state_file then return M.options.state_file end
  local base = os.getenv("XDG_CONFIG_HOME")
  if not base or base == "" then base = (os.getenv("HOME") or "") .. "/.config" end
  return base .. "/rex/op_fill_state.json"
end

function M.load_state()
  local f = io.open(M.state_path(), "r")
  if not f then return { remembered = {} } end
  local text = f:read("*a")
  f:close()
  local state = decode(text)
  if not state or type(state.remembered) ~= "table" then return { remembered = {} } end
  return state
end

-- Rex's Lua creates the file readable by this account only.
function M.save_state(state)
  local path = M.state_path()
  local tmp = path .. ".tmp"
  local f = io.open(tmp, "w")
  if not f then return false end
  f:write(rex.json.encode(state))
  f:close()
  return os.rename(tmp, path) and true or false
end

-- The action ---------------------------------------------------------------------------------

-- Shows a message in the command palette and returns it as the action's result.
function M.tell(env, message, hint, headline, more)
  local rows = { { id = "ok", title = message, subtitle = hint or "Return closes this", icon = "gear" } }
  if more then rows[2] = { id = "help", title = more[1], subtitle = more[2], icon = "gear" } end
  env.pick{
    title = headline or "Nothing was typed",
    items = rows,
    timeout = 30,
  }
  return { typed = false, reason = message }
end

-- Asks before going on, with Cancel as the first row. True only for a deliberate yes.
local function confirm(env, title, why, go, go_note)
  local answer = env.pick{
    title = title,
    items = {
      { id = "cancel", title = "Cancel", subtitle = why or "Nothing will be typed" },
      { id = "go", title = go, subtitle = go_note or "It will show on screen if this isn't a hidden prompt" },
    },
    timeout = 60,
  }
  return answer == "go"
end

function M.default_env()
  return { call = rex.block.call, exec = rex.exec, pick = rex.ui.pick }
end

-- Rex ends an action from the configuration file after 30 seconds. Time the person spends in a
-- rex.ui prompt doesn't count; everything else does, including waiting on a command. Stop at 27,
-- so a slow step ends with a message from here: Rex can take 2 more seconds to end a command that
-- ignores SIGTERM.
local TIME_LIMIT = 27

-- The same env, with every command held to the time that is left. env.now is for tests.
function M.with_clock(env)
  local now = env.now or os.clock
  local started, asking = now(), 0
  local slowest = 0 -- the longest a call to the terminal has taken in this run
  local timed = {}
  function timed.left()
    return TIME_LIMIT - (now() - started - asking)
  end
  function timed.slowest()
    return slowest
  end
  -- True when no call to the terminal would be started any more (see timed.call).
  function timed.spent()
    return timed.left() < math.max(1, slowest + 0.5)
  end
  function timed.pick(request)
    local t = now()
    local id, why, detail = env.pick(request)
    asking = asking + (now() - t)
    return id, why, detail
  end
  function timed.exec(argv, opts)
    local left = timed.left()
    if left < 1 then
      return { ok = false, code = -1, stdout = "", stderr = "", timed_out = true, out_of_time = true }
    end
    opts = opts or {}
    local cut = not opts.timeout or opts.timeout > left
    if cut then opts.timeout = left end
    local r, err = env.exec(argv, opts)
    if r and r.timed_out and cut then r.out_of_time = true end
    return r, err
  end
  -- A call to the terminal takes no time on this machine, but a pane on another Rex server can
  -- keep one waiting for seconds, and nothing can cut such a call short. None is started with
  -- less than a second left, or with less time left than the slowest one so far would need again.
  function timed.call(creator, method, args)
    if timed.spent() then return nil, "out of time" end
    local t = now()
    local value, err = env.call(creator, method, args)
    slowest = math.max(slowest, now() - t)
    return value, err
  end
  return timed
end

-- What was last typed in each terminal: block id -> { pid, tail, snap, tried, job_key, key }.
-- Kept in memory only; holds no secret. It lets a second request tell "the same prompt, already
-- answered" and "asked again, so the last answer was wrong" from a new prompt.
M.last_fill = {}

local BLAME_SECONDS = 180
-- What programs print when they turn an answer down (Lua patterns, lowercase). "denied",
-- "invalid" and "unauthorized" alone are not in the list: a command that ran after a good answer
-- says them too ("scp: ...: Permission denied", "ERROR: invalid input syntax", a welcome text
-- that warns against "unauthorized access"). ssh's last word is "Permission denied (password).",
-- a registry's is: Get "https://ghcr.io/v2/": denied: denied
local REFUSAL_WORDS = { "permission denied %(%a", "access denied", "\": denied", "logon denied", "incorrect",
                        "try again", "authentication fail", "sorry", "unauthorized:", "401 unauthorized",
                        "bad pass", "wrong pass", "wrongpass", "invalid username", "invalid user name",
                        "invalid password", "invalid credentials", "invalid login", "login failed",
                        "permission denied, please", "nochmal probieren", "essayez de nouveau",
                        "pruebe otra vez", "tente novamente", "попробуйте ещё раз", "请重试", "また試してください" }

-- What the program said to the last fill, read from the screen: the text between the prompt that
-- was filled and the line that is last now.
--   "quiet"    nothing: the question was asked again without a word
--   "refused"  it starts with a complaint ("Sorry, try again.", "Permission denied, ...")
--   "other"    it starts with something else, so the answer was taken
--   nil        the prompt that was filled is no longer in the part of the screen that was read
-- The second result is the number of lines with text between that prompt and the line that is
-- last now (counted up to 9).
local function answer_to_fill(last, snap)
  if type(last.tail) ~= "string" or last.tail == "" or type(snap.upper) ~= "string" then return nil end
  -- The last place the saved text is found at: a script that prints the same lines on every run
  -- leaves older copies of it further up.
  local start, stop
  local from = 1
  while true do
    local a, b = snap.upper:find(last.tail, from, true)
    if not a then break end
    start, stop, from = a, b, a + 1
  end
  if not stop then return nil end
  -- A saved tail of under 512 bytes was all the text the pane had, so it sits where the text
  -- starts. Found anywhere else, it is the same command run again later, after the prompt that
  -- was filled has scrolled out of what is read.
  if #last.tail < 512 and start ~= 1 then return nil end
  local lines, refused = 0, false
  for line in snap.upper:sub(stop + 1):gmatch("[^\n]+") do
    if line:find("%S") then
      lines = lines + 1
      if lines <= 4 and not refused then
        local l = lower(line)
        for _, word in ipairs(REFUSAL_WORDS) do
          if l:find(word) then refused = true end
        end
      end
      if lines == 9 then break end
    end
  end
  return refused and "refused" or (lines == 0 and "quiet" or "other"), lines
end

local active
local function fill_prompt(ctx, env, owner)
  env = M.with_clock(env or M.default_env())
  local o = M.options

  local block_id = ctx.block_id
  if not block_id then return M.tell(env, "No terminal is focused") end

  local before = env.left()
  local snap = M.snapshot(env, block_id)
  -- How long one look at the terminal takes: next to nothing here, seconds for a pane on a far server.
  local look_cost = before - env.left()
  if snap.mode == nil and snap.fg == nil and snap.line == nil then
    return M.tell(env, "Rex can't read the focused pane as a terminal")
  end
  local c = M.context(env, snap, ctx)
  -- Looking took nearly all the time there is (a pane on a far server, a stuck ps): stop here
  -- with a message. What was found out is incomplete, and no further step could finish.
  if env.left() < 1 then return M.tell(env, "That took too long", "Press the key again.") end

  -- Decide what, if anything, may be typed here.
  local kind = c.kind
  local unverified = c.unverified or false
  if snap.tier == "shell" or (snap.tier == "raw" and c.shell_alone) then
    return M.tell(env, "This is a shell prompt, not a password prompt")
  elseif snap.tier == "echo" then
    if kind ~= "username" and kind ~= "otp" then
      return M.tell(env, "This prompt shows what is typed", "So it isn't asking for a password.")
    end
  elseif snap.tier == "hidden" then
    if kind ~= "otp" and kind ~= "username" then kind = "password" end
  else
    -- raw or unknown: Rex can't see whether typing is hidden, as inside an ssh session.
    unverified = true
  end

  -- Same program, and nothing printed since this action last typed here: the prompt was already
  -- answered (inside an ssh session nothing Rex can see changes when a silent command follows).
  local last = M.last_fill[block_id]
  local pid = snap.fg and snap.fg.pid
  local repeated = last ~= nil and pid ~= nil and last.pid == pid and snap.tail ~= nil and last.tail == snap.tail
  -- True once the person has said to type although the last line is not a prompt (see M.same_prompt).
  local around = false
  if repeated then
    local note = snap.tier == "hidden" and "Check that the program is still waiting for an answer." or nil
    if not confirm(env, "Already typed here, and nothing was printed since", nil, "Type here again anyway", note) then
      return { typed = false, reason = "cancelled" }
    end
    around = unverified and not kind
    kind = kind or "password"
  elseif unverified and not kind then
    local why = "The last line on screen does not read like one"
    local front = lower(snap.fg and snap.fg.name)
    if MULTIPLEXERS[front] then why = why .. ": inside " .. front .. " that is usually its status line" end
    if not confirm(env, "Rex can't confirm this is a password prompt", why, "Type a password here anyway") then
      return { typed = false, reason = "cancelled" }
    end
    kind, around = "password", true
  end

  -- The prompt asks for something this ssh was not started for, or for something that is not a
  -- login password. Say so, and default to cancel.
  if c.conflict then
    local note = c.dest and ("It will be typed into the ssh to " .. c.dest) or "Nothing is marked as a match"
    if not confirm(env, "Check this prompt before filling", c.conflict, "Choose an item anyway", note) then
      return { typed = false, reason = "cancelled" }
    end
  end

  local op, missing, missing_hint = M.find_op()
  if not op then return M.tell(env, missing, missing_hint) end

  local HEADS_UP = "1Password may not ask for approval at the next fill"
  local HEADS_UP_HINT = "Signing out did not finish. Lock 1Password to close it."

  local items, list_error, list_hint, list_open, more = M.list_items(env, op)
  if not items then
    -- Close any approval before displaying an error that waits for input.
    local failed = o.lock_after_fill and not M.sign_out(env, op) and list_open
    local out = M.tell(env, list_error, list_hint, nil, more)
    if failed then M.tell(env, HEADS_UP, HEADS_UP_HINT, "Heads up") end
    return out
  end

  -- Attempt sign-out on each exit. Rex UI prompts cannot yield inside pcall.
  local locked = nil -- nil until a sign-out was tried
  local function lock()
    if locked == nil then locked = not o.lock_after_fill or M.sign_out(env, op) end
  end
  local function leave(result, message, hint)
    lock()
    if message then result = M.tell(env, message, hint) end
    if not locked then M.tell(env, HEADS_UP, HEADS_UP_HINT, "Heads up") end
    return result
  end

  if #items == 0 then
    return leave(nil, "1Password returned no items", "Check the vault, tag and categories options.")
  end

  local state = o.remember and M.load_state() or { remembered = {} }
  -- Nothing is marked, typed on one Return or remembered on the strength of a claim.
  local trusted = not c.conflict and not c.doubt and not unverified
  local signature = trusted and M.signature(c, kind) or nil
  local remembered_id = signature and state.remembered[signature] or nil

  -- A hidden prompt that names no machine (mysql -u root -p, psql with PGHOST set, sudo started by
  -- make) can be for another server each time the same command runs. So one Return types nothing
  -- there. The item used last for the same program and user is still listed first, under the
  -- notice. Only where the job could be listed: in a pane of another Rex server an ssh may be the
  -- one asking.
  local loose = nil
  if trusted and not signature and snap.tier == "hidden" and c.host == nil and c.service ~= "ssh"
     and c.job_key ~= nil then
    local program = c.service or c.program
    if program then loose = table.concat({ kind or "password", program, lower(c.user), "?" }, "|") end
  end
  local usual_id = loose and state.remembered[loose] or nil

  -- Was the item typed last turned down? The screen says so (see answer_to_fill):
  --   the same program of the same job shows the same prompt again, right after a complaint
  --     ("Sorry, try again.") or without a word. Under a script the program in front stays while
  --     the programs it starts come and go, so the job has to be made of the same processes: a
  --     second sudo of one make is a new question. Where the job can't be listed (a pane of
  --     another Rex server) only a complaint counts;
  --   the same program words its question anew: ssh-add's "Bad passphrase, try again for KEY:";
  --   another program asks the same thing right after a complaint: mysql, psql, su and git end
  --     after a wrong answer, and the command is run again.
  -- Then forget that item and don't offer it first. Anything else printed after the fill means
  -- the answer was taken: psql asking again after \c is a new question. A one-time code asked for
  -- again wants the same item's next code.
  local tried = {}
  -- The last fill, and the one before it when that answered another question: git asks for the
  -- user name again between a refused password and the next password prompt.
  for _, fill in ipairs((last and not repeated and kind ~= "otp") and { last, last.before or false } or {}) do
    -- A question that follows a refusal follows it soon. A fill of minutes ago was taken, whatever
    -- the screen shows under it by now (a greeting with "unauthorized" in it, a later mistake).
    if fill and not next(tried) and os.time() - (fill.at or 0) <= BLAME_SECONDS then
      local answer, between = answer_to_fill(fill, snap)
      local same_job = pid ~= nil and fill.job_key == c.job_key
      local same = same_job and M.same_asker(fill.snap, snap)
      -- The same program asks again right under its complaint; further down, the word belongs
      -- to what a command printed.
      local again = same and ((answer == "refused" and between <= 4) or (answer == "quiet" and c.job_key ~= nil))
      local reworded = same_job and fill.pid == pid and fill.snap.tier == snap.tier and answer == "quiet"
        and lower(snap.line):find("try again", 1, true) ~= nil
      local elsewhere = not same and fill.key ~= nil and fill.key == (signature or loose) and answer == "refused"
      if again or reworded or elsewhere then
        tried = fill.tried
        for _, key in ipairs({ signature or false, loose or false }) do
          if key and state.remembered[key] and tried[state.remembered[key]] then
            state.remembered[key] = nil
            if o.remember then M.save_state(state) end
          end
        end
        if remembered_id and tried[remembered_id] then remembered_id = nil end
        if usual_id and tried[usual_id] then usual_id = nil end
      end
    end
  end

  -- Hostless picks help order the list but cannot be typed on one Return.
  local ranked = M.rank(items, c, remembered_id or usual_id, tried)
  -- How many items are saved for this host, the one that was just rejected included; and how
  -- many are saved for it under another user name.
  local matches, others, other_user = 0, 0, nil
  for _, entry in ipairs(ranked) do
    if entry.match then matches = matches + 1 end
    if entry.other_user then others, other_user = others + 1, entry.other_user end
  end
  local choices, by_id = {}, {}
  -- Keep a notice above the items unless a unique match or a remembered pick qualifies.
  local first = ranked[1]
  -- A short SSH name in a title alone can help order the list.
  local by_word = first ~= nil and first.how == "word" and first.item.id ~= remembered_id
  local sure = first ~= nil and trusted and not first.other_user and not first.incompatible and not tried[first.item.id]
    and (first.item.id == remembered_id or (first.match and matches == 1 and not by_word))
  if not sure then
    local host = type(c.host) == "string" and c.host ~= "" and c.host ~= "this-mac" and (c.place or c.host) or nil
    local notice = "No sure match for this prompt"
    if next(tried) then
      notice = "The last item may have been rejected"
    elseif c.doubt then
      notice = c.doubt
    elseif c.conflict then
      notice = "No sure match for this prompt"
    elseif matches > 1 then
      notice = "More than one saved item fits this prompt"
    elseif by_word and type(c.alias) == "string" then
      notice = "Only the name " .. c.alias .. " fits: check the item below"
    elseif c.service == "ssh-key" and c.host then
      notice = "No sure match for the key " .. c.host
    elseif host and matches == 0 and others == 1 then
      notice = "The item saved for " .. host .. " is for another user (" .. other_user .. ")"
    elseif host and matches == 0 and others > 1 then
      notice = "The items saved for " .. host .. " are for other users"
    elseif usual_id then
      notice = "Destination unknown. Choose an item manually."
    elseif host then
      notice = "No sure match for " .. host
    end
    choices[1] = {
      id = NONE,
      title = notice,
      subtitle = "Pick an item below, or type to search. Return on this row types nothing.",
      icon = "gear",
    }
  end
  local listed = 0
  for _, entry in ipairs(ranked) do
    if #choices >= 2000 then break end -- the most rows a list can have; the best ones are kept
    local item = entry.item
    if not by_id[item.id] then
      local parts = {}
      if type(item.additional_information) == "string" and item.additional_information ~= "" then
        parts[#parts + 1] = item.additional_information
      end
      if type(item.vault) == "table" and type(item.vault.name) == "string" then parts[#parts + 1] = item.vault.name end
      by_id[item.id] = item
      listed = listed + 1
      choices[#choices + 1] = {
        id = item.id,
        title = type(item.title) == "string" and item.title or item.id,
        subtitle = table.concat(parts, " · "),
        icon = ICONS[item.category] or "person",
        detail = (tried[item.id] and "just tried")
          or (trusted and not entry.other_user and not entry.incompatible
            and ((item.id == remembered_id and "last used") or (entry.match and "match")))
          or (item.id == usual_id and "last used")
          or nil,
      }
    end
  end
  -- The text in the search box goes away at the first letter typed. So a list that was cut says
  -- so on the notice row as well.
  local cut = #ranked > listed
  if cut and not sure then
    choices[1].subtitle = "Showing " .. listed .. " of " .. #ranked
      .. " items. Set the vault or tag option to narrow the list."
  end

  local choice, why = env.pick{
    title = M.title(kind, c, unverified),
    placeholder = cut
      and ("Search the best " .. listed .. " of " .. #ranked .. " items (the vault or tag option narrows the list)")
      or "Search 1Password",
    items = choices,
    timeout = 120,
  }
  local item = type(choice) == "string" and by_id[choice] or nil
  if not item then return leave({ typed = false, reason = why or "cancelled" }) end

  local secret, read_error, read_hint = M.read_secret(env, op, item, kind)
  if not secret then return leave(nil, read_error, read_hint) end
  -- Inside a session the ssh on this machine reads "~" at the start of a line as its escape
  -- character: "~." ends the session, "~~" drops one of the two, and neither reaches the prompt.
  if unverified and secret:sub(1, 1) == "~" then
    secret = nil
    return leave(nil, "This value starts with ~, which ssh takes as a command key",
      "Check the terminal escape settings and enter it manually.")
  end
  -- Nothing more is needed from 1Password. End its session now, before the looks at the terminal:
  -- a pane on a far server can keep those waiting until Rex ends this action without a word.
  lock()

  -- Choosing takes time. Make sure the same prompt is still the one waiting. Looking takes time
  -- as well: when too little is left for a look as slow as the first one and for the typing, stop
  -- with a message now, because Rex ends an action that runs past its limit without one.
  if env.left() < look_cost + env.slowest() + 1 then
    secret = nil
    return leave(nil, "That took too long", "Press the key again.")
  end
  local now = M.snapshot(env, block_id)
  -- The look used up the time (a far server that answers slowly): nothing more could be started.
  if env.spent() then
    secret = nil
    return leave(nil, "That took too long", "Press the key again.")
  end
  if now.mode == nil and snap.mode ~= nil then
    secret = nil
    return leave(nil, "Rex could not look at the terminal again", "Press the key again.")
  end
  if not M.same_prompt(snap, now, around) then
    secret = nil
    return leave(nil, "The prompt changed while you were choosing", "Press the key again.")
  end
  -- The screen can stay as it was while another program of the job starts to read the terminal
  -- (the second ssh of a script). The programs that could get the answer when the list was built
  -- must still be the only ones.
  if c.standing ~= nil then
    local standing, targets = M.standing(env, now, ctx)
    if standing ~= c.standing or targets ~= c.targets then
      secret = nil
      return leave(nil, "The prompt changed while you were choosing", "Press the key again.")
    end
  end

  -- The key was pressed twice: another run of this action typed here while this one was waiting
  -- for 1Password or for the list. This prompt has its answer already.
  if active ~= owner or M.last_fill[block_id] ~= last then
    secret = nil
    return leave(nil, "This prompt was filled a moment ago", "Press the key again if it still asks.")
  end
  -- Written down before the typing, not after it: typing into a pane on a far server takes a
  -- while, and a second run must not get past the check above in that time.
  now.upper = nil
  local previous
  if last and last.key ~= (signature or loose) then
    previous = { pid = last.pid, tail = last.tail, snap = last.snap, tried = last.tried, job_key = last.job_key,
               key = last.key, at = last.at }
  end
  local fill = { pid = now.fg and now.fg.pid, tail = now.tail, snap = now, tried = tried,
                 job_key = c.job_key, key = signature or loose, before = previous, at = os.time() }
  M.last_fill[block_id] = fill

  local data = secret .. (o.press_enter and "\r" or "")
  local written, write_error = env.call(TERM, "write", { block_id = block_id, data = data })
  secret, data = nil, nil
  if not written then
    if M.last_fill[block_id] == fill then M.last_fill[block_id] = last end
    if write_error == "out of time" then return leave(nil, "That took too long", "Press the key again.") end
    return leave(nil, "Rex could not type into the terminal", tostring(write_error))
  end

  tried[item.id] = true
  if o.remember and (signature or loose) then
    state.remembered[signature or loose] = item.id
    M.save_state(state)
  end
  return leave({ typed = true, kind = kind, item = item.title })
end

-- Rex UI calls yield and cannot be wrapped in pcall. Allow recovery after the
-- combined action and picker timeouts. A superseded action cannot write.
function M.run(ctx, env)
  if not M.options.allow_cli and ctx.origin ~= "key" and ctx.origin ~= "palette" then
    error("op_fill is meant to be started by a person, with its key or from the command palette"
      .. " (set allow_cli = true to allow rex do)", 0)
  end
  local now = os.time()
  if active and now < active.until_time then
    return { typed = false, reason = "A 1Password fill is already in progress" }
  end
  local owner = { until_time = now + 360 }
  active = owner
  local result = fill_prompt(ctx, env, owner)
  if active == owner then active = nil end
  return result
end

-- The names M.setup takes. A misspelt one (tags for tag) would otherwise be dropped without a
-- word, and every item would stay on offer.
local OPTION_NAMES = set("op op_env account vault tag state_file ssh_config")
for option_name in pairs(M.options) do OPTION_NAMES[option_name] = true end

function M.setup(options)
  for k in pairs(options or {}) do
    if not OPTION_NAMES[k] then error("op_fill: there is no option called " .. tostring(k) .. " (in the setup{...} call in your init.lua)", 0) end
  end
  for k, v in pairs(options or {}) do
    if k == "key" and v ~= false and (type(v) ~= "string" or v == "") then
      error("op_fill: key must be a shortcut or false (in the setup{...} call in your init.lua)", 0)
    end
    if k == "ssh_config" and (type(v) ~= "string" or not v:match("^/[^%s]+$")) then
      error("op_fill: ssh_config must be an absolute path without spaces (in the setup{...} call in your init.lua)", 0)
    end
    if k ~= "key" and type(M.options[k]) == "boolean" and type(v) ~= "boolean" then
      error("op_fill: the option " .. k .. " takes true or false, not " .. (type(v) == "string" and string.format("%q", v) or tostring(v))
        .. " (in the setup{...} call in your init.lua)", 0)
    end
  end
  for k, v in pairs(options or {}) do M.options[k] = v end
  rex.action{
    name = "op_fill",
    title = "RexiPass: Fill Password…",
    description = "Type a password, one-time code or username from 1Password into the focused terminal.",
    category = "RexiPass",
    keywords = "rexipass password login sudo ssh otp 1password op autofill",
    run = function(ctx, args) return M.run(ctx) end,
  }
  if M.options.key then rex.bind(M.options.key, "op_fill") end
  return M
end

return M

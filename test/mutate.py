#!/usr/bin/env python3
# Copyright 2026 Yossi Elkrief (MaTriXy)
# SPDX-License-Identifier: Apache-2.0
"""Mutation check for op_fill.lua.

Each entry below breaks one rule of op_fill.lua in a private copy of the repository, and the unit
tests are run against that copy: they must notice. A mutant that survives is a rule no test pins.

Usage: python3 test/mutate.py [REPO_DIR]        (or: test/run.sh mutate)
Needs REX (the rex binary), OP_FILL_SESSION and OP_FILL_BLOCK in the environment: the unit tests
run inside Rex's Lua with a terminal pane as their context. Nothing is typed into that pane.
"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

SRC = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
REX = os.environ.get("REX") or shutil.which("rex")
SESSION = os.environ.get("OP_FILL_SESSION")
BLOCK = os.environ.get("OP_FILL_BLOCK")
if not (REX and SESSION and BLOCK):
    sys.exit("Set REX, OP_FILL_SESSION and OP_FILL_BLOCK, or use test/run.sh mutate.")
WORK = tempfile.mkdtemp(prefix="op-fill-mutants.")
base = open(SRC + "/op_fill.lua", encoding="utf-8").read()

# (what the mutant breaks, the text to replace, its replacement)
M = [
 # --- review regressions
 ('SSH user and port contradictions ignored', '  return (out.user and user and out.user ~= user) or (out.port and port and out.port ~= port)', '  return false'),
 ('changed target with same pid', ' or targets ~= c.targets then', ' then'),
 ('legacy host choice reused', '{ "v2", kind or "password",', '{ kind or "password",'),
 ('changed account still remembered', '    elseif host or account or item.category == "LOGIN" then\n      incompatible = true', '    elseif false then\n      incompatible = true'),
 ('URL can name a different user', 'then wrong_login = true end', 'then wrong_login = false end'),
 ('contradictory URL overridden by title', 'wrong_login or wrong_host or', 'wrong_login or'),
 ('SSH tag ignored', 'key == "tag" or key == "canonicalizehostname"', 'key == "canonicalizehostname"'),
 ('conflicting SSH options accepted', 'if seen[key] and seen[key] ~= value then', 'if false then'),
 ('overlapping requests both run', '  if active and now < active.until_time then\n', '  if false then\n'),
 ('raw sessions are trusted', '  local trusted = not c.conflict and not c.doubt and not unverified\n', '  local trusted = not c.conflict and not c.doubt\n'),
 ('another port reuses a pick', '  local host = c.host:lower() .. (c.port and ("|port=" .. tostring(c.port)) or "")\n', '  local host = c.host:lower()\n'),
 ('loopback can recall a secret', '  if is_loopback(c.host) then return nil end\n', ''),
 ('SSH config chosen by a process is evaluated', 'and (a.config ~= M.options.ssh_config', 'and false and (a.config ~= M.options.ssh_config'),
 ('wrong port is ignored', 'if not is_key and port == target_port then', 'if not is_key then'),
 ('two concealed fields are accepted', 'passwords == 0 and #labels > 1', 'passwords == 0 and #labels > 2'),
 ('raw ssh escape sent', 'if unverified and secret:sub(1, 1) == "~" then', 'if false then'),
 ('remembered outranks exact', '    s = s + 120', '    s = s + 400'),
 ('Git loses refusal across username', '{ last, last.before or false }', '{ last }'),
 ('boolean options accept any type', 'if k ~= "key" and type(M.options[k]) == "boolean"', 'if false and type(M.options[k]) == "boolean"'),
 ('loopback dot not stripped', '  name = type(name) == "string" and name:lower():gsub("%.$", "") or ""\n', '  name = type(name) == "string" and name:lower() or ""\n'),
 # --- who gets what is typed
 ("ssh with the terminal as input is no taker",
  "        if not M.parse_command(p.name, p.args).no_input then inputs[#inputs + 1] = p end\n", ""),
 ("ssh -n still counts as a taker",
  "        if not M.parse_command(p.name, p.args).no_input then inputs[#inputs + 1] = p end\n", "        inputs[#inputs + 1] = p\n"),
 ("the -W ssh with -n is taken as reading nothing", " and (flags.n or flags.f) and not out.forward then", " and (flags.n or flags.f) then"),
 ("mosh -n is read like ssh -n", "    if (name == \"ssh\" or name == \"slogin\") and (flags.n or flags.f)", "    if (flags.n or flags.f)"),
 ("ssh -f is not read", " and (flags.n or flags.f) and", " and (flags.n) and"),
 ("ssh -N counts as reading nothing", " and (flags.n or flags.f) and", " and (flags.n or flags.f or flags.N) and"),
 ("plain-input readers are not counted", "        readers[#readers + 1] = p\n", ""),
 ("processes lsof can't see are ignored", "      if not (SUDO_LIKE[p.name] and is_parent[p.pid]) then unseen[#unseen + 1] = p end\n", ""),
 ("a waiting sudo counts as unseen", "      if not (SUDO_LIKE[p.name] and is_parent[p.pid]) then unseen[#unseen + 1] = p end\n",
  "      unseen[#unseen + 1] = p\n"),
 ("readers count although somebody holds the terminal", "  if #holders > 0 then readers = {} end\n", ""),
 ("the ssh in front of a chain never only waits", "          if not waits then takers[#takers + 1] = p end\n", "          takers[#takers + 1] = p\n"),
 ("an ssh that started the holder is dropped although others hold too",
  "          local waits = #holders + #unseen > 0\n          for _, t in ipairs(holders) do\n            if not started_by(t, p) then waits = false end\n          end\n",
  "          local waits = #holders + #unseen > 0\n          for _, t in ipairs(holders) do\n            if not started_by(t, p) and false then waits = false end\n          end\n"),
 ("another program that alone holds the terminal is taken for the ssh in front",
  "          else\n            outsider, asking = t, t\n          end\n",
  "          else\n            asker, settled, may_guess = facts(job[1]), true, true\n          end\n"),
 ("nobody can take the line, ssh in front: no doubt", "          if front_is_ssh then unsure = true end\n", ""),
 ("no notice when Rex can't tell which program asks", "      if unsure then doubt(\"Rex can't tell which program is asking\" .. (which or \"\")) end\n", ""),
 ("a host only the prompt names is believed next to an ssh",
  "      if #sshs > 0 and c.host and not c.vouched then doubt(\"Rex can't check the host this prompt names\") end\n", ""),
 ("one unseen taker that is not in front counts as known",
  "        if #takers == 1 and (look.seen[takers[1].pid] or takers[1] == job[1]) then\n", "        if #takers == 1 then\n"),
 ("a bare prompt under a script is taken for the ssh's", "            may_guess = (front_is_ssh and front_in_pool) or seen_holding\n",
  "            may_guess = true\n"),
 ("no look possible: guess with another program in the job",
  "              if not SSH_FAMILY[p.name] and not only_waits(p) then may_guess = false end\n", ""),
 ("zombies stay in the job", "    if p and state:sub(1, 1) ~= \"Z\" then\n", "    if p then\n"),
 ("the inner terminal's job is not looked up",
  "  local inner = front_group ~= group and tonumber(front_group) and tonumber(front_group) > 0 or false\n", "  local inner = false\n"),
 ("a job of any size is looked at", "  if #job > LOOK_LIMIT then return look end\n", ""),
 ("every ssh name is looked up", "    if asked.count >= MAX_LOOKUPS then return nil end\n", ""),
 ('ssh -G answers are not kept', '    asked.answers[cache_key] = settings\n', ''),
 ("mosh's helper words are not dropped", "      if toks[j] == \"--fake-proxy\" and toks[j + 1] == \"--\"", "      if false and toks[j + 1] == \"--\""),
 ("a database client under make is not taken as the asker",
  "      if #unseen == 0 and #holders == 1 and h ~= job[1] and (DB_CLIENTS[h.name] or h.name == \"ssh-add\") then asking = h end\n", ""),
 ("database client under make although a process can't be seen",
  "      if #unseen == 0 and #holders == 1 and h ~= job[1]", "      if #holders == 1 and h ~= job[1]"),
 ("su without a user: no doubt", "      doubt(\"Rex can't see which user su is switching to\" .. (remote and (\" on \" .. remote) or \"\"))\n", ""),
 ("no doubt in unverified panes", "    doubt(\"Rex can't tell which machine is asking\")\n", ""),
 ("no doubt for key passphrases",
  "          doubt(\"Check who requested the key passphrase. It could be ssh or \" .. (c.dest or \"the server\"))\n", ""),
 ("second host not checked", "          or (c.second and not asker.names[c.second] and c.second) or nil\n", "          or nil\n"),
 ("unreadable job not flagged", "  elseif snap.tier ~= \"shell\" and c.host then\n", "  elseif false then\n"),
 ("service mismatch not flagged", "        conflict(the_ssh(reads and asker or nil) .. \" is asking, but the prompt reads like \" .. c.service)\n", ""),
 ("jump: a claimed host is accepted if any ssh of the job has it",
  "        local other = (c.host and not asker.names[c.host] and c.host)\n",
  "        local other = (c.host and not asker.names[c.host] and not (function() for _, p in ipairs(sshs) do local f = facts(p) if f and f.names[c.host] then return true end end end)() and c.host)\n"),
 ("key own-check skipped in raw", "        if snap.tier == \"hidden\" and c.key then\n", "        if c.key then\n"),
 ("docker hub not wide", "          if a.hub then c.wide, c.place = { \"docker.com\", \"docker.io\" }, \"Docker Hub\" end\n", ""),
 ("lone shell not recognised", "  if snap.tier == \"shell\" or (snap.tier == \"raw\" and c.shell_alone) then\n", "  if snap.tier == \"shell\" then\n"),
 ("ssh prefix not read", "    if ssh_user then\n      local asked = classify_line(rest, true)\n", "    if false then\n      local asked = classify_line(rest, true)\n"),
 # --- reading command lines
 ("mysql -U read as a user option", "    local user_flags = { [kind == \"postgres\" and \"-U\" or \"-u\"] = true }\n",
  "    local user_flags = { [\"-U\"] = true, [\"-u\"] = true }\n"),
 ("mongosh's address word is not read", "          out.address = host_of((t:gsub(\"/.*$\", \"\")))\n", ""),
 ("a port stays on a database host", "      local _, h = M.split_url(v)\n      return h\n", "      return v\n"),
 ("v6 last group cut as a port", "  elseif not host:find(\":.*:\") then\n", "  elseif true then\n"),
 ("RemoteCommand=none gives up", "           and lower(v) ~= \"none\" then\n", "           then\n"),
 # --- scoring
 ("another address saved still lets the nickname match",
  "      if not is_key and host and is_address(host) and is_address(h) and h ~= host then named_url = true end\n", ""),
 ("an API key matches by a short name", "    if words[name] and (full or not (elsewhere or token)) then\n", "    if words[name] and (full or not elsewhere) then\n"),
 ("other user still a match", "    match, other_user = false, item.additional_information\n", "    match, other_user = match, nil\n"),
 ("the other user's name is not reported", "    match, other_user = false, item.additional_information\n", "    match = false\n"),
 ("nickname counts like a host", "          if n.nickname and r < 60 then r = 0 end\n", ""),
 # --- the action
 ("who can get the answer is not looked at again",
  "  if c.standing ~= nil then\n", "  if false then\n"),
 ("only holders are compared before typing", "    for i, group in ipairs({ sort_job(job, look) }) do\n", "    for i, group in ipairs({ (sort_job(job, look)) }) do\n"),
 ("the op session is ended only at the end",
  "  -- a pane on a far server can keep those waiting until Rex ends this action without a word.\n  lock()\n",
  "  -- a pane on a far server can keep those waiting until Rex ends this action without a word.\n"),
 ("two sign-outs", "    if locked == nil then locked = not o.lock_after_fill or M.sign_out(env, op) end\n",
  "    locked = not o.lock_after_fill or M.sign_out(env, op)\n"),
 ("a slow call is started with a second left", "    return timed.left() < math.max(1, slowest + 0.5)\n", "    return timed.left() < 1\n"),
 ("timed call not guarded", "    if timed.spent() then return nil, \"out of time\" end\n", ""),
 ("time used up by the second look is not said",
  "  if env.spent() then\n    secret = nil\n    return leave(nil, \"That took too long\", \"Press the key again.\")\n  end\n", ""),
 ("no time check before second look", "  if env.left() < look_cost + env.slowest() + 1 then\n", "  if false then\n"),
 ("a far pane that stopped answering is not said",
  "  if now.mode == nil and snap.mode ~= nil then\n", "  if false then\n"),
 ("out of time at the write is not said",
  "    if write_error == \"out of time\" then return leave(nil, \"That took too long\", \"Press the key again.\") end\n", ""),
 ('write failure recorded', '  if not written then\n', '  if false then\n'),
 ("8-bit control characters are typed", " or value:find(\"\\194[\\128-\\159]\")", ""),
 ("line separators are typed", " or value:find(\"\\226\\128[\\168-\\174]\")", ""),
 ('option names are not checked', '    if not OPTION_NAMES[k] then error("op_fill: there is no option called " .. tostring(k) .. " (in the setup{...} call in your init.lua)", 0) end\n', ''),
 ('anything printed after a fill counts as a refusal', '  return refused and "refused" or (lines == 0 and "quiet" or "other"), lines\n', '  return refused and "refused" or (lines == 0 and "quiet" or "refused"), lines\n'),
 ('a prompt that scrolled away counts as asked again', '  if not stop then return nil end\n', '  if not stop then return "quiet", 0 end\n'),
 ('a complaint is not read', '          if l:find(word) then refused = true end\n', ''),
 ('far pane: a silent second question is a rejection', '      local again = same and ((answer == "refused" and between <= 4) or (answer == "quiet" and c.job_key ~= nil))\n', '      local again = same and ((answer == "refused" and between <= 4) or (answer == "quiet"))\n'),
 ('a refusal seen by a new process is ignored', '      local elsewhere = not same and fill.key ~= nil and fill.key == (signature or loose) and answer == "refused"\n', '    local elsewhere = false\n'),
 ('a refusal counts for any later prompt', '      local elsewhere = not same and fill.key ~= nil and fill.key == (signature or loose) and answer == "refused"\n', '    local elsewhere = not same and answer == "refused"\n'),
 ("ssh-add's reworded question is not a rejection",
  "    if again or reworded or elsewhere then\n", "    if again or elsewhere then\n"),
 ('job key not compared', '      local same_job = pid ~= nil and fill.job_key == c.job_key\n', '    local same_job = pid ~= nil\n'),
 ('codes count as rejected', 'last and not repeated and kind ~= "otp"', 'last and not repeated'),
 ("loose memory in a pane whose job can't be listed", "c.service ~= \"ssh\"\n     and c.job_key ~= nil then\n", "c.service ~= \"ssh\" then\n"),
 ("loose memory for ssh", "c.host == nil and c.service ~= \"ssh\"\n", "c.host == nil\n"),
 ('loose memory gives one Return', '    and (first.item.id == remembered_id or (first.match and matches == 1 and not by_word))', '    and (first.item.id == (remembered_id or usual_id) or (first.match and matches == 1 and not by_word))'),
 ('several matches still sure', '(first.match and matches == 1 and not by_word))', '(first.match and matches >= 1 and not by_word))'),
 ("tried counts toward sure again", "    if entry.match then matches = matches + 1 end\n",
  "    if entry.match and not tried[entry.item.id] then matches = matches + 1 end\n"),
 ('doubt does not stop marking', '  local trusted = not c.conflict and not c.doubt and not unverified\n', '  local trusted = not c.conflict and not unverified\n'),
 ("clock on status line not allowed", "    kind, around = \"password\", true\n", "    kind, around = \"password\", false\n"),
 ("tmux with the status line at the top: digits may not move",
  "    return a.tier == \"raw\" and MULTIPLEXERS[lower(a.fg and a.fg.name)] == true and a.tail ~= nil and b.tail ~= nil\n      and no_digits(a.tail) == no_digits(b.tail)\n",
  "    return false\n"),
 ("digits may move at any raw prompt", "    return a.tier == \"raw\" and MULTIPLEXERS[lower(a.fg and a.fg.name)] == true and a.tail ~= nil",
  "    return a.tier == \"raw\" and a.tail ~= nil"),
 ('heads-up after any failed list', '    local failed = o.lock_after_fill and not M.sign_out(env, op) and list_open\n', '    local failed = o.lock_after_fill and not M.sign_out(env, op)\n'),
 ('no heads-up after a failed list', '    local failed = o.lock_after_fill and not M.sign_out(env, op) and list_open\n', '    local failed = o.lock_after_fill and not M.sign_out(env, op) and false\n'),
 ("a list that is no list opened no session", "  if not items then return nil, \"The 1Password CLI answered with something unexpected\", nil, true end\n",
  "  if not items then return nil, \"The 1Password CLI answered with something unexpected\" end\n"),
 ("no categories fallback", "    r, err = list(BASIC_CATEGORIES)\n", "    r, err = r, err\n"),
 ("out of time after context not said", "  if env.left() < 1 then return M.tell(env, \"That took too long\", \"Press the key again.\") end\n\n  -- Decide", "\n  -- Decide"),
 ("snapshot asks a dead pane thrice", "  if snap.mode == nil and before and before - env.left() > 3 then\n", "  if false then\n"),
 # --- wording
 ("the cut list is not said on the notice row", "  if cut and not sure then\n", "  if false then\n"),
 ("another user's item is not said", "    elseif host and matches == 0 and others == 1 then\n", "    elseif false then\n"),
 ("no reason above an item used last", "    elseif usual_id then\n", "    elseif false then\n"),
 ("the PIN title says password", "    or (c.other == \"PIN\" and \"PIN\") or \"password\"\n", "    or \"password\"\n"),
 ("unverified titles read 'inside mysql user root'", "    if c.service == \"ssh\" or not whom then\n", "    if true then\n"),
 ("the rex do refusal does not say how to allow it", "\n      .. \" (set allow_cli = true to allow rex do)\", 0)", ", 0)"),
 ("the tmux question does not name the status line",
  "    if MULTIPLEXERS[front] then why = why .. \": inside \" .. front .. \" that is usually its status line\" end\n", ""),
 ("the notice does not name the programs", "          if unsure and (#names == 2 or #names == 3) then which = \": \" .. table.concat(names, \" or \") end\n", ""),
 # --- op sees no account until it is told to ask the 1Password app
 ("no second try when op sees no accounts", "    M.via_app = true\n    r, err = run()\n", ""),
 ("a second try although op_env decides the variable", "  if r and not r.ok and not r.timed_out and not M.via_app and not decided\n",
  "  if r and not r.ok and not r.timed_out and not M.via_app\n"),
 ("a second try after an op that ran out of time", "  if r and not r.ok and not r.timed_out and not M.via_app and not decided\n",
  "  if r and not r.ok and not M.via_app and not decided\n"),
 ("a second try after any failure", "     and lower(r.stderr):find(\"no accounts configured\", 1, true) then\n", "     then\n"),
 ("the person's own variables are dropped on the second try", "      for k, v in pairs(M.options.op_env or {}) do vars[k] = v end\n", ""),
]

def run(i, name, old, new):
    if base.count(old) != 1:
        return (i, name, "MUTATION NOT APPLIED (%d matches)" % base.count(old))
    d = os.path.join(WORK, "m%03d" % i)
    os.makedirs(d + "/test")
    for f in os.listdir(SRC + "/test"):
        if os.path.isfile(SRC + "/test/" + f):
            shutil.copy(SRC + "/test/" + f, d + "/test/" + f)
    open(d + "/op_fill.lua", "w", encoding="utf-8").write(base.replace(old, new))
    try:
        r = subprocess.run([REX, "do", "-s", SESSION, "-b", BLOCK, d + "/test/unit.lua", "root=" + d],
                           capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return (i, name, "caught: the tests did not finish in 600 s")
    text = (r.stdout + r.stderr).strip()
    out = text.splitlines()
    last = out[-1] if out else ""
    caught = "FAILED" in last or "rror" in text
    first = next((l for l in out if ": got " in l), out[0] if out else "")
    return (i, name, ("caught: " if caught else "SURVIVED: ") + last[:40] + " | " + first[:120])

try:
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda a: run(*a), [(i, n, o, w) for i, (n, o, w) in enumerate(M, 1)]))
finally:
    shutil.rmtree(WORK, ignore_errors=True)
bad = 0
for r in results:
    print("%03d %-62s %s" % r)
    if not r[2].startswith("caught"):
        bad += 1
print("%d mutants, %d not caught" % (len(results), bad))
sys.exit(1 if bad else 0)

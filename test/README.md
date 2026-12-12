# Tests

The tests run inside Rex's own Lua (`rex do`), so Rex has to be installed and its server
running. Tested on macOS with Rex server 1.0.1. Use a checkout and temporary directory
without spaces. Install Python 3 for live and mutation tests, plus a C compiler and the
OpenSSH tools for the SSH tests.

The suites below use no real 1Password data. `fake-op` stands in for it, with made-up items
(`items.json`, `items-ssh.json`).

```sh
test/run.sh unit       # about a second
test/run.sh live       # about half a minute
test/run.sh live-ssh   # about half a minute
test/run.sh all        # the three above
test/run.sh mutate     # under a minute
```

`run.sh` creates a throwaway Rex session called `op-fill-test` for the run and removes it at the
end (you will see it come and go in the Rex app; closing it by hand stops the run). To use a pane
of your own instead, set both `OP_FILL_SESSION` and `OP_FILL_BLOCK` (ids from
`rex ls --json` and `rex block ls --json`). The pane must sit at a shell prompt, and the live
tests type into it. Set `REX=/path/to/rex` when `rex` is not on your `PATH`.

## What each one does

**`unit.lua`** tests the rules with stand-ins for everything: the terminal, the commands the
plugin runs (`ps`, `lsof`, `ssh -G`, `op`) and the command palette are Lua tables. Nothing is
typed anywhere. The tests cover conflicting URLs and usernames, legacy saved choices,
ambiguous SSH options and changes to the receiving program while the picker is open.

**`live.lua`** drives a real terminal pane. `prompt.py` shows prompts the way real programs do
(hidden input, visible input, raw mode, a second try after a wrong password) and prints a hash
of what it received, so the test can check that the right value arrived without ever showing it.
The command palette is scripted, because a script can't open it.

**`live_ssh.lua`** does the same with the real `ssh` client (alone, through a jump host, started
by `git`), the real `ssh-add` with a private agent, and stand-ins for an ssh client inside a
session and for tmux. `ssh-fixture.sh` builds the setup in a temporary folder: host and client
keys, config files, and an `sshd` that the ssh client starts as its own child process (`sshd
-i`). The fixture opens no listening port. Its SSH client uses temporary keys and config.
The plugin may evaluate your default SSH config through `ssh -G` for simulated sessions. It
needs a C compiler (`cc`) for `fake-session.c`.

**`mutate.py`** checks the tests themselves. It breaks one rule of `op_fill.lua` at a time in a
private copy and runs the unit tests against it: they must fail. A mutant that survives is a
rule that no test pins, and the run exits with an error.

## The real 1Password

`op-check.lua` is not a test of the plugin. It shows how your own 1Password CLI behaves when Rex
starts it:

```sh
rex do test/op-check.lua
```

Approve the first request. Ignore any second request during the sign-out check. The diagnostic
counts vaults and items, times calls and tests whether approval persists after sign-out. It
requests no password fields. CLI errors may include identifying information. Review the output
before sharing it.

## Adding a rule

Change `op_fill.lua`, add checks to `unit.lua`, and add a line to `mutate.py` that breaks the new
rule, so that the check proves it is tested. Run `test/run.sh all` and `test/run.sh mutate`
before sending a pull request.

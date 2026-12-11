# rex-1password

Fill passwords from 1Password at terminal prompts in [Rex](https://www.superlogical.com/rex/docs).

At a password prompt (`sudo`, `ssh`, `psql`, `mysql`, `docker login`, `su`, `ssh-add`, ...) press
**ctrl+cmd+p**. A list of your 1Password items opens in Rex's command palette. When exactly one
item is saved for the host and user that are asking, it is on the first row, so **Return** types
it. Otherwise you type a few letters to search, pick an item, and it is typed into the prompt.

```
 Type password for ssh deploy@prod-db.example.com
 ───────────────────────────────────────────────────────────
 Production DB host        deploy · Servers            match
 Staging DB host           deploy · Servers
 GitHub                    octo · Private
 ...
```

The password goes from the 1Password CLI straight to the terminal. It is never put on the
clipboard, on a command line, in an environment variable or in a file.

> **Status: early release (0.1).** Try it on a login that does not matter first, and please
> [report](https://github.com/MaTriXy/rex-1password/issues) anything odd. This is a community add-on: it is not made, endorsed or
> supported by 1Password or by Superlogical.

## What you need

- macOS, with [Rex](https://www.superlogical.com/rex/docs/installation) 1.0.1 or later.
- The 1Password app, and the 1Password command-line tool: `brew install 1password-cli`.
- In 1Password: **Settings > Developer > Integrate with 1Password CLI** turned on.

## Install

Rex loads Lua files that sit next to its `init.lua`. Use **one** of these two ways.

As a folder (updates with `git pull`):

```sh
git clone https://github.com/MaTriXy/rex-1password ~/.config/rex/op_fill
```

Or as a single file:

```sh
mkdir -p ~/.config/rex
curl -fsSL https://raw.githubusercontent.com/MaTriXy/rex-1password/main/op_fill.lua \
  -o ~/.config/rex/op_fill.lua
```

Then add this line to `~/.config/rex/init.lua` (create the file if you have none):

```lua
require("op_fill").setup{}
```

and load it:

```sh
rex config reload
```

`rex config check` shows mistakes in the config file, and `rex keymap` shows the shortcut once it
is loaded. If you install both ways at once, the single file is the one Rex loads.

## Use

Press **ctrl+cmd+p** in the terminal that is asking, or pick **1Password: Fill Password…** in
the command palette. 1Password asks you to approve (Touch ID or your password), then the list
opens.

The title of the list says what will be typed and for whom, for example
`Type password for ssh deploy@prod-db.example.com`.

**The first row** is one of two things:

- **An item**, marked `match` or `last used`. Return types it. This happens only when it is a
  sure thing: exactly one of your items is saved for the host that is asking (its address or its
  title names that host, and it is not saved under another user name), or you picked that item
  for this same prompt before.
- **A notice** that says why nothing is preselected, such as `No sure match for
  prod-db.example.com` or `More than one saved item fits this prompt`. Return on the notice types
  nothing. Type to search, or move down, and pick an item yourself.

Besides passwords it fills **one-time codes** (at prompts such as `Verification code:`) and
**usernames** (at prompts such as `Username for 'https://github.com':`).

After a wrong password, when the program asks again, the item you just used is marked `just
tried`, is no longer preselected, and is forgotten as the remembered choice for that prompt.

To make an item the sure match for a server, give it the server's address as a website in
1Password (`ssh://prod-db.example.com` or just `prod-db.example.com`), or put the full host name
in its title.

## Options

Pass them to `setup`, for example `require("op_fill").setup{ tag = "terminal" }`.

| Option | Default | What it does |
| --- | --- | --- |
| `key` | `"ctrl+cmd+p"` | The shortcut. `false` binds no key; the action stays in the command palette. |
| `vault` | none | Only offer items from this vault. |
| `tag` | none | Only offer items that carry this tag. |
| `categories` | `"Login,Password,Server,Database,API Credential"` | The kinds of item on offer. Items of other kinds are not listed. |
| `account` | none | Which 1Password account to use, when you have more than one (passed to `op` as `--account`). |
| `press_enter` | `true` | Press Return after typing. |
| `remember` | `true` | Remember which item you picked for a prompt (see "What is stored"). |
| `lock_after_fill` | `true` | End the 1Password CLI session after every use, so each fill needs a fresh approval. With `false`, one approval lasts for 1Password's own time limit (10 minutes without use). |
| `allow_cli` | `false` | Also allow the action to be started with a plain `rex do op_fill`. |
| `op` | found automatically | Path of the `op` binary. |
| `op_env` | none | Extra environment variables for `op`, as a table. |
| `state_file` | `~/.config/rex/op_fill_state.json` | Where remembered choices are kept. |

A misspelt option name stops the config from loading, with a message that names it.

A list can show 2,000 rows. If you have more items than that, the best-fitting ones are shown
and the list says so; set `vault` or `tag` to narrow it.

## How it decides what to offer

A prompt's words are not proof of who is asking. A server chooses the text that `ssh` shows for
it, and inside a remote session anything can print a line that looks like a password prompt. So
the plugin goes by **which program will receive what is typed**:

1. **Is the terminal waiting for hidden input?** At a shell prompt, or at a prompt that shows what
   you type (other than a username or code prompt), nothing is offered.
2. **Which program gets the answer?** It looks at the processes of the job in front (`ps`) and
   at which of them have the terminal open (`lsof`). For `ssh`, the host is the one that `ssh` was
   started for (as `ssh -G` resolves it), not the one the prompt names.
3. **Do the prompt and that program agree?** If the prompt names a host this `ssh` does not go
   to, you are asked first, with Cancel as the first row.
4. **Can it tell at all?** If more than one program could receive the answer (for example
   `ssh host pg_dump | psql`, where both read the terminal), the first row says that it can't tell,
   and nothing is typed on one Return.
5. **Is the same prompt still waiting?** Choosing takes time. Right before typing, the screen and
   the programs are looked at again; if anything changed, nothing is typed.

Where it can't be sure, it says so:

- **Inside an ssh session, and inside tmux, screen or mosh**, Rex only sees the program in front.
  The list title then starts with `Can't verify this prompt`, and what you pick is typed as it
  is: it shows on screen if the far side is not hiding input. Inside tmux and screen nothing is
  preselected or remembered, and there is usually one extra question, because the last line on
  screen is the status line.
- **A key passphrase that ssh asks for while connecting** is never typed on one Return and never
  remembered: a server can make ssh show the same words. `ssh-add`'s own question is filled like
  any other.
- **Programs run by root** (`sudo ssh ...`, anything in a root shell) can't be looked into. One
  such program alone is taken to ask for itself; next to an `ssh` you get a notice and pick by
  hand.

## Security notes

- **Where the secret goes.** `op` hands it to Rex, and Rex writes it to the terminal. Nothing
  else receives it. Only titles, user names, vault names and addresses are read to build the
  list; the one secret you pick is read after you pick it.
- **What is stored.** With `remember` on, a small file maps a prompt (what was asked, the
  service, the user and the host) to the id of the item you picked. It holds no secret, and it
  is readable by your account only.
- **Who can start it.** Any program that runs as you and can reach the Rex server (every program
  in a pane, coding agents included) can start this action, choose the pane and claim to be a key
  press. What such a program cannot do for you is 1Password's own approval. That is why
  `lock_after_fill` is on by default: every fill then needs a fresh approval. Turn it off only
  if nothing you don't trust runs in your panes.
- **What is typed.** One line. A value with control characters in it, or one longer than a
  terminal line takes, is refused.
- **Known limits.** At `ssh-add`, an item named after your key file is typed on one Return when
  it is the only such item. Inside remote sessions nothing can be verified (see above). Only
  macOS is supported: the look at the processes uses the macOS `ps` and `lsof`.

Found a security problem? Please report it privately: see [SECURITY.md](SECURITY.md).

## Troubleshooting

- **`1Password CLI is not connected`**: unlock 1Password and check that **Settings > Developer >
  Integrate with 1Password CLI** is on.
- **`The 1Password CLI (op) was not found`**: install it (`brew install 1password-cli`), or set
  the `op` option to its path.
- **Nothing happens on the shortcut**: run `rex keymap` to see whether the key is bound, and
  `rex config check` for mistakes in `init.lua`. Another app may own the shortcut: set `key`.
- **`This is a shell prompt, not a password prompt`** or **`This prompt shows what is typed`**:
  the terminal is not waiting for hidden input, so nothing is offered.
- **`The prompt changed while you were choosing`**: something was printed, or another program
  started reading, between the list and the typing. Press the key again.
- **`op_fill is meant to be started by a person`**: the action was started with `rex do`. Set
  `allow_cli = true` if you want that.
- **To see how 1Password behaves when Rex starts it** (reads no passwords, shows no names):
  `rex do test/op-check.lua` from a clone of this repository.

On recent versions of macOS the CLI often reports `No accounts configured` although the
integration is on. The plugin notices that and asks the 1Password app directly; you don't need
to do anything.

## Uninstall

Remove the `require("op_fill")` line from `~/.config/rex/init.lua`, delete
`~/.config/rex/op_fill.lua` or the `~/.config/rex/op_fill` folder, delete
`~/.config/rex/op_fill_state.json`, and run `rex config reload`.

## Development

The plugin is one file, `op_fill.lua`. `init.lua` only lets the repository be used as a folder.

The tests run inside Rex's own Lua, so they need Rex installed and running. None of them runs
the real 1Password CLI.

```sh
test/run.sh unit       # stand-ins for everything; nothing is typed anywhere
test/run.sh live       # a real terminal pane, with a stand-in for op
test/run.sh live-ssh   # the real ssh client, git and ssh-add against a private sshd
test/run.sh mutate     # breaks one rule at a time: the unit tests must notice
```

See [test/README.md](test/README.md) for what each one does and needs.

## License

[Apache-2.0](LICENSE). Copyright 2026 Yossi Elkrief (MaTriXy).

"1Password" and "Rex" are names of their respective owners and are used here only to say what
this add-on works with.

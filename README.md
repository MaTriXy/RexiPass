# rex-1password

Fill passwords from 1Password at terminal prompts in [Rex](https://www.superlogical.com/rex/docs).

[![Rex launch film showing Ctrl+Cmd+P, account matching, search and password fill at an SSH prompt](docs/rex-1password-launch.gif)](https://raw.githubusercontent.com/MaTriXy/rex-1password/main/docs/rex-1password-launch.mp4)

[**Download the launch film with sound**](https://raw.githubusercontent.com/MaTriXy/rex-1password/main/docs/rex-1password-launch.mp4) · 30 seconds · 1080p MP4 · 3.8 MB

At a password prompt (`sudo`, `ssh`, `psql`, `mysql`, `docker login`, `su`, `ssh-add`, ...) press
**ctrl+cmd+p**. Approve the 1Password request if prompted. Check the program, host and user in
the list title. **Return** fills the selected item. If the first row is a notice, type to search
or use the arrow keys to choose an item. Escape cancels.

```
 Type password for ssh deploy@prod-db.example.com
 ───────────────────────────────────────────────────────────
 Production DB host        deploy · Servers            match
 Staging DB host           deploy · Servers
 GitHub                    octo · Private
 ...
```

The plugin sends the selected value to the terminal without using the clipboard.
**Use it only in trusted sessions.** Other programs with access to Rex can start the action
and answer the picker. Read the [security notes](#security-notes) before using real credentials.

**0.1.0 is unreleased.** Try a disposable login first. Report ordinary bugs in
[Issues](https://github.com/MaTriXy/rex-1password/issues) and security problems
[privately](SECURITY.md).

## What you need

- macOS and [Rex](https://www.superlogical.com/rex/docs/installation). Tested with Rex server
  1.0.1. Run `rex whoami --json` in a Rex terminal and look for `rex_version`. The app's version may differ.
- The 1Password app and [1Password CLI](https://developer.1password.com/docs/cli/get-started/).
  Use the linked installer or run `brew install 1password-cli`.
- In 1Password, enable **Settings > Developer > Integrate with 1Password CLI**.

## Install

Run the commands below in a Rex terminal. Back up an existing plugin before replacing it.
The examples use the default configuration directory. If you set `REX_CONFIG` or
`XDG_CONFIG_HOME`, run `rex config check` to find your active file and place the plugin beside it.
Choose one installation method.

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

See [examples/init.lua](examples/init.lua) for optional settings. Check and load the config.

```sh
rex config check && rex config reload
rex keymap | grep op_fill
```

For updates, run `git -C ~/.config/rex/op_fill pull --ff-only` for a folder installation or repeat
the single-file download. Check and reload again. If both copies exist, the single file wins.

**Upgrading from an earlier development build?** Older saved choices for named hosts could
combine different ports or usernames. The plugin ignores those entries. You may need to pick
an item again. The old entries remain in the state file until you remove it.

## Use

Use **ctrl+cmd+p** or **1Password: Fill Password…** in the command palette. While a fill is
in progress, repeated invocations are ignored across panes. A timeout that interrupts Rex may
leave the action busy for up to six minutes. Reloading the config resets this guard.

- **Match** means a saved address or full host name fits the current prompt. Include the port
  in the saved URL for nonstandard ports, for example `ssh://prod-db.example.com:2222`.
  A short SSH name in a title alone is insufficient. A title or saved choice cannot override
  a conflicting host or port in the item's URLs for SSH and database logins. The plugin
  compares SSH and database usernames exactly, including capitalization.
  The plugin checks available account details in the list. Some item types omit the username
  or show other information in its place. Check the account yourself before pressing Return.
- **Last used** means you chose this item before. The plugin records a choice after writing it,
  before it knows whether login succeeded. A unique matching item takes priority over an
  unrelated previous choice. If the plugin recognizes a rejection on a subsequent prompt,
  it forgets that choice and marks it `just tried`. Recognition depends on the output and timing.
- **A notice** means Return on that row does nothing. Check the destination before selecting.
  Loopback addresses such as `localhost` always need a manual choice. At a hidden prompt without
  a host, a previous choice can help order the list without being preselected. Local `sudo`
  and `su` use this Mac as the destination and can remember a selection for that user.
- The plugin also recognizes **one-time codes** and **usernames** at prompts such as
  `Verification code:` and `Username for 'https://github.com':`. Prompt recognition is heuristic.
  Check the field named in the title before you fill it.

## Options

Pass them to `setup`, for example `require("op_fill").setup{ tag = "terminal" }`.

| Option | Default | What it does |
| --- | --- | --- |
| `key` | `"ctrl+cmd+p"` | The shortcut. `false` binds no key. The action stays in the command palette. |
| `vault` | none | Only offer items from this vault. |
| `tag` | none | Only offer items that carry this tag. |
| `categories` | `"Login,Password,Server,Database,API Credential"` | The kinds of item on offer. Items of other kinds are not listed. |
| `account` | none | Which 1Password account to use, when you have more than one (passed to `op` as `--account`). |
| `press_enter` | `true` | Press Return after typing. |
| `remember` | `true` | Remember which item you picked for a prompt (see [security notes](#security-notes)). |
| `lock_after_fill` | `true` | Request CLI sign-out after each use. With `false`, the CLI session may stay authorized. |
| `allow_cli` | `false` | Also allow the action to be started with a plain `rex do op_fill`. |
| `op` | auto | Checks `/opt/homebrew/bin/op`, `/usr/local/bin/op`, then `/usr/bin/op`. |
| `ssh_config` | none | Trusted absolute path without spaces for SSH connections that explicitly use `-F`. |
| `op_env` | none | Extra environment variables for `op`, as a table. |
| `state_file` | `~/.config/rex/op_fill_state.json` | Where remembered choices are kept. |

Unknown options stop the config from loading. Boolean options take Lua `true` or `false`.
The default state path uses `$XDG_CONFIG_HOME/rex` when set. A custom `REX_CONFIG` does not
move the state file.

If the CLI rejects the default categories with a category error, the plugin retries without
`API Credential`. Custom category lists are used as supplied.

A list can show 2,000 rows, including any notice. If you have more items than fit, the plugin
shows the highest-ranked ones and flags the limit. Set `vault` or `tag` to narrow it.

## How it decides what to offer

The plugin uses terminal input mode, visible text, foreground processes and open terminal
descriptors. It refuses ordinary shell prompts and visible password entry. It checks the
prompt and processes again before writing. For supported local commands, a change in the
parsed destination cancels the fill even if the process ID stayed the same. A terminal can
still change between the final check and the write.

For SSH, the plugin uses `ssh -G` with recognized destination options. A conflict asks you
to confirm, with Cancel first. Ambiguous processes, an unreadable destination or an SSH key
passphrase prompt during connection require a manual choice. At `ssh-add`, a key filename can
match an item. At a local program imitating an SSH login, the title names the receiving program
and the claimed host does not select a password.

The plugin skips SSH lookup for an unrecognized `-F` path. Use `ssh_config` only for a file you trust.
[OpenSSH configuration](https://man.openbsd.org/ssh_config) can run commands through
`Match exec` during lookup. The default SSH config is still evaluated unless disabled or
replaced. SSH tags and conflicting destination options require manual selection. Wrapper
scripts and commands run as root can also limit detection.

**Can't verify this prompt** means no item is preselected or remembered. This includes raw
terminal input inside SSH, tmux, screen, mosh and some interactive tools. For example, in
`Type password for user app_rw inside ssh deploy@db.example.com`, the prompt names `app_rw`
and the SSH session uses `deploy`. The plugin cannot verify who receives the password.
A manual choice may appear in clear text. If the screen does not resemble a prompt, expect
another confirmation.
Values beginning with `~` are refused here because SSH can interpret them as escapes.

## Security notes

- **Session access.** Programs with Rex access can claim to be a key press, select the pane
  and answer the list. Connected Rex clients may see titles, usernames, vault names and prompt
  details. Use trusted clients and programs. The `allow_cli` option only guards against accidental use.
- **Approval.** CLI authorization can be reused while the picker is open or if sign-out fails.
  The plugin requests sign-out by default and warns on failure. Lock 1Password yourself if
  sign-out fails or a fill is interrupted. An approval is not proof of which item will be typed.
- **Fields.** The list uses item metadata. After selection, the plugin requests the field.
  If there is no password field, it may read the whole selected item with `--reveal`. It uses a
  designated password or a single concealed field. With multiple candidates it refuses to guess.
  The plugin rejects control characters and values longer than 1,000 bytes.
- **Local data.** Remembered choices include item IDs and prompt details such as the host,
  service, username and port. These can be sensitive. Set `remember = false` to disable reads
  and writes, and remove the state file separately to erase previous choices. The plugin does
  not save passwords. The receiving terminal and application control what is displayed or logged.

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
- **CLI diagnostics** are optional. From a clone, `rex do test/op-check.lua` queries real account
  metadata and attempts to sign out. Approve the first request only. Ignore a brief second
  request. Review CLI errors for identifying information before sharing output.
- If the CLI reports no accounts, the plugin retries with app integration enabled unless
  you set that option yourself. If the error persists, check the permissions shown in the picker.

## Uninstall

Remove the `require("op_fill")` line from `~/.config/rex/init.lua`, delete
`~/.config/rex/op_fill.lua` or the `~/.config/rex/op_fill` folder, delete
`~/.config/rex/op_fill_state.json`, and run `rex config reload`. Adjust paths for custom settings. This leaves the CLI and app
integration installed for other tools. If no longer needed, disable integration in 1Password
and uninstall the CLI with your original installer or `brew uninstall 1password-cli`.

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

This is an independent community add-on. It is not affiliated with, endorsed by or supported by
AgileBits Inc. (1Password) or Superlogical, Inc. (Rex). 1Password and Rex are trademarks of
their respective owners.

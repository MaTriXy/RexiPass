# Security

This add-on types secrets into terminals, so reports about it are welcome and taken seriously.

## Reporting a problem

Please report privately, not in a public issue: open the repository's **Security** tab and use
**Report a vulnerability**. Say what you did, what was typed or shown, and which versions of Rex,
macOS and the 1Password CLI you use. Please leave real passwords, item names and host names out
of the report.

This is a spare-time project: expect a first answer within about a week.

## What counts

- A secret typed into a program other than the one the list title named, or typed where it is
  shown on screen, at a prompt that was **not** marked `Can't verify this prompt`.
- An item preselected (typed on one Return) for a host or user it is not saved for.
- A secret reaching anything but the terminal: a file, the clipboard, a log, a command line, an
  environment variable, an error message.
- A way to make the plugin type without the 1Password approval when `lock_after_fill` is on.
- Text printed by a remote host or a program in the pane that changes what is preselected.

## What is known and accepted

These are described in the README and are not treated as vulnerabilities on their own:

- Inside an ssh session, tmux, screen or mosh nothing can be verified. The list title says so,
  and what you pick is typed as it is.
- Any program that runs as you and can reach the Rex server can start the action and answer its
  list. 1Password's approval is the barrier, which is why `lock_after_fill` is on by default.
  With `lock_after_fill = false` an approval stays valid for 1Password's own time limit.
- `allow_cli` is a guard against accidents, not a lock.
- At `ssh-add`, an item named after the key file is preselected when it is the only such item.
- The file with remembered choices holds item ids and prompt descriptions (service, user, host),
  no secrets.

## Supported versions

Only the latest release gets fixes.

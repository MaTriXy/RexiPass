# Changelog

## 0.1.0

First release.

- Fills passwords, one-time codes and usernames from 1Password at terminal prompts in Rex, with
  one shortcut (ctrl+cmd+p) or from the command palette.
- Preselects an item only when exactly one is saved for the host and user that are asking, or
  when you picked it for the same prompt before. Otherwise the first row is a notice.
- Decides by the program that receives what is typed (looked up with `ps`, `lsof` and `ssh -G`),
  not by the words of the prompt; asks first when the two disagree.
- Says `Can't verify this prompt` inside ssh sessions, tmux, screen and mosh.
- Checks again right before typing that the same prompt is still waiting for the same program.
- Ends the 1Password CLI session after every use by default (`lock_after_fill`).
- Works with the 1Password CLI on recent macOS, where `op` reports no accounts until it is told
  to ask the 1Password app.

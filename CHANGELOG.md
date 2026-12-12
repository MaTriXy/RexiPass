# Changelog

## 0.1.0 (unreleased)

- The plugin is now called RexiPass. Existing `op_fill` configurations and shortcuts still work.
- Fill a password, username or one-time code from 1Password in Rex with **ctrl+cmd+p**.
- Search the list or accept a match based on the program, host, port and available username.
- Require manual selection for unverified prompts, shared loopback addresses and ambiguous
  destinations. Prefer a matching item over an unrelated previous selection.
- Ignore older host choices that could combine different ports or usernames. Check the saved
  destination and account before suggesting a previous choice.
- Ignore overlapping requests, recheck the terminal and parsed destination before writing,
  and refuse ambiguous fields.
- Distinguish the SSH login from a username requested inside the session.
- Recognize common login failures and localized prompts. Request CLI sign-out by default.

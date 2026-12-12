# Changelog

## 0.1.0 (unreleased)

- Fill a password, username or one-time code from 1Password in Rex with **ctrl+cmd+p**.
- Search the list or accept a match based on the program, host, port and available username.
- Require manual selection for unverified prompts, shared loopback addresses and ambiguous
  destinations. Prefer a matching item over an unrelated previous selection.
- Ignore overlapping requests, recheck the terminal before writing and refuse ambiguous fields.
- Recognize common login failures and localized prompts. Request CLI sign-out by default.

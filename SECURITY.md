# Security

## Private reports

Use **Security → Report a vulnerability** on GitHub when available. If the button is missing,
open an issue asking the maintainer to enable private reporting. Keep the details private.
Use made-up data and include the Rex server, macOS and CLI versions. Never include actual
credentials, vault data, screenshots of the picker or private hostnames.

## What to report

Please report unexpected writes, duplicate fills, incorrect account or host selection,
secrets in plugin output or state, and failures of the prompt checks or sign-out logic.
Describe what the picker displayed and whether you chose an item manually.

## Trust and limitations

- The plugin assumes trusted local software and Rex clients. Programs with access to the Rex
  server can choose a pane, invoke actions and answer the picker. Clients can see item metadata.
- CLI authorization may already exist or remain active during selection, after an interruption,
  or after failed sign-out. Lock 1Password if in doubt.
- Process names, visible text and SSH settings are hints. They cannot authenticate a remote
  service or guarantee that the terminal still has the same reader at the instant of writing.
  The last check compares the visible prompt, foreground program and available process
  information, including parsed destinations for supported local commands. It does not rerun
  SSH configuration resolution or inspect the remote session. A manual selection can be
  visible or logged by the recipient.
- Matching uses the item metadata returned when the picker opens. Missing or incomplete
  metadata can hide an account mismatch. Changes in 1Password after the list opens may
  affect the field returned for the selected item. Reopen the picker after editing an item.
- The plugin may read the whole selected item to resolve a missing password field. The state
  file stores item IDs and identifying prompt details. See [security notes](README.md#security-notes).

## Supported versions

Before the first release, fixes target the main branch.

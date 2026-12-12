-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- An example ~/.config/rex/init.lua for the 1Password fill plugin.
-- Every option is optional; the comments show what each one does. The full list, with defaults,
-- is at the top of op_fill.lua.
require("op_fill").setup{
  -- key = "ctrl+cmd+p",        -- the shortcut; false binds no key (the action stays in the command palette)
  -- tag = "terminal",          -- only offer 1Password items with this tag
  -- vault = "Private",         -- only offer items from this vault
  -- account = "my.1password.com", -- which 1Password account, when you have more than one
  -- press_enter = false,       -- type the password without pressing Return after it
  -- remember = false,          -- do not remember which item you picked for which prompt
  -- lock_after_fill = false,   -- leave CLI authorization active until 1Password ends it
}

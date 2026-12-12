-- Copyright 2026 Yossi Elkrief (MaTriXy)
-- SPDX-License-Identifier: Apache-2.0
-- Lets this repository be used as a folder next to Rex's own init.lua:
--
--   git clone https://github.com/MaTriXy/rex-1password ~/.config/rex/op_fill
--
-- and in ~/.config/rex/init.lua:
--
--   require("op_fill").setup{}
--
-- The plugin itself is op_fill.lua in this folder. This file only passes it on, under whatever
-- name the folder was given.
local name = ... or "op_fill"
return require(name .. ".op_fill")

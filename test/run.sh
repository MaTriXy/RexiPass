#!/bin/sh
# Copyright 2026 Yossi Elkrief (MaTriXy)
# SPDX-License-Identifier: Apache-2.0
# Runs the tests. They run inside Rex's own Lua, so Rex has to be installed and its server running.
#
#   test/run.sh unit       the unit tests: stand-ins for everything, nothing is typed anywhere
#   test/run.sh live       end to end against a real terminal pane, with a stand-in for op
#   test/run.sh live-ssh   the same with the real ssh client, git and ssh-add against a private sshd
#   test/run.sh mutate     breaks one rule of op_fill.lua at a time: the unit tests must notice
#   test/run.sh all        unit, live and live-ssh
#
# None of them runs the real 1Password CLI or reads anything from 1Password.
#
# The tests need a terminal pane as their context, and the live tests type into it. By default a
# throwaway Rex session called op-fill-test is created for the run and removed afterwards. To use
# a pane of your own (it must sit at a shell prompt, and it will be typed into):
#   OP_FILL_SESSION=session:... OP_FILL_BLOCK=block:... test/run.sh live
set -eu

what="${1:-unit}"
case "$what" in
  unit|live|live-ssh|mutate|all) ;;
  *) echo "usage: test/run.sh unit|live|live-ssh|mutate|all" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"

REX="${REX:-}"
if [ -z "$REX" ]; then
  if command -v rex >/dev/null 2>&1; then
    REX="$(command -v rex)"
  elif [ -x "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex" ]; then
    REX="/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex"
  else
    echo "rex was not found. Put it on your PATH or set REX=/path/to/rex." >&2
    exit 2
  fi
fi

made=""
fixture=""
cleanup() {
  if [ -n "$made" ]; then "$REX" kill "$made" >/dev/null 2>&1 || true; fi
  if [ -n "$fixture" ]; then rm -rf "$fixture"; fi
  rm -f "$root/test/state.tmp.json" "$root/test/state.unit.tmp.json" "$root/test/fake-op.log"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

session="${OP_FILL_SESSION:-}"
block="${OP_FILL_BLOCK:-}"
if [ -z "$session" ] || [ -z "$block" ]; then
  created="$("$REX" new op-fill-test --json)"
  session="$(printf '%s' "$created" | grep -o 'session:[0-9a-f-]*' | head -1)"
  block="$(printf '%s' "$created" | grep -o 'block:[0-9a-f-]*' | head -1)"
  if [ -z "$session" ] || [ -z "$block" ]; then
    echo "Could not create a throwaway Rex session." >&2
    exit 2
  fi
  made="$session"
  sleep 2 # let the shell in the new pane reach its prompt
fi

# Runs one test file, shows its failed checks and its last line, and returns its exit status.
run_lua() {
  script="$1"
  shift
  out="$(mktemp "${TMPDIR:-/tmp}/op-fill-out.XXXXXX")"
  status=0
  "$REX" do -s "$session" -b "$block" "$root/test/$script" root="$root" "$@" > "$out" 2>&1 || status=$?
  if [ "$status" -ne 0 ]; then
    grep -v '^ok ' "$out" | tail -60
  else
    tail -1 "$out"
  fi
  rm -f "$out"
  return "$status"
}

unit() { echo "== unit"; run_lua unit.lua; }
live() { echo "== live"; run_lua live.lua; }
live_ssh() {
  echo "== live-ssh"
  fixture="$(mktemp -d "${TMPDIR:-/tmp}/op-fill-ssh.XXXXXX")"
  "$root/test/ssh-fixture.sh" "$fixture" >/dev/null
  run_lua live_ssh.lua fixture="$fixture" me="$(id -un)"
}
mutate() {
  echo "== mutate"
  out="$(mktemp "${TMPDIR:-/tmp}/op-fill-out.XXXXXX")"
  status=0
  REX="$REX" OP_FILL_SESSION="$session" OP_FILL_BLOCK="$block" python3 "$root/test/mutate.py" "$root" > "$out" 2>&1 || status=$?
  grep -v ' caught: ' "$out" || true
  rm -f "$out"
  return "$status"
}

case "$what" in
  unit) unit ;;
  live) live ;;
  live-ssh) live_ssh ;;
  mutate) mutate ;;
  all) unit; live; live_ssh ;;
esac

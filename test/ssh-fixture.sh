#!/bin/bash
# Copyright 2026 Yossi Elkrief (MaTriXy)
# SPDX-License-Identifier: Apache-2.0
# Builds a private ssh setup for test/live_ssh.lua in the folder given as $1.
#
# Nothing listens on the network and nothing of yours is touched. The ssh client in the test
# starts its own sshd as a child process ("sshd -i", the way OpenSSH's own tests do), with a
# host key, client keys and config files that exist only in that folder. That sshd runs as you,
# checks no real password and writes its log into the folder.
# It also builds bin/ssh and bin/tmux from fake-session.c: stand-ins for an ssh client inside a
# session and for a terminal multiplexer (see the comments in that file).
set -euo pipefail
dir="${1:?usage: ssh-fixture.sh DIR}"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$dir/bin"
cd "$dir"
rm -f host_key host_key.pub client_key client_key.pub locked_key locked_key.pub authorized_keys \
      sshd_config ssh_config sshd.log bin/ssh bin/tmux agent.sock

ssh-keygen -q -t ed25519 -N "" -C op-fill-test-host -f host_key
ssh-keygen -q -t ed25519 -N "" -C op-fill-test-client -f client_key
ssh-keygen -q -t ed25519 -N "key-pass-123" -C op-fill-test-locked -f locked_key
cat client_key.pub locked_key.pub > authorized_keys
chmod 600 host_key client_key locked_key authorized_keys

cat > sshd_config <<EOF
HostKey $dir/host_key
AuthorizedKeysFile $dir/authorized_keys
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
PidFile none
LogLevel VERBOSE
PrintMotd no
PrintLastLog no
EOF

cat > ssh_config <<EOF
Host *
  ProxyCommand /usr/sbin/sshd -i -f $dir/sshd_config -E $dir/sshd.log
  UserKnownHostsFile /dev/null
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking no
  IdentityAgent none
  IdentitiesOnly yes
  ControlPath none
  LogLevel ERROR
EOF

cc -O1 -Wall -o bin/ssh "$here/fake-session.c"
cc -O1 -Wall -o bin/tmux "$here/fake-session.c"
echo "ready: $dir"

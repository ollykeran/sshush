#!/usr/bin/env bash
# Builds a throwaway, self-contained environment for recording demos: its own
# $HOME, its own ~/.ssh, its own sshush config. Nothing here ever touches the
# real ~/.ssh or ~/.config/sshush, or a daemon that is running, and none of it
# is committed to the repo.
#
# Usage: eval "$(demos/fixture.sh)" sets HOME and the XDG directories for the
# current shell; a VHS recording run in that shell then only ever sees the
# fixture's keys, config, and sockets.
set -euo pipefail

# An explicit XXXXXX template, since `mktemp -t name` is BSD-only: GNU mktemp on
# Linux rejects a template without X's.
tmp_root="${TMPDIR:-/tmp}"
FIXTURE_DIR="$(mktemp -d "${tmp_root%/}/sshush-demo.XXXXXX")"
mkdir -p "$FIXTURE_DIR/.ssh" "$FIXTURE_DIR/.config/sshush" "$FIXTURE_DIR/run" "$FIXTURE_DIR/state"
chmod 700 "$FIXTURE_DIR/.ssh" "$FIXTURE_DIR/run"

# Primary identity: preloaded into the agent via key_paths.
ssh-keygen -q -t ed25519 -N "" -C "demo@sshush" -f "$FIXTURE_DIR/.ssh/id_ed25519"

# Second identity: left off key_paths so the CLI/TUI demos can `sshush add` it live.
ssh-keygen -q -t ed25519 -N "" -C "work@sshush" -f "$FIXTURE_DIR/.ssh/id_ed25519_work"

# Fixed host key for the demo SSH server, so its fingerprint is stable across runs.
ssh-keygen -q -t ed25519 -N "" -f "$FIXTURE_DIR/.config/sshush/host_key"

cat > "$FIXTURE_DIR/.config/sshush/config.toml" <<EOF
[agent]
socket_path = "$FIXTURE_DIR/.config/sshush/sshush.sock"
type        = "keys"
key_paths   = ["$FIXTURE_DIR/.ssh/id_ed25519"]

[server]
listen_port     = 2222
authorized_keys = "$FIXTURE_DIR/.ssh/id_ed25519.pub"
host_key        = "$FIXTURE_DIR/.config/sshush/host_key"

[theme]
name = "dracula"
EOF

# The vault demo's config, which it puts in place of the one above.
cat > "$FIXTURE_DIR/.config/sshush/vault-config.toml" <<EOF
[agent]
socket_path = "$FIXTURE_DIR/.config/sshush/sshush.sock"
type        = "vault"

[vault]
vault_path = "$FIXTURE_DIR/.config/sshush/vault.json"

[theme]
name = "dracula"
EOF

# ssh client config for the "connect to a server" demo: points at the fixture
# identity and known_hosts so the recording never prompts or touches ~/.ssh.
cat > "$FIXTURE_DIR/.ssh/config" <<EOF
Host demo-server
    HostName 127.0.0.1
    Port 2222
    User demo
    IdentityFile $FIXTURE_DIR/.ssh/id_ed25519
    UserKnownHostsFile $FIXTURE_DIR/.ssh/known_hosts
    StrictHostKeyChecking accept-new
    IdentityAgent $FIXTURE_DIR/.config/sshush/sshush.sock
EOF
touch "$FIXTURE_DIR/.ssh/known_hosts"
chmod 600 "$FIXTURE_DIR"/.ssh/id_ed25519 "$FIXTURE_DIR"/.ssh/id_ed25519_work "$FIXTURE_DIR/.config/sshush/host_key"

echo "export HOME=$FIXTURE_DIR"
echo "export XDG_CONFIG_HOME=$FIXTURE_DIR/.config"
# The pidfile is in the runtime directory: with the real one, 'sshush stop' in a
# demo stops the daemon of whoever records it.
echo "export XDG_RUNTIME_DIR=$FIXTURE_DIR/run"
echo "export XDG_STATE_HOME=$FIXTURE_DIR/state"
echo "unset SSH_AUTH_SOCK SSHUSH_CONFIG SSHUSH_PROFILE"
echo "export SSHUSH_DEMO_FIXTURE=$FIXTURE_DIR"

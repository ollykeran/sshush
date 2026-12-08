# Config Reference

Config file: `$XDG_CONFIG_HOME/sshush/config.toml` when `XDG_CONFIG_HOME` is set, otherwise `~/.config/sshush/config.toml`. Override with `-c` / `--config` or set `SSHUSH_CONFIG`.

To write that default file yourself (or emit it elsewhere), use `sshush generate config [path]`; omit `path` for the standard location. Add `--force` to replace an existing file.

**Config path resolution** (CLI): `--config` flag, then the default config path above if that file exists, then `$SSHUSH_CONFIG`, then `./config.toml` if it exists, else the default path. Daemon uses `$SSHUSH_CONFIG` or the same default path.

## Layout

Options are grouped into TOML tables:

| Section | Purpose |
|---------|---------|
| `[agent]` | Socket path, key paths, agent backend type |
| `[profiles]` | Other vaults the agent can serve, one at a time |
| `[vault]` | Vault file path; required when `[agent].type` is `"vault"`, optional otherwise (for `sshush vault` CLI while the agent uses `key_paths`) |
| `[server]` | Optional TCP SSH server: off until `listen_port` is set; auth, host key, shell |
| `[log]` | The agent's log: which program used which key |
| `[approval]` | Asking before a program uses a key |
| `[lock]` | When the agent locks its vault by itself |
| `[[hardware]]` | Smartcards whose keys are offered |
| `[tray]` | The Windows tray |
| `[theme]` | Colours (preset or custom hex) and plain output mode |

### Migration from flat TOML (breaking)

Older releases used top-level keys. Move values into the tables above. CLI overrides (`-c`, `-s` / `--socket`, extra key paths on the command line) behave the same.

**Checklist:**

1. Move `socket_path`, `key_paths`, and any vault flag into `[agent]`.
2. Add `type = "keys"` (or `"vault"` for vault mode) under `[agent]` — see [Migration from the `[agent].vault` boolean](#migration-from-the-agentvault-boolean-breaking) below if you already have `vault = true/false`.
3. Move `vault_path` into `[vault]` when you use vault mode or `sshush vault` CLI commands.
4. Rename server keys: `server_listen` → `[server].listen_port`, `server_authorized_keys` → `[server].authorized_keys`, `server_host_key` → `[server].host_key`.
5. Keep `[theme]` as-is.
6. Run `sshush reload` after editing, or restart with `sshush stop` then `eval $(sshush)`.

**Before (flat, master-era):**

```toml
socket_path = "~/.ssh/sshush.sock"
key_paths   = ["~/.ssh/id_ed25519"]

[theme]
name = "dracula"
```

**After (sectioned, keys-only agent):**

```toml
[agent]
socket_path = "~/.ssh/sshush.sock"
type        = "keys"
key_paths   = ["~/.ssh/id_ed25519"]

[theme]
name = "dracula"
```

**Before (flat with optional server):**

```toml
socket_path = "~/.ssh/sshush.sock"
key_paths   = ["~/.ssh/id_ed25519"]
# vault_path = "~/.ssh/vault.json"

server_listen          = 2222
server_authorized_keys = "~/.ssh/authorized_keys"
server_host_key        = "~/.ssh/host_key"

[theme]
name = "dracula"
```

**After (sectioned with server):**

```toml
[agent]
socket_path = "~/.ssh/sshush.sock"
type        = "keys"
key_paths   = ["~/.ssh/id_ed25519"]

# [vault]
# vault_path = "~/.ssh/vault.json"

[server]
listen_port     = 2222
authorized_keys = "~/.ssh/authorized_keys"
host_key        = "~/.ssh/host_key"

[theme]
name = "dracula"
```

For vault-only use, set `[agent].type = "vault"`, put `vault_path` under `[vault]`, and omit or adjust `key_paths` as needed.

To run the agent from `key_paths` but still point `sshush vault list` (and other vault commands) at a file, set `[agent].type = "keys"`, keep `key_paths`, and set `[vault].vault_path`. The daemon uses the keyring; vault commands use the file on disk.

### Migration from the `[agent].vault` boolean (breaking)

Older releases used `[agent].vault = true/false` plus (later) a separate `[agent].external = true/false`. Both were replaced by a single `[agent].type` string so the backend modes are mutually exclusive by construction instead of by validation. (`"windows"` was added to it later; it never had a boolean.)

| Old | New |
|-----|-----|
| `vault = false` | `type = "keys"` |
| `vault = true` | `type = "vault"` |
| `external = true` | `type = "external"` |

`[agent].type` is now required; a config still using the old `vault`/`external` booleans without `type` fails to load with a clear error telling you to migrate.

## Config Flow

```mermaid
flowchart TD
  subgraph cliFlow [CLI]
    cliStart[User runs sshush]
    cliPreRun[PersistentPreRunE]
    cliResolve[ResolveConfigPath]
    cliLoad[LoadMergedConfig]
    cliEnv[config stored on cmd.Context]
    cliStart --> cliPreRun --> cliResolve --> cliLoad --> cliEnv
  end
  subgraph daemonFlow [Daemon]
    dStart[sshushd runs]
    dResolve[ResolveDaemonConfigPath]
    dLoad[LoadConfig]
    dCheck[CheckAlreadyRunning]
    dRun[RunDaemonOnly]
    dType{"[agent].type"}
    dKeys["keys: a keyring loaded from key_paths"]
    dVault["vault: the vault at vault_path, locked"]
    dWindows["windows: no keys, relay each connection to sshush.exe"]
    dExternal["external: refuse, the agent is someone else's"]
    dStart --> dResolve --> dLoad --> dCheck --> dRun --> dType
    dType --> dKeys
    dType --> dVault
    dType --> dWindows
    dType --> dExternal
  end
```

The CLI and the daemon each read the file for themselves: `sshush start` passes the daemon the config's path, not its contents. What the daemon then serves on `socket_path` is decided by `[agent].type` alone. For where a connection goes after that, and how `"windows"` reaches the other side, see [Architecture](architecture.md#how-the-pieces-connect).

See also: [Setup](setup.md) | [TUI](tui.md)

## `[agent]`

| Option | Description | Example |
|--------|-------------|---------|
| `socket_path` | Unix socket for the agent. Required for `type = "vault"`/`"keys"`/`"windows"`. Optional for `type = "external"` — falls back to `SSH_AUTH_SOCK`, resolved fresh on every run. | `"$XDG_RUNTIME_DIR/sshush.sock"` when set, else `"~/.config/sshush/sshush.sock"` (or under `$XDG_CONFIG_HOME`) |
| `type` | Agent backend: `"keys"` (in-memory keyring from `key_paths`), `"vault"` (use `[vault].vault_path` as the backend), `"external"` (socket_path points at an agent sshush does not own), or `"windows"` (inside WSL: relay `socket_path` to the agent of the sshush on Windows). Required. | `"keys"` / `"vault"` / `"external"` / `"windows"` |
| `key_paths` | Paths to private keys to load when `type` is `"keys"` (OpenSSH, PEM, PKCS#8 or PuTTY `.ppk`; see [Key files](key-files.md)) (optional for `"vault"` if you add keys after unlock; ignored for `"external"` and `"windows"`) | `["~/.ssh/id_ed25519"]` |
| `encrypted_keys` | What the agent does at startup with a passphrase-protected file in `key_paths`, which it cannot ask about: `"prompt"` leaves it out until it is unlocked (`sshush start` asks in a terminal; otherwise `sshush unlock-key`, the TUI or the tray), `"deferred"` lists it at once and lets it sign only once unlocked, `"skip"` leaves it out without asking at start. Optional; `"prompt"` when omitted. See [Key files](key-files.md#encrypted-files-in-key_paths). | `"deferred"` |
| `search_dirs` | Extra directories to look for private keys in, on top of `~/.ssh` and the current directory: the TUI's Found Keys on the Agent tab (press `f` there to search again; the config is re-read each time) and `sshush find` (unless `--no-defaults`). Not searched recursively. `~` is expanded. Optional; a directory that is missing or cannot be read is skipped, and the TUI notes it in the status line. | `["~/keys", "/mnt/usb/ssh"]` |
| `pageant_emulation` | Windows only: the agent also answers programs that look for PuTTY's Pageant rather than an OpenSSH agent, such as MobaXterm ("Use external Pageant"), WinSCP, FileZilla and PuTTY, with the same keys. Nothing happens if another program is already acting as Pageant. It covers both Pageant's window and its named pipe. Optional; `true` when omitted, and ignored for `"external"`. See [Windows](windows.md#pageant-programs-mobaxterm-winscp-putty). | `false` |
| `cygwin_socket` | Windows only: a socket file the agent also answers on for Cygwin and MSYS2 programs, such as Git Bash's `ssh` and `git` with its bundled `ssh`, which cannot use a named pipe. Point `SSH_AUTH_SOCK` at it there; `sshush start --shell bash` prints that line. Optional; `cygwin-agent.sock` beside `config.toml` when omitted, and `""` turns it off. See [Windows](windows.md#git-bash-msys2-and-cygwin). | `"~/.ssh/agent.sock"` |
| `windows_sshush` | Only for `type = "windows"`: where `sshush.exe` is, as WSL sees it. Optional; when omitted, `sshush.exe` is found on `PATH`, which under WSL includes the Windows `PATH` unless that has been turned off. | `"/mnt/c/Tools/sshush/sshush.exe"` |
| `windows_transport` | Only for `type = "windows"`: how connections get to Windows. `"vsock"` is a Hyper-V socket (WSL2), `"mux"` one `sshush.exe` for every connection, `"exec"` an `sshush.exe` for each, and `"auto"` the first of those that works. Optional; `"auto"` when omitted. See [Windows](windows.md#how-it-gets-across). | `"mux"` |
| `hyperv_port` | Windows only: the Hyper-V socket port the agent also serves WSL2 on, from 1024 up. Optional; `47122` when omitted, and `0` turns it off. Applies when the agent next starts. See [Windows](windows.md#how-it-gets-across). | `0` |
| `default_lifetime` | Forget a key this long after it is loaded, unless it was added with a lifetime of its own. Optional; see [`[approval]`](#approval). | `"8h"` |
| `track_use` | Keep when each key was last used. Optional; `true` when omitted. See [Looking after keys](hygiene.md#details). | `false` |
| `profile` | Which of `[profiles]` the agent serves. `sshush profile use` sets it. Optional; `[vault]`'s vault when omitted. | `"work"` |
| `shell` | Syntax of the `SSH_AUTH_SOCK` line that `sshush` / `sshush start` print for `eval` or `source`: `"posix"` (`"sh"`, `"bash"` and `"zsh"` mean the same), `"fish"`, or `"powershell"` (`"pwsh"` means the same; see [Windows](windows.md)). Optional; `"posix"` when omitted. The default config sets it from the shell that first ran sshush. | `"fish"` |

Example (in-memory keyring):

```toml
[agent]
socket_path = "~/.config/sshush/sshush.sock"
type        = "keys"
key_paths   = ["~/.ssh/id_ed25519", "~/.ssh/id_rsa"]
```

Example (vault mode):

```toml
[agent]
socket_path = "~/.ssh/sshush.sock"
type        = "vault"

[vault]
vault_path = "~/.ssh/vault.json"

[theme]
name = "dracula"
```

When `type` is `"vault"`, `key_paths` is optional (you add keys with `sshush add` after unlocking). You must set either `type = "vault"` with `[vault].vault_path`, or `type = "keys"` with `key_paths` and/or `[vault].vault_path` present.

Example (external agent — sshush as a pure client of a foreign `ssh-agent`):

```toml
[agent]
type = "external"
```

`socket_path` is **optional** for `type = "external"` (required for `"vault"`/`"keys"`): a real `ssh-agent` picks a new socket path every time it starts (e.g. `/tmp/ssh-XXXXXXXXXX/agent.NNNN`), so a fixed path in config would go stale. When omitted, sshush resolves the socket from `SSH_AUTH_SOCK` fresh on every command — the normal way a shell that ran `eval $(ssh-agent)` already exposes it. Set `socket_path` explicitly instead if your external agent listens on a stable path (some system-integrated agents do).

With `type = "external"`, `sshush list`/`add`/`remove`/`lock`/`unlock` work against whatever agent is listening at `socket_path` (or `SSH_AUTH_SOCK`), but `sshush start`, `stop`, and `reload` refuse to start, stop, or restart anything there — start your own agent yourself.

The external agent can be another `sshushd`: one in a different environment, reached through a relay. What it is comes from the agent, not from this file, so if it is a vault then `sshush vault …`, the transparent unlock and the TUI's Vault tab all work against it with no `[vault].vault_path` here.

Example (inside WSL — use the agent of the sshush on Windows):

```toml
[agent]
type = "windows"
socket_path = "~/.ssh/sshush-windows.sock"
```

With `type = "windows"` the daemon in the distro holds no keys: it listens on `socket_path` and relays every connection to the agent that sshush runs on Windows, so both sides share one vault and one unlock. `sshush start` starts the relay, and the daemon on Windows too if it is not running; `stop` and `reload` act on the relay only. See [Windows](windows.md#using-it-from-wsl).

CLI overrides: `-s` / `--socket` overrides `[agent].socket_path`; `--shell` (on `sshush` and `sshush start`) overrides `[agent].shell`.

### `[[agent.rules]]`

The hosts a key is offered to. `key` is its fingerprint, its comment or the path of its file, and `hosts` names or patterns. Rules come before the hosts a vault keeps, and a change to them needs no reload. `sshush hosts` edits them; see [Servers, GitHub and git](developer.md#which-hosts-a-key-is-offered-to).

```toml
[[agent.rules]]
key   = "work"
hosts = ["github.com", "*.corp.example"]
```

### Keys' details

`track_use = false` in `[agent]` has the agent not keep when each key was last used. It is true when left out, and the times are not encrypted; see [Looking after keys](hygiene.md#details).

## `[profiles]`

Vaults to have the agent serve in place of `[vault]`'s. `[agent].profile` is the one it serves, which `sshush profile use` sets. See [Profiles](hygiene.md#profiles).

| Option | Description |
|--------|-------------|
| `vault_path` | The profile's vault file. Required |
| `socket_path` | The endpoint of an agent of its own, in shells where `SSHUSH_PROFILE` names the profile. Optional |

```toml
[profiles.work]
vault_path = "~/.config/sshush/work.vault.json"
```

## `[vault]`

| Option | Description | Example |
|--------|-------------|---------|
| `vault_path` | Path to the vault file (plaintext JSON; private keys stored encrypted per-identity). Required when `[agent].type` is `"vault"`; optional otherwise (for `sshush vault` CLI while the agent uses `key_paths`) | `"~/.ssh/vault.json"` |

When `[agent].type` is not `"vault"`, `[vault].vault_path` is optional and used only by `sshush vault` subcommands. The daemon ignores it and loads from `key_paths` instead.

## `[log]`

The agent records what it is asked to do: which program asked, the way it reached the agent, the key, and how it went. Read it with `sshush logs`, follow it with `sshush logs -f`, or use the TUI's or tray's Activity page. Every key is optional. Changes to the file apply when the agent restarts. The tray can also change the level while the agent runs, which is always recorded, even when that turns the log off.

| Option | Description | Default |
|--------|-------------|---------|
| `level` | `"info"` records signatures, keys added, removed, loaded and unloaded, locking and unlocking. `"debug"` adds listings, extension calls, and connections opening and closing. `"off"` records nothing | `"info"` |
| `file` | Where it goes. A relative path is from the config file's directory | `~/.config/sshush/agent.log` |
| `max_size_mb` | Size the file is rotated at: it becomes `agent.log.1`, the one before that `agent.log.2`, and so on | `10` |
| `keep` | How many rotated files are kept | `3` |
| `list_requests` | Also record key listings at `"info"`. ssh makes one for every connection | `false` |
| `event_log` | Also write to the Windows Event Log: Application, source `sshush`. The source is not registered, as that needs an administrator, so Event Viewer adds a line saying it has no description | `false` |

```sh
sshush logs                            # the last 50 events
sshush logs -f                         # and what comes next
sshush logs --since 1h --via wsl       # what came from WSL in the last hour
sshush logs --key SHA256:AbC… --json   # one key's events, as JSON lines
```

What is signed, signatures, passphrases and private keys are never recorded. Key comments and fingerprints, program paths and account names are. The file and its rotated copies are readable only by you. The tray's own polling is left out at every level.

`via` is `pipe`, `unix`, `pageant`, `cygwin`, `wsl` or `forwarded`. `host` is the fingerprint of the server's host key, when OpenSSH 8.9 or later gave it, and `name` (`host_name` in JSON) what your `known_hosts` calls that host, unless its names are hashed. A program in WSL is named when the sshush there and the one on Windows are both recent enough; otherwise it shows as `wsl` with no program, or as `sshush.exe`.

In WSL with `type = "windows"`, `sshush logs` shows what the Windows agent remembers (its last 500 events), as the file is on the Windows side.

## `[approval]`

Asks you before a program uses a key. Off unless you turn it on, apart from keys that say themselves that they must be asked about. Changes apply when the agent restarts.

| Option | Values | Default |
|--------|--------|---------|
| `mode` | `off`; `new-app` (ask the first time each program uses each key); `every-use` | `off` |
| `method` | `click`; `hello` (Windows only: Windows Hello also verifies you) | `click` |
| `remember` | how long an answer holds that does not say: `once`, `15m`, `1h`, `until-lock` | `until-lock` |
| `headless` | what happens while nothing is running that can ask: `deny`, `allow` | `deny` |

The tray, the TUI and `sshush approve --watch` ask, whichever are running. A request that is not answered in 30 seconds is denied, as is one while 8 others wait. Through the Pageant window, other Pageant programs wait while one is being asked about.

- **What a remembered answer covers**: one key, for one program started by the same chain of programs (`ssh.exe ← git.exe ← Code.exe`), as nearly anything can run `ssh`. A program whose file has changed is asked about again. "Any program" covers every program on the machine, but never a forwarded connection.
- **When it ends**: when its time is up, when the agent is locked or stops, and when the screen locks, you switch user, or the computer sleeps. `sshush grants` lists what is remembered, and `sshush grants --revoke` takes it back.
- **Per key**: `ssh-add -c` or `sshush add -C` asks before every use of the key, whatever `mode` is, and remembers nothing. (`-c` is `--config` in sshush.) `sshush policy` changes that for a loaded key, and says what becomes of requests over a forwarded connection: `--forward allow|deny|ask`, and `--host` for the only host keys it may sign in to. A vault keeps these; in keys mode they last until the agent stops. Such keys are refused while nothing can ask, even with `headless = "allow"`.
- **Forwarding** is known only where OpenSSH (8.9 and later) announces it.

**What it protects against.** It stops keys being used without your knowing, by a program or a host that just asks the agent. A program you allow can go on using the key for as long as you said. It is not a barrier against malware that runs as you and knows sshush: that can run `sshush approve` itself. With `method = "hello"` it cannot, as the agent itself has Windows Hello verify you, but it could still edit this file, or change a key's policy. The tray's dialog takes no answer injected by another program; the on-screen keyboard and other assistive input count as that too, and `sshush approve` takes their place.

`[agent].default_lifetime` (such as `"8h"`) forgets a key that long after it is loaded, unless it was added with a lifetime of its own. It counts for `key_paths` too. In a vault it applies to keys loaded for the session only, and unloads them: they stay in the vault.

`[approval].skip_touch = true` leaves asking about a key in a security key to the security key (see [Hardware keys](hardware-keys.md)). The default is `false`.

## `[[hardware]]`

The smartcards whose keys the agent offers. Each has `kind = "cng-cert"` and either `thumbprint` or `auto = true`. See [Hardware keys](hardware-keys.md#smartcards).

## `[lock]`

When the agent locks its vault by itself. It never does unless told to. The daemon does the locking, so it holds with no tray or terminal open. `sshush reload` applies a change, and the tray's Vault page applies its own at once.

| Option | Meaning | Default |
|--------|---------|---------|
| `on_session_lock` | lock when the screen locks, or you switch user or disconnect | `false` |
| `on_sleep` | lock when the computer goes to sleep | `false` |
| `idle_minutes` | lock after so many minutes without keyboard or mouse input; `0` is never | `0` |
| `max_unlocked` | lock so long after the vault was unlocked, such as `"12h"`; `"0"` is never | `"0"` |

A time limit is noticed up to 20 seconds late. A keys-mode agent has no passphrase to be unlocked with again, so it is not locked; as with a vault, what was [approved](#approval) is forgotten.

- **Windows** tells the daemon of all of these, before the PC sleeps.
- **Linux** goes by systemd-logind, over D-Bus: the session locking, sleep, and the session being idle, which begins when your desktop says so. Without logind only `max_unlocked` works.
- **macOS**: a locked screen is noticed within 5 seconds, and sleep on waking.

Inside WSL with `type = "windows"`, the agent on Windows goes by the config there.

## `[tray]`

What the Windows tray does. **General**, **Shortcuts** and **Connections** on its Settings page change these, and a change made in the file takes effect within a few seconds. What else the tray keeps, such as where its window was, is in the registry.

| Option | Meaning | Default |
|--------|---------|---------|
| `hotkey_lock`, `hotkey_unlock` | keys that lock the vault or ask to unlock it, whichever program is in front, such as `"win+alt+l"`: at least two of `win`, `ctrl`, `alt` and `shift` (or `win` and a function key), and a letter, digit or `f1` to `f11` | none |
| `terminal` | what the **Connections** tab opens `ssh` in: `"wt"`, `"conhost"`, or `"custom:"` and a command with `%h` where the host goes, or `%c` where the whole command goes. WSL hosts, and MobaXterm sessions opened with `ssh`, need `%c`. The command is run as it is, without a shell | Windows Terminal if installed, else `conhost` |
| `putty_sessions` | list PuTTY's saved sessions on the **Connections** tab too | `false` |
| `mobaxterm_sessions` | list MobaXterm's SSH sessions there too, from `MobaXterm.ini` in `%APPDATA%\MobaXterm`, or beside a portable `MobaXterm.exe` on `PATH` | `false` |
| `mobaxterm_open` | how a MobaXterm session opens: left out, in MobaXterm (`MobaXterm.exe -bookmark`), which uses this agent only when set to use external Pageant; `"ssh"`, with Windows' `ssh` in `terminal`, given the session's user, port, key, X11, compression, agent forwarding, jump hosts, proxy command and remote command. What `ssh` has no way to take, such as a SOCKS proxy or a PuTTY key file, is left out, and the tray says so | MobaXterm |
| `wsl_hosts` | list the hosts in the `~/.ssh/config` of each WSL distro set up to use this agent (`sshush wsl setup`; see [Windows](windows.md)) there too. Each opens `ssh` in its distro, with the distro's own config. A distro is read only while it runs; while it is stopped, what it had last is listed | `false` |
| `check_updates` | ask GitHub once a day for a newer release. A Microsoft Store install never does | `false` |
| `flash_on_use` | flash the icon when a key is used | `false` |

## `[server]`

The TCP SSH server runs in a **separate daemon process** (not inside the agent). Start it with `sshush server` (or `sshush serve`), stop it with `sshush server stop`. It uses the same config file; no second config. It is **off until you enable it** — see [Enabling the server](#enabling-the-server).

| Option | Description | Example |
|--------|-------------|---------|
| `listen_port` | TCP port (integer). Unset or `0` = server off, the default; setting it is what enables the server | `2222` |
| `authorized_keys` | Path to authorized_keys file; empty = use keys from the agent (and vault when vault mode is on) | `"~/.ssh/authorized_keys"` |
| `host_key` | Path to host private key file; empty = `~/.config/sshush/server_host_ed25519` (under `$XDG_CONFIG_HOME` when set), created on first start | `"~/.ssh/sshush_host_ed25519"` |
| `shell` | Shell sessions run, as a path or a name on `PATH`; empty = the daemon's `$SHELL`, then `/bin/bash`, then `/bin/sh` | `"/bin/zsh"` |
| `password_auth` | `true` lets clients sign in with the vault's passphrase as well as a key; needs `[vault].vault_path`. Default `false` | `true` |
| `log_file` | Where the server logs connections, sign-ins, sessions and refusals; empty = `$XDG_STATE_HOME/sshush/server.log` when that is set, else `~/.config/sshush/server.log` (see [Logging](#logging)) | `"~/logs/sshush-server.log"` |
| `log_level` | `"info"` logs every connection, sign-in attempt, session and refusal; `"debug"` adds the commands sessions run and requests refused quietly. Default `"info"` | `"debug"` |

Paths support `~` expansion.

### Enabling the server

**The server is off until you turn it on.** Whoever signs in gets a shell as you, so starting it is left as a deliberate edit to your config: nothing runs the server until `[server].listen_port` is set.

The config sshush generates (on first run, or with `sshush generate config`) lists every `[server]` option, all commented out. Above each is a line saying what happens while it stays commented out:

```toml
# [server]
# The SSH server is off until you enable it: whoever signs in gets a shell as you,
# so turning it on should be a deliberate choice. To enable it, uncomment [server]
# and listen_port, then run 'sshush server'. Every other key is optional, and the
# comment above it says what happens while it stays commented out.
#
# TCP port to listen on. Unset or 0 keeps the server off.
# listen_port = 2222
#
# File of keys allowed to sign in. Unset: any key the running agent holds.
# authorized_keys = "~/.ssh/authorized_keys"
#
# The server's host key, created on first start if missing. Unset: this path.
# host_key = "~/.config/sshush/server_host_ed25519"
#
# Shell sessions run, as a path or a name on PATH. Unset: the server daemon's
# $SHELL, then /bin/bash, then /bin/sh.
# shell = "/bin/zsh"
#
# Also accept the vault's passphrase as an SSH password. Needs [vault].vault_path,
# and checking a password never unlocks the agent. Unset: false.
# password_auth = false
#
# File the server logs every connection, sign-in attempt and session to. Read it
# with 'sshush server logs'. Unset: this path.
# log_file = "~/.config/sshush/server.log"
#
# How much to log. "info" records every connection, sign-in attempt and session;
# "debug" adds the commands sessions run and requests refused quietly. Unset: "info".
# log_level = "info"
```

To enable the server, uncomment `[server]` and `listen_port`, then run `sshush server`:

```toml
[server]
listen_port = 2222
```

The other options can stay commented out until you want something other than the default.

Run `sshush server` before that and it does not start. It prints a warning naming the lines to change, then exits with status 1. `sshush server status` prints the same warning:

```text
SSH server is not enabled ([server].listen_port is unset or 0).
~/.config/sshush/config.toml:13: uncomment [server]
~/.config/sshush/config.toml:20: uncomment listen_port = 2222
Then run 'sshush server'.
```

The lines named are the ones in your file as it stands:
- a `listen_port` commented out inside a live `[server]` table: uncomment that line
- `listen_port = 0`: set a port on that line
- a `[server]` table with no `listen_port`: add one under its header
- no `[server]` table at all: add one

### Authorizing keys

With `authorized_keys` set, the file is read once at startup, and changing it needs a `sshush server stop` and `sshush server`.

With it unset, the server asks the agent on every connection. That has two consequences worth knowing:

- **The server can start before the agent.** It says so, and authorizes nobody until the agent is up — then picks it up on the next connection, with no restart.
- **`sshush reload`, `stop`/`start`, or an agent crash are survivable.** The server has no connection to lose, so a replaced agent is simply the one it asks next time.

`sshush server status` shows which of the two is in use and whether the agent is reachable.

### Password authentication

Set `password_auth = true` to let a client sign in with your vault's master passphrase instead of a key — from a machine that has none of yours loaded:

```toml
[vault]
vault_path = "~/.config/sshush/vault.json"

[server]
listen_port = 2222
password_auth = true
```

```bash
ssh -p 2222 -o PreferredAuthentications=password host
```

- **It checks the passphrase; it does not unlock anything.** The server reads the vault file, verifies the passphrase the way `sshush unlock` would, and throws the derived key away. The agent is never asked, so a locked agent stays locked — run `sshush unlock` inside the session if you need your keys there.
- **It needs an initialized vault.** `sshush server` refuses to start with `password_auth` on and no `[vault].vault_path`, or with a vault that has not been through `sshush vault init`. It works with any `[agent].type`, and with no agent running at all.
- **Guessing is slowed down.** Every wrong password costs the client a second. Five in a row from one address lock that address out of password authentication for a minute — the right passphrase is refused too while it lasts. At most two passphrase checks run at once, since each is a deliberately expensive key derivation. None of this touches public-key authentication.

It is off by default, and public keys keep working either way. Anyone who has the passphrase gets a shell as you, so turn it on only where you would expose that passphrase to the network, and prefer keys wherever you have them. `sshush server status` shows whether it is on.

### Host key

The server needs a stable identity, or every client that has connected before gets OpenSSH's host-key-changed warning on the next start. So the host key is a file, kept across restarts:

- With no `host_key` set, the server uses `~/.config/sshush/server_host_ed25519` (`$XDG_CONFIG_HOME/sshush/...` when that is set) and creates an ed25519 key there, mode `600`, the first time it starts. Nothing to set up.
- Set `host_key` to put it somewhere else — a path you already manage, or one shared between machines behind the same address. That file is created too if it does not exist yet, so `ssh-keygen` beforehand is optional.

The key lives in the config directory rather than the runtime directory on purpose: a host key under `$XDG_RUNTIME_DIR` would not survive a reboot, which is the problem it exists to solve.

`sshush server status` prints the path and the key's SHA256 fingerprint, in the same form `ssh` shows when asking about an unknown host, so you can compare the two rather than trusting the prompt.

### What a session gets

Connecting lands you in an interactive shell on the host, on a pty:

```bash
ssh -p 2222 host
```

The shell is `[server].shell` when that is set, and otherwise `$SHELL` as the server daemon inherited it, falling back to `/bin/bash` and then `/bin/sh`. A `shell` that cannot be found stops `sshush server` from starting, rather than failing every connection. It starts as a login shell, as with sshd, so it reads `~/.profile` (or `~/.bash_profile`, `~/.zprofile`, …) and not only the interactive rc file. `TERM` is taken from the client, terminal resizes are passed through, and the shell's exit code becomes the session's. Disconnecting hangs up the shell's process group, which takes the shell and whatever it runs in the foreground with it. A background job of a shell with job control (`cmd &` in dash) sits in a process group of its own and can outlive the session; bash and zsh hang up their own jobs as they exit.

The session's environment is the daemon's own plus what sshd would set: `SSH_CLIENT`, `SSH_CONNECTION` and, on a pty, `SSH_TTY` describe this connection, and `SHELL` names the shell. `USER`, `LOGNAME` and `HOME` are filled in if the daemon was started without them. Variables the client sends (`SendEnv`) are ignored, and `/etc/environment` is not read: the daemon runs as you, and already inherits the environment your own login set up.

**Every authorized key gets a shell as the user running `sshushd`.** There is no per-key OS identity and no restricted mode: the server is single-user by design, so treat `[server].authorized_keys` (or the keys in your agent) as the full list of people you would hand that account to.

Connecting with a command runs that instead, handed to the shell as `$SHELL -c <command>` the way sshd does it, so pipes, globs and quoting behave as they would locally:

```bash
ssh -p 2222 host 'ls | wc -l'
```

A command gets a pty only when asked for one (`ssh -t`); otherwise its stdout and stderr come back separately and your stdin is relayed to it. Its exit code becomes the session's. The session ends once the command and anything still holding its output have finished — so, as with sshd, a background job left writing to the session keeps it open. Redirect its output (`nohup cmd >/dev/null 2>&1 &`) to leave it running on its own.

Everything else is refused promptly rather than by hanging:

- **Port forwarding** (`-L`, `-D`, `-W`) is refused with a message the client prints: `open failed: administratively prohibited: sshush server does not support port forwarding`. Remote forwards (`-R`) are refused too, though the protocol gives that refusal no room for a reason.
- **`sftp`**, and so plain `scp`, which runs over it, fails with `subsystem request failed`.
- **Agent forwarding** (`-A`) is not provided. The protocol lets the request succeed, but no agent is ever forwarded: the session sees whatever `SSH_AUTH_SOCK` the daemon itself started with, if any.

### Logging

The server logs what it does to a file, one record per line in Go slog's `key=value` text format, so `grep` and any logfmt tool can pick out fields.

- **Location:** `$XDG_STATE_HOME/sshush/server.log` when `XDG_STATE_HOME` is set, otherwise `~/.config/sshush/server.log` beside the host key. Set `log_file` to put it somewhere else.
- **Reading it:** `sshush server logs` prints the end of it (`-n` for how many lines, `0` for all), and `sshush server logs -f` follows it as records are written. `sshush server status` shows where it is.

A sample:

```text
time=2026-09-11T19:55:28.283+01:00 level=INFO msg="server starting" version="sshushd 0.1.0 (go1.27.0 darwin/arm64)" pid=60922 authorized_keys=/Users/you/.ssh/authorized_keys password_vault=/Users/you/.config/sshush/vault.json
time=2026-09-11T19:55:28.284+01:00 level=INFO msg="server listening" addr=[::]:2222 host_key_path=/Users/you/.config/sshush/server_host_ed25519 host_key=SHA256:jfofgAYUo/bM4gedKe7Uyu89rj3mUOMLsbDYwittjec auth_methods=publickey,password shell=/bin/zsh
time=2026-09-11T19:57:41.292+01:00 level=INFO msg="connection opened" remote=203.0.113.5:55749 local=192.0.2.10:2222
time=2026-09-11T19:57:41.297+01:00 level=INFO msg="auth methods offered" user=you remote=203.0.113.5:55749 methods=publickey,password
time=2026-09-11T19:57:41.299+01:00 level=INFO msg="auth accepted" method=publickey user=you remote=203.0.113.5:55749 key_type=ssh-ed25519 fingerprint=SHA256:7oa7tTS2KNabYCyo9Q1wrSTd+HIcCpibZ+kBLQHIvc4
time=2026-09-11T19:57:41.301+01:00 level=INFO msg="session started" kind=shell user=you remote=203.0.113.5:55749 tty=/dev/ttys001
time=2026-09-11T19:58:02.344+01:00 level=INFO msg="port forwarding refused" user=you remote=203.0.113.5:55749 destination=127.0.0.1:5432
time=2026-09-11T20:10:09.309+01:00 level=INFO msg="session closed" user=you remote=203.0.113.5:55749 exit_status=0
time=2026-09-11T20:10:09.310+01:00 level=INFO msg="connection closed" remote=203.0.113.5:55749 user=you authenticated=true duration=12m28.018s
time=2026-09-11T20:14:30.145+01:00 level=INFO msg="connection opened" remote=198.51.100.7:40112 local=192.0.2.10:2222
time=2026-09-11T20:14:30.153+01:00 level=INFO msg="auth methods offered" user=root remote=198.51.100.7:40112 methods=publickey,password
time=2026-09-11T20:14:31.272+01:00 level=INFO msg="auth failed" method=password user=root remote=198.51.100.7:40112 methods_offered=publickey,password
time=2026-09-11T20:14:31.274+01:00 level=INFO msg="connection closed" remote=198.51.100.7:40112 user=root authenticated=false duration=1.128s
time=2026-09-11T20:14:35.680+01:00 level=INFO msg="auth failed" method=password user=root remote=198.51.100.7:40120 methods_offered=publickey,password
time=2026-09-11T20:14:35.681+01:00 level=WARN msg="password lockout" host=198.51.100.7 failures=5 duration=1m0s
time=2026-09-11T21:02:44.740+01:00 level=INFO msg="server stopping" signal=terminated
```

The records at the default `log_level = "info"`, by `msg`:

| `msg` | Logged when | Fields |
|-------|-------------|--------|
| `server starting`, `server listening` | the server starts | `version`, `pid`, how keys are checked (`authorized_keys` or `agent_socket`), `password_vault` when passwords are on; `addr`, `host_key`, `auth_methods`, `shell` |
| `server stopping` | `sshush server stop` ends it | `signal` |
| `connection opened`, `connection closed` | any connection | `remote`, `local`; then `user`, `authenticated`, `duration`, and a `reason` when a handshake failed or ran out of attempts |
| `auth methods offered` | a client asks what it may use | `user`, `remote`, `methods` |
| `auth accepted`, `auth failed` | each sign-in attempt | `method`, `user`, `remote`; `key_type` and `fingerprint` for public keys; `reason` when a password was refused without being checked (`address locked out`); `methods_offered` after a failure |
| `password lockout` (WARN) | an address is locked out of password authentication | `host`, `failures`, `duration` |
| `session started`, `session closed` | each session | `kind` (`shell` or `command`), `user`, `remote`, `tty` on a terminal; `exit_status` |
| `port forwarding refused`, `remote port forwarding refused`, `socket forwarding refused`, `subsystem refused`, `channel refused` | anything refused | `user`, `remote`, and what was asked for: `destination`, `bind`, `subsystem` or `type` |

A few things worth knowing when reading it:
- **A bare connect-and-close** logs as `connection closed` with `authenticated=false` and no `user`. That includes the port check `sshush server status` makes.
- **Fingerprints** are in the form `ssh-keygen -lf key.pub` prints, so you can compare the two.
- **`user`** is whatever name the client sent. It changes nothing: every session runs as the user running `sshushd`.

`log_level = "debug"` adds `session details` (the shell a session runs and its `command`) and `global request refused` for requests clients send routinely, such as keepalives. Commands are left out at `info` because they can carry secrets.

A few things protect the log itself:
- **No forged records.** Values are quoted and escaped where they need to be, so anything a client sends — a user name, a subsystem, a forwarding destination — stays inside its own field, on its own line.
- **Permissions.** The file is created mode `600`, in a mode-`700` directory.
- **Size.** Past 10 MiB the log is rotated: renamed with a timestamp (`server-2026-09-11T19-55-28.283.log`) and compressed. The three most recent rotated copies are kept, so the log takes about 10 MiB plus those.

## Vault

When `[agent].type` is `"vault"` and `[vault].vault_path` points to a vault file, the daemon uses that file instead of loading keys only from `key_paths`. The vault is a single plaintext JSON file (e.g. `vault.json`) so you can inspect its structure; private key material is stored as encrypted blobs per-identity. The master key is derived from your passphrase and is wiped when you run `sshush lock`.

**One-time setup:**

1. Set `[agent].type = "vault"` and `[vault].vault_path` (e.g. `"~/.ssh/vault.json"`). If you give a directory, `vault.json` is used inside it.
2. Run `sshush vault init` (optionally `--vault-path ...` if not using config). Set and confirm a passphrase; a 24-word recovery phrase is generated by default (also written as `recovery.txt` next to the vault). Pass `--no-recovery` to skip.

**Master passphrase policy** (applies only at `vault init`, not when unlocking):

- The passphrase must be non-empty (whitespace-only is rejected).
- Minimum length is 8 characters (UTF-8 runes); additional rules (uppercase, lowercase, digits, ASCII specials) are defined in code as `DefaultPassphrasePolicy` in `internal/vault/passphrase_policy.go` and can be tightened over time.
- Unlock (`sshush start`, `sshush unlock`, recovery flow) does not re-check this policy so existing vaults keep working with passphrases created under older rules.

Strength checks are policy-based (length and character classes), not a statistical entropy estimate.

**Daily use:**

1. Start the agent: `sshush start` (you will be prompted for the passphrase to unlock the vault once per daemon session).
2. Add keys with `sshush add ~/.ssh/id_ed25519` or `sshush vault add ~/.ssh/id_ed25519`. When the agent is a vault, both send the key to the agent, which encrypts it and stores it in the vault file; `vault add` also refuses an agent that is not a vault, so it fails clearly if vault mode is off. See [Vault](vault.md#vault-add).
3. Lock when done: `sshush lock`. While locked, the agent reports **no** identities (same as OpenSSH agent when locked). Unlock again with `sshush unlock`; if the vault is already unlocked, `sshush unlock` prints that and does not prompt for a passphrase.

If you start the daemon **without** vault mode, it uses the in-memory keyring and keys are never written to a vault file. To use the vault you must have `[agent].type = "vault"`, `[vault].vault_path` set, have run `vault init` once, and add keys with `sshush add` after unlocking.

If `ssh` still authenticates after lock, check that `SSH_AUTH_SOCK` points at sshush and that OpenSSH is not using another key via `IdentityFile` or a second agent (see `ssh -v`). Use `IdentitiesOnly` and agent-only identity settings if you need strict agent-only auth.

## Theme

Optional `[theme]` section controls colours for CLI and TUI. You can use a preset name or custom hex colours.

| Option | Description | Example |
|--------|-------------|---------|
| `no_color` | Disable colours and fancy output (plain ASCII). Also via `--no-color` flag or `NO_COLOR` env var. | `true` / `false` |

**Preset** (name takes precedence over any hex keys):

```toml
[theme]
name = "dracula"
```

**Custom colours** (any subset; missing keys use the default theme):

```toml
[theme]
text    = "#585858"
focus   = "#7EE787"
accent  = "#F472B6"
error   = "#F87171"
warning = "#F2E94E"
```

**Preset names:** `default`, `dracula`, `nord`, `solarized-dark`, `catppuccin-latte`, `catppuccin-mocha`.

Set theme from the CLI: `sshush theme show`, `sshush theme list`, `sshush theme set dracula`, or `sshush theme set --accent "#FF0000"`. In the TUI, press **t** to open the theme picker (bottom of screen); use **up/down** to preview, **s** to save to config, **esc** to cancel.

## Reload Behavior

`sshush reload` reconciles the running agent to the config file:

- Keys in `[agent].key_paths` that are not loaded are **added**
- Keys currently in the agent that are **not** in `key_paths` are **removed**
- Agent state is reset to match the config file

If `[agent].socket_path` changes in config, `reload` restarts the daemon with the new socket.

If the config names another vault than the one the agent serves, because `[agent].profile` or `vault_path` changed, `reload` locks that and restarts the daemon with the other. No key is removed from either.

All of that is for an agent this config describes, `type = "keys"` or `"vault"`. Where the agent lives somewhere else, `key_paths` says nothing about what it should hold, and reconciling against it would remove every key the agent has, which from a vault is deleting them. So there reload leaves the keys alone:

- **`type = "windows"`**: restarts the relay in the distro, so it picks up `socket_path`, `windows_sshush` and `windows_transport`. The agent on Windows is reloaded from Windows.
- **`type = "external"`**: refuses, whether or not the agent answers.

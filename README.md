# sshush

[![tests](https://github.com/ollykeran/sshush/actions/workflows/test.yml/badge.svg)](https://github.com/ollykeran/sshush/actions/workflows/test.yml)
[![build](https://github.com/ollykeran/sshush/actions/workflows/build.yml/badge.svg)](https://github.com/ollykeran/sshush/actions/workflows/build.yml)
[![lint](https://github.com/ollykeran/sshush/actions/workflows/lint.yml/badge.svg)](https://github.com/ollykeran/sshush/actions/workflows/lint.yml)

OpenSSH compatible agent over a Unix socket, or a named pipe on Windows (`SSH_AUTH_SOCK`, same agent protocol as `ssh-agent`), with a TUI, themes, and a config file. I wanted the agent to stay out of the way for normal `ssh` use but still be easy to inspect and reload from dotfiles, without piling on shell wrapper scripts. Optional passphrase vault stores derived keys in one file.

## Compared to `ssh-agent`

Stock agent is minimal: good for some workflows, easy to make invisible. sshush adds a `config.toml` with `sshush reload` to match the live agent to that file, plus `sshush tui` and a styled CLI. Optional vault and lock/unlock for encrypted at-rest key material in one place, instead of only relying on file permissions. Everything else: Unix socket, `ssh-add` / `ssh` work as usual.

**Tradeoff:** more surface area than a stock agent, so keep an eye on [issues](https://github.com/ollykeran/sshush/issues) if something surprises you on your OS or shell.

## Compared to other Windows agents

| | sshush | Windows ssh-agent | Pageant | 1Password | KeeAgent |
|---|---|---|---|---|---|
| `ssh.exe` and Git with no setup (OpenSSH pipe) | yes | yes | no: `IdentityAgent` [^1] | yes | yes |
| PuTTY, WinSCP (Pageant) | yes | no | yes | no | yes |
| Git Bash's own `ssh` | yes | no | no | no: use `ssh.exe` | yes |
| WSL | yes, built in | needs a relay | needs a relay | through `ssh.exe` | needs a relay |
| Vault that locks | yes | no | no [^2] | yes | yes (KeePass) |
| Keys encrypted at rest | yes, in a vault | yes, for your account | as your `.ppk` files are | yes | yes |
| Asks before a key is used | yes | no | no | yes | yes |
| Log of which program used which key | yes | no | no | partly | no |
| Unlock with Windows Hello | yes | no | no | yes | with a plugin |
| Certificates | yes | yes | yes | no | partly |
| FIDO2 (`-sk`) keys | yes | yes | no | no | no |
| TPM-held keys | yes | no | no | no | no |
| PPK import | yes | no | reads them | no | reads them |
| Command line | yes | `ssh-add` | no | `op` | no |
| Terminal UI | yes | no | no | no | no |
| Signed | from the Microsoft Store | yes | yes | yes | no |
| Open source | yes | yes | yes | no | yes |

As far as we know in November 2026: the other columns come from those programs' documentation, not from tests of ours. [Corrections are welcome](https://github.com/ollykeran/sshush/issues). Moving from one of them? See the guides for [Windows' ssh-agent](docs/migrate-from-windows-ssh-agent.md), [Pageant](docs/migrate-from-pageant.md) and [1Password](docs/migrate-from-1password.md).

[^1]: Pageant can write a config file for it (`--openssh-config`).
[^2]: It can forget a key's decrypted form until its passphrase is given again.

## Demo

**Windows tray:** the agent, its keys and vault, what used them, and a question before they are used

![The tray's Keys, Vault, Activity, Known hosts and Settings pages](demos/tray.gif)

![The tray asks before ssh.exe, started by git.exe, uses a key](demos/tray/approval.png)

More on [the tray](docs/windows.md#the-tray).

**CLI:** `eval $(sshush)`, then list/add/selftest

![CLI demo](demos/cli-basics.gif)

**TUI:** `sshush tui`

![TUI demo](demos/tui-basics.gif)

**Vault:** keys encrypted in one file, locked and unlocked with one passphrase

![Vault demo](demos/vault.gif)

## Quick Start

```sh
eval $(sshush)
```

Starts the daemon if needed, loads keys from config, sets `SSH_AUTH_SOCK`. For shell rc and edge cases, see [Setup guide](docs/setup.md).

## Features

- **Agent**: start/stop, add/remove, list, reload from config, Unix socket (`SSH_AUTH_SOCK`).
- **Keys**: create, edit comment, find, export (public key, OpenSSH or PuTTY .ppk), validate. Key files may be OpenSSH, PEM, PKCS#8 or PuTTY .ppk, with or without a passphrase, which is asked for where you run the command, as with `ssh-add`. See [docs/key-files.md](docs/key-files.md). Editing a key's comment (`sshush edit`, or the TUI's `e` key on a loaded agent key) also updates its `.pub` companion file when one exists alongside the private key, so the two stay in sync.
- **Selftest**: `sshush selftest` checks agent connectivity — env, socket, key list, and signing. `sshush selftest --extended` (`-x`) also logs in over SSH to a temporary sshush server on 127.0.0.1, proving the agent can complete a real login.
- **Doctor**: `sshush doctor` finds what keeps ssh from using sshush (another agent, an ssh that cannot reach it, a variable that points elsewhere) and offers to fix it. Coming from [Windows' ssh-agent](docs/migrate-from-windows-ssh-agent.md), [Pageant](docs/migrate-from-pageant.md) or [1Password](docs/migrate-from-1password.md)?
- **TUI**: `sshush tui` for interactive key management. The Agent tab offers keys found in `~/.ssh`, the current directory and any `[agent].search_dirs`; press `f` to search again.
- **Vault**: Encrypted on-disk key store with lock/unlock and recovery. See [docs/vault.md](docs/vault.md).
- **SSH server**: Optional TCP SSH server (`sshush server`) serving an interactive shell and remote commands to authorized keys, or to your vault passphrase. Off until you set `[server].listen_port`. See [Config Reference](docs/config.md) `[server]` section.
- **Key hygiene and profiles**: tags, notes and last use for each key, an audit, replacing keys, a vault for each of work and home, and a vault that can be in a synced folder. See [docs/hygiene.md](docs/hygiene.md).
- **Approval**: optionally asks before a program uses a key, naming the program, what started it and, where OpenSSH says, the host. See [docs/config.md](docs/config.md#approval).
- **Activity log**: what the agent was asked to do, by which program and with which key, in `sshush logs`, the TUI and the tray. See [docs/config.md](docs/config.md#log).
- **Hardware keys**: on Windows, keys in a security key (FIDO2), the TPM or a smartcard. See [docs/hardware-keys.md](docs/hardware-keys.md).
- **Certificates and constraints**: OpenSSH certificates, `ssh-add -c`, `-t` and `-h`, with key files or a vault. See [docs/key-files.md](docs/key-files.md#certificates).
- **Servers, GitHub and git**: offer each host only its own keys, deploy keys, add them to GitHub or GitLab, and sign commits. See [docs/developer.md](docs/developer.md).
- **Auto-lock**: the agent can lock the vault when the screen locks, the computer sleeps, or you have been away. See [docs/config.md](docs/config.md#lock).
- **Windows Hello**: unlock the vault with your face, fingerprint or PIN. See [docs/windows.md](docs/windows.md#windows-hello).
- **Windows and WSL**: runs natively on Windows for `ssh.exe` and PowerShell, with a tray for the agent and its keys, and a WSL distro can use that same agent, so one vault and one unlock cover both. See [docs/windows.md](docs/windows.md).
- **Reload**: `sshush reload` drops keys not in `config.toml` and adds new ones; changing `[agent].socket_path` can restart the daemon.
- **First run**: with no config, writes defaults under `$XDG_CONFIG_HOME/sshush` (or `~/.config/sshush`), discovers keys, picks a stable socket path. Regenerate the default file with `sshush generate config` (`--force` to overwrite).

## Common commands

| | |
| --- | --- |
| `eval $(sshush)` or `sshush start` | start daemon, export `SSH_AUTH_SOCK` |
| `sshush stop` | stop daemon |
| `sshush list` / `add` / `remove` | manage loaded keys (`list -v` shows certificates, constraints and when each was used; `add --cert` attaches a certificate) |
| `sshush reload` | match agent to `config.toml` |
| `sshush tui` | interactive UI |
| `sshush create` / `edit` / `export` / `find` | key file operations |
| `sshush hardware` | security keys, the TPM and smartcards ([docs/hardware-keys.md](docs/hardware-keys.md)) |
| `sshush validate` | validate and inspect a key file (private or public) |
| `sshush unlock-key` | unlock key files in `key_paths` that need their passphrase |
| `sshush import windows-agent` / `pageant` / `ppk FILE` | bring keys over from the Windows ssh-agent, Pageant or PuTTY |
| `sshush selftest [-x]` | test agent connectivity (env, socket, list, sign); `-x` also logs in over SSH to a temporary local server |
| `sshush wsl list`, `setup <distro>`, `remove <distro>` | on Windows: have WSL distros use this agent, with nothing to install in them |
| `sshush doctor [--fix[=ID]] [--yes] [--json]` | find what is in sshush's way, and fix it, asking first |
| `sshush info [--diagnostics]` | what sshush is doing and where everything is; JSON for a bug report |
| `sshush vault …` / `lock` / `unlock` | optional encrypted vault (see [docs/vault.md](docs/vault.md)) |
| `sshush server` / `server status` / `server logs` | optional TCP SSH server, off until enabled in config, and its log |
| `sshush approve [--watch]` / `grants` / `policy` | ask before a program uses a key, and what was allowed ([docs/config.md](docs/config.md#approval)) |
| `sshush hosts` / `ssh-config` | which hosts each key is offered to, and `~/.ssh/config` entries ([docs/developer.md](docs/developer.md)) |
| `sshush audit` / `rotate` | find weak, old and unused keys, and replace them ([docs/hygiene.md](docs/hygiene.md)) |
| `sshush profile list` / `use` / `add` | several vaults, and which the agent serves |
| `sshush vault tag` / `note` / `expires` / `notify` / `merge` | what is kept of each key, and merging another PC's copy of the vault |
| `sshush copy-id [user@]host` | let a key in to a server, as `ssh-copy-id` does |
| `sshush github add-key` / `gitlab add-key` | add a key to your account |
| `sshush git signing setup` / `status` | sign git commits with a key in the agent |
| `sshush known-hosts list` / `remove` / `check` | look through `known_hosts` and clean it up |
| `sshush logs [-f]` | what the agent was asked to do, by which program and with which key ([docs/config.md](docs/config.md#log)) |
| `sshush theme` / `completion` / `version` | theming, shell completion, build info |

For every subcommand and flag, `sshush --help` and `sshush <subcommand> --help`.

**Config file:** `$XDG_CONFIG_HOME/sshush/config.toml` or `~/.config/sshush/config.toml`, or override with `-c` / `SSHUSH_CONFIG`. Reference: [Config](docs/config.md).

**Clipboard:** copying uses `wl-copy` (package `wl-clipboard`) under Wayland or `xclip` under X11 on Linux, `pbcopy` on macOS and the clipboard API on Windows. Set `SSHUSH_COPY_CMD` to use another command that reads the text on stdin, such as `xsel --clipboard --input` or `tmux load-buffer -`. See [Setup: Clipboard](docs/setup.md#clipboard).

**Upgrading from older releases:** config layout changed from flat keys to `[agent]` / `[vault]` / `[server]` tables. See [Migration from flat TOML](docs/config.md#migration-from-flat-toml-breaking) before upgrading.

## Installation

`sshush` and `sshushd` need to be visible together: either a directory on your `PATH`, or run them with explicit paths (same idea as a normal `ssh-agent` + client setup).

### Releases

[GitHub Releases](https://github.com/ollykeran/sshush/releases): `.deb`, `.rpm`, Arch `.pkg.tar.zst`, `tar.gz` (Linux and macOS arm/amd on the release page), and an `.msi` and a `.zip` for Windows, on x64 and ARM64. Release archives ship both binaries and `sshush-sign`, and the Windows zip the tray as well; install or unpack as usual.

| Package | |
| --- | --- |
| **Debian/Ubuntu** | `sudo dpkg -i sshush-*-amd64.deb` |
| **RHEL/Fedora** | `sudo rpm -i sshush-*-amd64.rpm` |
| **Arch** | `sudo pacman -U sshush-*-amd64.pkg.tar.zst` |
| **Windows** | `sshush-*-windows-amd64.msi`, or `-arm64.msi` on ARM, which needs no administrator; or the `.zip`, into a folder on your `PATH`. Or **sshush agent** from the [Microsoft Store](https://apps.microsoft.com/detail/9NP7N124991G). See [Windows](docs/windows.md#installing) for Scoop, and for winget, which is coming soon. |

On Linux the packages suggest, but do not install, `wl-clipboard` and `xclip` for copying keys to the clipboard; install the one your session uses, or set `SSHUSH_COPY_CMD` (see [Setup: Clipboard](docs/setup.md#clipboard)).

### From source

```sh
go install github.com/ollykeran/sshush/cmd/sshush@latest
go install github.com/ollykeran/sshush/cmd/sshushd@latest
go install github.com/ollykeran/sshush/cmd/sshush-sign@latest
```

Binaries go to `$(go env GOBIN)` (or `GOPATH/bin`).

Clone (optional): `git clone https://github.com/ollykeran/sshush.git`

## Security

`sshushd` speaks the same agent protocol as `ssh-agent` over a local socket; private keys live in the agent process. Report vulnerabilities as described in [SECURITY.md](SECURITY.md) (not via public issues).

## Docs

- [Setup](docs/setup.md) – shell, eval, config path, clipboard
- [Windows](docs/windows.md) – Store, MSI, Scoop and zip installs, the tray, named pipe, PowerShell, sharing one agent with WSL, what is not supported yet
- [Config](docs/config.md) – options, reload, flat TOML migration
- [Key files](docs/key-files.md) – formats, keys with a passphrase, PPK, importing from the Windows ssh-agent and Pageant
- [Vault](docs/vault.md) – optional vault
- [Servers, GitHub and git](docs/developer.md) – which hosts a key is offered to, deploying keys, commit signing, known_hosts
- [Hardware keys](docs/hardware-keys.md) – security keys, the TPM and smartcards
- [Looking after keys](docs/hygiene.md) – details, audit, replacing keys, profiles, a vault in a synced folder
- [TUI](docs/tui.md) – TUI structure
- [Architecture](docs/architecture.md) – packages, how clients reach the agent, the relay between WSL and Windows
- [Godoc guide](docs/godoc-guide.md) – exported API comments
- [pkg.go.dev](https://pkg.go.dev/github.com/ollykeran/sshush) – API

**Developers:** [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Demos](demos/README.md)

## Build

Go 1.27+, [`just`](https://github.com/casey/just) optional but recommended.

```sh
just build
```

Builds `sshush`, `sshushd` and `sshush-sign` for the machine you are on, into `build/<os>-<arch>/` (e.g. `build/darwin-arm64/`). From the repo, run e.g. `./build/darwin-arm64/sshush` or install the artifacts the same way you do other static binaries. Other targets: `just build linux` (linux/amd64), `just build darwin` (darwin/arm64), `just build windows` (windows/amd64), `just build windows-arm64`, `just build all`. Packaging: `just pkg all` (see [justfile](justfile)).

# Setup Guide

How to get sshush running and integrated with your shell.

See also: [Config](config.md) | [TUI](tui.md) | [Windows](windows.md) (PowerShell, named pipe)

## eval $(sshush)

To start the agent and export `SSH_AUTH_SOCK` for your shell:

```sh
$ eval $(sshush)
```

Running `sshush` with no arguments starts the daemon (if needed), loads keys from config, and prints the export line. Piping to `eval` applies it to the current shell.

You can also use the explicit `start` command:

```sh
$ eval $(sshush start)
```

Both are equivalent. The export line goes to stdout so `eval $(sshush)` works; other output (status, warnings) goes to stderr.

## Automatic setup (SetupConfig)

On every run, before loading config, sshush runs `SetupConfig()`. It does two things if needed:

1. **CreateDefaultConfig** (when the default config file does not exist):
   - Renders that file from an embedded template (`internal/config/default_config.toml.tmpl`) so the layout stays easy to edit in the repo
   - Creates the config directory: `$XDG_CONFIG_HOME/sshush/` if `XDG_CONFIG_HOME` is set, otherwise `~/.config/sshush/`
   - Scans `~/.ssh` for valid private keys (skips dirs and `.pub` files)
   - Writes `[agent].socket_path` (shown with `~` when under your home directory):
     - `$XDG_RUNTIME_DIR/sshush.sock` when `XDG_RUNTIME_DIR` is set (common on Linux desktops)
     - otherwise `~/.config/sshush/sshush.sock` (stable on macOS and minimal Linux environments)
   - Writes `[agent].type` = `"keys"` and `[agent].key_paths` = discovered keys from `~/.ssh`
   - Writes `[agent].shell` = the shell that ran sshush (its parent process when that is `fish`, `bash`, `zsh` or `sh`; otherwise `$SHELL`; otherwise `"posix"`)
   - Writes `[theme]` with `name = "default"`, `no_color = false` and commented custom colour hints
   - Appends the other sections commented out (`[vault]`, `[profiles]`, `[server]`, `[approval]`, `[lock]`, `[log]`, and on Windows `[tray]`), so you can enable them later. `[server]` lists every server option, each with its default or an example, all commented out: the SSH server gives whoever signs in a shell as you, so it stays off until you uncomment `[server]` and `listen_port` yourself (see [Config: `[server]`](config.md#server))
   - Does not overwrite an existing config
2. **AddEvalToShell** (when your shell startup files do not already start sshush):
   - Chooses the rc file from `$SHELL` when possible (`zsh` → `~/.zshrc`, `bash` → `~/.bashrc`)
   - For `fish`, creates `~/.config/fish/conf.d/sshush.fish` (under `$XDG_CONFIG_HOME/fish` when set) instead of touching an rc file. It is skipped if that file already exists, or if `config.fish` already starts sshush (for example `eval (sshush start)`)
   - On macOS, defaults to `~/.zshrc` when `SHELL` is empty or not zsh/bash
   - On other Unix systems, uses `~/.bashrc` if it exists, else `~/.zshrc` if that exists, else creates `~/.bashrc` and adds the line
   - If the rc file already exists, sshush appends the line

## Shell startup (.zshrc / .bashrc / .bash_profile)

Add this line so each new shell gets the agent:

```sh
eval $(sshush)
```

On macOS with zsh, put it in `~/.zshrc`. With bash, use `~/.bashrc` or `~/.bash_profile` as you prefer. If sshush auto-setup created or updated your rc file, you may already have this line.

## Fish

Fish uses its own syntax, so ask for it with `--shell fish` and pipe the result to `source`:

```fish
if status is-interactive
    sshush start --shell fish | source
end
```

This prints `set -gx SSH_AUTH_SOCK '...';` instead of the POSIX `export` line. With fish as your login shell, sshush auto-setup writes exactly this to `~/.config/fish/conf.d/sshush.fish`, so you normally do not need to add it yourself. Delete the contents of that file (but keep the file) if you would rather manage the line in `config.fish`.

The syntax comes from `[agent].shell` in your config, which first-time setup fills in from the shell that ran sshush, so on a fish-first machine plain `sshush start | source` already prints fish syntax. `--shell` overrides the config for one call and accepts `posix` (`sh`, `bash` and `zsh` are aliases), `fish` and `powershell` (see [Windows](windows.md)); without either, the output is POSIX.

If you use more than one shell, pass `--shell` explicitly in each shell's startup line (for example `eval $(sshush --shell posix)` in `~/.bashrc`), because `[agent].shell` applies to every caller.

For completions, add `sshush completion fish | source`.

On login, `sshush` will start the daemon if needed and export `SSH_AUTH_SOCK` so `ssh`, `git`, and other tools can use your keys.

## WSL

Inside WSL you can set sshush up as on any other Linux, with its own daemon and its own keys. Nothing above changes.

Or the distro can use the agent that sshush runs on Windows, so both sides share one vault and one unlock. `sshush wsl setup <distro>`, run on Windows, sets that up with nothing to install in the distro. With sshush installed there too, set `[agent].type = "windows"` in the distro's config and keep the same `eval $(sshush)` line in your shell's startup file: it then starts a relay in the distro, starts sshush on Windows if it is not running, and asks for the vault's passphrase if it is locked. See [Windows: Using it from WSL](windows.md#using-it-from-wsl).

Starting the daemon waits for it to confirm it's actually ready rather than guessing on a fixed delay, so this works reliably even when the shell startup environment is busy (many rc scripts launching at once). If startup does fail, the error shown is the daemon's actual failure reason (bad config, a vault problem, and so on), not a generic timeout. See [Architecture: Daemon startup](architecture.md#daemon-startup) for how this works.

## Clipboard

Copying a public key (`sshush` CLI and TUI) or a fresh recovery phrase (`sshush vault init`) runs:

| Platform | Command | Package |
| --- | --- | --- |
| Linux, Wayland (`WAYLAND_DISPLAY` set) | `wl-copy` | `wl-clipboard` |
| Linux, X11 | `xclip -selection clipboard` | `xclip` |
| macOS | `pbcopy` | built in |
| Windows | the clipboard API | built in |

Neither Linux tool is required: the `.deb`, `.rpm` and Arch packages only suggest them, so install the one for your session if you want copying to work.

To copy some other way, set `SSHUSH_COPY_CMD` to a command that reads the text on its standard input:

```sh
export SSHUSH_COPY_CMD='xsel --clipboard --input'   # X11 without xclip
export SSHUSH_COPY_CMD='tmux load-buffer -'         # into the tmux paste buffer, e.g. over SSH
export SSHUSH_COPY_CMD='clip.exe'                   # from WSL, into the Windows clipboard
```

The value is split into a program and its arguments on spaces, with single or double quotes keeping a part together (`"/opt/My Tools/copy" --in`); it is not run through a shell, so `$VAR`, `|` and `>` are passed to the program as they are. For a pipeline, name a shell yourself: `sh -c 'xclip -selection clipboard && notify-send copied'`. A value that is empty or only spaces counts as unset. If the command fails, the error names it.

It applies on every platform, Windows included, and to the recovery phrase too. On Windows the default marks a copied recovery phrase so it stays out of clipboard history (Win+V) and cloud sync; a command from `SSHUSH_COPY_CMD` does whatever it does instead, so those marks are not set. `clip.exe` in particular reads its input in the console code page, so non-ASCII text (an accented key comment) can arrive mangled.

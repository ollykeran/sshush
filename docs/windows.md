# Windows

sshush runs natively on Windows as an SSH agent for the OpenSSH that ships with it (`ssh.exe`, `ssh-add.exe`), and anything else that reads `SSH_AUTH_SOCK`.

See also: [Setup](setup.md) | [Config](config.md)

## What works

| | Windows |
|---|---|
| Agent (`start`, `stop`, `reload`, `list`, `add`, `remove`) | yes |
| `ssh.exe`, `ssh-add.exe`, Git over SSH through the agent | yes |
| Pageant programs: MobaXterm, WinSCP, PuTTY ([below](#pageant-programs-mobaxterm-winscp-putty)) | yes |
| Git Bash and the `ssh` bundled with Git for Windows, MSYS2, Cygwin ([below](#git-bash-msys2-and-cygwin)) | yes |
| PowerShell integration (`--shell powershell`) | yes |
| Vault (`[agent].type = "vault"`, `sshush vault …`, `lock` / `unlock`) | yes |
| TUI, key creation and editing, clipboard | yes |
| Tray (`sshush-tray.exe`): agent state, unlock, keys and vault in a window | yes |
| One agent shared with WSL (`[agent].type = "windows"` in the distro) | yes |
| Windows Hello unlock, auto-lock ([below](#windows-hello)) | yes |
| Approval and the activity log ([Config](config.md#approval)) | yes |
| Security keys, TPM and smartcards ([Hardware keys](hardware-keys.md)) | yes, and only on Windows |
| Certificates, `ssh-add -h` ([Key files](key-files.md#certificates)) | yes |
| SSH server (`sshush server`) | no: it refuses to start |

The SSH server gives whoever signs in a shell on a pseudo-terminal, with process groups to clean up after them. Both are Unix mechanisms the server is built on, so on Windows it says it is not supported rather than half work.

## Quick start

Install the [MSI](#with-the-msi) or one of [the others](#installing). Then, in a new PowerShell window:

```powershell
sshush start --shell powershell | Invoke-Expression
ssh-add -l
```

The first run creates `~\.config\sshush\config.toml`, listing the keys found in `~\.ssh`. `sshush start` starts the daemon in the background and prints the line that sets `SSH_AUTH_SOCK`; `Invoke-Expression` applies it to the current shell.

To do that in every new PowerShell window, add this line to your profile (`notepad $PROFILE`):

```powershell
if (Get-Command sshush -ErrorAction SilentlyContinue) { sshush start --shell powershell | Invoke-Expression }
```

If your profile already exists, sshush adds the line for you the first time it runs, in the encoding and with the line endings the file already has (Windows PowerShell saves profiles as UTF-16 when they are made with `>` or `Out-File`); a profile it cannot read as text is left alone, and the line is printed instead. It never creates a profile: PowerShell's default execution policy refuses to run profile scripts, and a profile it refuses means an error in every new window. If you do not have one yet, sshush prints the line once and leaves the rest to you.

## Doctor

`sshush doctor` looks for what gets in the way: Windows' ssh-agent service and the keys left in it, another program answering as Pageant or on the pipe, an `SSH_AUTH_SOCK` that points elsewhere, a Git or VS Code that runs an ssh which cannot open a pipe, `~/.ssh/config` lines that bypass the agent, too many keys, and WSL distros whose sshush is not this version. It also runs the selftest: the agent signs with a key, then logs in with it over SSH to a temporary sshush server on 127.0.0.1, as `sshush selftest --extended` does. It only looks. Each check takes two seconds at most (the SSH login fifteen), and the exit status is 1 when one fails.

- `--fix` goes through the fixes and asks before each; `--fix=ID` does one. A fix that needs an administrator has Windows ask as well.
- `--yes` does not ask, and leaves the administrator's fixes alone.
- `--json` is for scripts. It may hold paths and account names from your PC.

Nothing it finds is sent anywhere, and the SSH login does not leave your PC. The checksum check downloads the published checksums, as `sshush selftest` does. Running WSL distros are asked; stopped ones are not started.

Coming from another agent: [Windows' ssh-agent](migrate-from-windows-ssh-agent.md), [Pageant](migrate-from-pageant.md), [1Password](migrate-from-1password.md).

## The agent's named pipe

On Unix the agent listens on a socket file. Windows OpenSSH talks to its agent over a named pipe instead, so on Windows `[agent].socket_path` is a pipe name:

```toml
[agent]
socket_path = '\\.\pipe\openssh-ssh-agent'
```

Single quotes make it a TOML literal string, so the backslashes need no escaping. Forward slashes (`"//./pipe/openssh-ssh-agent"`) work as well.

Only you (and the SYSTEM account) can connect to the pipe.

That covers a pipe sshush is serving. The name, though, belongs to whichever account creates it first, and a pipe name is one name for the whole machine, not one per user. So before sending anything, sshush also checks who owns the pipe it has connected to, and refuses to talk to one served by another account: your passphrase and keys are not handed to whoever got to the name before your agent did. (A pipe owned by SYSTEM or by the Administrators group is accepted, since that is what a service or a daemon started from an administrator prompt looks like.) On a machine several people use, the first to start sshush holds the default name and everyone else is refused, so give each user a `socket_path` of their own, such as `'\\.\pipe\sshush-agent-alice'`.

### The default: Windows' own agent's pipe

`\\.\pipe\openssh-ssh-agent` is the default. It is the pipe Windows' own OpenSSH agent uses, and the one `ssh.exe` talks to when `SSH_AUTH_SOCK` is unset, so `ssh`, Git and anything else built on Windows OpenSSH find sshush with no `SSH_AUTH_SOCK` and no `IdentityAgent`. The config sshush writes on its first run says so above `socket_path`.

Only one agent can hold the name, so the Windows "OpenSSH Authentication Agent" service (`ssh-agent`) has to be stopped. sshush says so on its first run if the service is running, and `sshush start` refuses with the same advice rather than mistaking that agent for its own. To stop it for good, from an administrator PowerShell:

```powershell
Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled
```

### A pipe of its own

If you would rather keep Windows' agent, or another agent needs that pipe, give sshush its own. The generated config has the line ready, commented out under the default:

```toml
socket_path = '\\.\pipe\openssh-ssh-agent'
# socket_path = '\\.\pipe\sshush-agent'
```

Swap which one is commented out. Programs then find sshush through `SSH_AUTH_SOCK`, which the PowerShell line above sets, or through `~\.ssh\config`, which needs no environment variable. Write the pipe with forward slashes there: `ssh` treats a backslash in its config as an escape, so `\\.\pipe\sshush-agent` as written is not found.

```
Host *
    IdentityAgent //./pipe/sshush-agent
```

Adding `IdentityAgent` takes `ssh` away from whichever agent it used before, so sshush leaves this to you.

The `ssh` that comes with Git for Windows also reads `~\.ssh\config`, but it cannot connect to a named pipe at all, so don't put this block where it applies to that `ssh`. It reaches sshush another way: see [Git Bash, MSYS2 and Cygwin](#git-bash-msys2-and-cygwin).

A path that is not a pipe name is treated as a Unix socket, which Windows supports but `ssh.exe` does not.

## Pageant programs (MobaXterm, WinSCP, PuTTY)

Some programs never look at `SSH_AUTH_SOCK` or the OpenSSH pipe. They come from the PuTTY family and only know PuTTY's agent, Pageant. MobaXterm, WinSCP, FileZilla and PuTTY itself are all like this. They find Pageant by a hidden window it keeps and pass their requests to it through shared memory.

The agent also acts as Pageant, using the same keys. This is `[agent].pageant_emulation`. It is on unless the config says `pageant_emulation = false`, and the tray's Settings page has it as **Also answer as Pageant**. Turning it on or off takes effect when the agent restarts.

To use it in MobaXterm:
1. Open Settings > Configuration > SSH.
2. Untick "Use internal SSH agent MobAgent".
3. Tick the PuTTY agent option. Older versions call it "Use external Pageant".
4. For agent forwarding, also tick "Forward SSH agents".

Newer MobaXterm versions also offer a "Windows SSH agent" option. That one reaches sshush through the OpenSSH pipe and doesn't need Pageant. Either option works.

WinSCP and PuTTY need nothing more: they use Pageant whenever it is there.

Some limits:
- **Only one program can be Pageant at a time.** If PuTTY's own Pageant, KeeAgent, or gpg-agent with PuTTY support is already running when the agent starts, sshush leaves it alone and says so on the Settings page. Quit the other one and restart the agent to take over.
- **Only you can use it.** Requests from another account are ignored.
- **Through the window, requests and replies are limited to 8 KiB,** the most a PuTTY-family program has room for. That covers dozens of keys; an agent with too many keys to list in that space answers with a failure. PuTTY 0.75 and later use Pageant's named pipe instead, which the agent serves too and which has no such limit. The Settings page shows which of the two it answers on.

To bring your `.ppk` files over, run `sshush import pageant` or use **Add › Import from PuTTY / Pageant…** in the tray. sshush also reads `.ppk` files directly, so they can go in `[agent].key_paths`. To move keys out of Windows' own `ssh-agent` service, use `sshush import windows-agent`. See [Key files](key-files.md#importing-from-other-agents).

## Git Bash, MSYS2 and Cygwin

Git for Windows comes with its own `ssh`, built for MSYS2. Git Bash runs it, and so does `git` itself unless told otherwise. That includes `git` run from VS Code, JetBrains IDEs and other tools. Cygwin's and MSYS2's `ssh` work the same way. None of them can use a named pipe or Pageant. They expect `SSH_AUTH_SOCK` to name a Unix socket, which Cygwin imitates with a small file pointing at a local network port.

The agent writes such a file and answers on it, with the same keys. By default it is `cygwin-agent.sock` beside `config.toml` (`~\.config\sshush\cygwin-agent.sock`). `[agent].cygwin_socket` puts it somewhere else, and `cygwin_socket = ""` turns it off. The tray's Settings page has the switch as **Also answer Git Bash (Cygwin socket)**, with the `SSH_AUTH_SOCK` line under it; a path of your own is set in the file. Either takes effect when the agent restarts. The file only exists while the agent runs.

In Git Bash, `sshush start --shell bash` prints the line that points `SSH_AUTH_SOCK` at that file. `--shell bash` matters when the config says `shell = "powershell"`, as it does if sshush first ran in PowerShell. To set it in every Git Bash window, add this to `~/.bashrc`:

```bash
eval "$(sshush start --shell bash)"
```

`ssh`, `ssh-add` and `git` in that shell then use sshush. For `git` started from somewhere other than Git Bash, such as an IDE, either set `SSH_AUTH_SOCK` for your Windows account to the file's path, or have `git` use Windows' OpenSSH, which finds sshush with no setting:

```powershell
git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
```

Only you can use the file. A program has to read the secret in it to get past the first exchange, and the file is readable by you alone.

## Paths

| | |
|---|---|
| Config | `~\.config\sshush\config.toml` (or `$XDG_CONFIG_HOME\sshush\config.toml` if that is set), the same place as on Unix; `~` is `%USERPROFILE%` |
| Pidfile | `~\.config\sshush\sshush.pid` |
| Key paths in config | either separator; `"~/.ssh/id_ed25519"` and `'C:\Users\me\.ssh\id_ed25519'` both work. In a double-quoted TOML string a backslash must be doubled. |

## Who can read your files

On Unix sshush keeps its secrets private with file modes (`0600`). Windows has no such modes: a new file takes its permissions from the folder it is in. So on Windows sshush sets the permissions itself, on the vault file, the folder it creates for it, `recovery.txt`, and any private key it writes: your account and SYSTEM, nobody else, with inheritance from the parent folder switched off. To check one:

```powershell
icacls $HOME\.config\sshush\vault.json
```

Key files you already had are left as they are until sshush rewrites one (editing its comment, say).

## Editor and clipboard

`sshush edit` opens the comment in `$env:EDITOR`, or `--editor`; with neither set it uses vim or nano if installed, otherwise Notepad. A path with spaces works bare or quoted, and quotes are needed once there are arguments as well:

```powershell
$env:EDITOR = '"C:\Program Files\Notepad++\notepad++.exe" -multiInst -nosession'
```

The editor has to stay in the foreground until you close the file. For VS Code that is `code --wait`.

Copying a public key or a recovery phrase goes to the Windows clipboard directly; nothing extra to install. The recovery phrase that `sshush vault init` copies is marked so that Windows keeps it out of clipboard history (Win+V) and does not sync it to your other devices; a clipboard manager that ignores those marks can still record it.

`SSHUSH_COPY_CMD` replaces the clipboard API with a command of your own that reads the text on stdin, as on Linux and macOS (see [Setup: Clipboard](setup.md#clipboard)). That command gets the recovery phrase too, without the marks: only the default keeps it out of history and cloud sync.

## The tray

`sshush-tray.exe` puts sshush in the notification area. Its icon shows whether the agent is running and, for a vault, whether it is locked; its menu names the agent and lists its keys. Clicking the icon opens the main window, which does what the TUI's Agent and Vault tabs do. Its header starts and stops the agent, and where there are [profiles](hygiene.md#profiles) chooses which it serves; its pages sit below it.

![The tray's Keys page](../demos/tray/keys.png)

The Connections page lists what you can open `ssh` to, each row named by where it came from: **Windows** for a host in `~/.ssh/config` and the files it includes, leaving out patterns and `Match`; **WSL** and a distro's name for one in the `~/.ssh/config` of a distro set up to use this agent, opened in that distro with its own config; **PuTTY** and **MobaXterm** for their saved sessions. Each source but the first is turned on under **Connections** in Settings ([options](config.md#tray)). Hosts you signed in to lately come first, where the agent knows their names. Double-click a row, or select it and press Enter, to open it in a window of its own. A distro that is stopped is not started to read it: what it had last is listed, marked stopped.

The Known hosts page searches and sorts `known_hosts`, adds host keys to it, by asking a host or from lines pasted, and removes hosts from it, several at once if you select them with Ctrl or Shift; **More…** beside a key on the Keys page deploys it, adds it to GitHub or GitLab, signs git commits with it and says which hosts it is offered to ([Servers, GitHub and git](developer.md)).

The tray is told by the agent when something changes, so what is done in a terminal or in WSL shows at once. An agent that cannot tell it, such as another program's, is asked every 2 seconds, or every 10 when nothing has happened for a while.

**Menu** (right-click the icon)

- **Connections…** opens the window on its Connections page;
- **Lock now** or **Unlock…**, which can also have a [hotkey](config.md#tray);
- **Info** (also a button in the window, `sshush info` and a tab of the TUI) shows the version, where everything is, how the agent can be reached, how long it has run and how much it has signed. **Copy diagnostics** copies that and what doctor finds, with your home folder shortened to `~`, for a bug report;
- **Update available**, where the [update check](config.md#tray) is on and found one. It opens the release's page, or runs `winget upgrade` if winget installed sshush.

**Keys**

- drop key files on the window to add them, and filter the list when it has more than 8 keys;
- list the agent's keys, or the vault's, and whether each asks before it is used, with the selected key beside them: **Details** to change what is kept of it, **Key data** for its fingerprint, public key, certificate and where it came from;
- add a key file, import keys from the Windows ssh-agent or from PuTTY / Pageant, or create a new key;
- unlock a key from `key_paths` that needs its passphrase (its status reads **Needs passphrase**; **Unlock…** asks for it);
- export a key with a file as a PuTTY `.ppk`;
- tick **Ask before each use**, **Notify when used** and **Load when the vault is unlocked**, which act at once, and give a key tags, notes or a date to replace it on, which **Save** saves;
- see when a key was last used; replace it with a new one (**More…**), and audit all of them with **Audit…** ([Looking after keys](hygiene.md));
- remove, rename, load or unload a key, and copy its fingerprint or public key. A right-click on a key opens the same menu as **More…**: what has no button of its own.

**Vault**

- see the vault's state, where its file is, its size, when it was created and last changed, how many keys it holds, and whether a recovery phrase can unlock it;
- create a vault when there is none, and lock or unlock it;
- change the vault's passphrase, or give it a new recovery phrase (each asks for the current passphrase or recovery phrase, and shows the new phrase once);
- show the vault file in Explorer, or copy its path;
- back the vault up to a file of your choosing (`vault-YYYYMMDD.json` in Documents, by default);
- import a vault from another PC;
- switch the agent between serving the vault and serving your key files;
- unlock with Windows Hello, or automatically at sign-in (see [below](#windows-hello));
- choose when the agent locks the vault by itself (**Auto-lock**): when Windows locks or you switch user, when the PC goes to sleep, and after 5 minutes to an hour without keyboard or mouse input. All three are off by default, so the vault stays unlocked until you lock it. The settings are [`[lock]`](config.md#lock) in the config, which can also limit how long the vault stays unlocked.

The agent does the locking, so it holds with the tray closed. Auto-lock settings from a version where the tray did it are moved from the registry to the config the first time the tray starts. An agent that was already running then has to be restarted, which the window says.

### Windows Hello

**Unlock with Windows Hello** on the Vault page, or `sshush vault hello enable`, has your face, fingerprint or PIN unlock the vault. Turning it on takes the vault's passphrase, and Windows asks you twice: to make the key, and to use it. From then on the unlock dialog offers Windows Hello first and **Use passphrase…** second, and `sshush unlock --hello` unlocks from a terminal. From WSL, with `type = "windows"`, that has Windows ask too.

- On a PC where Windows Hello is not set up, a TPM key with a PIN of its own takes its place (`--tpm` chooses that anyway).
- **Unlock automatically when I sign in** (`sshush vault hello enable --at-sign-in`) asks nothing: the agent unlocks the vault when it starts. Any program you run can use the keys while you are signed in, and any can read what unlocks the vault, as with Windows' own ssh-agent. Once locked, the vault stays locked until you unlock it or the agent restarts.
- It is for this PC only. What it needs is in `hello.bin` beside the config, not in the vault, so a copy or backup of the vault does not carry it.
- The passphrase and the recovery phrase always work. Resetting Windows Hello or clearing the TPM leaves you with those: turn it off and on again.
- Changing the passphrase, or importing another vault, turns it off; the tray offers to set it up again. A new recovery phrase does not.

### Hardening

`sshushd` keeps other programs you run, unless they are an administrator's, from reading its memory, taking its handles or running code in it. It loads only DLLs signed by Microsoft, and none from the network, makes no code at run time, and leaves no crash dumps. The vault's master key is kept in memory that is not paged out.

This is a hurdle for casual snooping and no more. An administrator gets past it, as does a program that had hold of the process before. While a key is used, parts of it are in ordinary memory, and in keys mode the keys always are. And nothing here stops a program from asking the agent to sign: that is what [approval](config.md#approval) is for.

### Moving a vault

**Moving a vault to another PC.** The vault is one file, and its keys stay encrypted under its passphrase wherever it goes. Back it up on the old PC, then on the new one choose **Import…** on the Vault page and pick the file. The tray checks the passphrase before changing anything. Then it stops the agent and copies the file in. If a vault was already there, it is kept beside it as `vault.json.bak-<time>`, along with its `recovery.txt`. The config is switched to vault mode if needed, and the agent is started and unlocked. The imported vault's recovery phrase is whatever it was on the old PC.

**Switching modes.** **Use a vault** sets `[agent].type = "vault"` in `config.toml`, and sets `[vault].vault_path` to the default path beside it if none is configured. **Use key files instead** sets it back to `"keys"`. Either way the agent restarts. The tray edits only those lines, so the file's comments and other settings stay as they were.

![The tray's Activity page](../demos/tray/activity.png)

**Activity** lists what the agent was asked to do, newest first, as it happens: the program (a program in WSL with its distro), the key, the host where OpenSSH gave one, and how it went. Click a column's heading to sort by it, and again to reverse it. Type in **Filter** to narrow it: each word has to be in some column, its letters in that order but not necessarily together, so `sgn gthb` finds signatures with the github key. **Open log file** opens the whole log (see [Config](config.md#log)). In Settings, under **Notifications**, **Each use of a key** shows a notification such as "id_ed25519 used by git (Ubuntu · WSL)", for every key or only for those with **Notify when used** ticked on the Keys tab. It is off by default, and kept in the registry, under `HKCU\Software\sshush\Tray`; the marks are kept with the keys, by the agent.

**Ask before a key is used**, in Settings under **Approval**, turns on approval (see [Config](config.md#approval)): a dialog above every window names the program, what started it, the key and, where OpenSSH gave one, the host. Click a button, or press its letter: Deny is selected when it opens, and nothing counts for the first moment, so what you were typing is not an answer. **Verify with Windows Hello** has Windows verify you as well. **Remembered approvals** lists what may use keys without asking, and revokes it. Tick **Ask before each use** for a key on the Keys page to be asked about that one every time. Its **Ask** column says what each key asks for itself.

**Show log**, at the foot of the window and in the tray's menu, opens a panel docked to the window's side that shows the log line by line as it is written. It follows the window when it moves; drag its edge to make it wider. **Pause** holds it still, and selecting text does too. **Record what the agent does**, in Settings under **General**, sets how much there is to show: *Off*, *Info*, *Info + listings* or *Debug*. A new level is saved to `[log]` in the config and takes effect at once, without restarting the agent or locking the vault.

**Settings** edits what the agent serves and where: the agent type, its pipe, whether it also answers as Pageant and on a Cygwin socket for Git Bash, the vault file, the key files and the folders searched for keys. They are under **Agent** and **Keys and folders**, and are saved with **Save**; changes to what the agent does take effect when you press **Restart agent**. The other categories act at once: the theme, starting at sign-in, the log level and setup under **General**, WSL, approval, notifications, the hotkeys under **Shortcuts**, and the terminal and the sources of the Connections page under **Connections**.

**Doctor…**, in the footer, runs [`sshush doctor`](#doctor), the selftest included, and lists what it found, with a button that applies the selected fix, after asking. The tray also runs the checks by itself, every hour and when the agent changes, leaving out those that use a key, the network or WSL. When one fails, the icon gets a red dot.

The first time the window opens, it offers to **set up** sshush: where your keys are now, importing them, making sshush the agent `ssh`, Git and PuTTY use, WSL, security, and a test. Any page can be skipped, and nothing is done but by a button that says so. **Run setup again…** on the Settings page brings it back.

The window follows Windows' light or dark mode. "Start at sign-in" starts the tray, without opening the window, when you sign in. Starting the tray again replaces the one already running rather than adding a second icon.

The tray is a client of the agent, as the CLI is: closing it, or it crashing, leaves the agent running. It reads the same `~\.config\sshush\config.toml` and talks to the same pipe, so the tray, PowerShell and WSL all see one agent.

Where the vault is in a synced folder, the Vault page says by what, and the window offers to merge the copies a sync program left ([A vault in a synced folder](hygiene.md#a-vault-in-a-synced-folder)).

## Stopping the daemon

`sshush stop` asks the daemon to exit and waits for it. If the daemon is killed some other way (Task Manager, a reboot) its pidfile is left behind; the next `sshush start` notices and starts normally.

## Using it from WSL

A Linux distro under WSL can run its own sshush on a Unix socket, which needs nothing from Windows. Or it can share the agent sshush runs on Windows: one daemon, one vault and one unlock for PowerShell and the distro alike.

There are two ways to share it: [have Windows set the distro up](#setting-a-distro-up-from-windows), with nothing to install in it, or install sshush in the distro as well, for its TUI and commands there.

### Setting a distro up from Windows

In PowerShell:

```powershell
sshush wsl list
sshush wsl setup Ubuntu
```

or **WSL** on the tray's Settings page, which asks each distro that runs how it stands (**Ask again** asks anew; one that is not running is not started), then **Set up…**. It shows what changes and asks. Then it:

- puts `sshush-wsl-relay`, a small Linux program that comes with sshush on Windows, into `~/.local/bin` in the distro;
- adds a few lines to your shell's startup file (bash, zsh, fish, or `~/.profile` for another), which start the relay and set `SSH_AUTH_SOCK`. Where there is no `sshush` they also define one that runs `sshush.exe`, so `sshush list` works in the distro;
- with `--systemd`, adds a user unit that starts the relay before a shell has.

Only your home directory in the distro is written to. After sshush on Windows is updated, by the MSI, winget or the Store, the tray updates the relay in each distro as it first sees the distro running, and says so in a notification. It asks instead, by pointing to Settings > WSL, when your shell's startup file would change too. `sshush wsl setup` again does the same by hand, keeping a systemd unit it wrote before, and `sshush wsl remove Ubuntu` undoes it. `sshush wsl list` says how each distro that runs reaches the agent, and which version is in it; `--all` starts the others to ask them. A distro whose sshush already has an agent of its own is left alone.

`~/.local/bin/sshush-wsl-relay status` in the distro says how the relay reaches Windows.

### With sshush in the distro

Install sshush in the distro and tell it where the agent is. In the distro's `~/.config/sshush/config.toml`:

```toml
[agent]
type = "windows"
socket_path = "~/.ssh/sshush-windows.sock"
```

Then `sshush start` in the distro, or the `eval $(sshush)` line sshush adds to your shell's startup file, does the rest:

- it starts a small daemon in the distro that listens on `socket_path` and holds no keys: it passes every connection on to the agent on Windows;
- if sshush is not running on Windows it starts it there;
- if that agent is a locked vault it asks for the passphrase, once, and both sides are unlocked.

From then on the distro and PowerShell are two views of the same agent:

- `ssh`, `git` and `ssh-add` in the distro use the keys the Windows agent holds.
- `sshush list`, `add`, `remove`, `lock` and `unlock` act on the Windows agent, and locking or unlocking on one side does it for the other.
- `sshush vault list`, `add`, `remove`, `load` and `autoload` work on the Windows vault, by fingerprint, comment or key file. A locked vault is unlocked in passing, with a prompt for its passphrase. There is no `[vault]` section in the distro's config: the daemon answers for its own vault, so the vault file stays on Windows and WSL never reads it.
- `sshush tui` shows the Vault tab once it has heard from the agent.
- `sshush stop` and `sshush reload` in the distro act on the relay only. The agent, and its keys, are stopped and reloaded from Windows. `sshush vault init` has nothing to create in the distro; make the vault on Windows.

`sshush vault add ~/.ssh/id_ed25519` in the distro reads the key file there and sends its contents, so the key need not exist on Windows. The path the vault shows for it is the WSL one, which means nothing to the Windows side; that column is a note of where a key came from, not something sshush opens again.

### How it gets across

A Unix socket does not reach out of WSL and a named pipe does not reach in. There are three ways across, and by default the relay in the distro uses the first that works:

| `windows_transport` | How | A connection costs |
|---|---|---|
| `vsock` | A Hyper-V socket from the distro to the agent. WSL2 only. | 0.6 ms |
| `mux` | One `sshush.exe relay --mux`, started by the relay, that carries every connection to the agent's pipe. | 0.9 ms |
| `exec` | An `sshush.exe relay` for each connection. For an sshush on Windows from before the other two. | 43 ms |
| `auto` | The first of those that works. The default. | |

The costs are the mean of 100 connections, one after another, on one machine (`TestE2E_WSL_Latency`). `auto` goes back to `vsock` by itself once it works again. The relay keeps its Hyper-V socket or `sshush.exe` for ten minutes after the last connection. A connection that only checks whether the socket is there, and hangs up, starts nothing.

**The Hyper-V socket.** The agent on Windows listens on port `hyperv_port` (47122 unless set; `0` turns it off), for the virtual machine that runs your distros and for no other. That needs no administrator. Windows cannot say which program in WSL connects, so each side has to prove to the other that it knows a secret, made anew each time the agent starts. It is in `hvsock.json`, which only you can read, and the relay gets it by running `sshush.exe`, as you. So `socat` alone cannot use the socket. A program in WSL that can run `sshush.exe` could use your agent before this, and still can.

**Versions** of the two sides can differ: `vsock` and `mux` have a protocol version of their own. `sshush start` in the distro, `sshush doctor` and `sshush wsl list` say so when they do, and what updates each.

[Architecture](architecture.md#one-agent-for-windows-and-wsl) has this as a diagram, along with what `sshush start` does on each side.

The daemon finds `sshush.exe` on `PATH`, which under WSL includes the Windows `PATH`. If you have turned that off, or sshush is not on the Windows `PATH`, say where it is:

```toml
[agent]
type = "windows"
socket_path = "~/.ssh/sshush-windows.sock"
windows_sshush = "/mnt/c/Tools/sshush/sshush.exe"
```

With sshush installed from the Store, `sshush.exe` on the Windows `PATH` is the package's app execution alias, `%LOCALAPPDATA%\Microsoft\WindowsApps\sshush.exe`, and WSL runs it like any other Windows program. To name it in `windows_sshush`, use the path as WSL sees it, such as `/mnt/c/Users/<you>/AppData/Local/Microsoft/WindowsApps/sshush.exe`.

If something does not work:

- **"the sshush agent on Windows is not answering"**: the relay in the distro is up and the agent behind it is not. `sshush start`, in the distro or in PowerShell, starts it.
- **"cannot find sshush.exe on PATH"**: set `windows_sshush` as above.
- **`sshush start` says the agent is not answering through the relay, straight after starting it**: it prints what `sshush.exe relay` said; an `sshush.exe` from before this feature does not know the command.
- **`sshush doctor` in the distro says it starts an sshush.exe for each connection**: the sshush on Windows is too old for anything faster. Update it.
- **A vault that is locked** lists no keys in the distro either. `sshush unlock` on either side opens it for both.

### Dev containers

VS Code Dev Containers forwards the `SSH_AUTH_SOCK` of the side VS Code was opened from. Opened from Windows, that is the agent's pipe. Opened from WSL (`code .` in the distro), it is the relay's socket, so set the distro up first and open VS Code from a new shell.

### With other programs

[Setting the distro up](#setting-a-distro-up-from-windows) needs neither of these. But if all the distro needs is for `ssh` and `git` to find the Windows agent, two other tools do the relaying with no sshush on the Linux side: `socat` in the distro, and [npiperelay](https://github.com/jstarks/npiperelay) on the Windows side (`go install github.com/jstarks/npiperelay@latest` with `GOOS=windows`, or a release binary), somewhere WSL can run it from.

In your WSL shell's startup file:

```sh
export SSH_AUTH_SOCK="$HOME/.ssh/sshush-windows.sock"
if ! ss -lx 2>/dev/null | grep -q "$SSH_AUTH_SOCK"; then
    rm -f "$SSH_AUTH_SOCK"
    (setsid socat UNIX-LISTEN:"$SSH_AUTH_SOCK",fork \
        EXEC:"/mnt/c/path/to/npiperelay.exe -ei -s //./pipe/openssh-ssh-agent",nofork &) >/dev/null 2>&1
fi
```

The same thing for fish, in `~/.config/fish/config.fish`:

```fish
set -gx SSH_AUTH_SOCK $HOME/.ssh/sshush-windows.sock
if not ss -lx 2>/dev/null | string match -q "*$SSH_AUTH_SOCK*"
    rm -f $SSH_AUTH_SOCK
    setsid socat UNIX-LISTEN:$SSH_AUTH_SOCK,fork,mode=600 EXEC:"/mnt/c/path/to/npiperelay.exe -ei -s //./pipe/openssh-ssh-agent",nofork >/dev/null 2>&1 &
    disown
end
```

`ssh-add -l` in WSL should then list the keys the Windows agent holds. Nothing here starts the Windows agent or the relay for you, and after a WSL restart a stale socket file is left behind, which the snippets remove and a hand-written one may not.

An sshush in the distro can use a relay like this one too, as an agent it does not run:

```toml
[agent]
type = "external"
socket_path = "~/.ssh/sshush-windows.sock"
```

Everything in the list above then works the same way, except that `sshush start`, `stop` and `reload` refuse: neither the relay nor the agent is sshush's to manage there.

## Installing

Every install has the same programs. The Store signs what it installs. The others are not signed yet, so Windows' SmartScreen warns about those from the internet, and Smart App Control or your company may block them. Your config, keys and vault are in your profile, and uninstalling leaves them there.

### With the MSI

Download `sshush-<version>-windows-amd64.msi`, or `-arm64.msi` for Windows on ARM, from the [release](https://github.com/ollykeran/sshush/releases/latest) and open it. It installs for you alone, into `%LOCALAPPDATA%\Programs\sshush`, and needs no administrator. It adds that folder to your `PATH`, puts the tray in the Start menu, and starts the tray when you sign in, which "Start at sign-in" in the tray turns off.

An upgrade stops sshush while it replaces it, and starts it again if it starts at sign-in. A vault has to be unlocked again.

To install it for everyone, with Intune or SCCM, say, or to have it disable Windows' ssh-agent as well, see [packaging/msi/README.md](../packaging/msi/README.md).

### With winget (coming soon)

Once Microsoft's repository has it:

```powershell
winget install ollykeran.sshush
```

It installs the MSI, for you alone. `--scope machine` is for everyone on the PC.

### With Scoop

```powershell
scoop install https://github.com/ollykeran/sshush/releases/latest/download/sshush.json
```

Scoop does not update a program that runs, so stop sshush first with `sshush-tray --quit`.

### From the Microsoft Store

sshush is in the Microsoft Store as [**sshush agent**](https://apps.microsoft.com/detail/9NP7N124991G), for x64. It can be a few days behind a release here, as each version is certified first. The Store installs and updates it, and it runs where Windows blocks an unsigned program downloaded from the internet. It puts the tray in the Start menu, starts it at sign-in, and makes `sshush` a command in PowerShell, cmd and WSL.

To stop the tray starting at sign-in, untick "Start at sign-in" in it, or turn it off in Settings > Apps > Startup. Once it has been turned off in Settings, only Settings can turn it back on; the tray opens that page for you.

Your config, keys and vault are kept in your profile as usual, not in the package, so uninstalling the app leaves them where they are.

### From the zip

Releases include `sshush-<version>-windows-amd64.zip`, and `-arm64.zip` for Windows on ARM, holding `sshush.exe`, `sshushd.exe`, `sshush-sign.exe`, `sshush-tray.exe` and the two `sshush-wsl-relay-linux-*` programs that [`sshush wsl setup`](#setting-a-distro-up-from-windows) copies into a distro. Unpack them into one folder and add it to your `PATH`. The release's `checksums.txt` lists the SHA-256 of the zips and MSIs and of each binary in them (as `sshush-windows-amd64`, `sshushd-windows-amd64`, `sshush-sign-windows-amd64` and `sshush-tray-windows-amd64`, and the same with `arm64`); `sshush selftest` checks its own for you.

Run `sshush-tray.exe` for the tray; its "Start at sign-in" adds it to your user's `Run` key.

If several are installed, the Store's `sshush` comes first on `PATH`, and the MSI's last. The tray and the agent are one each whichever they are started from, so keep one.

`sshush-tray --quit` stops the tray, the agents and the WSL relays that run from its own folder, for replacing the files in it.

## Building

Cross-compile from any platform:

```sh
just build windows
```

which writes `build/windows-amd64/sshush.exe`, `sshushd.exe`, `sshush-sign.exe`, `sshush-tray.exe` and the two WSL relays; `just build windows-arm64` does the same for ARM64, and `just pkg zip-windows` zips both as a release does. The MSI is built by `scripts/msi.sh`; see [packaging/msi/README.md](../packaging/msi/README.md). The Store package is built by `scripts/msix.sh`; [packaging/msix/README.md](../packaging/msix/README.md) has how to build and try it locally.

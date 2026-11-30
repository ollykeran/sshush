# MSI

`sshush-<version>-windows-amd64.msi` and `-arm64.msi`, on the GitHub release. winget and Chocolatey install them. Neither is signed yet, so SmartScreen warns about them.

| File | |
|---|---|
| `sshush.wxs` | the package, for WiX 4 |
| `smoke.ps1` | installs, upgrades and uninstalls it on a CI runner |
| `../../scripts/msi.sh` | builds it; see its header |

## What it installs

| | For one user (default) | For everyone (`ALLUSERS=1`) |
|---|---|---|
| Needs an administrator | no | yes |
| Folder | `%LOCALAPPDATA%\Programs\sshush` | `%ProgramFiles%\sshush` |
| `PATH` | the user's | the machine's |
| Start menu | the tray | the tray |
| Start at sign-in (`StartAtSignIn`) | on; the tray's checkbox turns it off, and upgrades leave it as it is | each user turns it on in the tray |
| Disable Windows' ssh-agent (`DisableSshAgent`) | not available | off |

It has no wizard: it installs, with a progress bar or silently with `/qn`. The two can be installed side by side, as Windows Installer keeps them apart, so choose one.

```powershell
msiexec /i sshush-<version>-windows-amd64.msi /qn
```

Without starting at sign-in:

```powershell
msiexec /i sshush-<version>-windows-amd64.msi /qn ADDLOCAL=Main
```

## For Intune, SCCM and Group Policy

```powershell
msiexec /i sshush-<version>-windows-amd64.msi /qn /norestart ALLUSERS=1
```

`ADDLOCAL=Main,DisableSshAgent` also stops the **OpenSSH Authentication Agent** service (`ssh-agent`) and sets its startup type to Disabled, for everyone on the PC, so that sshush can use its pipe. The keys in it stay there. Uninstalling does not enable it again:

```powershell
Set-Service ssh-agent -StartupType Manual
```

`ADDLOCAL=ALL` includes it. Nothing is registered with Hyper-V: sshush listens for the user's own WSL virtual machine, which needs no administrator.

## Upgrades and uninstalling

Both run `sshush-tray.exe --quit` from the installed folder first. It stops the tray, the agents and the relays that run from that folder, so nothing needs a restart. After a per-user upgrade, if the tray starts at sign-in, it is started again, and starts the agent if one was running; a vault is locked then. In any other case, start the agent yourself. Uninstalling leaves `~\.config\sshush` and the vault alone.

Windows Installer ignores the fourth part of a version, so the MSI's is the one `scripts/msix.sh` makes: `0.3.0` is `0.3.99`, and `0.3.1-rc.2` is `0.3.102`.

## Building

On Windows, with Git Bash and the .NET SDK. This puts WiX in `build/wix` and nowhere else:

```powershell
bash scripts/msi.sh tools build/wix
```

```powershell
$env:WIX = "$PWD\build\wix\wix.exe"; just pkg msi
```

`build.yml` installs the MSIs on x64 and ARM64 runners, and `release.yml` does before it publishes them. `smoke.ps1` runs nowhere else, as it changes the PC it runs on.

## Not done yet

- **Signing.** It belongs in `release.yml` between the `build` and `msi` jobs, before anything is packed or hashed; the MSIs are then signed after they are built.

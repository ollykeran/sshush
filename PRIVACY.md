# Privacy policy

*Effective 30 November 2026. Applies to sshush and to "sshush agent" in the Microsoft Store.*

sshush is an SSH agent that runs on your computer. It collects no personal data, has no accounts, and sends nothing to its developer: no telemetry, analytics, crash reports or advertising.

## What stays on your computer

sshush reads and writes these files on your own machine, and nowhere else:

- your SSH keys, and the encrypted key vault if you create one;
- its configuration (`~/.config/sshush`), pidfile and logs;
- a log of what the agent was asked to do (`~/.config/sshush/agent.log`): the program that asked, the key's fingerprint and comment, and the time, but never what was signed, a passphrase or a private key. Set `[log].level = "off"` to keep none;
- when each key was last used, with your tags and notes on it, in the vault or `keys-meta.json`. Set `[agent].track_use = false` to keep no times of use;
- `~/.ssh/config` and your shell or PowerShell profile, only when you run the setup that adds sshush to them.

Your private keys are never sent anywhere. The agent answers only programs on your computer that connect to its socket or named pipe.

## When sshush uses the network

sshush makes no network requests unless you use one of these, or turn on the update check:

| Command | Contacts | Why |
|---|---|---|
| `sshush version --check` | `api.github.com` | to see whether a newer release exists |
| `sshush selftest` | `github.com`, or `sum.golang.org` for a build from `go install` | to check the program you are running matches the published release |
| `sshush doctor`, and Doctor in the TUI or the tray when you open it | `github.com`, or `sum.golang.org` | the same check |
| `sshush copy-id`, `sshush rotate`, and their items in the tray and TUI | the servers you name, or agree to | to add your public key to them, or remove it |
| `sshush known-hosts check` | the server you name | to ask for its host key |
| `sshush github add-key`, `sshush gitlab add-key`, `--github`, and their items in the tray and TUI | GitHub or GitLab, through `gh`, `glab` or your browser | to add your public key to your account |
| the GitHub test in the tray's setup | `github.com`, through `ssh` | to try signing in with a key |
| **Update available** in the tray | GitHub through your browser, or winget's sources | to get the release |
| the tray's update check, off unless you turn it on | `api.github.com`, once a day | to see whether a newer release exists. It names only `sshush`, not your version, system or account |

`sshush selftest --extended`, and the tray's extended test, also make an SSH connection, but only to a temporary server on 127.0.0.1 that sshush starts and stops itself; nothing leaves your computer.

The version and checksum requests send nothing about you or your keys. Adding a key to a server or account sends that public key and its comment. Like any web request they reveal your IP address to GitHub (Microsoft) or Google, whose own privacy policies apply.

**`sshush server`** is an optional SSH server that runs only if you start it. It listens on the address you configure and logs connections to a file on your computer. That log stays on your machine.

## The Microsoft Store

If you install sshush from the Microsoft Store, Microsoft handles the download and updates and may collect install and diagnostic data under the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement). The developer sees only Microsoft's aggregated, anonymous reports, such as install counts.

## Changes and contact

Changes to this policy are published in this file, and its history is in the repository. For questions, open an issue at <https://github.com/ollykeran/sshush/issues>.

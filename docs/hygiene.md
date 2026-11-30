# Looking after keys

What is kept of each key, the audit, replacing keys, several vaults, and a vault in a synced folder.

## Details

`sshush list -v`, the tray's Keys page and the TUI's Vault tab show, for each key:

| Detail | Change it with |
|---|---|
| When it was last used, and how old it is | nothing: the agent keeps them |
| Tags | `sshush vault tag KEY [TAG...]`, with `--remove` or `--clear` |
| Notes | `sshush vault note KEY [TEXT]` |
| A date to be reminded to replace it on | `sshush vault expires KEY 2027-06-30`, or `never` |
| Whether the tray says when it is used | `sshush vault notify on KEY` |

The reminder is not a lifetime: nothing happens to the key on that date.

A vault keeps the details itself. An agent of key files keeps them in `keys-meta.json` beside the config. Either way they are **not encrypted**, as comments and paths are not: write no secrets in notes. Only sshush's own programs on this machine can ask the agent for them; a host the agent is forwarded to cannot.

**Last used** shows whoever can read the file when you work. `[agent].track_use = false` stops keeping it, after a restart. It is kept in memory and written when the vault locks, when the agent stops, along with any other change, and otherwise at most every ten minutes (every minute for key files). Only signatures for other programs count: the selftest is no use of a key.

## Audit

`sshush audit`, and **Audit…** on the tray's Keys page, look for:

| | |
|---|---|
| bad | DSA keys, RSA keys under 2048 bits, key files that others can read |
| worth a look | RSA keys under 3072 bits; keys not used for 180 days (`--stale-days`) or older than 3 years (`--max-age`); keys whose date has come; key files with no passphrase; a key in several profiles; signatures with SHA-1 (`ssh-rsa`) in the last 90 days; conflict copies of the vault |
| notes | ECDSA P-256 keys; a key that goes by several comments; a vault in a synced folder |

It changes nothing. It exits with status 1 when something is bad; `--json` is for scripts. A key counts as unused only from when sshush began to keep its use. The tray audits every hour: something bad puts the red dot on its icon, and a date that has come is said in a notification once a day.

What the agent was asked to do is another matter: see `sshush logs`.

## Replacing a key

```sh
sshush rotate work
```

makes a new key of the same type or a better one (`--type`, `--bits`), with the old one's hosts, policy, constraints, tags and notes. It then offers to let the new key in to each host the old one is for, and to add it to GitHub when that is one of them. `--deploy user@host` and `--github` do so without asking, and `--no-deploy` does neither. Hosts that are patterns, such as `*.corp.example`, name no server: use `--deploy` or `sshush copy-id` for those.

The old key stays in the vault and goes on working, marked to be removed in 30 days (`--retire-in`). The audit and the tray say when the date has come. Then

```sh
sshush rotate --finish work
```

offers to take it out of `authorized_keys` on each host, and asks before it takes it out of the vault. It signs in to the hosts with another key, or your password, so it cannot shut you out. Delete the key from your GitHub account yourself.

Only a vault's keys can be replaced so. In the tray, under **More…** for the key: **Replace with a new key…**, and later **Remove the replaced key…**.

## Profiles

A profile is a vault of its own, such as one for work, so that keys are not mixed. The agent serves one at a time.

```toml
[agent]
type = "vault"
profile = "work"     # which the agent serves; 'sshush profile use' sets it

[vault]
vault_path = "~/.config/sshush/vault.json"   # the profile "default"

[profiles.work]
vault_path = "~/.config/sshush/work.vault.json"
socket_path = '\\.\pipe\sshush-work'         # optional: an agent of its own
```

```sh
sshush profile add work
sshush vault init --vault-path ~/.config/sshush/work.vault.json
sshush profile use work
sshush profile list
```

`profile use`, and the list in the tray's header, lock the vault that is served and restart the agent with the other, at the same endpoint. Programs that use the agent notice nothing but other keys. `sshush profile use default` goes back to the vault in `[vault]`. Windows Hello is set up for each profile by itself.

**Two at once.** A profile with a `socket_path` can also have an agent of its own, beside the main one, in shells where `SSHUSH_PROFILE` names it:

```powershell
$env:SSHUSH_PROFILE = "work"
sshush start --shell powershell | Invoke-Expression
```

Every `sshush` command in that shell is about that agent. It has its own pidfile and log (`agent-work.log`), and serves only its socket: Pageant, the Cygwin socket and WSL stay the main agent's. `SSHUSH_PROFILE` naming a profile that has no agent of its own is an error, rather than a command that works on the wrong vault. `sshush profile` and the tray are always about the main agent.

## A vault in a synced folder

The vault file can be in OneDrive, Dropbox or the like, and used on several PCs. Before the agent writes it, it looks whether something else has, and if so **merges** the two:

- every key in either is kept;
- of a key in both, the copy that was changed last counts, as a whole;
- a key that was removed on one stays removed, even if it was changed on the other since. Adding it again brings it back.

The agent also takes over what another PC wrote when it lists keys and when the vault is unlocked. Removed keys leave a note of their fingerprint and the time in the file, for this. The clocks of the PCs decide what is last, so keep them right.

**Conflict copies.** A sync program that finds two PCs wrote the file at once leaves a copy, such as `vault-LAPTOP.json` or `vault (1).json`. The tray offers to merge it, and `sshush vault merge` does. The copy is renamed to `….merged-<time>`, not deleted.

**The passphrase.** Vaults under different passphrases are never merged: neither can decrypt the other's keys. When you change the passphrase on one PC, the agent on another goes on serving what it has unlocked, but refuses to write. Lock it, and unlock it with the new passphrase. A change that was made there in between and did not reach the file is lost, so change the passphrase while the other PCs are locked.

**Versions.** Update sshush on every PC before you share a vault between them. An older one knows nothing of merging, and drops the notes of what was removed, so a removed key can come back.

What is in the clear in the file — comments, paths, tags, notes, times of use — is in the clear for the sync service too. The keys are not.

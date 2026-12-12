# Servers, GitHub and git

What sshush does around a key besides holding it: which hosts it is offered to, letting it in to servers, adding it to GitHub or GitLab, and signing commits with it.

Each is a command, an item in a key's menu in the tray (**More…** beside it on the Keys page, or a right-click), and an item in the TUI's key menu (`m` on the Agent tab).

## Which hosts a key is offered to

ssh offers a server every key the agent has, and a server gives up after six: with many keys loaded, "Too many authentication failures" comes before the right one. Say which hosts a key is for:

```sh
sshush hosts work github.com '*.corp.example'
sshush hosts                # what is offered where
sshush hosts work --all     # to every host again
```

A key with no hosts is offered to every host. In a pattern `*` is any characters and `?` any one; a host with no port is for every port.

A vault keeps the hosts with the key. Without a vault, and for dotfiles, they are rules in the config, which come before the vault's:

```toml
[[agent.rules]]
key   = "SHA256:abc…"   # or the key's comment, or the path of its file
hosts = ["github.com", "gitlab.com"]
```

The agent reads changed rules from the file by itself.

OpenSSH 8.9 and later tells the agent which host it is connecting to before it asks for the keys, so the agent lists only those for that host, by what `known_hosts` calls it. All keys are listed to a program that does not say (an older ssh, Git for Windows' own, PuTTY), to a host `known_hosts` has no name for, and to whoever is at the far end of a forwarded connection.

This decides what is *offered*. It is no limit on what a key may be used for: for that, see `ssh-add -h` and [Approval](config.md#approval).

### For any ssh

`sshush ssh-config sync` writes the hosts into a block of `~/.ssh/config`:

```
# BEGIN sshush managed
# sshush rule SHA256:abc… work
Host github.com *.corp.example
    IdentityFile ~/.config/sshush/pub/SHA256_abc….pub
    IdentitiesOnly yes
Host *
# END sshush managed
```

`IdentityFile` names a *public* key, for which ssh asks the agent. Unlike the agent's own filter, this has those hosts offered no other key at all. ssh goes by the name you type, not the one it stands for. Run it again when the hosts change; the vault must be unlocked.

`sshush ssh-config add <alias> --host H [--user U] [--key K] [--port P] [--jump J]` adds a host of its own to the block, and `sshush ssh-config remove <alias>` takes it out; `remove --all` takes out the whole block. Nothing outside the block is touched, what changes is shown first (`--dry-run` only shows it), and the file as it was is kept as `config.bak`. A `config.bak` that was there before sshush's first is kept as `config.bak.old`.

## Letting a key in to a server

`sshush copy-id [-i key] [-p port] [user@]host` signs in and adds the key to `~/.ssh/authorized_keys`, unless it is there already. It signs in with the agent's keys, or asks for your password. The host's key is checked against `known_hosts`: you are asked about one that is not there, and one that differs is refused. Names, users and ports in ssh config count; hosts behind `ProxyJump` or `ProxyCommand` are not supported, nor are servers with no POSIX shell, such as Windows'.

## GitHub and GitLab

`sshush github add-key [key] [--signing]`, and `sshush gitlab add-key`, add a key to your account with [`gh`](https://cli.github.com) or [`glab`](https://gitlab.com/gitlab-org/cli) when that is installed and signed in. Otherwise the key is copied and the page to paste it into opened. sshush never sees a token.

## Signing commits

`sshush git signing setup [--key K] [--local] [--sign-commits] [--github]` sets git up to sign with a key in the agent:

| Setting | |
|---|---|
| `gpg.format` | `ssh` |
| `user.signingkey` | the key itself (`key::ssh-ed25519 …`), so no file is needed |
| `gpg.ssh.program` | `sshush-sign`, or with `--ssh-keygen` OpenSSH's `ssh-keygen` (on Windows System32's) |
| `gpg.ssh.allowedSignersFile` | `~/.config/git/allowed_signers`, unless you have one; your `user.email` and the key are added to it |
| `commit.gpgsign` | `true`, with `--sign-commits` |

What changes is shown, and you are asked before anything you had set is replaced. `sshush git signing status` says how things stand, and so does `sshush doctor`. For commits to show as verified on GitHub the key must be added there as a signing key: `--github`, or `sshush github add-key K --signing`.

`sshush-sign` comes with sshush; in a Microsoft Store install `sshush` itself takes its place. It finds the agent by sshush's config, so it works from Git Bash, editors and windows with no `SSH_AUTH_SOCK`, where Git for Windows' own `ssh-keygen` does not. It signs for git and nothing else, and has `ssh-keygen` verify. The agent's log records what it signs as `sshsig:git`, as it does any message signed with `ssh-keygen -Y sign`.

## known_hosts

| | |
|---|---|
| `sshush known-hosts list [text]` | list the hosts; a whole name finds one that is hashed |
| `sshush known-hosts remove <host>` | take a host out, as `ssh-keygen -R` does, keeping `known_hosts.old` |
| `sshush known-hosts check <host>` | ask the host for its key and compare it, signing in to nothing |

The tray has a page for it, sorted by any column with a click on its heading. Its **Add…** asks a host for its keys, as `ssh-keyscan` does, or takes lines pasted from `ssh-keyscan` or another `known_hosts`, and shows their fingerprints before it adds them: compare those with ones whoever runs the host gave you. A key that differs from the one already there is not added from a host asked. When ssh says "REMOTE HOST IDENTIFICATION HAS CHANGED", find out why before you remove the host: somebody may be posing as it.

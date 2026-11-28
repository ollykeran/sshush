# Key files

sshush reads private keys in these formats, wherever it takes a key file (`sshush add`, `vault add`, `[agent].key_paths`, the TUI and the tray):

| Format | Starts with | Encrypted? |
|---|---|---|
| OpenSSH (what `ssh-keygen` writes) | `-----BEGIN OPENSSH PRIVATE KEY-----` | yes or no |
| PEM, PKCS#1 or SEC 1 (`ssh-keygen -m PEM`) | `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN EC PRIVATE KEY-----` | yes or no |
| PKCS#8 (`ssh-keygen -m PKCS8`, OpenSSL) | `-----BEGIN PRIVATE KEY-----`, `-----BEGIN ENCRYPTED PRIVATE KEY-----` | yes or no |
| PuTTY `.ppk`, versions 2 and 3 | `PuTTY-User-Key-File-` | yes or no |

The key types are Ed25519, RSA and ECDSA (P-256, P-384, P-521). DSA keys are refused because they are insecure. A `.ppk` holding an Ed448 key, or one protected with Argon2d, is also refused. Load an Argon2d file in PuTTYgen and save it again; it uses Argon2id by default.

See also: [Config](config.md) | [Vault](vault.md) | [Windows](windows.md)

## Keys protected by a passphrase

As with `ssh-add`, a key file's passphrase is asked for where you run the command. The key is decrypted there, and the agent only ever receives the decrypted key. Neither the passphrase nor the decrypted key is written anywhere. You get three tries.

- **CLI**: `sshush add`, `sshush vault add`, `sshush validate`, `sshush export` and `sshush import` prompt on the terminal. With stdin piped, they read one line per prompt.
- **TUI**: adding a found key that has a passphrase opens a prompt for it.
- **Tray**: **Add › Key file…** asks in a dialog.

In vault mode that is all there is to it. The vault stores the key under its own encryption, so the file's passphrase is not needed again.

An encrypted file hides its comment along with the key. sshush names such a key with the comment in the `.pub` beside it, if that holds the same key, and otherwise with the file name. A `.ppk` keeps its comment in the clear.

### Encrypted files in `key_paths`

In keys mode the daemon loads `[agent].key_paths` when it starts, and it cannot ask anyone for a passphrase. What it does with an encrypted file is up to `[agent].encrypted_keys`:

| Value | At startup | Then |
|---|---|---|
| `"prompt"` (default) | The key is left out and recorded as waiting for its passphrase. | `sshush start` asks for it when run in a terminal. Otherwise unlock it with `sshush unlock-key`, the TUI's `u` on the Agent tab, or **Unlock…** in the tray. |
| `"deferred"` | The key is listed (`ssh-add -l` shows it), like Pageant's `--encrypted`. | It can only sign once unlocked. Until then a signature is refused, with a line in the daemon's log. |
| `"skip"` | As for `"prompt"`. | `sshush start` does not ask; unlock it as above when you want it. |

`sshush unlock-key` with no arguments lists the waiting keys. It also lists files the agent could not read or parse, and why. `sshush unlock-key <comment|file|fingerprint>` unlocks one key, and `--all` unlocks every one. `sshush reload` updates the list when `key_paths` changes.

A key stays unlocked until the agent stops, or until it is removed with `sshush remove` or `ssh-add -d`. Locking the agent hides it, as it does every key.

The public key of an encrypted OpenSSH or `.ppk` file can be read without its passphrase. For an encrypted PEM or PKCS#8 file it comes from the `.pub` beside it. Without one, the agent cannot say which key is waiting, and `deferred` cannot list it.

### Changing the comment of an encrypted key

`sshush edit --comment`, the TUI and the tray change a comment by rewriting the key file. They do that only for an unencrypted OpenSSH file, because rewriting any other file would change its format or drop its passphrase. For an encrypted key use `ssh-keygen -c -f FILE`, and for a `.ppk` use PuTTYgen. A key in a vault can always be renamed there.

## Exporting

```
sshush export FILE                                  # the public key, as before
sshush export FILE --format openssh -o NEW          # the private key, OpenSSH format
sshush export FILE --format ppk -o NEW.ppk          # the private key, PuTTY .ppk (version 3)
```

The private-key formats ask for a passphrase to protect the new file. Leave it empty, or pass `--no-passphrase`, to write it unencrypted. They need `-o` and never overwrite an existing file. A `.ppk` is written the way PuTTYgen writes it: AES-256-CBC with an Argon2id-derived key and an HMAC-SHA-256 MAC.

In the tray, right-click a key that has a file and choose **Export as PPK…**.

## Importing from other agents

```
sshush import windows-agent [--to vault|files] [--dir DIR] [--no-passphrase]
sshush import pageant       [--to vault|files|config] [--dir DIR] [--no-passphrase]
sshush import ppk FILE...   [--to vault|files|config] [--dir DIR] [--no-passphrase]
```

`--to` says where the keys go:

- `vault` stores them in the vault, with autoload on. This is the default when the agent is a vault.
- `files` writes them as OpenSSH key files in `--dir` (default `~/.ssh`), each with a `.pub`. They are encrypted with a passphrase you choose once for all of them, unless you leave it empty or pass `--no-passphrase`. A file is named after the key's comment and never replaces another.
- `config` is for `.ppk` files, and is the default in keys mode. It adds them, as they are, to `[agent].key_paths`, since the agent reads `.ppk` files, and loads them now. Only that line of `config.toml` is changed.

In the tray these are under the **Add** button: **Import from the Windows ssh-agent…** and **Import from PuTTY / Pageant…**.

### The Windows ssh-agent service

Windows' own OpenSSH agent keeps every key added with `ssh-add` in the registry, under `HKCU\Software\OpenSSH\agent\keys`. Each key is encrypted with DPAPI for your account. That is often the only copy left, if the key file was deleted after `ssh-add`. `sshush import windows-agent` reads those keys and decrypts them as you.

- **It needs an elevated terminal.** The service lets only Administrators and SYSTEM read that registry key. Run the command from PowerShell started as administrator, as the same user who added the keys; DPAPI decrypts only for that user. The tray offers to open such a PowerShell for you.
- **Nothing in the store is changed.** The command prints the fingerprints it imported. Once you have checked them in sshush, stop the service so nothing uses the store again:

  ```powershell
  Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled
  ```

  sshush already serves the OpenSSH pipe that service used. See [Windows](windows.md#the-agents-named-pipe).

Certificates and security-key (`-sk`) entries are reported and skipped.

### Pageant

Pageant keeps no store: it loads `.ppk` files. `sshush import pageant` finds the ones you use in two places:

- the private key file of each saved PuTTY session (`HKCU\Software\SimonTatham\PuTTY\Sessions\*\PublicKeyFile`);
- the files a Pageant started at sign-in loads, from a shortcut in the Startup folder or an entry under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.

It lists what it found, then imports the files that still exist. For a file it did not find, use `sshush import ppk FILE`.

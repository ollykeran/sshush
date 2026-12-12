# Vault

The sshush **vault** is an optional mode where SSH private keys live in a single JSON file on disk. Material is **encrypted at rest** with a **master key** derived from your passphrase. The running agent holds the master key only while **unlocked**; locking wipes it from memory. The `sshush vault` command group creates the vault file and manages identities (list, add, remove, autoload, session load, recovery unlock).

This page matches the implementation in `internal/vault/` (the store and the agent), `internal/vaultops/` (the operations themselves) and `internal/cli/vault.go` (the command surface). For config keys and high-level setup, see [Config Reference](config.md) (sections `[agent]`, `[vault]`, and **Vault**). If you are upgrading from a flat `config.toml`, read [Migration from flat TOML](config.md#migration-from-flat-toml-breaking) first.

## What the vault does

1. **On disk**: One file (default name `vault.json`, or a path you choose) stores metadata and one record per identity: public key, comment, autoload flag, and an **AES-256-GCM** ciphertext of the private key material (`encrypted_blob` in JSON). The file is human-readable JSON; private keys are not stored in plaintext.
2. **Master key**: A 32-byte key derived from your **master passphrase** and a random **salt** using **Argon2id** (`internal/kdf`). That key encrypts a **canary** string at init time; successful unlock decrypts the canary and proves the passphrase is correct (constant-time compare).
3. **Agent**: In vault mode, the daemon uses `VaultAgent`, which implements the SSH agent protocol with encrypted storage. While **locked**, the agent lists no keys (same idea as a locked OpenSSH agent). While **unlocked**, the master key stays in memory so identities can be listed and signing can decrypt blobs temporarily.
4. **Recovery (optional)**: If you did not pass `--no-recovery` at `vault init`, a **BIP-39** 24-word mnemonic is generated. A separate salt and Argon2id derivation wrap the master key for recovery-based unlock. The phrase is written to `recovery.txt` beside the vault (readable only by you: mode `0600`, or the equivalent access list on Windows) and shown once in the terminal.

**Path resolution**: If `vault_path` is a directory or ends with a path separator, the vault file is `vault.json` inside that directory (`internal/vault/path.go`). Otherwise the path is used as the file path.

## Cryptography

| Piece | Mechanism | Code / reference |
|--------|-----------|------------------|
| Key derivation (passphrase and recovery phrase) | Argon2id, 32-byte output | `internal/kdf`: time cost `3`, memory `64 MiB`, `1` thread; see [RFC 9106](https://datatracker.ietf.org/doc/html/rfc9106) |
| Per-blob encryption | AES-256-GCM, 12-byte random IV prepended to ciphertext | `internal/vault/cipher.go`; GCM is an AEAD mode ([NIST SP 800-38D](https://csrc.nist.gov/publications/detail/sp/800-38d/final)) |
| Salt generation | 16 random bytes | `kdf.GenerateSalt` |
| Recovery mnemonic | 256-bit entropy, 24 words | `github.com/tyler-smith/go-bip39` ([BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)) |
| Passphrase policy for **new** vaults | Non-empty (whitespace-only rejected); minimum length and optional character classes from `DefaultPassphrasePolicy` | `internal/vault/passphrase_policy.go` (policy applies to a new passphrase, at `vault init` and `vault passwd`, not on unlock) |

**Signing path**: `Sign` decrypts the identity blob with the master key, builds a signer, signs, and **wipes** the decrypted buffer (`internal/vault/agent.go`). The agent does **not** expose `Signers()` with long-lived decrypted keys; it returns "not implemented" so clients cannot keep raw `ssh.Signer` instances for every key.

**On-disk write**: `Save` writes a temp file readable only by you (mode `0600`; on Windows an access list naming you and SYSTEM, see `internal/secfile`), syncs it, and renames it over the vault path (`internal/vault/store.go`).

## Why this is considered secure (threat model)

- **At-rest secrecy**: Without the passphrase (or recovery phrase, if enabled), disk theft or backup leakage does not expose private keys; only ciphertext, salts, and public data are present.
- **Strong KDF**: Argon2id is a modern memory-hard password hash, intended to resist GPU and ASIC guessing compared to fast hashes.
- **Authenticated encryption**: GCM provides confidentiality and integrity for each blob; tampering should fail at decrypt.
- **Memory**: The master key is kept sealed while unlocked, and keys are decrypted only for the moment of a signature, in memory that is locked and wiped. See [What a memory dump can reveal](#what-a-memory-dump-can-reveal).
- **Lock**: `Lock` zeroes the master key in process memory and frees it; until unlock, operations that need decryption fail.

**Limits (honest caveats)**:

- While **unlocked**, the master key exists in the agent process. Anyone who can read that process memory, attach a debugger, or coerce the OS could still attack keys, similar to any unlocked agent.
- Passphrase **strength** is your responsibility. Policy enforces structural rules for new vaults but is not an entropy meter; a short or guessable passphrase weakens offline attacks against the vault file.
- Recovery phrase storage is as sensitive as the passphrase; anyone with the phrase and the vault file can derive the recovery key and unwrap the master key.
- The vault file and `recovery.txt` must be protected by filesystem permissions and backups you trust.

## What a memory dump can reveal

A dump of the agent's memory (a crash dump, a debugger, `/proc/<pid>/mem`, Task Manager's "Create dump file", a hibernation file) is how keys leave a machine that has no copy of them on disk. sshush keeps secrets out of what such a dump holds:

- **Locked**: nothing (but see the Linux AES caveat below). Not the passphrase, the master key, Argon2's work memory or any private key. Lock wipes the master key and has Go return freed memory to the system.
- **Unlocked**: no private key, and the master key only sealed, except for the instant of a signature. Each signature decrypts its key into memory that is wiped as soon as it is made.

The same holds in key files mode (`[agent].type = "keys"`): loaded keys are kept sealed, and signed with as the vault does.

How it is done (`internal/securemem`, `internal/securesign`):

| | Windows | Linux | macOS |
|---|---|---|---|
| Where secrets are kept | locked memory (`VirtualLock`) | `memfd_secret` where the kernel has it (off the kernel's own map of memory), else locked memory left out of core dumps | locked memory |
| Master key and keys between uses | sealed with `CryptProtectMemory` | sealed in the kernel keyring, readable by the agent's keyring thread alone | locked memory, not sealed |
| Argon2's 64 MiB | locked memory, wiped | locked memory, wiped | locked memory, wiped |
| RSA and ECDSA signatures | CNG, from a key blob in locked memory; CNG's stack wiped after | Go's crypto, in `runtime/secret` | Go's crypto, then wiped as far as Go allows |
| Ed25519 signatures | in locked memory | in locked memory | in locked memory |
| Others reading the process | the process's access list lets no other program of yours read it; no crash reports | not dumpable, no core dumps | no core dumps, no debugger may attach |

The programs that hand the agent its secrets keep them the same way. `sshush`, the TUI and the tray read a passphrase or recovery phrase into locked memory, send it to the agent from there (a key being added too) rather than through Go's SSH agent client, which copies each request, and wipe it after. A recovery phrase is made and checked in locked memory as well. Like the agent, they let no other program of yours read them and write no crash reports.

`sshush doctor` and `sshush info` show how the running agent keeps secrets ("Memory protection"), and doctor says what would keep them safer.

What remains, by platform:

- **macOS**: Go's RSA and ECDSA code makes copies of a key's values that cannot be wiped; they stay in freed memory until it is reused. Ed25519 keys are not affected. Nothing is sealed between uses.
- **Linux, built without `runtime/secret`**: release builds for amd64 and arm64 are made with `GOEXPERIMENT=runtimesecret`. A build without it leaves the same RSA and ECDSA copies as macOS, and doctor warns of it.
- **Linux, the master key's AES key schedule**: Go's AES expands the master key into round keys for each blob it decrypts, and on Linux a copy of them is now and then still found after lock. It is the one leftover there is not yet a fix for.
- **Linux, many keys**: the kernel keyring has a quota per user (`/proc/sys/kernel/keys/maxbytes`, 20000 bytes by default). Keys beyond it are kept in locked memory instead of sealed, and doctor says so. Raise the quota for many large RSA keys.
- **Locked memory limit**: where `ulimit -l` is too low for what the agent locks, secrets may be written to swap. Doctor says so; raise the limit (`LimitMEMLOCK=` for a systemd service).
- **Typing and showing secrets**: a terminal's keystrokes reach the CLI and the TUI one key at a time as strings of their own, and a paste all at once; a recovery phrase shown in the TUI, or copied to the clipboard by any of them, is made into a string to do so; and a Windows text box keeps its own copy of what is typed into it, which Windows frees but does not wipe. Those copies are left to be reused, not wiped.
- **Hibernation**: Linux will not hibernate while the agent holds `memfd_secret` memory. On Windows, sealed secrets are written to `hiberfil.sys` only encrypted.

What no program can keep from a dump: an administrator, root or SYSTEM can read any process, as can a kernel debugger, and memory can be read from a machine's chips while it is on ("cold boot"). Lock the agent when you are away from the machine: `sshush lock`, or have it lock itself with [`[lock]`](config.md) (`on_session_lock`, `on_sleep`, `idle_minutes`).

## Comparison to classic `ssh-agent` and in-memory keys

OpenSSH’s `ssh-agent` loads **decrypted** key material into the agent and keeps it there until the key is removed or the agent exits (see `ssh-agent(1)` and [OpenSSH agent protocol](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent-04)). Keys are **not** stored encrypted by the agent on disk; usual practice is encrypted PEM files on disk, decrypted when you `ssh-add`.

**What the vault adds:**

| Aspect | Typical ssh-agent + encrypted PEM on disk | sshush vault |
|--------|-------------------------------------------|--------------|
| On-disk private keys | PEM may be passphrase-encrypted per file; many keys mean many passphrases or scripts | Single vault file; one master passphrase encrypts all identities |
| Agent memory while running | Decrypted keys often stay in agent memory for the session | Master key sealed when unlocked; signing decrypts per operation into memory that is wiped after |
| Lock | OpenSSH agent supports lock with a password; behavior depends on client | `sshush lock` wipes the master key; list/sign stop until unlock |
| Recovery | Usually backup of PEM files or export | Optional BIP-39 phrase wrapping the master key (`unlock-recovery`) |
| Portability | Copy key files | Copy `vault.json` (and protect recovery material if used) |

The vault does **not** remove the need to trust the machine while the agent is **unlocked**. It improves **at-rest** handling (one encrypted bundle, Argon2, AEAD) and gives a clear **lock** semantics tied to wiping the derived master key.

## OpenSSH agent interop (primary target)

The vault agent speaks the standard SSH agent protocol over `SSH_AUTH_SOCK`, served by `golang.org/x/crypto/ssh/agent` (`internal/agent/server.go`) with the same opcodes OpenSSH uses. Real OpenSSH clients (`ssh`, `ssh-add`, `scp`) talk to it directly. Behavior is **OpenSSH-first**: RFC 9987 / the IETF agent draft is a background reference only, used where it matches deployed OpenSSH.

### Reply rules that match OpenSSH

- **Lock / Unlock state**: locking an already-locked vault fails; unlocking an already-unlocked vault, or unlocking with the wrong passphrase, fails (OpenSSH reply rules).
- **Remove of an unknown key**: `ssh-add -d` for a key the vault does not hold fails, like OpenSSH's SSH_AGENT_FAILURE.
- **rsa-sha2 signing**: RSA identities sign with `rsa-sha2-256` / `rsa-sha2-512` when the client requests them (what `ssh` needs for modern RSA host/client auth). Non-RSA keys and unknown flag values are rejected.
- **Add constraints**: `ssh-add -t` (lifetime) is honored — the identity expires and is dropped lazily on the next List/Sign; one the vault already kept is only unloaded. `ssh-add -c` (confirm) is stored with the identity, and every use then needs your approval (see [Config](config.md#approval)). `ssh-add -h` (destination constraints) is enforced, for this run of the agent unless it is asked to be kept (see [Key files](key-files.md#destination-constraints)). Any other constraint extension is **rejected** rather than silently ignored.
- **Certificates**: kept with the identity of their key, and listed after it. One that has expired is dropped lazily on the next List/Sign and logged as `cert-expired`. See [Key files](key-files.md#certificates).
- **Extensions**: extension replies use the OpenSSH shape — a raw body, or SUCCESS / FAILURE / EXTENSION_FAILURE — never the RFC 9987 type-29 wrapper. The OpenSSH `query` extension returns the supported names: `query`, `sshush-op`, `session-bind@openssh.com`.
- **`sshush-op`**: the single extension carrying every sshush operation (`internal/agent/op.go` lists them all). The vault's include vault-locked, lock, unlock, unlock-recovery, session-load, session-unload, set-autoload, set-comment, add-key, list-identities, change-passphrase, set-recovery, wrap-master-key, unlock-wrapped, set-certificate, rotate-key, merge-vault and add-hardware. A failed request answers with protocol-level *success* and a status byte in the body, because the agent protocol discards the body of a failed extension reply; that is how a caller learns the vault was locked rather than the identity being absent. Requests are `[version][op][payload]`, responses `[version][status][data]`. It replaces the per-operation extensions that preceded it, so an `sshush` and an `sshushd` from different versions will not interoperate — restart the daemon after upgrading. See [Architecture](architecture.md#why-a-failure-knows-its-own-reason).

### Lock: wipe vs OpenSSH soft-lock

OpenSSH's lock is a soft gate: keys stay in the agent and a passphrase gate is set. The vault lock is **stronger**: it wipes the derived master key from memory, so identities cannot be decrypted until unlock. At the protocol level both behave identically (locked → no identities listed, signing fails).

### Out of scope

- **Smartcard / PKCS#11** requests (opcodes 20/21/26) → FAILURE, the same class of failure as an OpenSSH agent without PKCS#11 support. Smartcards are used on Windows without them: see [Hardware keys](hardware-keys.md).
- **Ed 448** keys — not in `golang.org/x/crypto/ssh` and not needed by common OpenSSH clients.
- **Agent forwarding** — an SSH connection feature, not agent-socket work.
- **Custom `ServeAgent`** — the wire stays on `x/crypto`.

Background: OpenSSH `PROTOCOL.agent` and RFC 9987; where they diverge (notably extension success replies), this agent follows OpenSSH.

## Configuration prerequisites

- **`sshush vault init`**: Set `[vault].vault_path` in config or pass `--vault-path`. Does not require the agent.
- **Every other `sshush vault` subcommand** works on the vault the **running agent** serves, and asks the agent what that vault holds. The vault file does not have to be readable from where you run the command, or be on the same machine: that is what lets one daemon on Windows serve PowerShell and WSL (see [Windows](windows.md#using-it-from-wsl)). All but `list` need that vault agent running.
- **`[vault].vault_path`** is what those subcommands fall back on when no vault agent answers: `vault list` reads the file and shows **LOADED** as `n/a`. It is also read when the agent will not say what it holds, which is a locked vault, or an `sshushd` from before the `list-identities` operation.
- **`--vault-path`** names a file for one command, and that file is then read even with a vault agent running. Naming a vault other than the agent's never prompts for the agent's passphrase.
- **A locked vault** is unlocked in passing: the CLI prompts for the passphrase when the command needs the vault open.

Use `-c` / `--config` and `-s` / `--socket` as documented in global flags when needed.

---

## `sshush vault` subcommands

Global flags (all subcommands): `-c, --config`, `-s, --socket`.

### `vault init`

Creates a new vault. Prompts for passphrase twice (confirm).

| Flag | Meaning |
|------|---------|
| `--vault-path` | Vault file path (default: `[vault].vault_path` from config) |
| `--no-recovery` | Do not generate a 24-word recovery phrase |
| `--recovery-file` | Also write the recovery phrase to this file (readable only by you) |

If recovery is enabled (default): generates a mnemonic, enables recovery in the store, writes `recovery.txt` next to the vault, optionally `--recovery-file`, prints the phrase (with layout to reduce copy mistakes), and may copy to clipboard when supported.

Fails if the vault file already exists at the resolved path.

### `vault list`

Lists all identities: SHA256 fingerprint, whether each key is loaded in the **current** agent (if reachable), autoload flag, comment, key type.

| Flag | Meaning |
|------|---------|
| `--vault-path` | Read this vault file instead of asking the running agent (default: the agent's vault, else `[vault].vault_path`) |

Asks the running vault agent what its vault holds, which includes the identities it is not serving this session. With no vault agent it works from the vault file alone, and **LOADED** reads `n/a`.

A locked vault tells whoever connects to its socket nothing, the same as it lists no keys to `ssh-add -l`. So for a locked vault, `vault list` reads the vault file if there is one here, and prompts for the passphrase only if there is something to report as loaded; with no file to read, the passphrase is the only way to an answer.

### `vault add`

Adds private key files through the **running** vault agent: OpenSSH, PEM, PKCS#8 or PuTTY `.ppk`. A file protected by a passphrase is decrypted where you run the command, after asking for it, and the agent receives the plain key, which the vault then encrypts and persists. See [Key files](key-files.md).

```
sshush vault add <key_paths...> [--no-autoload]
```

| Flag | Meaning |
|------|---------|
| `--no-autoload` | Store without autoload (visible until daemon restart only, unless you `vault load` later) |

Requires a running vault agent. Default is autoload **on** (keys return after restart). The key file is read where you run the command and its contents sent to the agent, so a key in WSL can go into a vault on Windows; the path the vault records for it is the one the command saw. In vault mode, `sshush add` uses the same agent extension as `vault add`; `vault add` refuses a non-vault agent so you get a clear error if vault mode is off.

### `vault remove`

Removes identities from the vault **by talking to the agent** (so the store is updated consistently). Selectors:

- SHA256 fingerprint (`SHA256:...`)
- Comment (unique; ambiguous comments error)
- Path to a private key file (resolves to fingerprint)

```
sshush vault remove <fingerprint|comment|key_path...> [--vault-path ...]
```

Requires a running vault agent. Can remove keys that are not currently listed (e.g. after restart with autoload off). A key file path is read where you run the command, to find the fingerprint to remove.

This is a **permanent** deletion from the encrypted store — distinct from the session-unload operation (see below), which only hides an identity from the current agent session.

### `vault load`

For identities with **autoload off**, registers them in the **current** agent session until restart so SSH can use them without the PEM file.

```
sshush vault load <fingerprint|comment|key_path...> [--vault-path ...]
```

Requires minimum one selector argument; running, unlocked vault agent.

### `vault autoload`

Persists whether identities load automatically after daemon restart.

```
sshush vault autoload (on|off) <fingerprint|comment|key_path...> [--vault-path ...]
```

First argument: `on` / `off` (also `yes`, `true`, `1` or `no`, `false`, `0`). Requires running, unlocked vault agent.

Examples:

```text
sshush vault autoload on SHA256:abcd...
sshush vault autoload off my-key-comment
```

### `vault unlock-recovery`

Connects to the agent socket from config and unlocks using the **24-word** recovery phrase (stdin line). Fails if the vault was created with `--no-recovery` or the phrase is wrong.

No subcommand-specific flags beyond global `-c` / `-s`.

### `vault passwd`

Changes the vault's passphrase. The master key is derived from the passphrase, so a new passphrase means a new master key under a new salt. Every identity blob and the canary are encrypted again under it, and the vault is saved once, at the end. If anything fails partway, the file and the running agent are left as they were. The recovery phrase wraps the old master key, so the vault gets a new 24-word phrase, shown once. `--no-recovery` leaves the vault without one.

The change is proved with the current passphrase, or with `--use-recovery` the recovery phrase. It is checked against the vault itself; an unlocked agent is not enough. A running vault agent makes the change, because it holds the vault in memory and would write it back over a change made to the file. It stays locked or unlocked as it was. With no agent running, the vault file is changed directly. If `recovery.txt` is beside the vault, it is rewritten with the new phrase, or removed with `--no-recovery`.

| Flag | Meaning |
|------|---------|
| `--vault-path` | Vault file (default: the running agent's vault, else `[vault].vault_path`) |
| `--use-recovery` | Prove the change with the recovery phrase |
| `--no-recovery` | Leave the vault without a recovery phrase |

An `sshushd` older than this command reports that it cannot make the change. Restart it with `sshush reload`.

### `vault recovery regenerate`

Gives the vault a new recovery phrase, shown once; the old phrase stops working. The passphrase, and so every key's encryption, is unchanged. Takes `--vault-path` and `--use-recovery` as `vault passwd` does.

### `vault hello`

`vault hello enable`, `disable` and `status` have Windows Hello unlock the vault on this PC. Windows only; see [Windows](windows.md#windows-hello).

| Flag of `enable` | Meaning |
|------|---------|
| `--tpm` | Use a TPM key with a PIN, even where Windows Hello is set up |
| `--at-sign-in` | Ask nothing: unlock whenever the agent starts (less secure) |
| `--use-recovery` | Prove the change with the recovery phrase |

A wrapping key is made, and the agent returns the master key encrypted under it, given the passphrase: being unlocked is not enough. That goes in `hello.bin`, readable only by you, with the vault's ID (a hash of its salt) and no wrapping key:

- **Windows Hello** (`KeyCredentialManager`): the wrapping key is HKDF-SHA256 of a signature of a random challenge. The signature must be the same each time, so it is checked to be RSA PKCS #1 v1.5, of which there is one for each key and message.
- **TPM**: a random wrapping key, encrypted with RSA-OAEP by a key in the TPM that Windows asks a PIN for.
- **At sign-in**: a random wrapping key, encrypted with DPAPI.

To unlock, the front end gets the wrapping key from Windows and sends both to the agent, which unwraps the master key and proves it against the canary. The front end never holds the master key. The daemon does it itself when it starts, for a vault that unlocks at sign-in.

A new passphrase means a new master key, so `vault passwd` deletes `hello.bin`: what it wraps would still open a backup from before.

### `vault tag`, `vault note`, `vault expires`, `vault notify`, `vault merge`

What is kept of each key, and merging another PC's copy of the vault: see [Looking after keys](hygiene.md).

---

## TUI

`sshush tui` registers a **Vault** tab (`internal/tui/vault.go`) whenever `[agent].type = "vault"` and `[vault].vault_path` is set, and otherwise as soon as the running agent reports that it is a vault (`[agent].type = "windows"`, or `"external"` pointed at an `sshushd`) — it runs every `sshush vault` subcommand above (init, list with LOADED/autoload columns, add, remove, session load, autoload toggle, unlock by passphrase or recovery phrase, lock) without leaving the app. It is not a second implementation: both front ends call `internal/vaultops`, so a fix to a verb reaches the CLI and the tab at once. See [TUI Architecture](tui.md#vaultscreen) for the screen's layout, keybindings, and message flow.

Three surface differences are deliberate, and each is a property of the front end rather than of the operation:

- The CLI resolves a selector by fingerprint, exact comment **or** key file path; the tab resolves by fingerprint, because it selects a table row and already holds one.
- The CLI unlocks a locked agent in passing, prompting for the passphrase; the tab cannot, because a `tea.Cmd` cannot block for input. It reports the lock and offers its own unlock modal.
- `--no-recovery` and `--no-autoload` have tab equivalents on the shifted key: `I` initialises with no recovery phrase where `i` generates one, and `A` adds with autoload off where `a` adds with it. `--recovery-file` has none — the tab writes `recovery.txt` beside the vault and shows the phrase once.
- The CLI copies a freshly generated recovery phrase to the clipboard; the tab does not, and shows it instead.

One behavior is deliberately **not** shared with the CLI: the **Agent** tab's remove action (`d` on a loaded key) does not call `vault remove`. For a vault-backed agent it instead calls the session-unload operation, which hides the identity from the current agent session — the Vault tab's LOADED column flips to "no" — without touching its persisted `autoload` flag or deleting it from the vault. Session-unload is the reverse of session-load: the payload is a UTF-8 SHA256 fingerprint, carried by `sshush-op` and dispatched to `VaultAgent.sessionUnload`. Permanent deletion is only available from the Vault tab's own remove action and `sshush vault remove`, both of which call the plain ssh-agent `Remove` RPC described above.

## Related commands (outside `sshush vault`)

- **`sshush start`**: Unlocks the vault (passphrase prompt) when in vault mode.
- **`sshush unlock`**: Unlocks a locked agent with the master passphrase (vault) or the passphrase it was locked with (keys mode); to unlock a vault with the recovery phrase, use `sshush vault unlock-recovery`. See `internal/cli/unlock.go`.
- **`sshush unlock --hello`**: Unlocks the vault with Windows Hello.
- **`sshush lock`**: Locks the agent; for vault, wipes the master key from memory.
- **`sshush add`**: When the agent is a vault, adds keys into the vault (with agent-specific autoload defaults); see `internal/cli/add.go`.

For reload and keyring reconciliation, see [Config Reference](config.md) **Reload Behavior**.

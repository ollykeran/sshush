# Hardware keys

sshush can use SSH keys that cannot be copied off the device that made them: security keys (FIDO2), this PC's TPM, and smartcards. This works on Windows. On Linux and macOS the key files can be read and listed, but not used to sign. From WSL, with `[agent].type = "windows"`, the agent on Windows signs.

A key in hardware cannot be backed up. If the device is lost, so is the key, so add a second key to your servers too.

| Kind | Make it with | Each use |
|---|---|---|
| Security key | `sshush create ed25519-sk` or `ecdsa-sk` | Touch. `--verify-required` adds the PIN. |
| TPM | `sshush create ecdsa-tpm` or `rsa-tpm` | Nothing, or a PIN (`--pin`), or Windows Hello (`--hello`) |
| Smartcard | The card's own tools | The card's PIN, which Windows asks for |

The TUI's Create tab and the tray's **Create key** dialog make them too. `sshush list -v`, the TUI and the tray say which keys are in hardware and what they require. `sshush hardware` and `sshush doctor` say which devices this PC can use.

## Security keys

The private key file is the one `ssh-keygen` writes, and either program reads the other's, with or without a passphrase. `ssh-add` can load it as well.

`--resident` has the security key itself remember the key. `sshush import fido-resident` brings such keys to another PC. It runs `ssh-keygen -K`, and on Windows needs an administrator's terminal, because Windows gives other programs no way to list them.

With `[approval].skip_touch = true`, sshush does not also ask about a key that has to be touched. It still asks about one set to confirm every use, and about requests from a forwarded connection.

## TPM

The `.tpmref` file says which key in the TPM to use and holds no secret. Put it in `key_paths` or add it to the vault. It works only on the PC that made it, even where the vault is synced.

- `--pin`: the TPM checks the PIN, so no program can use the key without it.
- `--hello`: sshush asks Windows Hello before each use. Another program running as you could use the key without asking.
- Many TPMs cannot sign with SHA-512, which `ssh` prefers for RSA. If `rsa-tpm` is refused, set `PubkeyAcceptedAlgorithms rsa-sha2-256` for the host, or use `ecdsa-tpm`.

Removing the key from the agent, or deleting the file, leaves the key in the TPM. `sshush hardware delete FILE` deletes it for good.

## Smartcards

Any certificate in your Windows store whose private key is on a smartcard (PIV, YubiKey PIV, corporate cards) can be used. `sshush hardware` lists them. Turn them all on with `sshush hardware cards on` or **Show smartcard certificates** in the tray's settings, or name them in `config.toml`:

```toml
[[hardware]]
kind = "cng-cert"
thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567"  # or auto = true, for all
```

Restart the agent to apply it. Cards are listed only while the agent is unlocked. PKCS#11 is not supported.

## Testing without devices

`go build -tags hwemu` builds programs that, with `SSHUSH_HWEMU_DIR` set, use emulated devices whose unprotected keys are in that directory. Releases are built without it. `SSHUSH_TEST_TPM=1 go test ./internal/hw` also runs the TPM tests on a real TPM.

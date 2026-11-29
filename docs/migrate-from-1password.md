# Moving from 1Password's SSH agent

## What changes

- 1Password's agent hands out no private keys, so they cannot be imported from it. Export each one you need from its item in 1Password, in OpenSSH format, and add the file.
- Turn off 1Password's SSH agent in its Developer settings. It holds the pipe `ssh.exe` looks for, which sshush needs.
- An `IdentityAgent` line for 1Password in `~/.ssh/config` has to go.

## What stays the same

Your public keys, so nothing changes on servers or on GitHub. sshush can ask before a program uses a key, as 1Password does: see [approval](config.md#approval).

## Do it

1. Turn off 1Password's SSH agent.

2. Create a vault, unless you have one, and set `[agent].type = "vault"`. Then start sshush and add the exported files:

   ```powershell
   sshush vault init
   sshush start
   sshush vault add C:\path\to\exported-key
   ```

   Then delete the exported file: the vault has its own copy.

3. Check what still points at 1Password:

   ```powershell
   sshush doctor
   ```

   `ssh.config` shows an `IdentityAgent` line that is in the way, and `git.signing` whether the key Git signs commits with is loaded. If Git signs through `op-ssh-sign`, unset `gpg.ssh.program` in its config.

## Keeping both

To keep 1Password as the agent and use sshush's commands with it, set `[agent].type = "external"` (see [Config](config.md)).

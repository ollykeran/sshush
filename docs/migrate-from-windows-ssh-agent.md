# Moving from Windows' ssh-agent

sshush takes the place of the "OpenSSH Authentication Agent" service. Run `sshush doctor` first: it says what is in the way, and changes nothing.

## What changes

- The service has to stop. It and sshush both use the pipe `ssh.exe` looks for, and only one can hold it.
- The service keeps keys until you remove them. sshush loads key files when it starts, or keeps keys in a [vault](vault.md), encrypted under a passphrase.

## What stays the same

`ssh`, `git`, `ssh-add -l` and `~/.ssh/config` work as before, with no `SSH_AUTH_SOCK` to set.

## Do it

1. Stop the service, and start sshush. Windows asks for an administrator for the first. The service's keys stay in its store:

   ```powershell
   sshush doctor --fix=win.sshagent-service
   sshush start
   ```

2. Bring the keys over. They may be the only copy, if the files were deleted after `ssh-add`. Only an administrator may read them, so the fix opens an elevated PowerShell; it must run as the same user:

   ```powershell
   sshush doctor --fix=win.sshagent-keys
   ```

   They go into the vault if the agent serves one, and otherwise into key files in `~/.ssh`, which you then add to `key_paths`.

3. Check it:

   ```powershell
   sshush doctor
   sshush selftest --extended
   ```

The tray's setup (Settings, **Run setup again…**) does the same in a window.

## Going back

`sshush stop`, then in an elevated PowerShell `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`. Its keys are still there.

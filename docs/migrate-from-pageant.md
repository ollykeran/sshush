# Moving from Pageant

sshush answers as Pageant, so PuTTY, WinSCP, MobaXterm and plink use its keys with no change to them. It answers `ssh.exe` and Git at the same time.

## What changes

- Pageant has to close: one program at a time can answer as it. Take it out of your Startup folder, or it is back at the next sign-in.
- The same keys serve `ssh.exe`, Git and, if you like, [WSL](windows.md).

## What stays the same

- Your `.ppk` files. sshush reads them as they are.
- PuTTY's saved sessions.

## Do it

1. Import the `.ppk` files PuTTY's sessions and a Pageant started at sign-in use, and any others by name:

   ```powershell
   sshush import pageant
   sshush import ppk C:\keys\work.ppk
   ```

2. Close Pageant, and have sshush answer in its place. This restarts the agent, so unlock a vault again:

   ```powershell
   sshush doctor --fix=win.pageant-owner
   ```

3. Check it:

   ```powershell
   sshush doctor
   ```

If Git runs plink (`GIT_SSH`), it goes on working, through sshush.

## Going back

Set `pageant_emulation = false` under `[agent]` in the config, restart the agent, and start Pageant.

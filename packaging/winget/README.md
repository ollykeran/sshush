# winget, Scoop and Chocolatey

The manifests are templates (`*.in`) here, in `../scoop` and in `../chocolatey`. `scripts/manifests.sh` fills them in for a release, with the SHA-256 of its MSIs and zips, and the release workflow keeps the result as its `manifests` artifact. CI checks them with made-up hashes.

## winget

`ollykeran.sshush`, which installs the MSI, for one user or with `--scope machine` for everyone.

The first version is submitted by hand, as someone reviews it. After the release, download the `manifests` artifact and, with [wingetcreate](https://github.com/microsoft/winget-create):

```powershell
wingetcreate submit --prtitle "New package: ollykeran.sshush" winget
```

Later versions are submitted by the release workflow's `winget` job, for plain tags only. To turn it on:

1. Make a classic personal access token with the `public_repo` scope, for an account that has a fork of `microsoft/winget-pkgs`.
2. In the repository's *Settings > Environments*, make a `winget` environment, with a required reviewer to approve each submission, and put the token in it:

   ```sh
   gh secret set WINGET_TOKEN --env winget
   ```

3. Last, as it is what switches the job on:

   ```sh
   gh variable set WINGET_SUBMIT --body true
   ```

## Scoop

Each release has a filled-in `sshush.json`, which Scoop installs as it is:

```powershell
scoop install https://github.com/ollykeran/sshush/releases/latest/download/sshush.json
```

For `scoop install sshush`, copy it into the `bucket` folder of a `scoop-sshush` repository, or submit it to the `extras` bucket. `checkver` and `autoupdate` keep it up to date there.

The folder is put on `PATH` (`env_add_path`) rather than shimmed: the WSL relay runs `sshush.exe`, and a shim would be a second process between the two.

## Chocolatey

The package wraps the MSI, for everyone on the PC. Chocolatey's moderators review each version, so it is pushed by hand:

```powershell
choco pack chocolatey\sshush.nuspec
```

```powershell
choco push sshush.<version>.nupkg --source https://push.chocolatey.org/
```

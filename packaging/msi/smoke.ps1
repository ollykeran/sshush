<#
.SYNOPSIS
Installs the MSI, checks what it did, upgrades and uninstalls it, for one user
and then for everyone.

.DESCRIPTION
For a CI runner, which is thrown away afterwards: it writes ~\.config\sshush,
changes PATH, and stops and disables the ssh-agent service. It refuses to run
anywhere else. It needs an administrator, which a runner is.
#>
param(
  [Parameter(Mandatory)] [string]$Msi,
  # A later version's MSI, to upgrade to.
  [string]$Upgrade,
  # What sshush version has to say, if given.
  [string]$Version,
  # Also start the installed agent and run sshush selftest on it.
  [switch]$Selftest
)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) { throw 'smoke.ps1 changes the PC it runs on, so it only runs in GitHub Actions' }

$logs = Join-Path (Get-Location) 'build/msi-logs'
New-Item -ItemType Directory -Force $logs | Out-Null
$script:step = 0

function Assert($condition, [string]$what) {
  if (-not $condition) { throw "FAIL: $what" }
  Write-Host "ok    $what"
}

# Exit code 3010 would ask for a restart, which none of this should need.
function Invoke-Msi([string[]]$arguments) {
  $script:step++
  $log = Join-Path $logs "$($script:step).log"
  Write-Host "msiexec $arguments"
  $p = Start-Process msiexec.exe -ArgumentList ($arguments + @('/qn', '/norestart', '/l*v', "`"$log`"")) -Wait -PassThru
  if ($p.ExitCode) {
    Get-Content $log -Tail 60 | Write-Host
    throw "msiexec exited with $($p.ExitCode)"
  }
}

function Wait-Until([scriptblock]$condition) {
  for ($i = 0; $i -lt 60; $i++) {
    if (& $condition) { return $true }
    Start-Sleep -Milliseconds 500
  }
  return $false
}

function Get-Path([string]$scope) { [Environment]::GetEnvironmentVariable('Path', $scope) -split ';' | ForEach-Object { $_.TrimEnd('\') } }
function Get-Run { (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).sshush }
function Get-Agent { Get-Process sshushd -ErrorAction SilentlyContinue }

$msiPath = (Resolve-Path $Msi).Path
$folder = Join-Path $env:LOCALAPPDATA 'Programs\sshush'
$exe = Join-Path $folder 'sshush.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'sshush.lnk'

# A config and a vault file that have to outlive the install.
$config = Join-Path $HOME '.config\sshush'
New-Item -ItemType Directory -Force $config, "$HOME\.ssh" | Out-Null
$key = Join-Path $config 'smoke_key'
ssh-keygen -q -t ed25519 -N '' -C sshush-smoke -f $key
if (-not (Test-Path $key)) { throw 'ssh-keygen made no key' }
$pipe = '\\.\pipe\sshush-smoke'
@"
[agent]
socket_path = '$pipe'
type = "keys"
key_paths = ['$key']
shell = "powershell"
"@ | Set-Content -Encoding utf8NoBOM "$config\config.toml"
'not a real vault' | Set-Content "$config\vault.json"
$keep = 'config.toml', 'vault.json', 'smoke_key' | ForEach-Object { Join-Path $config $_ }
$hashes = $keep | ForEach-Object { (Get-FileHash $_).Hash }
function Assert-Kept {
  Assert (-not (Compare-Object $hashes ($keep | ForEach-Object { (Get-FileHash $_).Hash }))) 'config, vault and key are as they were'
}

Write-Host '--- for one user'
Invoke-Msi '/i', "`"$msiPath`""
foreach ($f in 'sshush.exe', 'sshushd.exe', 'sshush-sign.exe', 'sshush-tray.exe', 'sshush-wsl-relay-linux-amd64', 'sshush-wsl-relay-linux-arm64') {
  Assert (Test-Path (Join-Path $folder $f)) "$f is installed"
}
Assert ((Get-Path User) -contains $folder) 'it is on the user''s PATH'
Assert (-not ((Get-Path Machine) -contains $folder)) 'it is not on the machine''s PATH'
Assert (Test-Path $shortcut) 'it is in the Start menu'
Assert ((Get-Run) -eq "`"$folder\sshush-tray.exe`" --background") 'the tray starts at sign-in'
$said = (& $exe version) -join "`n"
Assert ($LASTEXITCODE -eq 0) "sshush version: $said"
if ($Version) { Assert ($said.Contains($Version)) "it is version $Version" }

if ($Selftest) {
  & $exe start | Out-Host
  Assert (Wait-Until { Get-Agent }) 'the agent runs'
  $env:SSH_AUTH_SOCK = $pipe
  $report = (& $exe selftest | Out-String) -replace "`e\[[0-9;]*m"
  Write-Host $report
  Assert ($report -match 'list:\s+1 key') 'selftest lists the key'
  Assert ($report -match '(?m)sign:.*sshush-smoke') 'selftest signs with it'
}

if ($Upgrade) {
  Invoke-Msi '/i', "`"$((Resolve-Path $Upgrade).Path)`""
  Assert (Test-Path $exe) 'it is there after the upgrade'
  Assert ((Get-Path User | Where-Object { $_ -eq $folder }).Count -eq 1) 'it is on PATH once after the upgrade'
  Assert (Get-Run) 'the tray still starts at sign-in'
  if ($Selftest) { Assert (Wait-Until { Get-Agent }) 'the agent the upgrade stopped runs again' }
  # As the tray's checkbox turns it off; the next upgrade must leave it off.
  Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name sshush
  $msiPath = (Resolve-Path $Upgrade).Path
  Invoke-Msi '/x', "`"$msiPath`""
  Invoke-Msi '/i', "`"$((Resolve-Path $Msi).Path)`""
  Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name sshush
  Invoke-Msi '/i', "`"$msiPath`""
  Assert (-not (Get-Run)) 'an upgrade does not turn the start at sign-in back on'
}

Invoke-Msi '/x', "`"$msiPath`""
Assert (-not (Test-Path $folder)) 'the folder is gone'
Assert (-not (Get-Agent)) 'no agent is left running'
Assert (-not ((Get-Path User) -contains $folder)) 'it is off PATH'
Assert (-not (Test-Path $shortcut)) 'it is out of the Start menu'
Assert (-not (Get-Run)) 'nothing starts at sign-in'
Assert-Kept

Write-Host '--- for everyone'
$msiPath = (Resolve-Path $Msi).Path
$folder = Join-Path $env:ProgramFiles 'sshush'
Set-Service ssh-agent -StartupType Manual
Invoke-Msi '/i', "`"$msiPath`"", 'ALLUSERS=1'
Assert (Test-Path "$folder\sshush.exe") 'it is in Program Files'
Assert ((Get-Path Machine) -contains $folder) 'it is on the machine''s PATH'
Assert (-not (Get-Run)) 'nothing starts at sign-in'
Assert ((Get-Service ssh-agent).StartType -eq 'Manual') 'ssh-agent is left alone'
Invoke-Msi '/x', "`"$msiPath`""
Assert (-not (Test-Path $folder)) 'the folder is gone'
Assert (-not ((Get-Path Machine) -contains $folder)) 'it is off PATH'

Write-Host '--- for everyone, disabling ssh-agent'
Start-Service ssh-agent
Invoke-Msi '/i', "`"$msiPath`"", 'ALLUSERS=1', 'ADDLOCAL=Main,DisableSshAgent'
Assert (Wait-Until { (Get-Service ssh-agent).Status -eq 'Stopped' }) 'ssh-agent is stopped'
Assert ((Get-Service ssh-agent).StartType -eq 'Disabled') 'ssh-agent is disabled'
Invoke-Msi '/x', "`"$msiPath`""
Assert ((Get-Service ssh-agent).StartType -eq 'Disabled') 'uninstalling leaves ssh-agent disabled'
Assert-Kept
Write-Host 'all passed'

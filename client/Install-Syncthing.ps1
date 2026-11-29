<#
.SYNOPSIS
    Installs Syncthing on the master PC, set up so that every clone becomes a
    client automatically.

.DESCRIPTION
    Run once on the master, in an elevated PowerShell, before cloning:
      - copies syncthing.exe to C:\Program Files\Syncthing
      - copies Start-Syncthing.ps1 and writes sync-config.json to
        C:\ProgramData\SyncthingSetup (readable only by SYSTEM and Administrators)
      - creates C:\ProgramData\Syncthing (keys, config, database; same restriction)
      - registers the scheduled task \Updates\Syncthing (SYSTEM, at start-up,
        runs indefinitely) and starts it
      - adds a Windows Firewall rule blocking all inbound connections to syncthing.exe
      - waits for the master's device ID and prints it (put it in the
        server's /etc/update-sync/sync.ini under [master] device_id)

    On the master (computer name = -MasterHostname) Syncthing sends the content
    folders to the server's staging folders. On each clone it receives the live
    folders from the server. Clones get their own Syncthing identity at first
    start after being renamed.

.EXAMPLE
    .\Install-Syncthing.ps1 -SyncthingExe .\syncthing.exe `
        -ServerDeviceId 'ABCDEFG-...' `
        -ClientServerAddress 'tcp://192.168.50.1:22000' `
        -MasterServerAddress 'tcp://10.0.0.5:22000' `
        -Folders @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SyncthingExe,
    [Parameter(Mandatory)][string]$ServerDeviceId,
    [Parameter(Mandatory)][string]$ClientServerAddress,
    [string]$MasterServerAddress = '',
    [Parameter(Mandatory)][hashtable]$Folders,
    [string]$MasterHostname = $env:COMPUTERNAME
)

$ErrorActionPreference = 'Stop'
Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue

# ------------------------------------------------------------- validation ---
if (-not (Test-Path -LiteralPath $SyncthingExe)) { throw "syncthing.exe not found: $SyncthingExe" }
$ServerDeviceId = $ServerDeviceId.Trim().ToUpperInvariant()
if ($ServerDeviceId -notmatch '^[A-Z2-7]{7}(-[A-Z2-7]{7}){7}$') { throw 'ServerDeviceId is not a valid Syncthing device ID' }
if (-not $MasterServerAddress) { $MasterServerAddress = $ClientServerAddress }
foreach ($a in @($ClientServerAddress, $MasterServerAddress)) {
    if ($a -notmatch '^tcp://(\d{1,3}(\.\d{1,3}){3}|[A-Za-z0-9.\-]+):\d{1,5}$') { throw "Address must look like tcp://192.168.50.1:22000: $a" }
}
$folderMap = [ordered]@{}
foreach ($k in ($Folders.Keys | Sort-Object)) {
    if ($k -notmatch '^[A-Za-z0-9._-]{1,58}$') { throw "Invalid folder id: $k" }
    $p = [IO.Path]::GetFullPath([string]$Folders[$k]).TrimEnd('\')
    if ($p.Length -le 3) { throw "Folder must not be a drive root: $p" }
    $folderMap[$k] = $p
}

# ------------------------------------------------------------------ files ---
$progDir = Join-Path $env:ProgramFiles 'Syncthing'
$setupDir = Join-Path $env:ProgramData 'SyncthingSetup'
$stHome = Join-Path $env:ProgramData 'Syncthing'

# Stop a running instance before replacing files
$task = Get-ScheduledTask -TaskPath '\Updates\' -TaskName 'Syncthing' -ErrorAction SilentlyContinue
if ($task) { Stop-ScheduledTask -TaskPath '\Updates\' -TaskName 'Syncthing' -ErrorAction SilentlyContinue }
Get-Process -Name syncthing -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

foreach ($d in @($progDir, $setupDir, $stHome)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
foreach ($d in @($setupDir, $stHome)) {
    # SYSTEM and Administrators only: the Syncthing key and API key live here
    & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $d" }
}
$exe = Join-Path $progDir 'syncthing.exe'
Copy-Item -LiteralPath $SyncthingExe -Destination $exe -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Start-Syncthing.ps1') -Destination $setupDir -Force

[ordered]@{
    syncthing_exe         = $exe
    syncthing_home        = $stHome
    master_hostname       = $MasterHostname.ToUpperInvariant()
    server_device_id      = $ServerDeviceId
    client_server_address = $ClientServerAddress
    master_server_address = $MasterServerAddress
    folders               = $folderMap
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $setupDir 'sync-config.json') -Encoding UTF8

# --------------------------------------------------------------- firewall ---
# Syncthing listens on 127.0.0.1 only, and this rule also blocks any inbound
# connection to it from the network. (Windows Firewall allows outbound traffic
# by default; the outbound connection to the server needs no rule.)
Get-NetFirewallRule -Group 'Update Syncthing' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Group 'Update Syncthing' -DisplayName 'Syncthing - block inbound' `
    -Direction Inbound -Program $exe -Action Block -Profile Any | Out-Null
Write-Host 'Firewall: inbound connections to Syncthing are blocked.'

# --------------------------------------------------------- scheduled task ---
$script = Join-Path $setupDir 'Start-Syncthing.ps1'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName 'Syncthing' -TaskPath '\Updates\' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskPath '\Updates\' -TaskName 'Syncthing'

# ------------------------------------------------------ show the device ID ---
$idFile = Join-Path $stHome 'device-id.txt'
Write-Host 'Waiting for Syncthing to start ...'
$deadline = (Get-Date).AddMinutes(3)
while (-not (Test-Path -LiteralPath $idFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
if (Test-Path -LiteralPath $idFile) {
    $id = (Get-Content -LiteralPath $idFile -Raw).Trim()
    Write-Host ''
    if ($env:COMPUTERNAME -ieq $MasterHostname) {
        Write-Host "This is the MASTER. Its device ID is:  $id"
        Write-Host 'Put it in /etc/update-sync/sync.ini on the server ([master] device_id) and run: stctl.py setup'
    } else {
        Write-Host "This PC is a CLIENT. Device ID: $id"
    }
} else {
    Write-Host "Syncthing did not report a device ID yet; see $stHome\setup.log"
}
Write-Host ''
Write-Host 'Install the status reporter with -SyncthingConfig' "`"$stHome\config.xml`"" 'so clients report their device IDs.'

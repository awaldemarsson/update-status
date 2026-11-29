<#
.SYNOPSIS
    Installs the status reporter and (optionally) USB update import on a
    client, or on the master before cloning.

.DESCRIPTION
    - Creates C:\ProgramData\StatusReporter, readable only by SYSTEM and Administrators
    - Copies the scripts there and writes config.json
    - Network reporting (when -ServerUrl is given): registers the scheduled task
      \Updates\StatusReporter, running as SYSTEM daily at -DailyTime (with a
      random delay) and 15 minutes after start-up
    - USB import (when -BundleCert is given): copies the bundle signing
      certificate and registers \Updates\UsbImport, running as SYSTEM every
      2 minutes. When a stick with the volume label -UsbLabel is inserted, it
      applies the bundle and writes a status report back to the stick.
      Users don't need administrator rights for this.

    A client can use both (network when available, USB otherwise) or only one.
    Safe to install on the master before cloning: the client identity is bound
    to the computer name, so each renamed clone creates its own token.

.EXAMPLE
    # Network and USB
    .\Install-StatusReporter.ps1 -ServerUrl https://192.168.50.1:8443 -ServerCertSha256 'AB:CD:...' `
        -BundleCert .\bundle-signing.crt `
        -ContentTargets @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }

.EXAMPLE
    # USB only (machines that never reach the update network)
    .\Install-StatusReporter.ps1 -BundleCert .\bundle-signing.crt `
        -ContentTargets @{ 'docs-main' = 'D:\Docs'; 'packages' = 'C:\Updates\Packages' }
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [string]$ServerCertSha256 = '',
    [string]$SyncthingConfig = '',
    [string]$SyncthingApiUrl = 'http://127.0.0.1:8384',
    [string]$PackageResults = (Join-Path $env:ProgramData 'UpdateAgent\results.json'),
    [string]$DailyTime = '03:30',
    [int]$RandomDelayMinutes = 45,

    [string]$BundleCert = '',
    [hashtable]$ContentTargets = @{},
    [string]$UsbLabel = 'UPDATES',
    [bool]$ScanWithDefender = $true,
    [bool]$NotifyUsers = $true
)

$ErrorActionPreference = 'Stop'

if (-not $SyncthingConfig) {
    # Installed by Install-Syncthing.ps1
    $stCfg = Join-Path $env:ProgramData 'Syncthing\config.xml'
    if (Test-Path -LiteralPath $stCfg) { $SyncthingConfig = $stCfg; Write-Host "Using Syncthing config $stCfg" }
}

$useNetwork = [bool]$ServerUrl
$useUsb = [bool]$BundleCert
if (-not $useNetwork -and -not $useUsb) { throw 'Give -ServerUrl (network reporting), -BundleCert (USB import), or both.' }

$pin = ''
if ($useNetwork) {
    if ($ServerUrl -notmatch '^https://[A-Za-z0-9.\-]+(:\d+)?$') { throw 'ServerUrl must look like https://192.168.50.1:8443' }
    $pin = ($ServerCertSha256 -replace '[:\s]', '').ToUpperInvariant()
    if ($pin -notmatch '^[0-9A-F]{64}$') { throw 'ServerCertSha256 must be a SHA-256 fingerprint (64 hex digits)' }
}
$targets = [ordered]@{}
if ($useUsb) {
    if (-not (Test-Path -LiteralPath $BundleCert)) { throw "Bundle certificate not found: $BundleCert" }
    if ($ContentTargets.Count -eq 0) { throw '-ContentTargets is required with -BundleCert, e.g. @{ "docs-main" = "D:\Docs" }' }
    foreach ($k in ($ContentTargets.Keys | Sort-Object)) {
        if ($k -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw "Invalid folder id: $k" }
        $targets[$k] = [string]$ContentTargets[$k]
    }
}

$dir = Join-Path $env:ProgramData 'StatusReporter'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $env:ProgramData 'UpdateAgent') | Out-Null

# Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544); users cannot read the token
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }

Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Send-Status.ps1') -Destination $dir -Force
if ($useUsb) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Import-Update.ps1') -Destination $dir -Force
    Copy-Item -LiteralPath $BundleCert -Destination (Join-Path $dir 'bundle-signing.crt') -Force
}

$config = [ordered]@{
    server_url         = $ServerUrl
    server_cert_sha256 = $pin
    syncthing_config   = $SyncthingConfig
    syncthing_api_url  = $SyncthingApiUrl
    package_results    = $PackageResults
    retries            = 3
    retry_wait_minutes = 5
    bundle_cert        = (Join-Path $dir 'bundle-signing.crt')
    bundle_state       = (Join-Path $env:ProgramData 'UpdateAgent\bundle-state.json')
    usb_label          = $UsbLabel
    content_targets    = $targets
    scan_with_defender = $ScanWithDefender
    notify_users       = $NotifyUsers
}
$config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dir 'config.json') -Encoding UTF8

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

if ($useNetwork) {
    $script = Join-Path $dir 'Send-Status.ps1'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""
    $daily = New-ScheduledTaskTrigger -Daily -At $DailyTime -RandomDelay (New-TimeSpan -Minutes $RandomDelayMinutes)
    $boot = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT15M'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'StatusReporter' -TaskPath '\Updates\' -Action $action `
        -Trigger $daily, $boot -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Network reporting: daily at $DailyTime (+ up to $RandomDelayMinutes min) and 15 min after start-up."
}

if ($useUsb) {
    $script = Join-Path $dir 'Import-Update.ps1'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -Auto"
    # Every 2 minutes, indefinitely (no RepetitionDuration = no end on Windows 10/11)
    $every = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 2)
    $boot = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'UsbImport' -TaskPath '\Updates\' -Action $action `
        -Trigger $every, $boot -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "USB import: checks every 2 minutes for a stick labelled '$UsbLabel'."
    Write-Host ('Folders: ' + (($targets.Keys | ForEach-Object { "$_ -> $($targets[$_])" }) -join ', '))
}

Write-Host "Installed in $dir"
Write-Host "Test with:  powershell -ExecutionPolicy Bypass -File `"$dir\Send-Status.ps1`" -DryRun"

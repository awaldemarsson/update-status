<#
.SYNOPSIS
    Starts Syncthing on a client or on the master, keeps it running, and makes
    sure its configuration is exactly what sync-config.json says.

.DESCRIPTION
    Run by the scheduled task \Updates\Syncthing as SYSTEM at start-up. It never
    returns while the PC is running.

      1. Identity: if the computer name differs from the one recorded in
         owner.txt (a freshly renamed clone), the old Syncthing identity and
         database are deleted, so the clone gets its own device ID.
      2. Role: the computer named master_hostname is the MASTER (Send Only
         folders 'stage-<id>' to the server). Every other computer is a CLIENT
         (Receive Only folders '<id>' from the server).
      3. After each start the settings are applied through Syncthing's local
         API: no discovery, relays, NAT, usage reporting or auto-upgrade;
         listening on localhost only (the PC connects out to the server and
         nothing can connect in); GUI on 127.0.0.1 with a random password;
         only the server as a device; only the configured folders.
      4. If Syncthing exits (restart request or crash), it is started again.

    Changes made by hand in the Syncthing GUI are overwritten at the next start.
    Written for Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'sync-config.json')
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 can serialize arrays as {"value":[...],"Count":n}; this prevents it
Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
$Invariant = [Globalization.CultureInfo]::InvariantCulture

$cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$exe = [string]$cfg.syncthing_exe
$stHome = [string]$cfg.syncthing_home
$LogFile = Join-Path $stHome 'setup.log'
$stdout = Join-Path $stHome 'syncthing.log'
$stderr = Join-Path $stHome 'syncthing-err.log'
$configXml = Join-Path $stHome 'config.xml'

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', $Invariant), $Message
    Write-Host $line
    try { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 } catch { }
}

if (-not (Test-Path -LiteralPath $exe)) { throw "syncthing.exe not found: $exe" }
if (-not (Test-Path -LiteralPath $stHome)) { New-Item -ItemType Directory -Path $stHome | Out-Null }
if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
    Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force
}

$hostName = $env:COMPUTERNAME.ToUpperInvariant()
$isMaster = $hostName -eq ([string]$cfg.master_hostname).ToUpperInvariant()
$role = if ($isMaster) { 'MASTER' } else { 'CLIENT' }
$serverId = ([string]$cfg.server_device_id).ToUpperInvariant()
$serverAddr = if ($isMaster) { [string]$cfg.master_server_address } else { [string]$cfg.client_server_address }

# A Syncthing left over from an earlier run of this script would hold the ports and files
Get-Process -Name syncthing -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path -ieq $exe) } | Stop-Process -Force -ErrorAction SilentlyContinue

# --------------------------------------------------- 1. identity per computer ---
$ownerFile = Join-Path $stHome 'owner.txt'
$owner = if (Test-Path -LiteralPath $ownerFile) { (Get-Content -LiteralPath $ownerFile -Raw).Trim() } else { '' }
if ($owner -and $owner -ne $hostName) {
    Write-Log "Syncthing identity belongs to '$owner', this is '$hostName' (clone). Creating a new identity."
    Get-ChildItem -LiteralPath $stHome -Force |
        Where-Object { $_.Name -notin @('setup.log', 'setup.log.old') } |
        Remove-Item -Recurse -Force
}
Set-Content -LiteralPath $ownerFile -Value $hostName -Encoding ASCII

# ------------------------------------------------------------------ helpers ---
$script:api = 'http://127.0.0.1:8384'
$script:headers = $null

function Invoke-St([string]$Method, [string]$Path, $Body = $null) {
    $p = @{ Uri = "$script:api$Path"; Method = $Method; Headers = $script:headers
            UseBasicParsing = $true; TimeoutSec = 30 }
    if ($null -ne $Body) {
        $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10 -Compress))
        $p.ContentType = 'application/json'
    }
    return Invoke-RestMethod @p
}

function Start-SyncthingProcess {
    foreach ($f in @($stdout, $stderr)) {
        if (Test-Path -LiteralPath $f) { Move-Item -LiteralPath $f -Destination "$f.old" -Force }
    }
    $env:STNODEFAULTFOLDER = '1'   # don't create the "Default Folder"
    $env:STNORESTART = '1'         # exit instead of restarting itself; the loop below restarts it
    $env:STNOUPGRADE = '1'         # never try to upgrade itself
    Write-Log "Starting Syncthing as $role on $hostName"
    $p = Start-Process -FilePath $exe -ArgumentList @('serve', '--no-browser', "--home=`"$stHome`"") `
        -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $null = $p.Handle              # keeps ExitCode available after the process ends
    return $p
}

function Wait-Api($Proc) {
    $script:headers = $null
    $deadline = (Get-Date).AddMinutes(3)
    while (-not $script:headers) {
        if ($Proc.HasExited) { throw "Syncthing exited during start-up (code $($Proc.ExitCode)); see $stderr" }
        if ((Get-Date) -gt $deadline) { throw 'Syncthing did not answer within 3 minutes' }
        Start-Sleep -Seconds 2
        if (-not (Test-Path -LiteralPath $configXml)) { continue }
        try {
            [xml]$x = Get-Content -LiteralPath $configXml -Raw
            $addr = [string]$x.configuration.gui.address
            $key = [string]$x.configuration.gui.apikey
            if (-not $key) { continue }
            $url = 'http://' + $addr
            Invoke-RestMethod -Uri "$url/rest/system/ping" -Headers @{ 'X-API-Key' = $key } `
                -UseBasicParsing -TimeoutSec 5 | Out-Null
            $script:api = $url
            $script:headers = @{ 'X-API-Key' = $key }
        } catch { }
    }
}

function New-RandomSecret {
    $b = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    return [Convert]::ToBase64String($b)
}

# ------------------------------------------------- 3. desired configuration ---
function Set-SyncthingConfig {
    $myId = (Invoke-St GET '/rest/system/status').myID

    Invoke-St PATCH '/rest/config/options' ([ordered]@{
        listenAddresses       = @('tcp://127.0.0.1:22000')
        globalAnnounceEnabled = $false
        localAnnounceEnabled  = $false
        relaysEnabled         = $false
        natEnabled            = $false
        urAccepted            = -1
        crashReportingEnabled = $false
        autoUpgradeIntervalH  = 0
        startBrowser          = $false
    }) | Out-Null

    $gui = Invoke-St GET '/rest/config/gui'
    $guiPatch = [ordered]@{ address = '127.0.0.1:8384'; insecureAdminAccess = $false }
    if (-not $gui.user) {
        # Without a password any local user could control Syncthing through the GUI.
        # Administrators can still use the API key in config.xml.
        $guiPatch.user = 'admin'
        $guiPatch.password = New-RandomSecret
    }
    Invoke-St PATCH '/rest/config/gui' $guiPatch | Out-Null

    # The server is the only other device
    $devices = @(Invoke-St GET '/rest/config/devices')
    $dev = $devices | Where-Object { $_.deviceID -eq $serverId } | Select-Object -First 1
    if (-not $dev) { $dev = Invoke-St GET '/rest/config/defaults/device' }
    $dev.deviceID = $serverId
    $dev.name = 'UPDATE-SERVER'
    $dev.addresses = @($serverAddr)
    $dev.introducer = $false
    $dev.autoAcceptFolders = $false
    $dev.paused = $false
    Invoke-St PUT "/rest/config/devices/$serverId" $dev | Out-Null
    foreach ($d in $devices) {
        if ($d.deviceID -ne $serverId -and $d.deviceID -ne $myId) {
            Write-Log "Removing unexpected device $($d.name) ($($d.deviceID))"
            Invoke-St DELETE "/rest/config/devices/$($d.deviceID)" | Out-Null
        }
    }

    # Folders for this role
    $wanted = [ordered]@{}
    foreach ($p in $cfg.folders.PSObject.Properties) {
        $fid = if ($isMaster) { "stage-$($p.Name)" } else { $p.Name }
        $wanted[$fid] = [string]$p.Value
    }
    $existing = @(Invoke-St GET '/rest/config/folders')
    foreach ($fid in $wanted.Keys) {
        $path = $wanted[$fid]
        if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path -Force | Out-Null }
        $marker = Join-Path $path '.stfolder'
        if (-not (Test-Path -LiteralPath $marker)) {
            New-Item -ItemType Directory -Path $marker -Force | Out-Null
            (Get-Item -LiteralPath $marker -Force).Attributes = 'Hidden, Directory'
        }
        $f = $existing | Where-Object { $_.id -eq $fid } | Select-Object -First 1
        if (-not $f) { $f = Invoke-St GET '/rest/config/defaults/folder' }
        $f.id = $fid
        $f.label = $fid
        $f.path = $path
        $f.type = if ($isMaster) { 'sendonly' } else { 'receiveonly' }
        $f.devices = @([ordered]@{ deviceID = $serverId; introducedBy = ''; encryptionPassword = '' })
        $f.ignorePerms = $true
        $f.fsWatcherEnabled = $true
        $f.rescanIntervalS = 3600
        $f.paused = $false
        Invoke-St PUT "/rest/config/folders/$fid" $f | Out-Null
        Write-Log "Folder $fid ($($f.type)) -> $path"
    }
    foreach ($f in $existing) {
        if (-not $wanted.Contains($f.id)) {
            Write-Log "Removing folder $($f.id) (not in sync-config.json; its files are kept)"
            Invoke-St DELETE "/rest/config/folders/$($f.id)" | Out-Null
        }
    }

    Set-Content -LiteralPath (Join-Path $stHome 'device-id.txt') -Value $myId -Encoding ASCII
    Write-Log "Configured as $role. Device ID: $myId"
}

# ------------------------------------------------- 4. run and keep running ---
$backoff = 5
while ($true) {
    $proc = Start-SyncthingProcess
    $started = Get-Date
    try {
        Wait-Api $proc
        Set-SyncthingConfig
        if ((Invoke-St GET '/rest/config/restart-required').requiresRestart) {
            Write-Log 'Settings need a restart; restarting Syncthing'
            Invoke-St POST '/rest/system/restart' | Out-Null
        }
    } catch {
        # Keep Syncthing running with its last good configuration
        Write-Log "Configuration problem: $($_.Exception.Message)"
    }
    $proc.WaitForExit()
    $code = $proc.ExitCode
    if ($code -eq 3 -or $code -eq 4) {
        Write-Log "Syncthing asked to be restarted (code $code)"
        $backoff = 5
    } else {
        Write-Log "Syncthing exited with code $code"
        # After a crash wait a bit longer each time it fails quickly (at most 10 minutes)
        if (((Get-Date) - $started).TotalMinutes -gt 10) { $backoff = 5 } else { $backoff = [math]::Min($backoff * 2, 600) }
    }
    Start-Sleep -Seconds $backoff
}

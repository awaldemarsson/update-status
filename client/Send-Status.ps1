<#
.SYNOPSIS
    Sends a small status report from this client to the update server,
    or writes it to a USB stick.

.DESCRIPTION
    Runs as SYSTEM, from the nightly scheduled task (network) or from
    Import-Update.ps1 (USB). It collects:
      - host name and Windows build
      - Microsoft Defender status (definition version and age, real-time protection)
      - package results written by the update agent (results.json)
      - the last applied USB bundle sequence number
      - optionally, the local Syncthing folder status
    Network: POSTs the report as JSON over HTTPS. The server certificate is
    pinned by its SHA-256 fingerprint.
    USB (-ToFolder): writes the report to a file signed with an HMAC. The key
    is the SHA-256 of this client's token, so the token never leaves the PC.

    Written for Windows PowerShell 5.1, which comes with Windows 11.

.PARAMETER ConfigPath
    Path to config.json. Defaults to config.json next to this script.

.PARAMETER ToFolder
    Write a signed report file into this folder instead of sending it.

.PARAMETER IncludeTokenHash
    With -ToFolder: include the token hash, so a host the server doesn't know
    yet can register through USB. Import-Update.ps1 sets this automatically
    when the bundle doesn't list this host as registered.

.PARAMETER DryRun
    Collect and print the report (with secrets masked) without sending it.

.NOTES
    Exit codes: 0 = sent/written (or dry run), 1 = could not send or write,
                2 = config error, 3 = rejected by the server.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'),
    [string]$ToFolder = '',
    [switch]$IncludeTokenHash,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue   # PS 5.1 array JSON quirk
$AgentVersion = '1.1'
$BaseDir = Join-Path $env:ProgramData 'StatusReporter'
$LogFile = Join-Path $BaseDir 'reporter.log'
$MaxBody = 4000
$Invariant = [Globalization.CultureInfo]::InvariantCulture

# ---------------------------------------------------------------- helpers ---

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', $Invariant), $Message
    Write-Verbose $line
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
            Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force
        }
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Get-IsoTime([datetime]$Time) {
    # e.g. 2026-11-26T03:12:00+01:00, independent of the Windows culture settings
    return $Time.ToString('yyyy-MM-ddTHH:mm:sszzz', $Invariant)
}

function ConvertTo-Hex([byte[]]$Bytes) {
    return -join ($Bytes | ForEach-Object { $_.ToString('x2') })
}

function Get-Config([bool]$NeedServer) {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config file not found: $ConfigPath" }
    $c = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    $defaults = [ordered]@{
        server_url         = ''
        server_cert_sha256 = ''
        retries            = 3
        retry_wait_minutes = 5
        syncthing_config   = ''
        syncthing_api_url  = 'http://127.0.0.1:8384'
        package_results    = (Join-Path $env:ProgramData 'UpdateAgent\results.json')
        bundle_state       = (Join-Path $env:ProgramData 'UpdateAgent\bundle-state.json')
    }
    foreach ($k in $defaults.Keys) {
        if (-not $c.PSObject.Properties[$k]) { $c | Add-Member -NotePropertyName $k -NotePropertyValue $defaults[$k] }
    }
    if ($NeedServer) {
        if ($c.server_url -notmatch '^https://[A-Za-z0-9.\-]+(:\d+)?$') {
            throw 'server_url must look like https://192.168.50.1:8443 (this client may be USB-only)'
        }
        $pin = ([string]$c.server_cert_sha256 -replace '[:\s]', '').ToUpperInvariant()
        if ($pin -notmatch '^[0-9A-F]{64}$') { throw 'server_cert_sha256 must be a SHA-256 fingerprint (64 hex digits)' }
        $c.server_cert_sha256 = $pin
    }
    return $c
}

function Get-Identity {
    # A random token, created on first run and bound to the host name. A cloned
    # machine that gets a new name creates a new token automatically.
    $path = Join-Path $BaseDir 'identity.json'
    $hostName = $env:COMPUTERNAME.ToUpperInvariant()
    if (Test-Path -LiteralPath $path) {
        try {
            $id = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            if ($id.host -eq $hostName -and $id.token -match '^[A-Za-z0-9_-]{43}$') { return $id }
            Write-Log "Identity belongs to '$($id.host)', not '$hostName' (cloned machine?). Creating a new one."
        } catch {
            Write-Log "Identity file unreadable, creating a new one: $_"
        }
    }
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $id = [pscustomobject]@{ host = $hostName; token = $token; created = (Get-IsoTime (Get-Date)) }
    $id | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding ASCII
    Write-Log "Created new identity for $hostName"
    return $id
}

# ------------------------------------------------------------- collectors ---

function Get-WindowsBuild {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    return '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR
}

function Get-DefenderStatus {
    try {
        $s = Get-MpComputerStatus
        $d = [ordered]@{
            sig_version  = [string]$s.AntivirusSignatureVersion
            sig_age_days = [long][math]::Min([double]$s.AntivirusSignatureAge, 100000)
            realtime     = [bool]$s.RealTimeProtectionEnabled
        }
        if ($s.AMEngineVersion  -match '^\d+(\.\d+){1,3}$') { $d.engine_version   = [string]$s.AMEngineVersion }
        if ($s.AMProductVersion -match '^\d+(\.\d+){1,3}$') { $d.platform_version = [string]$s.AMProductVersion }
        return $d
    } catch {
        Write-Log "Defender status unavailable: $_"
        return $null
    }
}

function Get-PackageResults([string]$Path) {
    # results.json is written by the update agent: a JSON array of
    # {"id": "docapp-4.2.1", "result": "ok|failed|pending|skipped", "code": 0, "time": "..."}
    $out = @()
    if (-not (Test-Path -LiteralPath $Path)) { return ,$out }
    try {
        # Assign first: in PowerShell 5.1, @(... | ConvertFrom-Json) wraps a JSON array in another array
        $parsed = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $items = @($parsed)
    } catch {
        Write-Log "Cannot read package results ${Path}: $_"
        return ,$out
    }
    foreach ($p in $items) {
        if ([string]$p.id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { continue }
        if (@('ok', 'failed', 'pending', 'skipped') -notcontains [string]$p.result) { continue }
        $item = [ordered]@{ id = [string]$p.id; result = [string]$p.result }
        if ($null -ne $p.code) { $item.code = [long]$p.code }
        if ([string]$p.time -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}([+-]\d{2}:\d{2}|Z)$') { $item.time = [string]$p.time }
        $out += $item
    }
    if ($out.Count -gt 200) { $out = $out[($out.Count - 200)..($out.Count - 1)] }
    return ,$out
}

function Get-BundleSequence([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $s = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        if ($s.sequence -and [long]$s.sequence -gt 0) { return [long]$s.sequence }
    } catch {
        Write-Log "Cannot read bundle state ${Path}: $_"
    }
    return $null
}

function Get-SyncthingStatus($Config) {
    # Reads the local Syncthing API key from its config.xml and asks the local
    # API for each folder's state. Skipped if syncthing_config is empty.
    if (-not $Config.syncthing_config) { return $null }
    try {
        [xml]$x = Get-Content -LiteralPath $Config.syncthing_config -Raw
        $key = [string]$x.configuration.gui.apikey
        if (-not $key) { throw 'no API key in Syncthing config' }
        $url = $Config.syncthing_api_url.TrimEnd('/')
        $h = @{ 'X-API-Key' = $key }
        $sys = Invoke-RestMethod -Uri "$url/rest/system/status" -Headers $h -UseBasicParsing -TimeoutSec 10
        $cfgFolders = Invoke-RestMethod -Uri "$url/rest/config/folders" -Headers $h -UseBasicParsing -TimeoutSec 10
        $folders = @()
        foreach ($f in @($cfgFolders)) {
            if ([string]$f.id -notmatch '^[A-Za-z0-9._-]{1,64}$') { continue }
            $st = Invoke-RestMethod -Uri ("$url/rest/db/status?folder=" + [uri]::EscapeDataString($f.id)) `
                                    -Headers $h -UseBasicParsing -TimeoutSec 10
            $state = ([string]$st.state).ToLowerInvariant()
            if ($state -notmatch '^[a-z-]{1,20}$') { $state = 'unknown' }
            $folders += [ordered]@{
                id            = [string]$f.id
                state         = $state
                need_files    = [int]$st.needFiles
                local_changes = [int]$st.receiveOnlyChangedFiles
            }
            if ($folders.Count -ge 50) { break }
        }
        return @{ id = [string]$sys.myID; folders = $folders }
    } catch {
        Write-Log "Syncthing status unavailable: $_"
        return $null
    }
}

function New-Report($Config, $Identity) {
    $os = Get-CimInstance Win32_OperatingSystem
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    $r = [ordered]@{
        host          = $Identity.host
        time          = Get-IsoTime (Get-Date)
        agent_version = $AgentVersion
        windows_build = Get-WindowsBuild
        uptime_hours  = [int][math]::Floor(((Get-Date) - $os.LastBootUpTime).TotalHours)
        packages      = Get-PackageResults $Config.package_results
    }
    if ($disk) { $r.disk_free_gb = [int][math]::Floor($disk.FreeSpace / 1GB) }
    $seq = Get-BundleSequence $Config.bundle_state
    if ($seq) { $r.bundle_sequence = $seq }
    $defender = Get-DefenderStatus
    if ($defender) { $r.defender = $defender }
    $st = Get-SyncthingStatus $Config
    if ($st) {
        if ($st.id -match '^[A-Z2-7]{7}(-[A-Z2-7]{7}){7}$') { $r.syncthing_id = $st.id }
        $r.folders = $st.folders
    }
    return $r
}

function ConvertTo-LimitedJson($Report) {
    # Keep the report under the server's 4 KB limit by trimming old package results
    $json = $Report | ConvertTo-Json -Depth 6 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt $MaxBody) {
        $Report.packages = @($Report.packages | Select-Object -Last 30)
        $json = $Report | ConvertTo-Json -Depth 6 -Compress
        Write-Log 'Report too large, trimmed package list to the newest 30 entries'
    }
    return $json
}

# ------------------------------------------------------------- transport ---

function Enable-CertPin([string]$Sha256) {
    if (-not ('StatusReporterCertPin' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class StatusReporterCertPin {
    private static string expected;
    public static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null || expected == null) return false;
        using (SHA256 sha = SHA256.Create()) {
            string actual = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
            return String.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
        }
    }
    public static void Enable(string sha256) {
        expected = sha256;
        ServicePointManager.ServerCertificateValidationCallback = Validate;
    }
}
'@
    }
    [StatusReporterCertPin]::Enable($Sha256)
}

function Send-Report([string]$Url, [byte[]]$Body) {
    $req = [Net.HttpWebRequest]::Create($Url)
    $req.Method = 'POST'
    $req.ContentType = 'application/json'
    $req.ContentLength = $Body.Length
    $req.Timeout = 30000
    $req.ReadWriteTimeout = 30000
    $req.KeepAlive = $false
    $req.UserAgent = "StatusReporter/$AgentVersion"
    $stream = $req.GetRequestStream()
    try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Close() }
    try {
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $resp.Close()
        return $code
    } catch [Net.WebException] {
        if ($_.Exception.Response) {
            $code = [int]$_.Exception.Response.StatusCode
            $_.Exception.Response.Close()
            return $code
        }
        throw
    }
}

function Write-UsbReport([string]$Folder, $Report, $Identity, [bool]$WithTokenHash) {
    $json = ConvertTo-LimitedJson $Report
    $payload = [Text.Encoding]::UTF8.GetBytes($json)
    $sha = [Security.Cryptography.SHA256]::Create()
    $key = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($Identity.token))
    $sha.Dispose()
    $hm = New-Object Security.Cryptography.HMACSHA256 -ArgumentList (, $key)
    $mac = ConvertTo-Hex $hm.ComputeHash($payload)
    $hm.Dispose()

    $wrapper = [ordered]@{ format = 1; host = $Identity.host; payload = $json; hmac = $mac }
    if ($WithTokenHash) { $wrapper.token_hash = ConvertTo-Hex $key }

    if (-not (Test-Path -LiteralPath $Folder)) { New-Item -ItemType Directory -Path $Folder | Out-Null }
    $seq = if ($Report.Contains('bundle_sequence')) { $Report.bundle_sequence } else { 0 }
    $name = '{0}-{1}-{2}.json' -f $Identity.host, $seq, (Get-Date).ToString('yyyyMMddHHmmss', $Invariant)
    $tmp = Join-Path $Folder "$name.tmp"
    $text = $wrapper | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($tmp, $text, (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination (Join-Path $Folder $name) -Force
    return $name
}

# ------------------------------------------------------------------- main ---

$usb = [bool]$ToFolder
try {
    if (-not (Test-Path -LiteralPath $BaseDir)) { New-Item -ItemType Directory -Path $BaseDir | Out-Null }
    $cfg = Get-Config (-not $usb -and -not $DryRun)
} catch {
    Write-Log "Config error: $_"
    [Console]::Error.WriteLine("Config error: $_")
    exit 2
}

$identity = Get-Identity
$report = New-Report $cfg $identity

if ($DryRun) {
    $report | ConvertTo-Json -Depth 6
    Write-Host '(dry run: token not shown, nothing sent or written)'
    exit 0
}

if ($usb) {
    try {
        $name = Write-UsbReport $ToFolder $report $identity ([bool]$IncludeTokenHash)
        Write-Log "Report written to USB: $name"
        exit 0
    } catch {
        Write-Log "Could not write report to ${ToFolder}: $_"
        exit 1
    }
}

# Network: the token goes inside the (TLS-encrypted) request body
$report.Insert(1, 'token', $identity.token)
$body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-LimitedJson $report))

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::Expect100Continue = $false
Enable-CertPin $cfg.server_cert_sha256
$url = $cfg.server_url.TrimEnd('/') + '/status'

for ($attempt = 1; $attempt -le [int]$cfg.retries; $attempt++) {
    try {
        $code = Send-Report $url $body
        switch ($code) {
            200 { Write-Log "Report sent ($($body.Length) bytes)"; exit 0 }
            202 { Write-Log 'Report sent; this client is waiting for approval on the server'; exit 0 }
            403 { Write-Log 'Server rejected the report (token mismatch or revoked). Ask the administrator.'; exit 3 }
            default { Write-Log "Server answered HTTP $code (attempt $attempt)" }
        }
    } catch {
        Write-Log "Send failed (attempt $attempt): $($_.Exception.Message)"
    }
    if ($attempt -lt [int]$cfg.retries) { Start-Sleep -Seconds (60 * [int]$cfg.retry_wait_minutes) }
}
exit 1

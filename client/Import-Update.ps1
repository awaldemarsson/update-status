<#
.SYNOPSIS
    Applies a signed offline update bundle from a USB stick, and writes a
    status report back to the stick.

.DESCRIPTION
    This script is installed on the client (in the master image). It is never
    run from the stick. The stick is treated as untrusted:

      1. The manifest's signature is checked against the bundle signing
         certificate installed on this PC. Any mismatch stops the import.
      2. A bundle older than the last one applied is refused (no rollback).
      3. Only files that differ from the local copy are copied, first to a
         local staging folder, where each copy's SHA-256 must match the manifest.
      4. Microsoft Defender scans the staged files.
      5. Only then are the files put in place, with their original
         modification times (so Syncthing sees them as identical). Files that
         are no longer in the bundle are deleted.
      6. A status report signed with this PC's token is written to the stick.

    Folders in the bundle are mapped to local paths by content_targets in
    config.json. Folders without a mapping are ignored, and nothing outside
    the mapped folders is touched.

    -Auto is used by the scheduled task: it looks for a stick with the
    configured volume label, does nothing if none is present, and doesn't
    redo work it has already done for that stick.

.PARAMETER BundlePath
    The bundle folder, e.g. E:\UPDATE. Default: search all drives for the
    configured volume label (usb_label in config.json).

.PARAMETER Auto
    Scheduled-task mode (see above).

.PARAMETER FullVerify
    Hash every local file instead of trusting matching size and time.

.PARAMETER AllowMassDelete
    Allow a bundle to delete more than half of the files in a local folder.

.NOTES
    Exit codes: 0 = done or nothing to do, 1 = failed (nothing or not
    everything applied), 2 = config error, 4 = bundle rejected.
    Written for Windows PowerShell 5.1. Must run as SYSTEM or administrator.
#>
[CmdletBinding()]
param(
    [string]$BundlePath = '',
    [switch]$Auto,
    [switch]$FullVerify,
    [switch]$AllowMassDelete,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json')
)

$ErrorActionPreference = 'Stop'
Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue   # PS 5.1 array JSON quirk
$Invariant = [Globalization.CultureInfo]::InvariantCulture
$AgentDir = Join-Path $env:ProgramData 'UpdateAgent'
$LogFile = Join-Path $AgentDir 'usb-import.log'
$StagingRoot = Join-Path $AgentDir 'staging'
$UnixEpochTicks = [long]621355968000000000

class BundleRejected : Exception { BundleRejected([string]$m) : base($m) { } }

# ---------------------------------------------------------------- helpers ---

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', $Invariant), $Message
    Write-Host $line
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 2MB) {
            Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force
        }
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Get-Config {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config file not found: $ConfigPath" }
    $c = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    $defaults = [ordered]@{
        bundle_cert        = (Join-Path $PSScriptRoot 'bundle-signing.crt')
        usb_label          = 'UPDATES'
        bundle_state       = (Join-Path $AgentDir 'bundle-state.json')
        scan_with_defender = $true
        notify_users       = $true
    }
    foreach ($k in $defaults.Keys) {
        if (-not $c.PSObject.Properties[$k]) { $c | Add-Member -NotePropertyName $k -NotePropertyValue $defaults[$k] }
    }
    if (-not $c.PSObject.Properties['content_targets'] -or -not $c.content_targets) {
        throw 'content_targets is missing in config.json'
    }
    $targets = [ordered]@{}
    foreach ($p in $c.content_targets.PSObject.Properties) {
        if ($p.Name -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw "Invalid folder id in content_targets: $($p.Name)" }
        $targets[$p.Name] = Test-Target ([string]$p.Value)
    }
    if ($targets.Count -eq 0) { throw 'content_targets is empty' }
    $c | Add-Member -NotePropertyName targets -NotePropertyValue $targets -Force
    if (-not (Test-Path -LiteralPath $c.bundle_cert)) { throw "Bundle signing certificate not found: $($c.bundle_cert)" }
    return $c
}

function Test-Target([string]$Path) {
    # Refuse targets where deleting "files not in the bundle" would be dangerous
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')) { throw "Target must be a local absolute path: $Path" }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -le 3) { throw "Target must not be a drive root: $Path" }
    foreach ($bad in @($env:windir, $env:ProgramData, $env:USERPROFILE, (Join-Path $env:SystemDrive 'Users'))) {
        if ($bad -and ($full -ieq $bad.TrimEnd('\'))) { throw "Target must not be ${bad}: $Path" }
    }
    if ($env:windir -and $full.StartsWith($env:windir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Target must not be inside the Windows folder: $Path"
    }
    return $full
}

function Find-Bundle($Config) {
    if ($BundlePath) {
        if (Test-Path -LiteralPath (Join-Path $BundlePath 'manifest.json')) { return $BundlePath }
        throw "No manifest.json in $BundlePath"
    }
    $sysLetter = $env:SystemDrive.TrimEnd(':')
    foreach ($v in @(Get-Volume | Where-Object { $_.DriveLetter -and $_.FileSystemLabel -eq $Config.usb_label })) {
        if ([string]$v.DriveLetter -eq $sysLetter) { continue }
        $p = '{0}:\UPDATE' -f $v.DriveLetter
        if (Test-Path -LiteralPath (Join-Path $p 'manifest.json')) { return $p }
    }
    return $null
}

function Get-State($Config) {
    if (Test-Path -LiteralPath $Config.bundle_state) {
        try { return Get-Content -LiteralPath $Config.bundle_state -Raw | ConvertFrom-Json } catch { }
    }
    return [pscustomobject]@{ sequence = 0 }
}

function Save-State($Config, $State) {
    $tmp = "$($Config.bundle_state).tmp"
    $State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $Config.bundle_state -Force
}

function Test-RelPath([string]$Rel) {
    if ($Rel.Length -eq 0 -or $Rel.Length -gt 1024 -or $Rel.StartsWith('/') -or $Rel -match '[<>:"|?*\\\x00-\x1f]') { return $false }
    foreach ($c in $Rel.Split('/')) {
        if ($c -eq '' -or $c -eq '.' -or $c -eq '..' -or $c.EndsWith(' ') -or $c.EndsWith('.')) { return $false }
        if ($c.Split('.')[0].ToUpperInvariant() -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') { return $false }
    }
    return $true
}

function ConvertTo-UtcTime([long]$Ns) {
    $rem = [long]0
    $ticks = [Math]::DivRem($Ns, [long]100, [ref]$rem)
    return New-Object DateTime (($UnixEpochTicks + $ticks), [DateTimeKind]::Utc)
}

function Test-SyncthingInternal([string]$RelWin) {
    foreach ($c in $RelWin.Split('\')) {
        if ($c -in @('.stfolder', '.stignore', '.stversions', '.stglobalignore') -or
            $c.StartsWith('~syncthing~') -or $c.StartsWith('.syncthing.')) { return $true }
    }
    return $false
}

# -------------------------------------------------------- manifest + plan ---

function Read-VerifiedManifest([string]$Root, $Config) {
    $mPath = Join-Path $Root 'manifest.json'
    $sPath = Join-Path $Root 'manifest.sig'
    if (-not (Test-Path -LiteralPath $sPath)) { throw [BundleRejected]::new('manifest.sig is missing') }
    if ((Get-Item -LiteralPath $mPath).Length -gt 128MB) { throw [BundleRejected]::new('manifest.json is too large') }
    # Read once and use the same bytes for checking and parsing
    $bytes = [IO.File]::ReadAllBytes($mPath)
    $sig = [IO.File]::ReadAllBytes($sPath)

    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $Config.bundle_cert
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
    if (-not $rsa) { throw 'The bundle certificate has no RSA key' }
    $ok = $rsa.VerifyData($bytes, $sig, [Security.Cryptography.HashAlgorithmName]::SHA256,
                          [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if (-not $ok) { throw [BundleRejected]::new('the manifest signature is NOT valid (stick modified or not ours)') }

    # JavaScriptSerializer copes with large manifests better than ConvertFrom-Json in PowerShell 5.1
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $m = $ser.DeserializeObject([Text.Encoding]::UTF8.GetString($bytes))
    if ($m['format'] -ne 1) { throw [BundleRejected]::new("unsupported bundle format $($m['format'])") }
    if (-not ($m['sequence'] -gt 0)) { throw [BundleRejected]::new('bundle has no sequence number') }
    return $m
}

function Get-FolderPlan([string]$Root, [string]$FolderId, [string]$Target, $Entries) {
    $expected = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $copy = New-Object System.Collections.ArrayList
    foreach ($e in $Entries) {
        $rel = [string]$e['p']
        if (-not (Test-RelPath $rel)) { throw [BundleRejected]::new("unsafe path in manifest: $FolderId/$rel") }
        if ([string]$e['h'] -notmatch '^[0-9a-f]{64}$') { throw [BundleRejected]::new("bad hash for $FolderId/$rel") }
        $relWin = $rel.Replace('/', '\')
        if ($expected.ContainsKey($relWin)) { throw [BundleRejected]::new("duplicate path in manifest: $FolderId/$rel") }
        $item = [pscustomobject]@{
            Rel    = $relWin
            Size   = [long]$e['s']
            Hash   = [string]$e['h']
            Time   = ConvertTo-UtcTime ([long]$e['m'])
            Source = Join-Path $Root ("content\$FolderId\" + $relWin)
            Local  = Join-Path $Target $relWin
        }
        $expected[$relWin] = $item
        $fi = New-Object IO.FileInfo $item.Local
        if ($fi.Exists -and $fi.Length -eq $item.Size) {
            if ($FullVerify) {
                if ((Get-FileHash -LiteralPath $item.Local -Algorithm SHA256).Hash -eq $item.Hash) {
                    if ($fi.LastWriteTimeUtc -ne $item.Time) { $fi.LastWriteTimeUtc = $item.Time }
                    continue
                }
            } elseif ($fi.LastWriteTimeUtc -eq $item.Time) {
                continue
            }
        }
        [void]$copy.Add($item)
    }

    $delete = New-Object System.Collections.ArrayList
    $localCount = 0
    if (Test-Path -LiteralPath $Target) {
        $prefix = $Target.Length + 1
        foreach ($f in [IO.Directory]::EnumerateFiles($Target, '*', [IO.SearchOption]::AllDirectories)) {
            $rel = $f.Substring($prefix)
            if (Test-SyncthingInternal $rel) { continue }
            $localCount++
            if (-not $expected.ContainsKey($rel)) { [void]$delete.Add($f) }
        }
    }
    if (-not $AllowMassDelete -and $localCount -gt 20 -and $delete.Count -gt ($localCount / 2)) {
        throw [BundleRejected]::new("bundle would delete $($delete.Count) of $localCount files in $Target " +
                                    '(wrong folder mapping?). Run with -AllowMassDelete if this is intended.')
    }
    return [pscustomobject]@{ FolderId = $FolderId; Target = $Target; Copy = $copy; Delete = $delete }
}

# ---------------------------------------------------- stage, scan, apply ---

function Invoke-Stage($Plans, [string]$Stage) {
    if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
    New-Item -ItemType Directory -Path $Stage | Out-Null
    foreach ($plan in $Plans) {
        foreach ($item in $plan.Copy) {
            $staged = Join-Path $Stage ("$($plan.FolderId)\" + $item.Rel)
            $dir = Split-Path -Parent $staged
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            if (-not (Test-Path -LiteralPath $item.Source)) {
                throw [BundleRejected]::new("file listed in the manifest is missing on the stick: $($item.Rel)")
            }
            [IO.File]::Copy($item.Source, $staged, $true)
            $h = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
            if ($h -ne $item.Hash -or (Get-Item -LiteralPath $staged).Length -ne $item.Size) {
                throw [BundleRejected]::new("hash mismatch for $($plan.FolderId)\$($item.Rel): the stick content was modified")
            }
            $item | Add-Member -NotePropertyName Staged -NotePropertyValue $staged -Force
        }
    }
}

function Invoke-DefenderScan([string]$Stage) {
    $start = (Get-Date).AddMinutes(-1)
    Write-Log "Scanning staged files with Microsoft Defender ..."
    Start-MpScan -ScanType CustomScan -ScanPath $Stage
    $hits = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
              Where-Object { $_.InitialDetectionTime -ge $start })
    if ($hits.Count -gt 0) {
        throw [BundleRejected]::new("Microsoft Defender detected $($hits.Count) threat(s) in the bundle")
    }
}

function Invoke-Apply($Plans) {
    $errors = New-Object System.Collections.ArrayList
    $copied = 0; $deleted = 0
    foreach ($plan in $Plans) {
        if (-not (Test-Path -LiteralPath $plan.Target)) { New-Item -ItemType Directory -Path $plan.Target -Force | Out-Null }
        foreach ($item in $plan.Copy) {
            try {
                $dir = Split-Path -Parent $item.Local
                if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                if (Test-Path -LiteralPath $item.Local) { [IO.File]::SetAttributes($item.Local, [IO.FileAttributes]::Normal) }
                [IO.File]::Copy($item.Staged, $item.Local, $true)
                [IO.File]::SetLastWriteTimeUtc($item.Local, $item.Time)
                $copied++
            } catch {
                [void]$errors.Add("copy $($plan.FolderId)\$($item.Rel): $($_.Exception.Message)")
            }
        }
        foreach ($f in $plan.Delete) {
            try {
                [IO.File]::SetAttributes($f, [IO.FileAttributes]::Normal)
                [IO.File]::Delete($f)
                $deleted++
            } catch {
                [void]$errors.Add("delete ${f}: $($_.Exception.Message)")
            }
        }
        # Remove folders that became empty (deepest first), never Syncthing's own
        $dirs = @([IO.Directory]::EnumerateDirectories($plan.Target, '*', [IO.SearchOption]::AllDirectories) |
                  Sort-Object Length -Descending)
        foreach ($d in $dirs) {
            if (Test-SyncthingInternal $d.Substring($plan.Target.Length + 1)) { continue }
            try {
                if (-not [IO.Directory]::EnumerateFileSystemEntries($d).GetEnumerator().MoveNext()) { [IO.Directory]::Delete($d) }
            } catch { }
        }
    }
    return [pscustomobject]@{ Copied = $copied; Deleted = $deleted; Errors = $errors }
}

function Send-Notice([string]$Text, $Config) {
    if (-not $Config.notify_users) { return }
    try { & msg.exe '*' '/TIME:600' $Text 2>$null } catch { }
}

# ------------------------------------------------------------------- main ---

foreach ($d in @($AgentDir)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null } }

$mutex = New-Object Threading.Mutex($false, 'Global\UpdateAgentUsbImport')
if (-not $mutex.WaitOne(0)) { if (-not $Auto) { Write-Log 'Another import is already running.' }; exit 0 }

$exitCode = 0
try {
    try { $cfg = Get-Config } catch { Write-Log "Config error: $_"; exit 2 }

    $root = Find-Bundle $cfg
    if (-not $root) {
        if (-not $Auto) { Write-Log "No update stick found (volume label '$($cfg.usb_label)')." }
        exit 0
    }
    $hostName = $env:COMPUTERNAME.ToUpperInvariant()
    $reportDir = Join-Path $root 'reports'

    try {
        $m = Read-VerifiedManifest $root $cfg
    } catch [BundleRejected] {
        Write-Log "Bundle on $root REJECTED: $($_.Exception.Message)"
        Send-Notice 'The update stick was rejected and nothing was installed. Please contact the administrator.' $cfg
        exit 4
    }
    $seq = [long]$m['sequence']
    $state = Get-State $cfg
    $applied = [long]$state.sequence

    $needApply = $seq -gt $applied
    $alreadyReported = (Test-Path -LiteralPath $reportDir) -and
                       @(Get-ChildItem -LiteralPath $reportDir -Filter "$hostName-$seq-*.json" -ErrorAction SilentlyContinue).Count -gt 0
    if ($Auto -and -not $needApply -and $alreadyReported) { exit 0 }

    if ($seq -lt $applied) {
        Write-Log "Bundle $seq is older than the applied bundle $applied; not applied (rollback protection)."
    } elseif ($needApply -or -not $Auto) {
        Write-Log "Bundle $seq found on $root (applied so far: $applied)."
        if ($needApply) { Send-Notice "Installing updates from the USB stick (bundle $seq). Please do not remove it." $cfg }
        try {
            $plans = @()
            foreach ($fid in $cfg.targets.Keys) {
                if (-not $m['folders'].ContainsKey($fid)) { Write-Log "  $fid is not in this bundle; left unchanged."; continue }
                $plans += Get-FolderPlan $root $fid $cfg.targets[$fid] $m['folders'][$fid]['files']
            }
            foreach ($fid in $m['folders'].Keys) {
                if (-not $cfg.targets.Contains($fid)) { Write-Log "  $fid is not mapped on this PC; ignored." }
            }
            $nCopy = ($plans | ForEach-Object { $_.Copy.Count } | Measure-Object -Sum).Sum
            $nDel = ($plans | ForEach-Object { $_.Delete.Count } | Measure-Object -Sum).Sum
            Write-Log "  $nCopy file(s) to update, $nDel to delete."

            $result = [pscustomobject]@{ Copied = 0; Deleted = 0; Errors = @() }
            if ($nCopy -gt 0 -or $nDel -gt 0) {
                $stage = Join-Path $StagingRoot $seq
                Invoke-Stage $plans $stage
                if ($nCopy -gt 0 -and $cfg.scan_with_defender) { Invoke-DefenderScan $stage }
                $result = Invoke-Apply $plans
                Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            }
            foreach ($err in $result.Errors) { Write-Log "  ERROR $err" }

            if ($result.Errors.Count -eq 0) {
                Save-State $cfg ([pscustomobject]@{
                    sequence = $seq; applied_at = (Get-Date).ToString('o', $Invariant)
                    copied = $result.Copied; deleted = $result.Deleted })
                Write-Log "Bundle $seq applied: $($result.Copied) updated, $($result.Deleted) deleted."
                if ($needApply) { Send-Notice "Updates from bundle $seq are installed. You can remove the USB stick." $cfg }
            } else {
                # The sequence is not recorded, so the next run tries again
                Write-Log "Bundle $seq applied with $($result.Errors.Count) error(s) (files in use?). It will be retried."
                Send-Notice 'Some updates could not be installed (files in use?). Close the documentation programs and insert the stick again.' $cfg
                $exitCode = 1
            }
        } catch [BundleRejected] {
            Write-Log "Bundle $seq REJECTED: $($_.Exception.Message). Nothing was changed."
            Send-Notice 'The update stick was rejected and nothing was installed. Please contact the administrator.' $cfg
            Remove-Item -LiteralPath (Join-Path $StagingRoot $seq) -Recurse -Force -ErrorAction SilentlyContinue
            $exitCode = 4
        } catch {
            Write-Log "Import of bundle $seq failed: $($_.Exception.Message)"
            Remove-Item -LiteralPath (Join-Path $StagingRoot $seq) -Recurse -Force -ErrorAction SilentlyContinue
            $exitCode = 1
        }
    }

    # Status report back to the stick (also when nothing needed updating)
    $registered = @($m['registered_hosts']) -contains $hostName
    $sendStatus = Join-Path $PSScriptRoot 'Send-Status.ps1'
    $statusArgs = @{ ConfigPath = $ConfigPath; ToFolder = $reportDir }
    if (-not $registered) { $statusArgs.IncludeTokenHash = $true }
    & $sendStatus @statusArgs
    if ($LASTEXITCODE -eq 0) { Write-Log "Status report written to $reportDir" }
    else { Write-Log "Could not write the status report to the stick (write-protected?)" }
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
exit $exitCode

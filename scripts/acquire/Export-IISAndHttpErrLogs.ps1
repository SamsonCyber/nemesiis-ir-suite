<#
.SYNOPSIS
    Collects active IIS W3C logs and HTTPERR logs (Dec 8+) safely via FileShare.ReadWrite and zips them.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ evidence acquisition script for Defender Live Response and
    CrowdStrike Falcon RTR. Parses applicationHost.config (no WebAdministration module required)
    to discover every active IIS log directory plus HTTP.sys HTTPERR logs, copies locked active
    logs safely without sharing violations, records disabled-logging blind spots, and packages
    them with a SHA-256 manifest (.zip + .sha256 sidecar).

.EXAMPLE
    .\Export-IISAndHttpErrLogs.ps1 -SinceDate 2026-12-08T00:00:00Z
.EXAMPLE
    .\Export-IISAndHttpErrLogs.ps1 -AdditionalLogDirs "D:\IISLogs\W3SVC1" -MaxZipSizeMB 150
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:ProgramData 'NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 150,
    [switch]$KeepStagingDir,
    [switch]$Force,
    [string[]]$AdditionalLogDirs,
    [string[]]$OverrideIisLogDirs,
    [string]$OverrideHttpErrDir,
    [string]$OverrideApplicationHostConfig
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$script:AcquireStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:CollectionStatus = New-Object 'System.Collections.Generic.List[object]'
$script:CollectionErrors = New-Object 'System.Collections.Generic.List[object]'
$script:StagedBytes = [int64]0
$script:MaxBytesBudget = [int64]([Math]::Max(10, $MaxZipSizeMB)) * 1MB
$script:MaxSingleArtifactBytes = [int64](25 * 1MB)
$script:SizeCapReached = $false
$script:SourceMetadataByDest = @{}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes string array inputs by splitting comma-separated values, trimming quotes, expanding env vars, and deduplicating.
    #>
    param([string[]]$InputValues)
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    foreach ($item in $InputValues) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($part in ($item -split ',')) {
            $trimmed = $part.Trim().Trim('"').Trim("'")
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                $expanded = [Environment]::ExpandEnvironmentVariables($trimmed)
                if ($seen.Add($expanded)) { $list.Add($expanded) }
            }
        }
    }
    return $list.ToArray()
}

function ConvertTo-UtcDateTime {
    <#
    .SYNOPSIS
        Parses an ISO-8601 or invariant date string into a UTC DateTime without throwing on invalid input.
    #>
    param([string]$DateString)
    if ([string]::IsNullOrWhiteSpace($DateString)) { return $null }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($DateString.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

function Add-StatusRecord {
    <#
    .SYNOPSIS
        Appends a collection status entry to the in-memory CollectionStatus manifest list.
    #>
    param(
        [string]$Category,
        [string]$Target,
        [string]$Status,
        [int]$Count = 0,
        [string]$Detail = ''
    )
    $script:CollectionStatus.Add([PSCustomObject]@{
        Category = $Category
        Target   = $Target
        Status   = $Status
        Count    = $Count
        Detail   = $Detail
    })
}

function Add-ErrorRecord {
    <#
    .SYNOPSIS
        Appends a non-fatal error record to CollectionErrors without writing red stderr output.
    #>
    param(
        [string]$Category,
        [string]$Target,
        [string]$ErrorMessage
    )
    $script:CollectionErrors.Add([PSCustomObject]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString('o')
        Category     = $Category
        Target       = $Target
        Error        = $ErrorMessage
    })
}

function Read-TextFileShared {
    <#
    .SYNOPSIS
        Reads a text file up to MaxBytes using FileShare.ReadWrite, recording SkippedSizeCap if oversized.
    #>
    param([string]$Path, [int]$MaxBytes = 10485760)
    $fs = $null; $sr = $null
    try {
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi) { return $null }
        if ($fi.Length -gt $MaxBytes) {
            Add-StatusRecord -Category 'ReadSkip' -Target $Path -Status 'SkippedSizeCap' -Count 1 -Detail ("Length=$($fi.Length) > MaxBytes=$MaxBytes")
            return $null
        }
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Get-SafeFileSha256 {
    <#
    .SYNOPSIS
        Computes a lowercase SHA-256 hex digest using FileShare.ReadWrite so locked IIS/ASP.NET files hash cleanly.
    #>
    param([string]$Path)
    $fs = $null; $sha = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Copy-FileSharedSafe {
    <#
    .SYNOPSIS
        Copies a file (including open/locked IIS W3C or HTTPERR logs) using FileShare.ReadWrite,
        recording original source path and UTC timestamps for forensic provenance.
    #>
    param(
        [string]$SourcePath,
        [string]$DestPath,
        [string]$Category,
        [int64]$MaxFileBytes = 104857600
    )
    if ($script:SizeCapReached) { return $false }
    $srcFs = $null; $dstFs = $null
    try {
        $fi = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
        # Enforce per-file cap (prevents massive logs/dumps from exhausting staging budget)
        if ($fi.Length -gt $MaxFileBytes) {
            Add-StatusRecord -Category $Category -Target $SourcePath -Status 'SkippedPerFileCap' -Count 0 -Detail "Size $($fi.Length) exceeds per-file cap $MaxFileBytes"
            return $false
        }
        # Enforce overall MaxZipSizeMB budget before copying
        if (($script:StagedBytes + $fi.Length) -gt $script:MaxBytesBudget) {
            $script:SizeCapReached = $true
            Add-StatusRecord -Category $Category -Target $SourcePath -Status 'SkippedMaxZipSizeMB' -Count 0 -Detail "Would exceed MaxZipSizeMB ($MaxZipSizeMB MB)"
            return $false
        }
        $parent = Split-Path -Parent $DestPath
        if (-not (Test-Path -LiteralPath $parent -ErrorAction SilentlyContinue)) {
            New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop | Out-Null
        }
        # Record original source provenance before creating staged copy
        $script:SourceMetadataByDest[$DestPath] = [PSCustomObject]@{
            SourcePath            = $fi.FullName
            SourceBytes           = $fi.Length
            SourceCreationTimeUtc = $fi.CreationTimeUtc.ToString('o')
            SourceLastWriteTimeUtc = $fi.LastWriteTimeUtc.ToString('o')
        }
        # FileShare.ReadWrite allows reading active IIS logs without sharing violations
        $copyCompleted = $false
        $srcFs = [System.IO.File]::Open($SourcePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $dstFs = [System.IO.File]::Open($DestPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $srcFs.CopyTo($dstFs)
        $dstFs.Dispose(); $dstFs = $null
        $copyCompleted = $true
        try {
            [System.IO.File]::SetCreationTimeUtc($DestPath, $fi.CreationTimeUtc)
            [System.IO.File]::SetLastWriteTimeUtc($DestPath, $fi.LastWriteTimeUtc)
        } catch {}
        $script:StagedBytes += $fi.Length
        return $true
    } catch {
        Add-ErrorRecord -Category $Category -Target $SourcePath -ErrorMessage $_.Exception.Message
        return $false
    } finally {
        if ($null -ne $dstFs) { try { $dstFs.Dispose() } catch {} }
        if ($null -ne $srcFs) { try { $srcFs.Dispose() } catch {} }
        # Delete partial/truncated staging file if copy failed mid-stream so it never enters FileHashes.csv or the archive
        if (-not $copyCompleted) {
            if ($script:SourceMetadataByDest.ContainsKey($DestPath)) { [void]$script:SourceMetadataByDest.Remove($DestPath) }
            if (Test-Path -LiteralPath $DestPath -ErrorAction SilentlyContinue) {
                try { Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue } catch {}
            }
        }
    }
}

function Get-SafeChildItems {
    <#
    .SYNOPSIS
        Recursively enumerates files per directory inside try/catch so a single
        AccessDenied subfolder or reparse junction never aborts collection or emits
        unhandled stderr errors.
    #>
    param(
        [string]$RootPath,
        [string[]]$IncludeExtensions,
        [string]$Category,
        [int]$MaxDepth = 10
    )
    $results = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    if ([string]::IsNullOrWhiteSpace($RootPath) -or -not (Test-Path -LiteralPath $RootPath -ErrorAction SilentlyContinue)) {
        return $results
    }
    # Iterative stack traversal avoids deep recursion stack overflows and isolates ACL errors per folder
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([PSCustomObject]@{ Path = $RootPath; Depth = 0 })
    while ($stack.Count -gt 0) {
        $curr = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo($curr.Path)
            # Skip directory reparse points/junctions below root to prevent cyclic traversal
            if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -and $curr.Depth -gt 0) { continue }
            foreach ($file in $di.GetFiles()) {
                if ($null -eq $IncludeExtensions -or $IncludeExtensions.Count -eq 0) {
                    $results.Add($file)
                } else {
                    foreach ($ext in $IncludeExtensions) {
                        if ($file.Name.EndsWith($ext, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $results.Add($file)
                            break
                        }
                    }
                }
            }
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $di.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Log genuine AccessDenied in CollectionErrors.csv without emitting red console errors
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage 'AccessDenied enumerating directory'
        } catch {
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage $_.Exception.Message
        }
    }
    return $results
}

function Get-IisApplicationHostInfo {
    <#
    .SYNOPSIS
        Parses applicationHost.config (or OverrideApplicationHostConfig) via pure XML
        without requiring WebAdministration, extracting expanded IIS physical webroots,
        W3C log directories, and logging-disabled indicators.
    #>
    param([string]$ConfigOverride)
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    $info = [PSCustomObject]@{
        ConfigPath           = $cfgPath
        Exists               = $false
        WebRoots             = New-Object 'System.Collections.Generic.List[string]'
        LogDirs              = New-Object 'System.Collections.Generic.List[string]'
        DontLogConfigured    = $false
        LoggingDisabledSites = New-Object 'System.Collections.Generic.List[string]'
    }
    if (-not (Test-Path -LiteralPath $cfgPath -ErrorAction SilentlyContinue)) { return $info }
    $info.Exists = $true
    $raw = Read-TextFileShared -Path $cfgPath -MaxBytes 15728640
    if ($null -eq $raw) { return $info }
    try {
        [xml]$xml = $raw
        $defaultLogDir = $null
        # Read global siteDefaults log directory and enabled state
        $sd = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
        if ($null -ne $sd) {
            if ($sd.HasAttribute('enabled') -and $sd.GetAttribute('enabled') -ieq 'false') { $info.LoggingDisabledSites.Add('siteDefaults') }
            if ($sd.HasAttribute('directory')) {
                $defaultLogDir = [Environment]::ExpandEnvironmentVariables($sd.GetAttribute('directory'))
                if (-not [string]::IsNullOrWhiteSpace($defaultLogDir)) { $info.LogDirs.Add($defaultLogDir) }
            }
        }
        # Flag <httpLogging dontLog="true" /> blind spots
        foreach ($dl in $xml.SelectNodes('//httpLogging[@dontLog]')) {
            if ($dl.GetAttribute('dontLog') -ieq 'true') { $info.DontLogConfigured = $true }
        }
        # Enumerate per-site log folders (with W3SVC<id>) and physical virtualDirectory paths
        $sites = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
        foreach ($site in $sites) {
            $siteName = $site.GetAttribute('name')
            $siteId = $site.GetAttribute('id')
            $sl = $site.SelectSingleNode('logFile')
            if ($null -ne $sl) {
                if ($sl.HasAttribute('enabled') -and $sl.GetAttribute('enabled') -ieq 'false') { $info.LoggingDisabledSites.Add($siteName) }
                if ($sl.HasAttribute('directory')) {
                    $dir = [Environment]::ExpandEnvironmentVariables($sl.GetAttribute('directory'))
                    if (-not [string]::IsNullOrWhiteSpace($dir)) {
                        $info.LogDirs.Add($dir)
                        if (-not [string]::IsNullOrWhiteSpace($siteId)) { $info.LogDirs.Add((Join-Path $dir "W3SVC$siteId")) }
                    }
                }
            } elseif (-not [string]::IsNullOrWhiteSpace($defaultLogDir) -and -not [string]::IsNullOrWhiteSpace($siteId)) {
                $info.LogDirs.Add((Join-Path $defaultLogDir "W3SVC$siteId"))
            }
            foreach ($vd in $site.SelectNodes('.//virtualDirectory[@physicalPath]')) {
                $pp = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                if (-not [string]::IsNullOrWhiteSpace($pp)) { $info.WebRoots.Add($pp) }
            }
        }
    } catch {}
    return $info
}

function Write-Utf8Csv {
    <#
    .SYNOPSIS
        Exports objects to UTF-8 (no BOM or clean UTF-8) CSV cleanly in both PS 5.1 and PS 7+.
        Writes a header row even when input collection is empty if Headers is supplied.
    #>
    param(
        [object[]]$Rows,
        [string]$Path,
        [string[]]$Headers
    )
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent -ErrorAction SilentlyContinue)) {
        New-Item -ItemType Directory -Path $parent -Force -ErrorAction SilentlyContinue | Out-Null
    }
    if ($null -ne $Rows -and $Rows.Count -gt 0) {
        # Neutralize CSV formula injection (=, +, -, @, tab, CR) on string fields before serialization
        $safeRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($r in $Rows) {
            $ht = [ordered]@{}
            foreach ($p in $r.PSObject.Properties) {
                $val = $p.Value
                if ($val -is [string] -and $val.Length -gt 0) {
                    if ($val -match '^[=+\@\t\r]' -or ($val.StartsWith('-') -and $val -notmatch '^-[0-9]+(\.[0-9]+)?$')) {
                        $val = "'" + $val
                    }
                }
                $ht[$p.Name] = $val
            }
            $safeRows.Add([PSCustomObject]$ht)
        }
        $csvLines = $safeRows.ToArray() | ConvertTo-Csv -NoTypeInformation
        [System.IO.File]::WriteAllLines($Path, $csvLines, (New-Object System.Text.UTF8Encoding($false)))
    } elseif ($null -ne $Headers -and $Headers.Count -gt 0) {
        $headerLine = ($Headers | ForEach-Object { "`"$_`"" }) -join ','
        [System.IO.File]::WriteAllText($Path, ($headerLine + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
    }
}

$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}

$utcStamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmssZ')
$expandedOutputRoot = [Environment]::ExpandEnvironmentVariables($OutputRoot)
if (-not (Test-Path -LiteralPath $expandedOutputRoot -ErrorAction SilentlyContinue)) {
    try {
        New-Item -ItemType Directory -Path $expandedOutputRoot -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Output "[ERROR] Cannot create OutputRoot '$expandedOutputRoot': $($_.Exception.Message)"
        exit 1
    }
}

$stagingName = "NemesIIS_IISLogs_$($env:COMPUTERNAME)_$utcStamp"
$stagingDir = [System.IO.Path]::GetFullPath((Join-Path $expandedOutputRoot $stagingName))

$defaultZipPath = Join-Path $expandedOutputRoot "$stagingName.zip"
$targetZipRaw = if ([string]::IsNullOrWhiteSpace($ZipPath)) { $defaultZipPath } else { [Environment]::ExpandEnvironmentVariables($ZipPath) }
$resolvedZipPath = [System.IO.Path]::GetFullPath($targetZipRaw)

# Ensure ZipPath is NOT inside staging directory
$stagingPrefix = $stagingDir.TrimEnd('\') + '\'
if ($resolvedZipPath.StartsWith($stagingPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Output "[ERROR] ZipPath '$resolvedZipPath' must NOT be inside staging directory '$stagingDir'."
    exit 1
}

$zipParentDir = Split-Path -Parent $resolvedZipPath
if (-not [string]::IsNullOrWhiteSpace($zipParentDir) -and -not (Test-Path -LiteralPath $zipParentDir -ErrorAction SilentlyContinue)) {
    try { New-Item -ItemType Directory -Path $zipParentDir -Force -ErrorAction Stop | Out-Null } catch {
        Write-Output "[ERROR] Cannot create ZipPath parent directory '$zipParentDir': $($_.Exception.Message)"
        exit 1
    }
}

# Prevent silent overwrite unless -Force is passed
if (Test-Path -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue) {
    if ($Force) {
        try { Remove-Item -LiteralPath $resolvedZipPath -Force -ErrorAction Stop } catch {
            Write-Output "[ERROR] Cannot overwrite existing '$resolvedZipPath': $($_.Exception.Message)"
            exit 1
        }
    } else {
        $baseNoExt = [System.IO.Path]::Combine($zipParentDir, [System.IO.Path]::GetFileNameWithoutExtension($resolvedZipPath))
        $idx = 1
        while (Test-Path -LiteralPath "${baseNoExt}_$idx.zip" -ErrorAction SilentlyContinue) { $idx++ }
        $resolvedZipPath = "${baseNoExt}_$idx.zip"
    }
}

# Free-disk-space precheck
try {
    $minRequiredBytes = [int64]([Math]::Max(20, $MaxZipSizeMB)) * 1MB
    $rootsToCheck = @(([System.IO.Path]::GetPathRoot($stagingDir)), ([System.IO.Path]::GetPathRoot($resolvedZipPath))) | Select-Object -Unique
    foreach ($drvRoot in $rootsToCheck) {
        if ([string]::IsNullOrWhiteSpace($drvRoot)) { continue }
        $driveInfo = New-Object System.IO.DriveInfo($drvRoot)
        if ($driveInfo.AvailableFreeSpace -lt $minRequiredBytes) {
            Write-Output "[ERROR] Insufficient free disk space on '$drvRoot' ($([Math]::Round($driveInfo.AvailableFreeSpace / 1MB, 1)) MB available; need $([Math]::Round($minRequiredBytes / 1MB, 1)) MB)."
            exit 1
        }
    }
} catch {}

foreach ($sub in @('iis_logs', 'httperr', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS IIS W3C & HTTPERR Log Export Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"

$extraLogDirsList = Resolve-CommaSeparatedList -InputValues $AdditionalLogDirs
$iisLogOverList   = Resolve-CommaSeparatedList -InputValues $OverrideIisLogDirs

$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig

$iisDirs = New-Object 'System.Collections.Generic.List[string]'
$seenLogDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($iisLogOverList.Count -gt 0) {
    foreach ($d in $iisLogOverList) { if ($seenLogDirs.Add($d)) { $iisDirs.Add($d) } }
} else {
    foreach ($d in $appHostInfo.LogDirs) { if ($seenLogDirs.Add($d)) { $iisDirs.Add($d) } }
    $defIisLogs = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
    if (Test-Path -LiteralPath $defIisLogs -ErrorAction SilentlyContinue) {
        if ($seenLogDirs.Add($defIisLogs)) { $iisDirs.Add($defIisLogs) }
    }
    foreach ($d in $extraLogDirsList) { if ($seenLogDirs.Add($d)) { $iisDirs.Add($d) } }
}

$copiedIisCount = 0
$seenLogFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$usedLeafNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$ldIdx = 0
foreach ($ld in $iisDirs) {
    $ldIdx++
    if (-not (Test-Path -LiteralPath $ld -ErrorAction SilentlyContinue)) {
        Add-StatusRecord -Category 'IISLogs' -Target $ld -Status 'Absent' -Count 0
        continue
    }
    $foundLogs = Get-SafeChildItems -RootPath $ld -IncludeExtensions @('.log') -Category 'IISLogs' -MaxDepth 4
    # Sanitize drive-root paths (e.g. "E:\") and prevent cross-drive folder name collisions
    $rawLeaf = Split-Path -Leaf $ld
    $safeLeaf = if ([string]::IsNullOrWhiteSpace($rawLeaf) -or $rawLeaf -match '^[A-Za-z]:\\?$') {
        "Drive_" + $ld.Substring(0, 1)
    } else {
        ($rawLeaf -replace '[:\\/\*\?"<>\|]', '_').Trim('_')
    }
    if (-not $usedLeafNames.Add($safeLeaf)) { $safeLeaf = "${safeLeaf}_$ldIdx" }
    $dirCount = 0
    foreach ($lf in ($foundLogs | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc } | Sort-Object LastWriteTimeUtc -Descending)) {
        if (-not $seenLogFiles.Add($lf.FullName)) { continue }
        $rel = $lf.FullName.Substring($ld.TrimEnd('\').Length).TrimStart('\')
        $dest = Join-Path $stagingDir ("iis_logs\$safeLeaf\$rel")
        if (Copy-FileSharedSafe -SourcePath $lf.FullName -DestPath $dest -Category 'IISLogs') {
            $copiedIisCount++
            $dirCount++
        }
    }
    Add-StatusRecord -Category 'IISLogs' -Target $ld -Status 'Completed' -Count $dirCount
}

# Record IIS logging-disabled blind spots in CollectionStatus.csv if present
if ($appHostInfo.DontLogConfigured -or $appHostInfo.LoggingDisabledSites.Count -gt 0) {
    Add-StatusRecord -Category 'IISLogs' -Target 'LoggingConfig' -Status 'PartialLoggingDisabled' -Count $appHostInfo.LoggingDisabledSites.Count -Detail "DontLog=$($appHostInfo.DontLogConfigured); DisabledSites=$($appHostInfo.LoggingDisabledSites -join ',')"
}

# Read HTTP.sys Error Logging parameters (EnableErrorLogging, ErrorLoggingDir, ErrorLogFileTruncateSize)
$httpErrEnabled = $true
$regHttpErrDir = $null
$httpErrTruncate = 1048576
try {
    $httpParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    if ($null -ne $httpParams) {
        if ($null -ne $httpParams.EnableErrorLogging -and [int]$httpParams.EnableErrorLogging -eq 0) { $httpErrEnabled = $false }
        if (-not [string]::IsNullOrWhiteSpace([string]$httpParams.ErrorLoggingDir)) {
            $regHttpErrDir = [Environment]::ExpandEnvironmentVariables([string]$httpParams.ErrorLoggingDir)
        }
        if ($null -ne $httpParams.ErrorLogFileTruncateSize) { $httpErrTruncate = [int64]$httpParams.ErrorLogFileTruncateSize }
    }
} catch {}

$httpErrDir = if (-not [string]::IsNullOrWhiteSpace($OverrideHttpErrDir)) {
    $OverrideHttpErrDir
} elseif (-not [string]::IsNullOrWhiteSpace($regHttpErrDir)) {
    $regHttpErrDir
} else {
    Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
}
if (Test-Path -LiteralPath $httpErrDir -ErrorAction SilentlyContinue) {
    $errLogs = Get-SafeChildItems -RootPath $httpErrDir -IncludeExtensions @('.log') -Category 'HttpErr' -MaxDepth 2
    $errCopied = 0
    foreach ($ef in ($errLogs | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc } | Sort-Object LastWriteTimeUtc -Descending)) {
        $dest = Join-Path $stagingDir ("httperr\" + $ef.Name)
        if (Copy-FileSharedSafe -SourcePath $ef.FullName -DestPath $dest -Category 'HttpErr') { $errCopied++ }
    }
    Add-StatusRecord -Category 'HttpErr' -Target $httpErrDir -Status 'Completed' -Count $errCopied -Detail "Enabled=$httpErrEnabled; TruncateBytes=$httpErrTruncate"
} else {
    Add-StatusRecord -Category 'HttpErr' -Target $httpErrDir -Status 'Absent' -Count 0 -Detail "Enabled=$httpErrEnabled; TruncateBytes=$httpErrTruncate"
}


# Write manifests, SHA-256 FileHashes.csv, compress to .zip, and write .sha256 sidecar
$statusCsvPath = Join-Path $stagingDir 'manifest\CollectionStatus.csv'
$errorsCsvPath = Join-Path $stagingDir 'manifest\CollectionErrors.csv'
$hashesCsvPath = Join-Path $stagingDir 'manifest\FileHashes.csv'

Write-Utf8Csv -Rows $script:CollectionStatus.ToArray() -Path $statusCsvPath -Headers @('Category','Target','Status','Count','Detail')
Write-Utf8Csv -Rows $script:CollectionErrors.ToArray() -Path $errorsCsvPath -Headers @('TimestampUtc','Category','Target','Error')

$allStagedFiles = Get-SafeChildItems -RootPath $stagingDir -Category 'Manifest' -MaxDepth 10
$hashRows = New-Object 'System.Collections.Generic.List[object]'
foreach ($sf in $allStagedFiles) {
    if ($sf.FullName -ieq $hashesCsvPath) { continue }
    $relPath = $sf.FullName.Substring($stagingDir.TrimEnd('\').Length).TrimStart('\')
    $sha = Get-SafeFileSha256 -Path $sf.FullName
    $srcMeta = if ($script:SourceMetadataByDest.ContainsKey($sf.FullName)) { $script:SourceMetadataByDest[$sf.FullName] } else { $null }
    $hashRows.Add([PSCustomObject]@{
        RelativePath           = $relPath
        Bytes                  = $sf.Length
        SHA256                 = $sha
        LastWriteTimeUtc       = if ($srcMeta) { $srcMeta.SourceLastWriteTimeUtc } else { $sf.LastWriteTimeUtc.ToString('o') }
        SourcePath             = if ($srcMeta) { $srcMeta.SourcePath } else { '' }
        SourceCreationTimeUtc  = if ($srcMeta) { $srcMeta.SourceCreationTimeUtc } else { '' }
        SourceLastWriteTimeUtc = if ($srcMeta) { $srcMeta.SourceLastWriteTimeUtc } else { '' }
    })
}
Write-Utf8Csv -Rows $hashRows.ToArray() -Path $hashesCsvPath -Headers @('RelativePath','Bytes','SHA256','LastWriteTimeUtc','SourcePath','SourceCreationTimeUtc','SourceLastWriteTimeUtc')

$zipSucceeded = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $resolvedZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $zipSucceeded = $true
} catch {
    try {
        Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $resolvedZipPath -Force -ErrorAction Stop
        $zipSucceeded = $true
    } catch {
        Write-Output "[ERROR] Failed to create archive '$resolvedZipPath': $($_.Exception.Message)"
        exit 1
    }
}

if ($zipSucceeded -and -not $KeepStagingDir) {
    try { Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

$zipLeafName = Split-Path -Leaf $resolvedZipPath
$zipBytes = (Get-Item -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue).Length
$zipMB = [Math]::Round(($zipBytes / 1MB), 3)
$zipSha256 = Get-SafeFileSha256 -Path $resolvedZipPath
$zipShaSidecarPath = "$resolvedZipPath.sha256"
if (-not [string]::IsNullOrWhiteSpace($zipSha256)) {
    try { [System.IO.File]::WriteAllText($zipShaSidecarPath, ("$zipSha256  $zipLeafName`n"), (New-Object System.Text.UTF8Encoding($false))) } catch {}
}

Write-Output '------------------------------------------------------------------------'
Write-Output "ExportStatus     : Success"
Write-Output "ZipPath          : $resolvedZipPath"
Write-Output "ZipSizeMB        : $zipMB ($zipBytes bytes)"
Write-Output "ZipSha256        : $zipSha256"
Write-Output "ZipSha256Sidecar : $zipShaSidecarPath"
Write-Output "StagedFiles      : $($hashRows.Count) | Errors: $($script:CollectionErrors.Count)"
Write-Output "ElapsedSeconds   : $([Math]::Round($script:AcquireStopwatch.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

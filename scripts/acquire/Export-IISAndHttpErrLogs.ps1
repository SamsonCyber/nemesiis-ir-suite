<#
.SYNOPSIS
    Collects active IIS W3C logs and HTTP.sys HTTPERR logs (since -SinceDate) safely via
    FileShare.ReadWrite and packages them into a SHA-256 verified .zip archive.

.DESCRIPTION
    READ-ONLY SOURCE EVIDENCE ACQUISITION SCRIPT (Windows PowerShell 5.1+ and PowerShell 7+).
    Designed for unattended execution inside Microsoft Defender for Endpoint Live Response,
    CrowdStrike Falcon Real Time Response (RTR), or a local elevated PowerShell console during
    NemesIIS (CVE-2026-142748), CVE-2026-105519 (HTTP.sys desync), and IIS2Bleed investigations.

    This script NEVER modifies IIS configuration, NEVER recycles worker processes (w3wp.exe),
    and NEVER alters source log files. It only reads applicationHost.config, the HTTP.sys
    registry key, and .log files, writing output exclusively to a temporary staging folder,
    a final .zip archive, and a companion .sha256 sidecar file.

    Step-by-step walkthrough of what this script reads and writes:
      1. Validates -SinceDate (UTC), creates a temporary staging folder under -OutputRoot,
         validates that -ZipPath is outside staging, prevents overwriting an existing .zip unless
         -Force is passed, and verifies sufficient free disk space on the staging/output drives.
      2. Parses %SystemRoot%\System32\inetsrv\Config\applicationHost.config via pure XML (no
         WebAdministration module needed) to discover global and per-site IIS W3C log folders
         (plus the default %SystemDrive%\inetpub\logs\LogFiles and any -AdditionalLogDirs).
         Also detects <httpLogging dontLog="true" /> and per-site disabled logging blind spots.
      3. Copies IIS .log files modified on or after -SinceDate (newest first) into
         iis_logs\<SafeFolder>\ using FileShare.ReadWrite so currently-open IIS logs copy cleanly
         without sharing violations, preserving original UTC creation/write timestamps.
      4. Reads HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters (EnableErrorLogging,
         ErrorLoggingDir, ErrorLogFileTruncateSize) and copies HTTPERR .log files modified on or
         after -SinceDate into httperr\ via FileShare.ReadWrite.
      5. Writes formula-safe UTF-8 audit manifests inside manifest\:
           - manifest\CollectionStatus.csv (per-directory copy counts, disabled-logging alerts,
                                            and HTTP.sys logging config details)
           - manifest\CollectionErrors.csv (any genuine read/ACL failures)
           - manifest\FileHashes.csv       (SHA-256 digest, original source path, and original UTC
                                            timestamps for every staged file)
      6. Compresses the staging folder into <ZipPath> (default: <OutputRoot>\NemesIIS_IISLogs_<HOST>_<UTC>.zip),
         removes staging (unless -KeepStagingDir is passed), and writes a <ZipPath>.sha256 sidecar.

    Security & EDR/AV Safety:
      - Strictly read-only on source files and registry: never modifies configs, logs, or services.
      - Zero outbound network calls, zero external module imports, and zero payload execution.
      - Locked-file safe copying & hashing via FileShare.ReadWrite (no IIS disruption or lock errors),
        with automatic deletion of any partial staged copy if a read fails mid-stream.
      - Secret hygiene: only copies IIS W3C/HTTPERR .log files (never copies web.config or
        applicationHost.config into the archive); CSV manifests neutralize spreadsheet formulas.
      - Disk-space precheck, per-file size cap (100 MB), and total -MaxZipSizeMB budget protect
        production IIS servers from disk exhaustion.
      - Collision handling: sanitizes drive-root/duplicate log folder names inside the zip, blocks
        -ZipPath inside staging, and appends _1, _2, ... unless -Force is passed.

.PARAMETER SinceDate
    ISO-8601 UTC start timestamp. Only .log files with LastWriteTimeUtc >= SinceDate are copied.
    Default: '2026-12-08T00:00:00Z'.

.PARAMETER OutputRoot
    Directory where the temporary staging folder and default .zip archive are created.
    Default: '$env:SystemRoot\Temp\NemesIIS_IR' (C:\Windows\Temp\NemesIIS_IR).

.PARAMETER ZipPath
    Optional explicit destination path for the .zip archive (must not be inside staging).
    Default: '<OutputRoot>\NemesIIS_IISLogs_<COMPUTERNAME>_<UTCSTAMP>.zip'.

.PARAMETER MaxZipSizeMB
    Maximum staged payload budget in megabytes before capping further file copies (newest logs
    are copied first so the most recent evidence is prioritized). Default: 150.

.PARAMETER KeepStagingDir
    When set, keeps the temporary staging directory on disk after creating the .zip archive.

.PARAMETER Force
    When set, overwrites an existing file at -ZipPath. Otherwise appends _1, _2, ... to avoid
    clobbering earlier collections.

.PARAMETER AdditionalLogDirs
    Optional extra IIS log directories to include alongside auto-discovered directories.
    Accepts string arrays or comma-separated strings (friendly for Falcon RTR / Live Response).

.PARAMETER OverrideIisLogDirs
    Optional override list (primarily for offline testing or scoped triage). When provided, ONLY
    these directories are scanned for IIS W3C logs instead of auto-discovered directories.

.PARAMETER OverrideHttpErrDir
    Optional explicit directory to scan for HTTPERR logs instead of the registry/default path.

.PARAMETER OverrideApplicationHostConfig
    Optional path to an alternate applicationHost.config file for offline verification or custom
    shared-configuration setups.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Export-IISAndHttpErrLogs.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z -MaxZipSizeMB 150"

.EXAMPLE
    # CrowdStrike Falcon RTR (uploaded to Cloud Scripts):
    runscript -CloudFile="Export-IISAndHttpErrLogs.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -AdditionalLogDirs D:\IISLogs\W3SVC1"

.EXAMPLE
    # Local elevated Windows PowerShell:
    .\Export-IISAndHttpErrLogs.ps1 -AdditionalLogDirs "D:\IISLogs\W3SVC1" -MaxZipSizeMB 150
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:SystemRoot 'Temp\NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 150,
    [switch]$KeepStagingDir,
    [switch]$Force,
    # Optional extra IIS log folders and read-only offline testability overrides.
    [string[]]$AdditionalLogDirs,
    [string[]]$OverrideIisLogDirs,
    [string]$OverrideHttpErrDir,
    [string]$OverrideApplicationHostConfig
)

# Why: Continue on non-fatal I/O errors so one locked or missing folder never stops collection;
# disable progress bars for clean Live Response / Falcon RTR output.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Script-wide telemetry, manifest collectors, provenance map, and byte-budget guards.
$script:AcquireStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:CollectionStatus = New-Object 'System.Collections.Generic.List[object]'
$script:CollectionErrors = New-Object 'System.Collections.Generic.List[object]'
$script:StagedBytes = [int64]0
# Enforce a 10 MB minimum budget floor even if a smaller -MaxZipSizeMB value is supplied.
$script:MaxBytesBudget = [int64]([Math]::Max(10, $MaxZipSizeMB)) * 1MB
$script:MaxSingleArtifactBytes = [int64](25 * 1MB)
$script:SizeCapReached = $false
# Maps each staged destination path back to its original source path and UTC timestamps for FileHashes.csv.
$script:SourceMetadataByDest = @{}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes string array inputs by splitting comma-separated values, trimming quotes, expanding env vars, and deduplicating.
    #>
    param([string[]]$InputValues)
    $list = New-Object 'System.Collections.Generic.List[string]'
    # Case-insensitive HashSet deduplicates repeated paths across Windows drives.
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Why: Live Response / RTR CLI wrappers often pass multi-path arguments as one comma-separated string.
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
    # Why: AssumeUniversal + AdjustToUniversal keeps date-only cutoffs consistent across server time zones.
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
    # Append structured progress/audit metadata for manifest\CollectionStatus.csv.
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
    # Record non-fatal errors in manifest\CollectionErrors.csv so RTR stdout remains uncluttered.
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
        # Check file existence and enforce MaxBytes before loading text into memory.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi) { return $null }
        if ($fi.Length -gt $MaxBytes) {
            Add-StatusRecord -Category 'ReadSkip' -Target $Path -Status 'SkippedSizeCap' -Count 1 -Detail ("Length=$($fi.Length) > MaxBytes=$MaxBytes")
            return $null
        }
        # Why: FileShare.ReadWrite reads active IIS configs even while IIS/WAS holds them open.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        # Deterministically release stream handles even on I/O errors.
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
        # Open read-only with FileShare.ReadWrite so active files hash cleanly without lock errors.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        # Dispose crypto and file handles explicitly in PowerShell 5.1.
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
    # Abort immediately if an earlier file already hit the total -MaxZipSizeMB cap.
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
        # Create the staged destination subfolder hierarchy if it does not yet exist.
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
        $copiedBytes = $dstFs.Length
        $dstFs.Dispose(); $dstFs = $null
        $copyCompleted = $true
        # Update recorded size with actual stream bytes copied (active HTTP.sys logs often cache FileInfo.Length == 0 on NTFS).
        $script:SourceMetadataByDest[$DestPath].SourceBytes = $copiedBytes
        # Preserve original UTC creation and write timestamps on the staged copy for timeline forensics.
        try {
            [System.IO.File]::SetCreationTimeUtc($DestPath, $fi.CreationTimeUtc)
            [System.IO.File]::SetLastWriteTimeUtc($DestPath, $fi.LastWriteTimeUtc)
        } catch {}
        $script:StagedBytes += $copiedBytes
        return $true
    } catch {
        # Record read/copy failures in CollectionErrors.csv without stopping remaining log files.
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
    # Return empty list immediately if target folder is unset or absent.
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
            # Enumerate files in the current folder and apply case-insensitive extension filtering if requested.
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
            # Push child subdirectories onto the stack up to MaxDepth.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $di.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Log genuine AccessDenied in CollectionErrors.csv without emitting red console errors
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage 'AccessDenied enumerating directory'
        } catch {
            # Record any other folder enumeration error without aborting sibling directories.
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
    # Use caller-supplied override path when provided; otherwise inspect the standard IIS location.
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    # Initialize structured return object so non-IIS hosts receive empty lists rather than errors.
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
    # Read applicationHost.config with FileShare.ReadWrite (15 MB cap) so active IIS servers never lock-fail.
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
                # Record sites where W3C logging was explicitly disabled so analysts spot telemetry gaps.
                if ($sl.HasAttribute('enabled') -and $sl.GetAttribute('enabled') -ieq 'false') { $info.LoggingDisabledSites.Add($siteName) }
                if ($sl.HasAttribute('directory')) {
                    $dir = [Environment]::ExpandEnvironmentVariables($sl.GetAttribute('directory'))
                    if (-not [string]::IsNullOrWhiteSpace($dir)) {
                        $info.LogDirs.Add($dir)
                        if (-not [string]::IsNullOrWhiteSpace($siteId)) { $info.LogDirs.Add((Join-Path $dir "W3SVC$siteId")) }
                    }
                }
            } elseif (-not [string]::IsNullOrWhiteSpace($defaultLogDir) -and -not [string]::IsNullOrWhiteSpace($siteId)) {
                # Sites inheriting siteDefaults store logs under <defaultLogDir>\W3SVC<siteId>.
                $info.LogDirs.Add((Join-Path $defaultLogDir "W3SVC$siteId"))
            }
            # Collect each site's physical webroot paths (also shared with sibling scripts).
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
    # Ensure destination parent folder exists before writing CSV output.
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
                    # Prefix dangerous leading formula characters with a single quote while leaving negative numbers intact.
                    if ($val -match '^[=+\@\t\r]' -or ($val.StartsWith('-') -and $val -notmatch '^-[0-9]+(\.[0-9]+)?$')) {
                        $val = "'" + $val
                    }
                }
                $ht[$p.Name] = $val
            }
            $safeRows.Add([PSCustomObject]$ht)
        }
        # Write clean UTF-8 (no BOM) CSV lines across both Windows PowerShell 5.1 and PowerShell 7+.
        $csvLines = $safeRows.ToArray() | ConvertTo-Csv -NoTypeInformation
        [System.IO.File]::WriteAllLines($Path, $csvLines, (New-Object System.Text.UTF8Encoding($false)))
    } elseif ($null -ne $Headers -and $Headers.Count -gt 0) {
        # Emit header-only CSV when there are zero rows so downstream tools see a valid schema.
        $headerLine = ($Headers | ForEach-Object { "`"$_`"" }) -join ','
        [System.IO.File]::WriteAllText($Path, ($headerLine + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
    }
}

# ---------------------------------------------------------------------------
# Step 1: Validate -SinceDate, Staging Layout, Zip Collisions & Free Disk Space
# ---------------------------------------------------------------------------
# Parse -SinceDate strictly as UTC before creating any staging folders.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}

# Create OutputRoot (expanding env vars like %SystemRoot%) and construct a unique UTC staging folder.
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

# Canonicalize staging and destination .zip paths for safe prefix comparison.
$stagingName = "NemesIIS_IISLogs_$($env:COMPUTERNAME)_$utcStamp"
$stagingDir = [System.IO.Path]::GetFullPath((Join-Path $expandedOutputRoot $stagingName))

$defaultZipPath = Join-Path $expandedOutputRoot "$stagingName.zip"
$targetZipRaw = if ([string]::IsNullOrWhiteSpace($ZipPath)) { $defaultZipPath } else { [Environment]::ExpandEnvironmentVariables($ZipPath) }
$resolvedZipPath = [System.IO.Path]::GetFullPath($targetZipRaw)

# Ensure ZipPath is NOT inside staging directory (prevents infinite self-inclusion during zipping).
$stagingPrefix = $stagingDir.TrimEnd('\') + '\'
if ($resolvedZipPath.StartsWith($stagingPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Output "[ERROR] ZipPath '$resolvedZipPath' must NOT be inside staging directory '$stagingDir'."
    exit 1
}

# Ensure the parent folder of -ZipPath exists before starting file copies.
$zipParentDir = Split-Path -Parent $resolvedZipPath
if (-not [string]::IsNullOrWhiteSpace($zipParentDir) -and -not (Test-Path -LiteralPath $zipParentDir -ErrorAction SilentlyContinue)) {
    try { New-Item -ItemType Directory -Path $zipParentDir -Force -ErrorAction Stop | Out-Null } catch {
        Write-Output "[ERROR] Cannot create ZipPath parent directory '$zipParentDir': $($_.Exception.Message)"
        exit 1
    }
}

# Prevent silent overwrite unless -Force is passed; otherwise append _1, _2, ... to preserve older zips.
if (Test-Path -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue) {
    if ($Force) {
        try { Remove-Item -LiteralPath $resolvedZipPath -Force -ErrorAction Stop } catch {
            Write-Output "[ERROR] Cannot overwrite existing '$resolvedZipPath': $($_.Exception.Message)"
            exit 1
        }
    } else {
        # Without -Force, append _1, _2, ... so earlier IIS log captures are never overwritten.
        $baseNoExt = [System.IO.Path]::Combine($zipParentDir, [System.IO.Path]::GetFileNameWithoutExtension($resolvedZipPath))
        $idx = 1
        while (Test-Path -LiteralPath "${baseNoExt}_$idx.zip" -ErrorAction SilentlyContinue) { $idx++ }
        $resolvedZipPath = "${baseNoExt}_$idx.zip"
    }
}

# Free-disk-space precheck on staging and target drives so collection cannot fill a live server disk.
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

# Create staged subdirectories: iis_logs\, httperr\, and manifest\.
foreach ($sub in @('iis_logs', 'httperr', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS IIS W3C & HTTPERR Log Export Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"

# ---------------------------------------------------------------------------
# Step 2: Discover IIS W3C Log Directories & Copy Recent Logs Safely
# ---------------------------------------------------------------------------
# Normalize optional comma-separated directory arguments and parse IIS applicationHost.config.
$extraLogDirsList = Resolve-CommaSeparatedList -InputValues $AdditionalLogDirs
$iisLogOverList   = Resolve-CommaSeparatedList -InputValues $OverrideIisLogDirs

$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig

# Build deduplicated list of IIS log directories (explicit override takes precedence over auto-discovery).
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

# Copy all IIS .log files written on or after -SinceDate (newest first so budget caps drop oldest logs first).
$copiedIisCount = 0
$seenLogFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$usedLeafNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$ldIdx = 0
foreach ($ld in $iisDirs) {
    $ldIdx++
    # Record missing configured log directories cleanly in CollectionStatus.csv.
    if (-not (Test-Path -LiteralPath $ld -ErrorAction SilentlyContinue)) {
        Add-StatusRecord -Category 'IISLogs' -Target $ld -Status 'Absent' -Count 0
        continue
    }
    $foundLogs = Get-SafeChildItems -RootPath $ld -IncludeExtensions @('.log') -Category 'IISLogs' -MaxDepth 4
    # Sanitize drive-root paths (e.g. "E:\") and prevent cross-drive folder name collisions inside iis_logs\.
    $rawLeaf = Split-Path -Leaf $ld
    $safeLeaf = if ([string]::IsNullOrWhiteSpace($rawLeaf) -or $rawLeaf -match '^[A-Za-z]:\\?$') {
        "Drive_" + $ld.Substring(0, 1)
    } else {
        ($rawLeaf -replace '[:\\/\*\?"<>\|]', '_').Trim('_')
    }
    if (-not $usedLeafNames.Add($safeLeaf)) { $safeLeaf = "${safeLeaf}_$ldIdx" }
    $dirCount = 0
    # Deduplicate overlapping parent/child directories via $seenLogFiles and copy via FileShare.ReadWrite.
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

# ---------------------------------------------------------------------------
# Step 3: Read HTTP.sys Registry Settings & Collect Recent HTTPERR Logs
# ---------------------------------------------------------------------------
# Read HTTP.sys Error Logging parameters (EnableErrorLogging, ErrorLoggingDir, ErrorLogFileTruncateSize)
# Why: HTTPERR logs capture malformed requests and CVE-2026-105519 / desync anomalies dropped before IIS.
$httpErrEnabled = $true
$regHttpErrDir = $null
$httpErrTruncate = 1048576
try {
    $httpParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    if ($null -ne $httpParams) {
        # Record whether HTTPERR logging is enabled, any custom log directory, and rotation size.
        if ($null -ne $httpParams.EnableErrorLogging -and [int]$httpParams.EnableErrorLogging -eq 0) { $httpErrEnabled = $false }
        if (-not [string]::IsNullOrWhiteSpace([string]$httpParams.ErrorLoggingDir)) {
            $regHttpErrDir = [Environment]::ExpandEnvironmentVariables([string]$httpParams.ErrorLoggingDir)
        }
        if ($null -ne $httpParams.ErrorLogFileTruncateSize) { $httpErrTruncate = [int64]$httpParams.ErrorLogFileTruncateSize }
    }
} catch {}

# Resolve effective HTTPERR path: CLI override -> registry ErrorLoggingDir -> Windows default.
$httpErrDir = if (-not [string]::IsNullOrWhiteSpace($OverrideHttpErrDir)) {
    $OverrideHttpErrDir
} elseif (-not [string]::IsNullOrWhiteSpace($regHttpErrDir)) {
    $regHttpErrDir
} else {
    Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
}
# Copy HTTPERR .log files modified since -SinceDate (newest first) via FileShare.ReadWrite.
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


# ---------------------------------------------------------------------------
# Step 4: Write Manifests, Hash All Staged Files, Compress .zip & .sha256
# ---------------------------------------------------------------------------
# Write manifests, SHA-256 FileHashes.csv, compress to .zip, and write .sha256 sidecar
$statusCsvPath = Join-Path $stagingDir 'manifest\CollectionStatus.csv'
$errorsCsvPath = Join-Path $stagingDir 'manifest\CollectionErrors.csv'
$hashesCsvPath = Join-Path $stagingDir 'manifest\FileHashes.csv'

Write-Utf8Csv -Rows $script:CollectionStatus.ToArray() -Path $statusCsvPath -Headers @('Category','Target','Status','Count','Detail')
Write-Utf8Csv -Rows $script:CollectionErrors.ToArray() -Path $errorsCsvPath -Headers @('TimestampUtc','Category','Target','Error')

# Hash every staged file (excluding FileHashes.csv itself) and join original source provenance metadata.
$allStagedFiles = Get-SafeChildItems -RootPath $stagingDir -Category 'Manifest' -MaxDepth 10
$hashRows = New-Object 'System.Collections.Generic.List[object]'
foreach ($sf in $allStagedFiles) {
    if ($sf.FullName -ieq $hashesCsvPath) { continue }
    $relPath = $sf.FullName.Substring($stagingDir.TrimEnd('\').Length).TrimStart('\')
    $sha = Get-SafeFileSha256 -Path $sf.FullName
    $srcMeta = if ($script:SourceMetadataByDest.ContainsKey($sf.FullName)) { $script:SourceMetadataByDest[$sf.FullName] } else { $null }
    # Pair each staged file's SHA-256 with its original source path and UTC timestamps.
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

# Compress staging folder using .NET ZipFile (fast, avoids PS 5.1 Compress-Archive quirks), with fallback.
$zipSucceeded = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $resolvedZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $zipSucceeded = $true
} catch {
    # Fallback to Compress-Archive if System.IO.Compression.FileSystem is unavailable.
    try {
        Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $resolvedZipPath -Force -ErrorAction Stop
        $zipSucceeded = $true
    } catch {
        Write-Output "[ERROR] Failed to create archive '$resolvedZipPath': $($_.Exception.Message)"
        exit 1
    }
}

# Clean up temporary staging folder once compression succeeds (unless -KeepStagingDir is specified).
if ($zipSucceeded -and -not $KeepStagingDir) {
    try { Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

# Compute final .zip SHA-256 digest and write GNU-compatible .sha256 sidecar for transfer verification.
$zipLeafName = Split-Path -Leaf $resolvedZipPath
$zipBytes = (Get-Item -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue).Length
$zipMB = [Math]::Round(($zipBytes / 1MB), 3)
$zipSha256 = Get-SafeFileSha256 -Path $resolvedZipPath
$zipShaSidecarPath = "$resolvedZipPath.sha256"
if (-not [string]::IsNullOrWhiteSpace($zipSha256)) {
    try { [System.IO.File]::WriteAllText($zipShaSidecarPath, ("$zipSha256  $zipLeafName`n"), (New-Object System.Text.UTF8Encoding($false))) } catch {}
}

# Emit structured summary lines for Live Response / Falcon RTR console operators.
Write-Output '------------------------------------------------------------------------'
Write-Output "ExportStatus     : Success"
Write-Output "ZipPath          : $resolvedZipPath"
Write-Output "ZipSizeMB        : $zipMB ($zipBytes bytes)"
Write-Output "ZipSha256        : $zipSha256"
Write-Output "ZipSha256Sidecar : $zipShaSidecarPath"
Write-Output "LiveResponsePull : getfile `"$resolvedZipPath`""
Write-Output "FalconRtrPull    : get `"$resolvedZipPath`""
Write-Output "StagedFiles      : $($hashRows.Count) | Errors: $($script:CollectionErrors.Count)"
Write-Output "ElapsedSeconds   : $([Math]::Round($script:AcquireStopwatch.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

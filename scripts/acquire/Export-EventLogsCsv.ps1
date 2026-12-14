<#
.SYNOPSIS
    Exports targeted Windows Event Logs (since -SinceDate) to secret-scrubbed, formula-safe UTF-8 CSVs
    and packages them into a SHA-256 verified .zip archive.

.DESCRIPTION
    READ-ONLY SOURCE EVIDENCE ACQUISITION SCRIPT (Windows PowerShell 5.1+ and PowerShell 7+).
    Designed for unattended execution inside Microsoft Defender for Endpoint Live Response,
    CrowdStrike Falcon Real Time Response (RTR), or a local elevated PowerShell console during
    NemesIIS (CVE-2026-142748), CVE-2026-105519, and IIS2Bleed (CVE-2026-145705) investigations.

    This script NEVER modifies Windows Event Logs, IIS configuration, or system state. It only
    reads event records via Get-WinEvent and writes its output to a temporary staging folder,
    a final .zip archive, and a companion .sha256 sidecar file.

    Step-by-step walkthrough of what this script reads and writes:
      1. Validates -SinceDate as a UTC timestamp, creates the staging directory under -OutputRoot,
         validates that -ZipPath is outside staging, avoids overwriting an existing .zip unless
         -Force is passed, and verifies sufficient free disk space on the staging/output drives.
      2. Queries five core Windows Event Log channels since -SinceDate (plus the Security log
         only when -IncludeSecurityLog is specified):
           - Application                                     -> eventlogs\Application.csv
           - System                                          -> eventlogs\System.csv
           - Microsoft-Windows-IIS-Configuration/Operational -> eventlogs\IIS_Config_Operational.csv
           - Windows PowerShell                              -> eventlogs\Windows_PowerShell.csv
           - Microsoft-Windows-PowerShell/Operational        -> eventlogs\PowerShell_Operational.csv
           - Security (opt-in via -IncludeSecurityLog)       -> eventlogs\Security.csv
      3. Flattens multiline messages, scrubs exposed credentials/hex keys, truncates oversized
         PowerShell ScriptBlock logs (EID 4104 > 512 chars) with a SHA-256 hash suffix, and
         neutralizes CSV spreadsheet formula triggers (=, +, -, @, tab, CR) before writing UTF-8 CSVs.
      4. Writes collection audit manifests inside the staging folder:
           - manifest\CollectionStatus.csv (per-channel outcome, row counts, truncation/scrub flags)
           - manifest\CollectionErrors.csv (any genuine read/ACL failures; empty channels are NOT errors)
           - manifest\FileHashes.csv       (SHA-256 digest, byte size, and UTC timestamps of every staged file)
      5. Compresses the staging folder into <ZipPath> (default: <OutputRoot>\NemesIIS_EventLogs_<HOST>_<UTC>.zip),
         removes the staging folder (unless -KeepStagingDir is passed), and writes a standard
         <ZipPath>.sha256 sidecar file for chain-of-custody verification after transfer.

    Security & EDR/AV Safety:
      - Strictly read-only on source data: never clears logs, never alters IIS/OS settings, and
        never executes any collected artifact or script block text.
      - Zero outbound network calls and zero external PowerShell module imports (pure built-in .NET/PS).
      - Event message secret scrubbing: automatically redacts validationKey, decryptionKey,
        connectionString, Password/Pwd pairs, and 48-128 char hex keys before writing to disk.
      - Spreadsheet CSV formula neutralization: prefixes risky leading characters (=, +, @, tab, CR,
        and non-numeric leading -) with a single quote so SOC analysts can safely open CSVs in Excel.
      - Locked-file safe hashing: computes SHA-256 digests with FileShare.ReadWrite.
      - Disk-space precheck, per-channel event cap (10,000 events with explicit truncation detection),
        and total -MaxZipSizeMB budget protect production servers from disk exhaustion.
      - Collision handling: refuses to overwrite an existing .zip unless -Force is explicitly passed
        (auto-appends _1, _2, etc. instead) and blocks -ZipPath inside the staging folder.

.PARAMETER SinceDate
    ISO-8601 UTC start timestamp for filtering Windows Event Log records.
    Default: '2026-12-08T00:00:00Z'.

.PARAMETER OutputRoot
    Directory where the temporary staging folder and default .zip archive are created.
    Environment variables are expanded automatically. Default: '$env:SystemRoot\Temp\NemesIIS_IR' (C:\Windows\Temp\NemesIIS_IR).

.PARAMETER ZipPath
    Optional explicit file path for the output .zip archive. Must not be located inside the
    temporary staging folder. When omitted, defaults to
    '<OutputRoot>\NemesIIS_EventLogs_<COMPUTERNAME>_<UTCSTAMP>.zip'.

.PARAMETER MaxZipSizeMB
    Maximum staged payload budget in megabytes before stopping additional channel exports
    (minimum enforced floor is 10 MB; disk precheck requires at least max(20, MaxZipSizeMB) MB).
    Default: 100.

.PARAMETER IncludeSecurityLog
    When set, also exports the Windows Security event log to eventlogs\Security.csv (requires
    Administrator / SYSTEM privileges; omitted by default to keep bundle size small).

.PARAMETER KeepStagingDir
    When set, leaves the temporary staging folder on disk after creating the .zip archive
    for local inspection or troubleshooting. By default, staging is deleted after zipping.

.PARAMETER Force
    When set, deletes and replaces an existing file at -ZipPath. Without -Force, a numeric
    suffix (_1, _2, ...) is appended so prior evidence bundles are never silently overwritten.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Export-EventLogsCsv.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z -IncludeSecurityLog"

.EXAMPLE
    # CrowdStrike Falcon RTR (uploaded to Cloud Scripts):
    runscript -CloudFile="Export-EventLogsCsv.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -MaxZipSizeMB 100"

.EXAMPLE
    # Local elevated Windows PowerShell:
    .\Export-EventLogsCsv.ps1 -SinceDate 2026-12-08 -IncludeSecurityLog -ZipPath C:\Windows\Temp\NemesIIS_IR\events.zip
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:SystemRoot 'Temp\NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 100,
    [switch]$IncludeSecurityLog,
    [switch]$KeepStagingDir,
    [switch]$Force
)

# Why: Continue on non-fatal errors so one missing/locked log never aborts the entire acquisition;
# suppress progress bars to keep Live Response / Falcon RTR stdout clean and fast.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Script-wide telemetry, manifest collectors, and byte-budget guards shared across helper functions.
$script:AcquireStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:CollectionStatus = New-Object 'System.Collections.Generic.List[object]'
$script:CollectionErrors = New-Object 'System.Collections.Generic.List[object]'
$script:StagedBytes = [int64]0
# Enforce a 10 MB minimum budget floor even if a smaller -MaxZipSizeMB value is supplied.
$script:MaxBytesBudget = [int64]([Math]::Max(10, $MaxZipSizeMB)) * 1MB
$script:MaxSingleArtifactBytes = [int64](25 * 1MB)
$script:SizeCapReached = $false
$script:SourceMetadataByDest = @{}

function ConvertTo-UtcDateTime {
    <#
    .SYNOPSIS
        Parses an ISO-8601 or invariant date string into a UTC DateTime without throwing on invalid input.
    #>
    param([string]$DateString)
    # Return $null immediately on blank input so caller can emit a friendly validation error.
    if ([string]::IsNullOrWhiteSpace($DateString)) { return $null }
    $parsed = [datetime]::MinValue
    # Why: AssumeUniversal + AdjustToUniversal ensures bare dates like '2026-12-08' are treated
    # as UTC consistently across servers in different local time zones.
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
    # Record a structured row later written to manifest\CollectionStatus.csv for analyst triage.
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
    # Capture UTC-timestamped errors in manifest\CollectionErrors.csv instead of polluting RTR stderr.
    $script:CollectionErrors.Add([PSCustomObject]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString('o')
        Category     = $Category
        Target       = $Target
        Error        = $ErrorMessage
    })
}

function Get-SafeFileSha256 {
    <#
    .SYNOPSIS
        Computes a lowercase SHA-256 hex digest using FileShare.ReadWrite so locked IIS/ASP.NET files hash cleanly.
    #>
    param([string]$Path)
    $fs = $null; $sha = $null
    try {
        # Why: FileShare.ReadWrite lets us hash files even while AV/EDR or IIS holds a handle open.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } catch {
        # Return $null on unreadable files so callers can continue hashing remaining artifacts.
        return $null
    } finally {
        # Always release native crypto and file handles deterministically in PowerShell 5.1.
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Protect-EventMessageSecrets {
    <#
    .SYNOPSIS
        Scrubs plaintext keys, passwords, and connection strings from exported Event Log
        Message CSV fields and caps verbose EID 4104 script blocks with a SHA-256 hash.
    #>
    param(
        [string]$MessageText,
        [int]$EventId,
        [ref]$ScrubbedFlag
    )
    if ([string]::IsNullOrEmpty($MessageText)) { return '' }
    # Collapse embedded CR/LF newlines to spaces so each event fits cleanly on a single CSV row.
    $out = $MessageText -replace "[\r\n]+", ' '
    $orig = $out
    # Scrub ASP.NET machineKey secrets and database connection strings logged inside error/audit messages.
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:validationKey|decryptionKey|connectionString)\s*[:=]\s*["'']?)([^"''\s;]+)', '$1[REDACTED-EVENT-SECRET]')
    # Scrub inline Password=... or Pwd=... fragments from connection strings or command lines.
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:Password|Pwd)\s*=\s*)([^;\s"'']+)', '$1[REDACTED]')
    # Scrub long standalone hexadecimal strings (48-128 hex chars) that match raw machineKey/HMAC key lengths.
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '\b[0-9A-Fa-f]{48,128}\b', '[REDACTED-HEX-KEY]')
    # Signal back to the caller if any redaction occurred so CollectionStatus.csv notes SecretRisk=Scrubbed.
    if ($out -ne $orig -and $null -ne $ScrubbedFlag) { $ScrubbedFlag.Value = $true }
    # Why: PowerShell EID 4104 ScriptBlock logs can be multi-KB and may embed secrets or bloat the CSV.
    # Keep the first 512 chars for analyst context and append a 16-char SHA-256 hash for correlation.
    if ($EventId -eq 4104 -and $out.Length -gt 512) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hex = ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($out))) -replace '-', '').ToLowerInvariant()
            if ($null -ne $ScrubbedFlag) { $ScrubbedFlag.Value = $true }
            return ($out.Substring(0, 512) + " ...[TRUNCATED_4104_SHA256:$($hex.Substring(0, 16))]")
        } finally { $sha.Dispose() }
    }
    return $out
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
    # Return an empty list immediately if the root folder is blank or missing on this host.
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
            # Collect all files in the current directory, optionally filtering by case-insensitive suffix.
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
            # Queue subdirectories up to MaxDepth so deep trees cannot hang the script.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $di.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Log genuine AccessDenied in CollectionErrors.csv without emitting red console errors
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage 'AccessDenied enumerating directory'
        } catch {
            # Capture any other transient I/O or path-length error without aborting sibling directories.
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage $_.Exception.Message
        }
    }
    return $results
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
    # Ensure the destination parent folder exists before writing the CSV file.
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent -ErrorAction SilentlyContinue)) {
        New-Item -ItemType Directory -Path $parent -Force -ErrorAction SilentlyContinue | Out-Null
    }
    if ($null -ne $Rows -and $Rows.Count -gt 0) {
        # Neutralize CSV formula injection (=, +, -, @, tab, CR) on string fields before serialization
        # Why: Attacker-controlled strings in Event Logs could otherwise execute formulas in Excel.
        $safeRows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($r in $Rows) {
            $ht = [ordered]@{}
            foreach ($p in $r.PSObject.Properties) {
                $val = $p.Value
                if ($val -is [string] -and $val.Length -gt 0) {
                    # Prefix risky formula starters with a single quote while preserving negative numbers (e.g. -1).
                    if ($val -match '^[=+\@\t\r]' -or ($val.StartsWith('-') -and $val -notmatch '^-[0-9]+(\.[0-9]+)?$')) {
                        $val = "'" + $val
                    }
                }
                $ht[$p.Name] = $val
            }
            $safeRows.Add([PSCustomObject]$ht)
        }
        # Serialize with ConvertTo-Csv and write UTF-8 without BOM for consistent PS 5.1 / PS 7+ output.
        $csvLines = $safeRows.ToArray() | ConvertTo-Csv -NoTypeInformation
        [System.IO.File]::WriteAllLines($Path, $csvLines, (New-Object System.Text.UTF8Encoding($false)))
    } elseif ($null -ne $Headers -and $Headers.Count -gt 0) {
        # Emit a clean header-only CSV when 0 rows exist so downstream parsers always see expected columns.
        $headerLine = ($Headers | ForEach-Object { "`"$_`"" }) -join ','
        [System.IO.File]::WriteAllText($Path, ($headerLine + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
    }
}

# ---------------------------------------------------------------------------
# Step 1: Validate -SinceDate Cutoff, Prepare Output Paths & Check Disk Space
# ---------------------------------------------------------------------------
# Parse and validate -SinceDate as UTC before creating any folders on disk.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}

# Build a UTC-stamped staging directory under OutputRoot (expanding env vars such as %SystemRoot%).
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

# Resolve both staging directory and final .zip path to full canonical paths for safety comparisons.
$stagingName = "NemesIIS_EventLogs_$($env:COMPUTERNAME)_$utcStamp"
$stagingDir = [System.IO.Path]::GetFullPath((Join-Path $expandedOutputRoot $stagingName))

$defaultZipPath = Join-Path $expandedOutputRoot "$stagingName.zip"
$targetZipRaw = if ([string]::IsNullOrWhiteSpace($ZipPath)) { $defaultZipPath } else { [Environment]::ExpandEnvironmentVariables($ZipPath) }
$resolvedZipPath = [System.IO.Path]::GetFullPath($targetZipRaw)

# Ensure ZipPath is NOT inside staging directory (otherwise CreateFromDirectory would zip itself recursively).
$stagingPrefix = $stagingDir.TrimEnd('\') + '\'
if ($resolvedZipPath.StartsWith($stagingPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Output "[ERROR] ZipPath '$resolvedZipPath' must NOT be inside staging directory '$stagingDir'."
    exit 1
}

# Ensure the destination directory for the final .zip exists before running collection.
$zipParentDir = Split-Path -Parent $resolvedZipPath
if (-not [string]::IsNullOrWhiteSpace($zipParentDir) -and -not (Test-Path -LiteralPath $zipParentDir -ErrorAction SilentlyContinue)) {
    try { New-Item -ItemType Directory -Path $zipParentDir -Force -ErrorAction Stop | Out-Null } catch {
        Write-Output "[ERROR] Cannot create ZipPath parent directory '$zipParentDir': $($_.Exception.Message)"
        exit 1
    }
}

# Prevent silent overwrite unless -Force is passed; otherwise append _1, _2, ... to keep prior evidence intact.
if (Test-Path -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue) {
    if ($Force) {
        try { Remove-Item -LiteralPath $resolvedZipPath -Force -ErrorAction Stop } catch {
            Write-Output "[ERROR] Cannot overwrite existing '$resolvedZipPath': $($_.Exception.Message)"
            exit 1
        }
    } else {
        # Without -Force, append _1, _2, ... so prior evidence bundles are never overwritten.
        $baseNoExt = [System.IO.Path]::Combine($zipParentDir, [System.IO.Path]::GetFileNameWithoutExtension($resolvedZipPath))
        $idx = 1
        while (Test-Path -LiteralPath "${baseNoExt}_$idx.zip" -ErrorAction SilentlyContinue) { $idx++ }
        $resolvedZipPath = "${baseNoExt}_$idx.zip"
    }
}

# Free-disk-space precheck on both staging and zip target drives to avoid filling a production volume.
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

# Create the clean staging folder layout: eventlogs\ for CSVs and manifest\ for audit/hash CSVs.
foreach ($sub in @('eventlogs', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS Event Log CSV Export Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"

# ---------------------------------------------------------------------------
# Step 2: Query Targeted Windows Event Log Channels & Export Scrubbed CSVs
# ---------------------------------------------------------------------------
# Define the core IIS/ASP.NET/PowerShell event channels relevant to NemesIIS triage.
$SkipEventLogs = $false
$eventChannels = @(
    @{ LogName = 'Application'; FileName = 'Application.csv'; Required = $true },
    @{ LogName = 'System'; FileName = 'System.csv'; Required = $true },
    @{ LogName = 'Microsoft-Windows-IIS-Configuration/Operational'; FileName = 'IIS_Config_Operational.csv'; Required = $false },
    @{ LogName = 'Windows PowerShell'; FileName = 'Windows_PowerShell.csv'; Required = $false },
    @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; FileName = 'PowerShell_Operational.csv'; Required = $false }
)
# Only include the high-volume Security channel when the analyst explicitly passes -IncludeSecurityLog.
if ($IncludeSecurityLog) {
    $eventChannels += @{ LogName = 'Security'; FileName = 'Security.csv'; Required = $false }
}

# Standard CSV schema shared by every exported event log file.
$evHeaders = @('TimeCreatedUtc', 'ProviderName', 'Id', 'LevelDisplayName', 'RecordId', 'Message')

if ($SkipEventLogs) {
    Add-StatusRecord -Category 'EventLogs' -Target 'AllChannels' -Status 'SkippedBySwitch' -Count 0 -Detail '-SkipEventLogs specified'
} else {
    foreach ($ch in $eventChannels) {
        # Stop exporting additional channels if the cumulative -MaxZipSizeMB budget has been reached.
        if ($script:SizeCapReached) { break }
        $destCsv = Join-Path $stagingDir ("eventlogs\" + $ch.FileName)
        try {
            $evCap = 10000
            # Query MaxEvents + 1 to detect silent truncation accurately (Get-WinEvent expects local time).
            $rawEvents = Get-WinEvent -FilterHashtable @{
                LogName   = $ch.LogName
                StartTime = $sinceUtc.ToLocalTime()
            } -MaxEvents ($evCap + 1) -ErrorAction Stop

            # Trim the extra probe record if the channel exceeded the 10,000-event cap.
            $evList = @($rawEvents)
            $isEvTruncated = ($evList.Count -gt $evCap)
            if ($isEvTruncated) { $evList = $evList[0..($evCap - 1)] }

            $scrubbedAny = $false
            $rows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($ev in $evList) {
                # Why: If Windows cannot resolve the provider message DLL, fall back to raw event Properties
                # so forensic arguments (such as process paths or error codes) are never lost.
                $msg = [string]$ev.Message
                if ([string]::IsNullOrEmpty($msg) -and $null -ne $ev.Properties) {
                    $msg = ($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
                }
                # Scrub potential secrets/hex keys and cap oversized EID 4104 script blocks before staging.
                $safeMsg = Protect-EventMessageSecrets -MessageText $msg -EventId ([int]$ev.Id) -ScrubbedFlag ([ref]$scrubbedAny)
                $rows.Add([PSCustomObject]@{
                    TimeCreatedUtc   = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('o') } else { '' }
                    ProviderName     = [string]$ev.ProviderName
                    Id               = $ev.Id
                    LevelDisplayName = [string]$ev.LevelDisplayName
                    RecordId         = $ev.RecordId
                    Message          = $safeMsg
                })
            }
            # Write formula-safe UTF-8 CSV and update the running staged-byte budget tracker.
            Write-Utf8Csv -Rows $rows.ToArray() -Path $destCsv -Headers $evHeaders
            if (Test-Path -LiteralPath $destCsv) {
                $script:StagedBytes += (Get-Item -LiteralPath $destCsv).Length
                if ($script:StagedBytes -ge $script:MaxBytesBudget) { $script:SizeCapReached = $true }
            }
            # Record channel completion, truncation warning, and whether any secret pattern was scrubbed.
            $evStatus = if ($isEvTruncated) { 'CompletedTruncated' } else { 'Completed' }
            $secretNote = if ($scrubbedAny) { '; SecretRisk=Scrubbed' } else { '' }
            $evDetail = if ($isEvTruncated) { "$($ch.FileName) (truncated at $evCap events$secretNote)" } else { "$($ch.FileName)$secretNote" }
            Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status $evStatus -Count $rows.Count -Detail $evDetail
        } catch {
            # Classify Get-WinEvent exceptions cleanly so benign empty logs are never misreported as errors.
            $errMsg = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $errMsg -match 'No events were found') {
                # Valid channel with 0 matching events since SinceDate -> clean 0-row status, NEVER CollectionErrors.csv
                Write-Utf8Csv -Rows @() -Path $destCsv -Headers $evHeaders
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'CompletedZeroEvents' -Count 0 -Detail 'No events since SinceDate'
            } elseif ($errMsg -match '(?i)could not be found|does not exist|not found|not an event log|no event log|is disabled|channel.*disabled' -or (-not $ch.Required -and $_.FullyQualifiedErrorId -match 'NoMatchingEventsFound|GetEventLog|EventLogNotFound')) {
                # Optional channel (e.g., IIS-Configuration/Operational disabled/absent on stock WS2019) -> status only, 0 errors.
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'ChannelAbsent' -Count 0 -Detail $errMsg
            } elseif ($errMsg -match 'unauthorized|access is denied|privilege') {
                # Insufficient privilege (e.g., Security log without admin/SYSTEM) -> log in both status and errors.
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage "AccessDenied: $errMsg"
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'AccessDenied' -Count 0 -Detail $errMsg
            } else {
                # Unexpected channel query failure -> capture cleanly without aborting remaining channels.
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage $errMsg
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'Error' -Count 0 -Detail $errMsg
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Step 3: Write Manifests, Hash All Staged Files, Create .zip & .sha256 Sidecar
# ---------------------------------------------------------------------------
# Write manifests, SHA-256 FileHashes.csv, compress to .zip, and write .sha256 sidecar
$statusCsvPath = Join-Path $stagingDir 'manifest\CollectionStatus.csv'
$errorsCsvPath = Join-Path $stagingDir 'manifest\CollectionErrors.csv'
$hashesCsvPath = Join-Path $stagingDir 'manifest\FileHashes.csv'

Write-Utf8Csv -Rows $script:CollectionStatus.ToArray() -Path $statusCsvPath -Headers @('Category','Target','Status','Count','Detail')
Write-Utf8Csv -Rows $script:CollectionErrors.ToArray() -Path $errorsCsvPath -Headers @('TimestampUtc','Category','Target','Error')

# Hash every staged artifact (excluding FileHashes.csv itself) for chain-of-custody verification.
$allStagedFiles = Get-SafeChildItems -RootPath $stagingDir -Category 'Manifest' -MaxDepth 10
$hashRows = New-Object 'System.Collections.Generic.List[object]'
foreach ($sf in $allStagedFiles) {
    if ($sf.FullName -ieq $hashesCsvPath) { continue }
    $relPath = $sf.FullName.Substring($stagingDir.TrimEnd('\').Length).TrimStart('\')
    $sha = Get-SafeFileSha256 -Path $sf.FullName
    $srcMeta = if ($script:SourceMetadataByDest.ContainsKey($sf.FullName)) { $script:SourceMetadataByDest[$sf.FullName] } else { $null }
    # Pair each staged file's SHA-256 with its original source provenance timestamps (when available).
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

# Compress staging directory using .NET ZipFile (fast, no 2GB PS 5.1 bug), falling back to Compress-Archive.
$zipSucceeded = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $resolvedZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $zipSucceeded = $true
} catch {
    # Fallback to Compress-Archive if System.IO.Compression.FileSystem is unavailable in this host.
    try {
        Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $resolvedZipPath -Force -ErrorAction Stop
        $zipSucceeded = $true
    } catch {
        Write-Output "[ERROR] Failed to create archive '$resolvedZipPath': $($_.Exception.Message)"
        exit 1
    }
}

# Remove the temporary staging folder after successful compression unless -KeepStagingDir was requested.
if ($zipSucceeded -and -not $KeepStagingDir) {
    try { Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

# Compute the final .zip SHA-256 digest and write a standard GNU-format .sha256 sidecar file.
$zipLeafName = Split-Path -Leaf $resolvedZipPath
$zipBytes = (Get-Item -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue).Length
$zipMB = [Math]::Round(($zipBytes / 1MB), 3)
$zipSha256 = Get-SafeFileSha256 -Path $resolvedZipPath
$zipShaSidecarPath = "$resolvedZipPath.sha256"
if (-not [string]::IsNullOrWhiteSpace($zipSha256)) {
    try { [System.IO.File]::WriteAllText($zipShaSidecarPath, ("$zipSha256  $zipLeafName`n"), (New-Object System.Text.UTF8Encoding($false))) } catch {}
}

# Print a concise, parseable summary banner for Live Response / Falcon RTR operators.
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

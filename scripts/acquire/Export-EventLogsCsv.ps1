<#
.SYNOPSIS
    Exports targeted Dec 8+ Windows Event Logs to secret-scrubbed, formula-safe UTF-8 CSVs and zips them.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ evidence acquisition script for Defender Live Response and
    CrowdStrike Falcon RTR. Exports Application, System, IIS-Configuration/Operational, Windows
    PowerShell, PowerShell/Operational (plus Security with -IncludeSecurityLog) since -SinceDate,
    neutralizes CSV spreadsheet injection, scrubs credential material from event messages, and
    packages the CSVs with a SHA-256 manifest (.zip + .sha256 sidecar).

.EXAMPLE
    .\Export-EventLogsCsv.ps1 -SinceDate 2026-12-08T00:00:00Z
.EXAMPLE
    .\Export-EventLogsCsv.ps1 -SinceDate 2026-12-08 -IncludeSecurityLog -ZipPath C:\ProgramData\events.zip
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:ProgramData 'NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 100,
    [switch]$IncludeSecurityLog,
    [switch]$KeepStagingDir,
    [switch]$Force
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
    $out = $MessageText -replace "[\r\n]+", ' '
    $orig = $out
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:validationKey|decryptionKey|connectionString)\s*[:=]\s*["'']?)([^"''\s;]+)', '$1[REDACTED-EVENT-SECRET]')
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:Password|Pwd)\s*=\s*)([^;\s"'']+)', '$1[REDACTED]')
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '\b[0-9A-Fa-f]{48,128}\b', '[REDACTED-HEX-KEY]')
    if ($out -ne $orig -and $null -ne $ScrubbedFlag) { $ScrubbedFlag.Value = $true }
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

$stagingName = "NemesIIS_EventLogs_$($env:COMPUTERNAME)_$utcStamp"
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

foreach ($sub in @('eventlogs', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS Event Log CSV Export Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"

$SkipEventLogs = $false
$eventChannels = @(
    @{ LogName = 'Application'; FileName = 'Application.csv'; Required = $true },
    @{ LogName = 'System'; FileName = 'System.csv'; Required = $true },
    @{ LogName = 'Microsoft-Windows-IIS-Configuration/Operational'; FileName = 'IIS_Config_Operational.csv'; Required = $false },
    @{ LogName = 'Windows PowerShell'; FileName = 'Windows_PowerShell.csv'; Required = $false },
    @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; FileName = 'PowerShell_Operational.csv'; Required = $false }
)
if ($IncludeSecurityLog) {
    $eventChannels += @{ LogName = 'Security'; FileName = 'Security.csv'; Required = $false }
}

$evHeaders = @('TimeCreatedUtc', 'ProviderName', 'Id', 'LevelDisplayName', 'RecordId', 'Message')

if ($SkipEventLogs) {
    Add-StatusRecord -Category 'EventLogs' -Target 'AllChannels' -Status 'SkippedBySwitch' -Count 0 -Detail '-SkipEventLogs specified'
} else {
    foreach ($ch in $eventChannels) {
        if ($script:SizeCapReached) { break }
        $destCsv = Join-Path $stagingDir ("eventlogs\" + $ch.FileName)
        try {
            $evCap = 10000
            # Query MaxEvents + 1 to detect silent truncation accurately
            $rawEvents = Get-WinEvent -FilterHashtable @{
                LogName   = $ch.LogName
                StartTime = $sinceUtc.ToLocalTime()
            } -MaxEvents ($evCap + 1) -ErrorAction Stop

            $evList = @($rawEvents)
            $isEvTruncated = ($evList.Count -gt $evCap)
            if ($isEvTruncated) { $evList = $evList[0..($evCap - 1)] }

            $scrubbedAny = $false
            $rows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($ev in $evList) {
                $msg = [string]$ev.Message
                if ([string]::IsNullOrEmpty($msg) -and $null -ne $ev.Properties) {
                    $msg = ($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
                }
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
            Write-Utf8Csv -Rows $rows.ToArray() -Path $destCsv -Headers $evHeaders
            if (Test-Path -LiteralPath $destCsv) {
                $script:StagedBytes += (Get-Item -LiteralPath $destCsv).Length
                if ($script:StagedBytes -ge $script:MaxBytesBudget) { $script:SizeCapReached = $true }
            }
            $evStatus = if ($isEvTruncated) { 'CompletedTruncated' } else { 'Completed' }
            $secretNote = if ($scrubbedAny) { '; SecretRisk=Scrubbed' } else { '' }
            $evDetail = if ($isEvTruncated) { "$($ch.FileName) (truncated at $evCap events$secretNote)" } else { "$($ch.FileName)$secretNote" }
            Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status $evStatus -Count $rows.Count -Detail $evDetail
        } catch {
            $errMsg = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $errMsg -match 'No events were found') {
                # Valid channel with 0 matching events since SinceDate -> clean 0-row status, NEVER CollectionErrors.csv
                Write-Utf8Csv -Rows @() -Path $destCsv -Headers $evHeaders
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'CompletedZeroEvents' -Count 0 -Detail 'No events since SinceDate'
            } elseif ($errMsg -match 'could not be found|does not exist|not found') {
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'ChannelAbsent' -Count 0 -Detail $errMsg
            } elseif ($errMsg -match 'unauthorized|access is denied|privilege') {
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage "AccessDenied: $errMsg"
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'AccessDenied' -Count 0 -Detail $errMsg
            } else {
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage $errMsg
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'Error' -Count 0 -Detail $errMsg
            }
        }
    }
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

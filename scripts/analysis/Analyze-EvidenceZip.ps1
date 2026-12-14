<#
.SYNOPSIS
    Offline read-only analyst tool for inspecting NemesIIS evidence .zip bundles.

.DESCRIPTION
    Analyzes one or more NemesIIS evidence .zip archives collected from IIS hosts
    via Microsoft Defender Live Response (getfile) or CrowdStrike Falcon RTR (get).
    All archive inspection happens strictly in memory via .NET
    System.IO.Compression.FileSystem without extracting payloads to disk or
    executing any collected artifact.

    For every .zip archive, this script performs six offline checks:
      1. Companion .sha256 sidecar verification (OK / MISMATCH / NoSidecar).
      2. Manifest parsing (manifest\AcquireManifest.json, CollectionStatus.csv,
         and CollectionErrors.csv) for hostname, acquisition timestamp, staged
         file count, error count, and size-cap warnings.
      3. Triage verdict extraction from triage\TriageSummary.txt (when present).
      4. Temporary ASP.NET Files analysis from temp_aspnet\CompiledFilesInventory.csv
         (total .compiled entries, Dec 8+ entries, Positive, Probable, and
         AnyFileDepMissing=True orphans, plus top suspicious entries).
      5. Redacted <machineKey> fingerprint extraction from config\ConfigAudit.json
         and Cross-Host Shared MachineKey Farm Detection (alerts when 2+ hosts
         share the same [REDACTED-SHA256:...] key fingerprint).
      6. High-signal Event ID counts across eventlogs\*.csv (1316, 1309, 1315,
         5011, 7045, 4688, and 4104).

    Outputs a multi-host IR summary table, top suspicious .compiled entries,
    shared MachineKey farm alerts, priority host recommendations, and an
    optional formula-safe summary CSV (-OutCsvPath).

.PARAMETER Path
    Path to a single evidence .zip archive OR a directory containing multiple
    *.zip archives collected from different IIS hosts.

.PARAMETER OutCsvPath
    Optional file path to write a formula-safe UTF-8 summary CSV containing one
    row per analyzed host archive.

.PARAMETER VerifySidecar
    Verifies each .zip archive against its companion <archive>.zip.sha256 sidecar
    file. Enabled by default ($true). Pass -VerifySidecar:$false inside a
    PowerShell session (or via powershell.exe -Command) to skip hashing.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\analysis\Analyze-EvidenceZip.ps1 -Path D:\IR_Case\EvidenceZips

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\analysis\Analyze-EvidenceZip.ps1 -Path D:\IR_Case\NemesIIS_Evidence_IIS01.zip -OutCsvPath D:\IR_Case\Summary.csv

.NOTES
    Safety Notes:
      - 100% read-only offline analysis; never extracts files or executes payloads.
      - Strictly handles redacted [REDACTED-SHA256:...] fingerprints only; never
        prints or exports raw <machineKey> secrets.
      - Neutralizes leading spreadsheet formula characters (=, +, -, @, TAB, CR)
        in exported CSV cells to protect analysts opening reports in Excel.
      - Compatible with Windows PowerShell 5.1+ with zero external modules.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [Parameter(Mandatory = $false)]
    [string]$OutCsvPath,

    [Parameter(Mandatory = $false)]
    [switch]$VerifySidecar = $true
)

# Stop on unexpected script-level failures while keeping per-entry parsing resilient.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Load .NET zip inspection assembly (built into Windows PowerShell 5.1+ / .NET 4.5+).
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop

# ---------------------------------------------------------------------------
# Helper Functions (Read-Only In-Memory Zip Inspection & CSV Hygiene)
# ---------------------------------------------------------------------------

function Protect-CsvFormula {
    <#
    .SYNOPSIS
        Neutralizes spreadsheet formula injection prefixes in exported CSV cells.
    #>
    param([AllowNull()][object]$Value)

    # Why: Leading =, +, -, @, TAB, or CR can execute formulas when opened in Excel.
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    if ($text.Length -gt 0) {
        $first = $text[0]
        if ($first -eq '=' -or $first -eq '+' -or $first -eq '-' -or $first -eq '@' -or [int]$first -eq 9 -or [int]$first -eq 13) {
            return ("'" + $text)
        }
    }
    return $text
}

function Write-SafeUtf8Csv {
    <#
    .SYNOPSIS
        Writes a formula-neutralized UTF-8 (no BOM) CSV using an explicit column order.
    #>
    param(
        [object[]]$Rows,
        [string]$DestinationPath,
        [string[]]$Headers
    )

    # Ensure target parent directory exists before writing the summary CSV.
    $parentDir = Split-Path -Parent $DestinationPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    # Build formula-safe copies of each row while preserving exact header ordering.
    $safeRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $Rows) {
        $ordered = [ordered]@{}
        foreach ($h in $Headers) {
            $prop = $r.PSObject.Properties[$h]
            $val = if ($null -ne $prop) { $prop.Value } else { '' }
            $ordered[$h] = Protect-CsvFormula -Value $val
        }
        $safeRows.Add([PSCustomObject]$ordered)
    }

    # Serialize with ConvertTo-Csv and write UTF-8 without BOM for clean cross-tool parsing.
    $csvLines = if ($safeRows.Count -gt 0) {
        @($safeRows | ConvertTo-Csv -NoTypeInformation)
    } else {
        @(($Headers | ForEach-Object { '"' + $_ + '"' }) -join ',')
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($DestinationPath, (($csvLines -join "`r`n") + "`r`n"), $utf8NoBom)
}

function Get-FileSha256Hex {
    <#
    .SYNOPSIS
        Computes lowercase hex SHA-256 of a local file using streaming .NET I/O.
    #>
    param([string]$FilePath)

    # Why: Streaming SHA256 avoids reading large evidence archives completely into RAM.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant())
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
        $sha.Dispose()
    }
}

function Test-ZipSidecarSha256 {
    <#
    .SYNOPSIS
        Verifies a .zip archive against its companion <name>.zip.sha256 sidecar file.
    #>
    param([string]$ZipPath)

    # Locate standard GNU-format sidecar written by NemesIIS acquisition scripts.
    $sidecarPath = "$ZipPath.sha256"
    if (-not (Test-Path -LiteralPath $sidecarPath -PathType Leaf)) {
        return [PSCustomObject]@{ Status = 'NoSidecar'; Expected = ''; Actual = '' }
    }

    # Extract the first 64-character hex digest token from the sidecar text.
    $rawSidecar = [System.IO.File]::ReadAllText($sidecarPath)
    if ($rawSidecar -notmatch '([0-9a-fA-F]{64})') {
        return [PSCustomObject]@{ Status = 'InvalidSidecar'; Expected = ''; Actual = '' }
    }
    $expectedHash = $Matches[1].ToLowerInvariant()
    $actualHash = Get-FileSha256Hex -FilePath $ZipPath

    # Compare computed archive hash against expected sidecar digest.
    $status = if ($actualHash -eq $expectedHash) { 'OK' } else { 'MISMATCH' }
    return [PSCustomObject]@{ Status = $status; Expected = $expectedHash; Actual = $actualHash }
}

function Read-ZipEntryText {
    <#
    .SYNOPSIS
        Reads a single ZipArchiveEntry into a UTF-8 string strictly in memory.
    #>
    param([System.IO.Compression.ZipArchiveEntry]$Entry)

    # Why: Reading directly from the archive stream leaves zero temporary files on disk.
    $stream = $Entry.Open()
    $reader = $null
    try {
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8, $true)
        return $reader.ReadToEnd()
    } finally {
        if ($null -ne $reader) { $reader.Dispose() } else { $stream.Dispose() }
    }
}

function Find-ZipEntry {
    <#
    .SYNOPSIS
        Finds a zip entry by normalized relative path (slash- and case-insensitive).
    #>
    param(
        [System.IO.Compression.ZipArchive]$Archive,
        [string]$NormalizedRelPath
    )

    # Normalize backslashes to forward slashes so Windows and POSIX zips both match.
    $target = $NormalizedRelPath.Replace('\', '/').TrimStart('/')
    foreach ($entry in $Archive.Entries) {
        $norm = $entry.FullName.Replace('\', '/').TrimStart('/')
        if ($norm.Equals($target, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $entry
        }
    }
    return $null
}

function Convert-CsvTextSafe {
    <#
    .SYNOPSIS
        Parses UTF-8 CSV text safely, returning an empty array for header-only files.
    #>
    param([AllowNull()][string]$CsvText)

    # Strip leading UTF-8 BOM if present and guard against empty strings.
    if ([string]::IsNullOrWhiteSpace($CsvText)) { return @() }
    $clean = $CsvText.TrimStart([char]0xFEFF)
    try {
        $parsed = @($clean | ConvertFrom-Csv)
        return ,$parsed
    } catch {
        return @()
    }
}

function Get-HostNameFallbackFromZipName {
    <#
    .SYNOPSIS
        Extracts a best-effort hostname from NemesIIS_<Type>_<HOST>_<Timestamp>.zip.
    #>
    param([string]$ZipLeafName)

    # Match standard NemesIIS collector naming convention first, then fall back to base name.
    $base = [System.IO.Path]::GetFileNameWithoutExtension($ZipLeafName)
    if ($base -match '^NemesIIS_[^_]+_(.+?)_\d{8}T\d{6}Z?$') {
        return $Matches[1]
    }
    if ($base -match '^NemesIIS_[^_]+_(.+?)_\d{8}_\d{6}$') {
        return $Matches[1]
    }
    return $base
}

function Test-IsRedactedFingerprint {
    <#
    .SYNOPSIS
        Validates that a MachineKey audit field is a safe redacted SHA-256 fingerprint.
    #>
    param([AllowNull()][string]$Value)

    # Why: Prevents accidental display or export if a tampered archive held raw key hex.
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value.Trim() -match '^\[REDACTED-SHA256:[0-9a-fA-F]{8,64}\]$')
}

function Get-ObjectPropertyValue {
    <#
    .SYNOPSIS
        Safely reads an optional property from a PSObject under Set-StrictMode Latest.
    #>
    param(
        [AllowNull()][object]$InputObject,
        [string]$PropertyName,
        [object]$DefaultValue = $null
    )

    # Return DefaultValue whenever the object or named property does not exist.
    if ($null -eq $InputObject) { return $DefaultValue }
    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $prop) { return $DefaultValue }
    return $prop.Value
}

function Test-IsTrueFlag {
    <#
    .SYNOPSIS
        Evaluates boolean or string True/1 values consistently across JSON and CSV rows.
    #>
    param([AllowNull()][object]$Value)

    # Handle both native JSON booleans and CSV string representations cleanly.
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $Value }
    $s = ([string]$Value).Trim()
    return ($s -ieq 'True' -or $s -eq '1')
}

# ---------------------------------------------------------------------------
# Step 1: Resolve Target .zip File(s) from -Path
# ---------------------------------------------------------------------------
# Verify that -Path exists and collect either the single archive or all *.zip files inside it.
if (-not (Test-Path -LiteralPath $Path)) {
    Write-Error "Target path not found: $Path"
    exit 1
}

$resolvedItem = Get-Item -LiteralPath $Path
$zipFiles = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
if ($resolvedItem.PSIsContainer) {
    # Directory mode: gather all *.zip archives sorted deterministically by filename.
    $found = @(Get-ChildItem -LiteralPath $resolvedItem.FullName -Filter '*.zip' -File | Sort-Object Name)
    foreach ($f in $found) { $zipFiles.Add($f) }
} else {
    # Single-file mode: confirm the target file has a .zip extension.
    if ($resolvedItem.Extension -ine '.zip') {
        Write-Error "Target file is not a .zip archive: $($resolvedItem.FullName)"
        exit 1
    }
    $zipFiles.Add($resolvedItem)
}

if ($zipFiles.Count -eq 0) {
    Write-Output "[INFO] No .zip files found under: $($resolvedItem.FullName)"
    exit 0
}

# ---------------------------------------------------------------------------
# Step 2: Inspect Each Archive Strictly In Memory
# ---------------------------------------------------------------------------
# Track per-host summaries, top suspicious .compiled entries, and cross-host key usage.
$hostSummaries = New-Object 'System.Collections.Generic.List[object]'
$suspiciousCompiledAll = New-Object 'System.Collections.Generic.List[object]'
$machineKeyRegistry = @{}
$keyEventIds = @(1316, 1309, 1315, 5011, 7045, 4688, 4104)
$dec8Utc = [datetime]::SpecifyKind([datetime]'2026-12-08T00:00:00', [System.DateTimeKind]::Utc)

foreach ($zipFile in $zipFiles) {
    # Verify companion .sha256 sidecar before opening the archive (unless skipped).
    $sidecarStatus = 'Skipped'
    if ([bool]$VerifySidecar) {
        $sidecarCheck = Test-ZipSidecarSha256 -ZipPath $zipFile.FullName
        $sidecarStatus = $sidecarCheck.Status
    }

    # Initialize per-archive tracking variables with safe defaults for partial zips.
    $hostName = Get-HostNameFallbackFromZipName -ZipLeafName $zipFile.Name
    $acquiredUtc = ''
    $stagedFileCount = 0
    $errorCount = 0
    $sizeCapReached = $false
    $triageVerdict = 'NotIncluded'
    $w3wpRunning = $false

    # Track Temporary ASP.NET Files metrics and redacted MachineKey fingerprints per host.
    $compiledTotal = 0
    $compiledDec8Plus = 0
    $compiledPositive = 0
    $compiledProbable = 0
    $compiledOrphans = 0
    $hostFingerprints = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $nonRedactedKeyWarning = $false
    $archiveOpenError = ''

    # Initialize key Event ID counters for this host archive.
    $evCounts = @{}
    foreach ($eid in $keyEventIds) { $evCounts[$eid] = 0 }

    $archive = $null
    try {
        # Open the zip archive read-only; no files are extracted to disk.
        $archive = [System.IO.Compression.ZipFile]::OpenRead($zipFile.FullName)

        # Step 2a: Parse manifest\AcquireManifest.json (primary host and count metadata).
        $manifestEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'manifest/AcquireManifest.json'
        if ($null -ne $manifestEntry) {
            try {
                # Extract hostname, collection UTC time, file/error counts, and size-cap status.
                $mObj = (Read-ZipEntryText -Entry $manifestEntry) | ConvertFrom-Json
                $mHost = [string](Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'Hostname' -DefaultValue '')
                if (-not [string]::IsNullOrWhiteSpace($mHost)) { $hostName = $mHost.Trim() }
                $acquiredUtc = [string](Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'AcquiredUtc' -DefaultValue '')
                $stagedFileCount = [int](Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'StagedFileCount' -DefaultValue 0)
                $errorCount = [int](Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'ErrorCount' -DefaultValue 0)

                # Capture size-cap flag, live w3wp.exe status, and overall triage verdict.
                $sizeCapReached = Test-IsTrueFlag (Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'SizeCapReached' -DefaultValue $false)
                $w3wpRunning = Test-IsTrueFlag (Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'W3wpRunning' -DefaultValue $false)
                $mVerdict = [string](Get-ObjectPropertyValue -InputObject $mObj -PropertyName 'TriageVerdict' -DefaultValue '')
                if (-not [string]::IsNullOrWhiteSpace($mVerdict)) { $triageVerdict = $mVerdict.Trim() }
            } catch {
                $archiveOpenError = "AcquireManifest.json parse error: $($_.Exception.Message)"
            }
        }

        # Step 2b: Inspect manifest\CollectionStatus.csv, CollectionErrors.csv, and FileHashes.csv.
        # Why: Single-purpose acquire scripts omit AcquireManifest.json, so CSV manifests fill gaps.
        $statusEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'manifest/CollectionStatus.csv'
        if ($null -ne $statusEntry) {
            $statusRows = Convert-CsvTextSafe -CsvText (Read-ZipEntryText -Entry $statusEntry)
            foreach ($sr in $statusRows) {
                $st = [string](Get-ObjectPropertyValue -InputObject $sr -PropertyName 'Status' -DefaultValue '')
                $dt = [string](Get-ObjectPropertyValue -InputObject $sr -PropertyName 'Detail' -DefaultValue '')
                if ($st -match '(?i)SizeCap|BudgetReached' -or $dt -match '(?i)SizeCapReached|MaxZipSizeMB') {
                    $sizeCapReached = $true
                }
            }
        }

        $errorsEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'manifest/CollectionErrors.csv'
        if ($null -ne $errorsEntry) {
            $errRows = Convert-CsvTextSafe -CsvText (Read-ZipEntryText -Entry $errorsEntry)
            if ($errRows.Count -gt $errorCount) { $errorCount = $errRows.Count }
        }

        if ($stagedFileCount -eq 0) {
            # Fallback staged-file count from FileHashes.csv or raw archive entry count.
            $hashesEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'manifest/FileHashes.csv'
            if ($null -ne $hashesEntry) {
                $hashRows = Convert-CsvTextSafe -CsvText (Read-ZipEntryText -Entry $hashesEntry)
                $stagedFileCount = $hashRows.Count
            } else {
                $stagedFileCount = @($archive.Entries | Where-Object { -not $_.FullName.EndsWith('/') -and -not $_.FullName.EndsWith('\') }).Count
            }
        }

        # Step 2c: Parse triage\TriageSummary.txt for OverallVerdict and host metadata fallback.
        $triageEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'triage/TriageSummary.txt'
        if ($null -ne $triageEntry) {
            $triageText = Read-ZipEntryText -Entry $triageEntry
            if ($triageText -match '(?im)^OverallVerdict\s*:\s*(Positive|Probable|Clear)') {
                $triageVerdict = $Matches[1]
            } elseif ($triageVerdict -eq 'NotIncluded' -and $triageText -match '(?im)Standalone Acquisition Summary') {
                $triageVerdict = 'StandaloneOnly'
            }

            # Fill missing RunUtc and live w3wp.exe status from standalone triage text when absent.
            if ([string]::IsNullOrWhiteSpace($acquiredUtc) -and $triageText -match '(?im)RunUtc\s*:\s*([^\s|]+)') {
                $acquiredUtc = $Matches[1]
            }
            if (-not $w3wpRunning -and $triageText -match '(?im)W3wpRunning\s*:\s*True') {
                $w3wpRunning = $true
            }
        }

        # Step 2d: Parse temp_aspnet\CompiledFilesInventory.csv for NemesIIS CodeDOM artifacts.
        $compiledEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'temp_aspnet/CompiledFilesInventory.csv'
        if ($null -ne $compiledEntry) {
            $compRows = Convert-CsvTextSafe -CsvText (Read-ZipEntryText -Entry $compiledEntry)
            $compiledTotal = $compRows.Count
            foreach ($cr in $compRows) {
                # Check Dec 8+ recency via IsSinceCutoff flag or explicit UTC timestamps.
                $isDec8 = Test-IsTrueFlag (Get-ObjectPropertyValue -InputObject $cr -PropertyName 'IsSinceCutoff' -DefaultValue $false)
                if (-not $isDec8) {
                    $lwRaw = [string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'LastWriteTimeUtc' -DefaultValue '')
                    $dtParsed = [datetime]::MinValue
                    if ([datetime]::TryParse($lwRaw, [ref]$dtParsed) -and $dtParsed.ToUniversalTime() -ge $dec8Utc) {
                        $isDec8 = $true
                    }
                }
                if ($isDec8) { $compiledDec8Plus++ }

                # Tally Positive, Probable, and orphaned (AnyFileDepMissing=True) .compiled entries.
                $cls = ([string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'Classification' -DefaultValue '')).Trim()
                $isOrphan = (Test-IsTrueFlag (Get-ObjectPropertyValue -InputObject $cr -PropertyName 'AnyFileDepMissing' -DefaultValue $false)) -or
                            (Test-IsTrueFlag (Get-ObjectPropertyValue -InputObject $cr -PropertyName 'MissingFileDeps' -DefaultValue $false))
                if ($cls -ieq 'Positive') { $compiledPositive++ }
                elseif ($cls -ieq 'Probable') { $compiledProbable++ }
                if ($isOrphan) { $compiledOrphans++ }

                # Capture every suspicious entry so the analyst sees top artifacts across all hosts.
                if ($cls -ieq 'Positive' -or $cls -ieq 'Probable' -or $isOrphan) {
                    $suspiciousCompiledAll.Add([PSCustomObject]@{
                        Host              = $hostName
                        SeverityRank      = if ($cls -ieq 'Positive') { 1 } elseif ($isOrphan) { 2 } else { 3 }
                        Classification    = if ([string]::IsNullOrWhiteSpace($cls)) { 'Orphan' } else { $cls }
                        LastWriteTimeUtc  = [string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'LastWriteTimeUtc' -DefaultValue '')
                        # Record virtual path, compiled assembly name, orphan flag, and triage reason.
                        VirtualPath       = [string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'VirtualPath' -DefaultValue '')
                        Assembly          = [string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'Assembly' -DefaultValue '')
                        AnyFileDepMissing = $isOrphan
                        Reason            = [string](Get-ObjectPropertyValue -InputObject $cr -PropertyName 'Reason' -DefaultValue '')
                    })
                }
            }
        }

        # Step 2e: Parse config\ConfigAudit.json for redacted <machineKey> fingerprints ONLY.
        # Why: Shared explicit MachineKeys across a web farm let an attacker who pops ONE
        # host forge ViewState RCE payloads against EVERY other server sharing that key.
        $configAuditEntry = Find-ZipEntry -Archive $archive -NormalizedRelPath 'config/ConfigAudit.json'
        if ($null -ne $configAuditEntry) {
            try {
                $cfgRaw = Read-ZipEntryText -Entry $configAuditEntry
                if (-not [string]::IsNullOrWhiteSpace($cfgRaw)) {
                    # Handle PS 5.1 ConvertFrom-Json array quirk (WriteObject without unrolling).
                    $parsedCfg = ConvertFrom-Json -InputObject $cfgRaw
                    $cfgItems = if ($null -eq $parsedCfg) { @() } elseif ($parsedCfg -is [System.Array]) { $parsedCfg } else { @($parsedCfg) }
                    foreach ($ci in $cfgItems) {
                        $srcPath = [string](Get-ObjectPropertyValue -InputObject $ci -PropertyName 'SourcePath' -DefaultValue '(unknown)')
                        foreach ($keyPair in @(
                            @{ Role = 'ValidationKey'; Prop = 'ValidationKeyRedacted' },
                            @{ Role = 'DecryptionKey'; Prop = 'DecryptionKeyRedacted' }
                        )) {
                            # Skip unset or AutoGenerate entries; index only explicit redacted fingerprints.
                            $fpRaw = ([string](Get-ObjectPropertyValue -InputObject $ci -PropertyName $keyPair.Prop -DefaultValue '')).Trim()
                            if ([string]::IsNullOrWhiteSpace($fpRaw) -or $fpRaw -match '^\[(UNSET|AUTOGENERATE|AUTO)\]$' -or $fpRaw -match '(?i)^AutoGenerate') {
                                continue
                            }
                            if (Test-IsRedactedFingerprint -Value $fpRaw) {
                                # Record validated redacted fingerprint in both per-host and cross-host maps.
                                $null = $hostFingerprints.Add($fpRaw)
                                $regKey = "$($keyPair.Role)|$fpRaw"
                                if (-not $machineKeyRegistry.ContainsKey($regKey)) {
                                    $machineKeyRegistry[$regKey] = [PSCustomObject]@{
                                        KeyRole     = $keyPair.Role
                                        Fingerprint = $fpRaw
                                        HostMap     = @{}
                                    }
                                }
                                # Track each unique host and config SourcePath referencing this fingerprint.
                                if (-not $machineKeyRegistry[$regKey].HostMap.ContainsKey($hostName)) {
                                    $machineKeyRegistry[$regKey].HostMap[$hostName] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                                }
                                $null = $machineKeyRegistry[$regKey].HostMap[$hostName].Add($srcPath)
                            } else {
                                # Refuse to display or index non-redacted strings as a safety guardrail.
                                $nonRedactedKeyWarning = $true
                            }
                        }
                    }
                }
            } catch {
                $archiveOpenError = "ConfigAudit.json parse error: $($_.Exception.Message)"
            }
        }

        # Step 2f: Count key NemesIIS Event IDs across every eventlogs\*.csv file inside the zip.
        $evEntries = @($archive.Entries | Where-Object {
            $norm = $_.FullName.Replace('\', '/').TrimStart('/')
            $norm -match '(?i)^eventlogs/[^/]+\.csv$'
        })
        foreach ($evEntry in $evEntries) {
            # Parse each exported event log CSV in memory and increment matching key Event IDs.
            $evRows = Convert-CsvTextSafe -CsvText (Read-ZipEntryText -Entry $evEntry)
            foreach ($er in $evRows) {
                $rawId = [string](Get-ObjectPropertyValue -InputObject $er -PropertyName 'Id' -DefaultValue '')
                if ([string]::IsNullOrWhiteSpace($rawId)) {
                    $rawId = [string](Get-ObjectPropertyValue -InputObject $er -PropertyName 'EventId' -DefaultValue '')
                }
                # Increment counter whenever the numeric Event ID matches the NemesIIS watchlist.
                $parsedId = 0
                if ([int]::TryParse($rawId.Trim(), [ref]$parsedId) -and $evCounts.ContainsKey($parsedId)) {
                    $evCounts[$parsedId]++
                }
            }
        }
    } catch {
        # Record archive-level read errors without aborting remaining host zips.
        $archiveOpenError = $_.Exception.Message
    } finally {
        # Always close the archive handle cleanly even if an entry failed to parse.
        if ($null -ne $archive) { $archive.Dispose() }
    }

    # Store structured per-host summary (shared farm flags are resolved after all zips finish).
    $hostSummaries.Add([PSCustomObject]@{
        # Host, archive integrity, and collection manifest metadata
        Hostname              = $hostName
        ZipFile               = $zipFile.Name
        ZipSizeMB             = [Math]::Round(($zipFile.Length / 1MB), 2)
        SidecarStatus         = $sidecarStatus
        AcquiredUtc           = $acquiredUtc
        TriageVerdict         = $triageVerdict
        W3wpRunning           = $w3wpRunning
        StagedFiles           = $stagedFileCount
        Errors                = $errorCount
        SizeCapReached        = $sizeCapReached
        # Temporary ASP.NET Files .compiled counts and MachineKey farm metadata
        CompiledTotal         = $compiledTotal
        CompiledDec8Plus      = $compiledDec8Plus
        CompiledPositive      = $compiledPositive
        CompiledProbable      = $compiledProbable
        CompiledOrphans       = $compiledOrphans
        ExplicitMachineKeys   = $hostFingerprints.Count
        SharedMachineKeyFarm  = $false
        SharedFarmPeers       = ''
        NonRedactedKeySuppr   = $nonRedactedKeyWarning
        # High-signal NemesIIS Event ID counts and final priority scoring
        EID_1316              = $evCounts[1316]
        EID_1309              = $evCounts[1309]
        EID_1315              = $evCounts[1315]
        EID_5011              = $evCounts[5011]
        EID_7045              = $evCounts[7045]
        EID_4688              = $evCounts[4688]
        EID_4104              = $evCounts[4104]
        Priority              = 'P4-LOW'
        RecommendedAction     = ''
        ParseError            = $archiveOpenError
    })
}

# ---------------------------------------------------------------------------
# Step 3: Cross-Host Shared MachineKey Farm Detection & Priority Triage Scoring
# ---------------------------------------------------------------------------
# Identify any redacted <machineKey> fingerprint present on 2+ distinct hosts.
$sharedFarms = New-Object 'System.Collections.Generic.List[object]'
foreach ($regEntry in $machineKeyRegistry.Values) {
    $hostList = @($regEntry.HostMap.Keys | Sort-Object)
    if ($hostList.Count -ge 2) {
        # Format per-host config paths for the farm alert output.
        $hostDetails = New-Object 'System.Collections.Generic.List[string]'
        foreach ($hn in $hostList) {
            $paths = @($regEntry.HostMap[$hn] | Sort-Object) -join ', '
            $hostDetails.Add("${hn} (${paths})")
        }
        # Append farm record containing key role, redacted fingerprint, and host list.
        $sharedFarms.Add([PSCustomObject]@{
            KeyRole     = $regEntry.KeyRole
            Fingerprint = $regEntry.Fingerprint
            HostCount   = $hostList.Count
            Hosts       = $hostList
            HostDetails = ($hostDetails -join ' ; ')
        })
    }
}

# Map each host to any shared MachineKey peer hosts and compute analyst priority levels.
foreach ($hs in $hostSummaries) {
    $peerSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sf in $sharedFarms) {
        if ($sf.Hosts -contains $hs.Hostname) {
            $hs.SharedMachineKeyFarm = $true
            foreach ($peer in $sf.Hosts) {
                if ($peer -ine $hs.Hostname) { $null = $peerSet.Add($peer) }
            }
        }
    }
    if ($peerSet.Count -gt 0) { $hs.SharedFarmPeers = (@($peerSet | Sort-Object) -join '; ') }

    # Assign incident priority (P1-CRITICAL through P4-LOW) and concrete next actions.
    $actions = New-Object 'System.Collections.Generic.List[string]'
    if ($hs.SidecarStatus -eq 'MISMATCH') {
        $actions.Add('Re-pull archive (SHA-256 sidecar mismatch)')
    }
    if ($hs.TriageVerdict -ieq 'Positive' -or $hs.CompiledPositive -gt 0) {
        # P1 hosts require live w3wp.exe memory capture before any recycle or reboot.
        $hs.Priority = 'P1-CRITICAL'
        $actions.Add('Dump w3wp.exe memory BEFORE AppPool recycle/reboot; isolate host; inspect Positive .compiled & DLLs')
    } elseif ($hs.TriageVerdict -ieq 'Probable' -or $hs.CompiledProbable -gt 0 -or $hs.CompiledOrphans -gt 0 -or $hs.EID_5011 -gt 0) {
        $hs.Priority = 'P2-HIGH'
        $actions.Add('Dump w3wp.exe memory before reboot; review Probable/orphan .compiled entries and EID 5011/1316/7045')
    } elseif ($hs.SharedMachineKeyFarm -or $hs.EID_1316 -gt 0 -or $hs.EID_7045 -gt 0 -or $hs.SidecarStatus -eq 'MISMATCH') {
        $hs.Priority = 'P3-MEDIUM'
        $actions.Add('Review Event Logs and MachineKey scope; verify Dec 8 .NET + Dec 10 OOB patches')
    } else {
        $hs.Priority = 'P4-LOW'
        $actions.Add('Verify Dec 8 .NET + Dec 10 OOB CU patches and reboot status')
    }

    if ($hs.SharedMachineKeyFarm) {
        $actions.Add("Coordinate farm-wide <machineKey> rotation with peers ($($hs.SharedFarmPeers)) AFTER patching & reboot")
    }
    if ($hs.SizeCapReached) {
        $actions.Add('Archive hit MaxZipSizeMB cap; collect targeted logs separately if timeline gaps appear')
    }
    $hs.RecommendedAction = ($actions -join ' | ')
}

# ---------------------------------------------------------------------------
# Step 4: Print Multi-Host IR Summary, Suspicious .compiled, Farm Alert & Actions
# ---------------------------------------------------------------------------
$utcNow = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
Write-Output '================================================================================'
Write-Output 'NEMESIIS OFFLINE EVIDENCE ARCHIVE ANALYZER (READ-ONLY)'
Write-Output "AnalyzedPath : $($resolvedItem.FullName)"
Write-Output "ArchiveCount : $($hostSummaries.Count) | RunUtc: $utcNow | SidecarCheck: $([bool]$VerifySidecar)"
Write-Output '================================================================================'
Write-Output ''

# Print compact multi-host summary table sorted from highest priority (P1) to lowest (P4).
Write-Output '--- 1. MULTI-HOST IR SUMMARY TABLE ---'
$sortedHosts = @($hostSummaries | Sort-Object Priority, Hostname)
$tableRows = foreach ($h in $sortedHosts) {
    $capFlag = if ($h.SizeCapReached) { 'YES' } else { 'No' }
    $farmFlag = if ($h.SharedMachineKeyFarm) { 'SHARED' } else { 'No' }
    $compCompact = "$($h.CompiledTotal)/$($h.CompiledDec8Plus)/$($h.CompiledPositive)/$($h.CompiledProbable)/$($h.CompiledOrphans)"
    $evCompact = "1316:$($h.EID_1316) 1309:$($h.EID_1309) 1315:$($h.EID_1315) 5011:$($h.EID_5011) 7045:$($h.EID_7045) 4688:$($h.EID_4688) 4104:$($h.EID_4104)"
    # Build compact 10-column display row so PS 5.1 Format-Table never drops fields.
    [PSCustomObject]@{
        Host       = $h.Hostname
        Priority   = $h.Priority
        Sidecar    = $h.SidecarStatus
        Verdict    = $h.TriageVerdict
        Files      = $h.StagedFiles
        Errs       = $h.Errors
        Cap        = $capFlag
        # Compact .compiled counts, shared farm flag, and key Event ID counts
        Compiled   = $compCompact
        MK_Farm    = $farmFlag
        Key_Events = $evCompact
    }
}
# Render table explicitly naming all 10 columns (Compiled = Total/Dec8+/Pos/Prob/Orphans).
Write-Output '(Compiled column format: Total/Dec8+/Positive/Probable/Orphans)'
($tableRows | Format-Table -Property Host, Priority, Sidecar, Verdict, Files, Errs, Cap, Compiled, MK_Farm, Key_Events -AutoSize | Out-String -Width 240).TrimEnd() | Write-Output
Write-Output ''

# Print top suspicious .compiled entries across all analyzed hosts (capped at top 20).
Write-Output '--- 2. TOP SUSPICIOUS .COMPILED ENTRIES ---'
if ($suspiciousCompiledAll.Count -eq 0) {
    Write-Output '[OK] No Positive, Probable, or orphaned (AnyFileDepMissing=True) .compiled entries found.'
} else {
    $topSusp = @($suspiciousCompiledAll | Sort-Object SeverityRank, Host, LastWriteTimeUtc | Select-Object -First 20)
    # Project top suspicious .compiled entries into a clean analyst review table.
    $suspTable = foreach ($sc in $topSusp) {
        [PSCustomObject]@{
            Host           = $sc.Host
            Class          = $sc.Classification
            Orphan         = $sc.AnyFileDepMissing
            LastWriteUtc   = $sc.LastWriteTimeUtc
            VirtualPath    = $sc.VirtualPath
            Assembly       = $sc.Assembly
            Reason         = $sc.Reason
        }
    }
    # Render formatted suspicious .compiled table and note if truncated at 20 rows.
    ($suspTable | Format-Table -AutoSize | Out-String -Width 240).TrimEnd() | Write-Output
    if ($suspiciousCompiledAll.Count -gt 20) {
        Write-Output "[INFO] Showing top 20 of $($suspiciousCompiledAll.Count) total suspicious .compiled entries."
    }
}
Write-Output ''

# Print Cross-Host Shared MachineKey Farm Detector findings (redacted fingerprints ONLY).
Write-Output '--- 3. CROSS-HOST SHARED MACHINEKEY FARM DETECTOR ---'
if ($sharedFarms.Count -eq 0) {
    Write-Output '[OK] No shared redacted <machineKey> fingerprints detected across 2+ hosts.'
} else {
    Write-Output '[CRITICAL] SHARED MACHINEKEY FARM DETECTED!'
    Write-Output 'Why this matters: Compromising ONE server in a shared MachineKey farm lets an'
    Write-Output 'attacker forge signed ViewState RCE payloads against EVERY other server sharing'
    Write-Output 'that key. Patch + reboot ALL farm peers, then rotate <machineKey> together.'
    # List every shared fingerprint with affected hosts and web.config paths.
    foreach ($sf in ($sharedFarms | Sort-Object KeyRole, Fingerprint)) {
        Write-Output ("  * [{0}] {1} shared across {2} hosts: {3}" -f $sf.KeyRole, $sf.Fingerprint, $sf.HostCount, $sf.HostDetails)
    }
}
if (@($hostSummaries | Where-Object { $_.NonRedactedKeySuppr }).Count -gt 0) {
    Write-Output '[WARN] One or more ConfigAudit.json entries contained non-redacted key values; suppressed from output.'
}
Write-Output ''

# Print prioritized per-host response recommendations and any archive parse warnings.
Write-Output '--- 4. PRIORITY HOST RECOMMENDATIONS ---'
foreach ($h in $sortedHosts) {
    Write-Output ("[{0}] {1} ({2}, {3} MB) -> {4}" -f $h.Priority, $h.Hostname, $h.ZipFile, $h.ZipSizeMB, $h.RecommendedAction)
    if (-not [string]::IsNullOrWhiteSpace($h.ParseError)) {
        Write-Output ("    [WARN] Archive parse note: {0}" -f $h.ParseError)
    }
}
Write-Output ''

# ---------------------------------------------------------------------------
# Step 5: Optional Formula-Safe Summary CSV Export
# ---------------------------------------------------------------------------
if (-not [string]::IsNullOrWhiteSpace($OutCsvPath)) {
    $csvHeaders = @(
        'Hostname', 'Priority', 'ZipFile', 'ZipSizeMB', 'SidecarStatus', 'AcquiredUtc',
        'TriageVerdict', 'W3wpRunning', 'StagedFiles', 'Errors', 'SizeCapReached',
        'CompiledTotal', 'CompiledDec8Plus', 'CompiledPositive', 'CompiledProbable',
        'CompiledOrphans', 'ExplicitMachineKeys', 'SharedMachineKeyFarm', 'SharedFarmPeers',
        'EID_1316', 'EID_1309', 'EID_1315', 'EID_5011', 'EID_7045', 'EID_4688', 'EID_4104',
        'RecommendedAction', 'ParseError'
    )
    Write-SafeUtf8Csv -Rows $sortedHosts -DestinationPath $OutCsvPath -Headers $csvHeaders
    Write-Output "[EXPORT] Formula-safe summary CSV written to: $OutCsvPath ($($sortedHosts.Count) host rows)"
}

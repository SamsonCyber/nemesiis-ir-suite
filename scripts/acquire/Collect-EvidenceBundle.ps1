<#
.SYNOPSIS
    All-in-one, self-contained forensic evidence acquisition script for NemesIIS (CVE-2026-142748),
    CVE-2026-105519 (HTTP.sys desync), and IIS2Bleed (CVE-2026-145705).

.DESCRIPTION
    READ-ONLY SOURCE EVIDENCE ACQUISITION SCRIPT (Windows PowerShell 5.1+ and PowerShell 7+).
    100% self-contained single-file collector designed for Microsoft Defender for Endpoint Live
    Response (`getfile`), CrowdStrike Falcon Real Time Response (`get`), or local elevated triage.

    This script NEVER modifies IIS configuration, NEVER recycles w3wp.exe, NEVER clears logs,
    and NEVER executes any collected file or webshell. It reads source artifacts safely and writes
    exclusively to a temporary staging folder, a single output .zip archive, and a .sha256 sidecar.

    Step-by-step walkthrough of what this script reads and writes:
      0. Pre-flight: validates -SinceDate (UTC), expands -OutputRoot, creates a unique staging
         folder, validates -ZipPath is outside staging, avoids overwriting existing .zip files
         unless -Force is passed, and verifies free disk space on staging/output drives.
      1. Triage Summary (triage\TriageSummary.txt & .json): runs colocated ..\Run-AllTriageChecks.ps1
         if present; otherwise writes a standalone host metadata summary (including w3wp.exe state).
      2. Targeted Windows Event Logs (eventlogs\*.csv): exports Application, System,
         IIS-Configuration/Operational, Windows PowerShell, PowerShell/Operational (plus Security
         only when -IncludeSecurityLog is passed) since -SinceDate, capped at 10,000 events/channel,
         with secret scrubbing, EID 4104 truncation+hash, and CSV formula neutralization.
      3. IIS W3C & HTTP.sys HTTPERR Logs (iis_logs\ & httperr\): parses applicationHost.config via
         pure XML + HKLM HTTP\Parameters, copies recent .log files (newest first) using
         FileShare.ReadWrite without sharing violations, and records disabled-logging blind spots.
      4. Redacted Configs & MachineKey Audit (config\*.config & config\ConfigAudit.json): exports
         secret-redacted copies of applicationHost.config, redirection.config, .NET v2.0/v4.0
         machine/web configs, site web.config, and external configSource/file targets. Withholds
         any malformed XML that contains secret markers so plaintext secrets NEVER enter the zip.
      5. Temporary ASP.NET Files & Suspicious Artifacts (temp_aspnet\CompiledFilesInventory.csv &
         suspicious_artifacts\): parses every .compiled XML across 32/64-bit Framework + custom
         tempDirectory folders, flags VB CodeDOM breakouts and orphaned/outside-webroot deps,
         hashes paired App_Web_*.dll binaries, and copies flagged .compiled/DLL/drop/webshell
         files (capped at 25 MB/artifact, NEVER executed).
      6. Forensic Manifests (manifest\): writes CollectionStatus.csv, CollectionErrors.csv,
         FileHashes.csv (SHA-256 + original source paths/UTC timestamps), and AcquireManifest.json.
      7. Archive & Sidecar: compresses staging into <ZipPath> (default:
         <OutputRoot>\NemesIIS_Acquire_<HOST>_<UTC>.zip), removes staging unless -KeepStagingDir,
         writes <ZipPath>.sha256, and prints a CRITICAL REMINDER to dump w3wp.exe memory before
         recycling/rebooting if w3wp.exe is running with compromise indicators.

    Security & EDR/AV Safety:
      - Strictly read-only on source files, logs, and registry; zero payload execution even when
        staging files into suspicious_artifacts\.
      - Zero outbound network calls, zero external module imports, and zero interactive prompts.
      - Defense-in-depth secret redaction across BOTH configs (XML DOM + quote-paired regex +
        fail-closed malformed-XML withholding) and Event Logs (keys/passwords/hex strings/4104 cap).
      - CSV spreadsheet formula neutralization (=, +, -, @, tab, CR) on every exported CSV.
      - Locked-file safe reading, copying, and hashing via FileShare.ReadWrite, with automatic
        cleanup of any partial staged copy if a read fails mid-stream.
      - Disk-space precheck, per-file caps (25 MB suspicious artifacts / 100 MB logs), total
        -MaxZipSizeMB budget, zip-inside-staging guard, and non-clobbering collision handling.

.PARAMETER SinceDate
    ISO-8601 UTC start timestamp for filtering Event Logs, IIS W3C logs, HTTPERR logs, and
    recent/orphaned .compiled and webroot artifacts. Default: '2026-12-08T00:00:00Z'.

.PARAMETER OutputRoot
    Base directory where the temporary staging folder and default .zip archive are created.
    Default: '$env:SystemRoot\Temp\NemesIIS_IR' (C:\Windows\Temp\NemesIIS_IR).

.PARAMETER ZipPath
    Optional explicit destination .zip path (must not reside inside the staging subfolder).
    Default: '<OutputRoot>\NemesIIS_Acquire_<COMPUTERNAME>_<UTCSTAMP>.zip'.

.PARAMETER MaxZipSizeMB
    Maximum staged payload size budget in MB before capping additional copies (minimum 10 MB;
    disk precheck requires at least max(20, MaxZipSizeMB) MB). Default: 200.

.PARAMETER IncludeSecurityLog
    When set, performs a best-effort export of the Windows Security event log since -SinceDate
    into eventlogs\Security.csv (requires admin/SYSTEM privileges).

.PARAMETER KeepStagingDir
    When set, retains the temporary staging directory on disk after creating the .zip archive.

.PARAMETER Force
    When set, overwrites an existing file at -ZipPath; otherwise appends a unique _1, _2 suffix.

.PARAMETER AdditionalLogDirs
    Optional extra IIS log directories to collect alongside auto-discovered directories
    (supports arrays or comma-separated strings for Live Response / Falcon RTR).

.PARAMETER AdditionalWebRoots
    Optional extra physical webroot directories to inspect for web.config and webshells
    (supports arrays or comma-separated strings).

.PARAMETER OverrideIisLogDirs
    Read-only offline-testing override: scans ONLY these IIS log directories when provided.

.PARAMETER OverrideHttpErrDir
    Read-only offline-testing override: scans this explicit HTTPERR folder when provided.

.PARAMETER OverrideTempAspNetDirs
    Read-only offline-testing override: scans ONLY these Temporary ASP.NET Files folders.

.PARAMETER OverrideTempDirs
    Read-only offline-testing override: scans ONLY these Temp/drop directories for IOC filenames.

.PARAMETER OverrideWebRoots
    Read-only offline-testing override: scans ONLY these webroot directories when provided.

.PARAMETER OverrideApplicationHostConfig
    Read-only offline-testing override: parses this alternate applicationHost.config file.

.PARAMETER SkipEventLogs
    Read-only offline-testing switch: skips Step 2 Windows Event Log collection cleanly.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response (then pull with `getfile <ZipPath>`):
    run Collect-EvidenceBundle.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z -MaxZipSizeMB 150"

.EXAMPLE
    # CrowdStrike Falcon RTR (uploaded to Cloud Scripts; then pull with `get <ZipPath>`):
    runscript -CloudFile="Collect-EvidenceBundle.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -IncludeSecurityLog -MaxZipSizeMB 150"

.EXAMPLE
    # Local elevated Windows PowerShell:
    .\Collect-EvidenceBundle.ps1 -SinceDate 2026-12-04 -IncludeSecurityLog -MaxZipSizeMB 150
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:SystemRoot 'Temp\NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 200,
    [switch]$IncludeSecurityLog,
    [switch]$KeepStagingDir,
    [switch]$Force,
    [string[]]$AdditionalLogDirs,
    [string[]]$AdditionalWebRoots,

    # Read-only testability overrides for offline verification
    [string[]]$OverrideIisLogDirs,
    [string]$OverrideHttpErrDir,
    [string[]]$OverrideTempAspNetDirs,
    [string[]]$OverrideTempDirs,
    [string[]]$OverrideWebRoots,
    [string]$OverrideApplicationHostConfig,
    [switch]$SkipEventLogs
)

# Why: Continue on non-fatal I/O errors so one locked or restricted target never aborts the bundle;
# suppress progress bars for clean Live Response / Falcon RTR stdout.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Script-wide telemetry, manifest lists, source-provenance lookup table, and byte-budget guards.
$script:AcquireStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:CollectionStatus = New-Object 'System.Collections.Generic.List[object]'
$script:CollectionErrors = New-Object 'System.Collections.Generic.List[object]'
$script:StagedBytes = [int64]0
# Enforce a 10 MB minimum staging budget floor and a 25 MB per-file cap on suspicious artifacts.
$script:MaxBytesBudget = [int64]([Math]::Max(10, $MaxZipSizeMB)) * 1MB
$script:MaxSingleArtifactBytes = [int64](25 * 1MB)
$script:SizeCapReached = $false
$script:SourceMetadataByDest = @{}

# ---------------------------------------------------------------------------
# Self-Contained Helper Functions
# ---------------------------------------------------------------------------

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes string array inputs by splitting comma-separated values, trimming quotes, expanding env vars, and deduplicating.
    #>
    param([string[]]$InputValues)
    $list = New-Object 'System.Collections.Generic.List[string]'
    # Case-insensitive HashSet deduplicates overlapping Windows directory paths.
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Why: Falcon RTR / Live Response often pass multi-path arguments as a single comma-delimited string.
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
    # Why: AssumeUniversal + AdjustToUniversal keeps date-only cutoffs uniform across server time zones.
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
    # Record a structured row later exported to manifest\CollectionStatus.csv and AcquireManifest.json.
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
    # Capture UTC-timestamped non-fatal errors in manifest\CollectionErrors.csv without red stderr noise.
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
        # Check existence and enforce MaxBytes cap before reading text into memory.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi) { return $null }
        if ($fi.Length -gt $MaxBytes) {
            Add-StatusRecord -Category 'ReadSkip' -Target $Path -Status 'SkippedSizeCap' -Count 1 -Detail ("Length=$($fi.Length) > MaxBytes=$MaxBytes")
            return $null
        }
        # Open read-only with FileShare.ReadWrite so active IIS/ASP.NET configs read cleanly without lock errors.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        # Always dispose stream handles cleanly.
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Read-FileBytesShared {
    <#
    .SYNOPSIS
        Reads raw file bytes up to MaxBytes using FileShare.ReadWrite, recording SkippedSizeCap if oversized.
    #>
    param([string]$Path, [int]$MaxBytes = 5242880)
    $fs = $null
    try {
        # Skip absent, empty, or oversized files before allocating a raw byte buffer.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -eq 0) { return $null }
        if ($fi.Length -gt $MaxBytes) {
            Add-StatusRecord -Category 'ReadSkip' -Target $Path -Status 'SkippedSizeCap' -Count 1 -Detail ("Length=$($fi.Length) > MaxBytes=$MaxBytes")
            return $null
        }
        # Open read-only with FileShare.ReadWrite so locked .compiled and .web files read cleanly.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] $fi.Length
        $offset = 0
        # Loop until the entire buffer is filled (Stream.Read may return partial reads).
        while ($offset -lt $buf.Length) {
            $read = $fs.Read($buf, $offset, $buf.Length - $offset)
            if ($read -le 0) { break }
            $offset += $read
        }
        return $buf
    } catch {
        return $null
    } finally {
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
        # Hash read-only via FileShare.ReadWrite so active IIS logs and loaded App_Web_*.dll hash cleanly.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        # Dispose native handles deterministically in PowerShell 5.1.
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Get-RedactedKeyFingerprint {
    <#
    .SYNOPSIS
        Replaces sensitive config secrets/keys with a 12-char SHA-256 fingerprint token while preserving AutoGenerate.
    #>
    param([string]$Value)
    # Keep unset markers and AutoGenerate directives readable; hash all static secret strings.
    if ([string]::IsNullOrWhiteSpace($Value)) { return '[UNSET]' }
    if ($Value -match '(?i)AutoGenerate') { return $Value.Trim() }
    # Produce a 12-char non-reversible SHA-256 tag so analysts can correlate shared keys across nodes safely.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value.Trim())
        $hex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
        return "[REDACTED-SHA256:$($hex.Substring(0, 12))]"
    } finally {
        $sha.Dispose()
    }
}

function Protect-ConfigSecretText {
    <#
    .SYNOPSIS
        XML-aware and quote-paired secret redactor covering double- and single-quoted
        attributes for machineKey (validationKey/decryptionKey), connectionStrings,
        appSettings secret values, forms/identity/mailSettings credentials, and
        applicationSettings. If XML parsing fails on a secret-bearing config and regex
        redaction cannot be verified safe, marks SafeToStageRaw = $false.
    #>
    param([string]$ConfigText)
    if ([string]::IsNullOrEmpty($ConfigText)) {
        return [PSCustomObject]@{ RedactedText = $ConfigText; SafeToStageRaw = $true }
    }
    $workText = $ConfigText
    $xmlParsed = $false
    # Pass 1 (Primary): Parse XML DOM and scrub all known ASP.NET/IIS secret nodes structurally.
    try {
        [xml]$doc = $ConfigText
        $xmlParsed = $true
        # Redact <machineKey validationKey/decryptionKey> into non-reversible SHA-256 fingerprints.
        foreach ($mk in $doc.SelectNodes('//machineKey')) {
            foreach ($attr in @('validationKey', 'decryptionKey')) {
                if ($mk.HasAttribute($attr)) {
                    $mk.SetAttribute($attr, (Get-RedactedKeyFingerprint -Value $mk.GetAttribute($attr)))
                }
            }
        }
        # Redact all <connectionStrings><add connectionString="..." /> values.
        foreach ($cs in $doc.SelectNodes('//connectionStrings/add[@connectionString]')) {
            $cs.SetAttribute('connectionString', (Get-RedactedKeyFingerprint -Value $cs.GetAttribute('connectionString')))
        }
        # Redact <appSettings> values whose key name looks like a credential, token, or key.
        foreach ($as in $doc.SelectNodes('//appSettings/add[@key and @value]')) {
            if ($as.GetAttribute('key') -match '(?i)(password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)') {
                $as.SetAttribute('value', (Get-RedactedKeyFingerprint -Value $as.GetAttribute('value')))
            }
        }
        # Redact plaintext passwords in Forms Auth, impersonation <identity>, and SMTP <mailSettings>.
        foreach ($fu in $doc.SelectNodes('//authentication/forms/credentials/user[@password]')) {
            $fu.SetAttribute('password', '[REDACTED-PASSWORD]')
        }
        foreach ($idn in $doc.SelectNodes('//identity[@password]')) {
            $idn.SetAttribute('password', '[REDACTED-PASSWORD]')
        }
        foreach ($smtp in $doc.SelectNodes('//mailSettings/smtp/network[@password]')) {
            $smtp.SetAttribute('password', '[REDACTED-PASSWORD]')
        }
        # Redact sensitive <applicationSettings> <setting name="..."><value> elements.
        foreach ($st in $doc.SelectNodes('//applicationSettings//setting')) {
            if ($st.GetAttribute('name') -match '(?i)(password|pwd|secret|token|apikey|api_key|privatekey|conn|key)') {
                $valNode = $st.SelectSingleNode('value')
                if ($null -ne $valNode) { $valNode.InnerText = '[REDACTED-SECRET]' }
            }
        }
        # Re-serialize scrubbed XML DOM cleanly with indentation.
        $sw = New-Object System.IO.StringWriter
        $xw = New-Object System.Xml.XmlTextWriter($sw)
        $xw.Formatting = [System.Xml.Formatting]::Indented
        $doc.Save($xw)
        $xw.Flush()
        $workText = $sw.ToString()
        $xw.Close()
    } catch {
        $xmlParsed = $false
    }

    # Pass 2 (Defense-in-depth): Quote-paired regex sweep over both XML-serialized and raw text
    # to catch commented-out secrets or non-standard attribute placements.
    $workText = [System.Text.RegularExpressions.Regex]::Replace(
        $workText,
        '(?i)(\b(?:validationKey|decryptionKey|connectionString)\s*=\s*)(["''])([^"'']+)(\2)',
        {
            param($m)
            $val = $m.Groups[3].Value
            if ($val.StartsWith('[REDACTED', [System.StringComparison]::OrdinalIgnoreCase) -or $val -match '(?i)^AutoGenerate') { return $m.Value }
            $fp = Get-RedactedKeyFingerprint -Value $val
            return "$($m.Groups[1].Value)$($m.Groups[2].Value)$fp$($m.Groups[4].Value)"
        }
    )
    # Catch <add key="<secret-like>" value="..." /> (key attribute before value attribute).
    $workText = [System.Text.RegularExpressions.Regex]::Replace(
        $workText,
        '(?i)(<add\b[^>]*\bkey\s*=\s*["''][^"'']*(?:password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)[^"'']*["''][^>]*\bvalue\s*=\s*)(["''])([^"'']+)(\2)',
        {
            param($m)
            $val = $m.Groups[3].Value
            if ($val.StartsWith('[REDACTED', [System.StringComparison]::OrdinalIgnoreCase)) { return $m.Value }
            $fp = Get-RedactedKeyFingerprint -Value $val
            return "$($m.Groups[1].Value)$($m.Groups[2].Value)$fp$($m.Groups[4].Value)"
        }
    )
    # Order-independent appSettings fallback: also handle value="..." before key="..."
    $workText = [System.Text.RegularExpressions.Regex]::Replace(
        $workText,
        '(?i)(<add\b[^>]*\bvalue\s*=\s*)(["''])([^"'']+)(\2)([^>]*\bkey\s*=\s*["''][^"'']*(?:password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)[^"'']*["''])',
        {
            param($m)
            $val = $m.Groups[3].Value
            if ($val.StartsWith('[REDACTED', [System.StringComparison]::OrdinalIgnoreCase)) { return $m.Value }
            $fp = Get-RedactedKeyFingerprint -Value $val
            return "$($m.Groups[1].Value)$($m.Groups[2].Value)$fp$($m.Groups[4].Value)$($m.Groups[5].Value)"
        }
    )
    # Catch any remaining inline Password=... or Pwd=... fragments.
    $workText = [System.Text.RegularExpressions.Regex]::Replace(
        $workText,
        '(?i)(\b(?:Password|Pwd)\s*=\s*)(["''])?([^;"''\r\n]+)(\2)?',
        {
            param($m)
            if ($m.Groups[3].Value.StartsWith('[REDACTED', [System.StringComparison]::OrdinalIgnoreCase)) { return $m.Value }
            $q = $m.Groups[2].Value
            return "$($m.Groups[1].Value)$q[REDACTED-PASSWORD]$q"
        }
    )

    # Pass 3 (Fail-closed): If XML parse failed and the config appears to contain ANY secret section,
    # key, or password attribute, withhold the raw file entirely rather than risking partial regex leakage.
    $hasAnySecretIndicator = ($ConfigText -match '(?is)<(?:machineKey|connectionStrings|mailSettings|applicationSettings)\b') -or
        ($ConfigText -match '(?is)\b(?:validationKey|decryptionKey|connectionString)\s*=') -or
        ($ConfigText -match '(?is)<(?:credentials|user|identity|network)\b[^>]*\bpassword\s*=') -or
        ($ConfigText -match '(?is)<add\b[^>]*\bkey\s*=\s*["''][^"'']*(?:password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)')
    $safeToStage = $xmlParsed -or (-not $hasAnySecretIndicator)
    return [PSCustomObject]@{ RedactedText = $workText; SafeToStageRaw = $safeToStage }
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
    # Flatten CR/LF line breaks into spaces so each Event Log entry occupies a single CSV line.
    $out = $MessageText -replace "[\r\n]+", ' '
    $orig = $out
    # Scrub validationKey, decryptionKey, connectionString, inline Password/Pwd, and 48-128 char hex keys.
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:validationKey|decryptionKey|connectionString)\s*[:=]\s*["'']?)([^"''\s;]+)', '$1[REDACTED-EVENT-SECRET]')
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '(?i)(\b(?:Password|Pwd)\s*=\s*)([^;\s"'']+)', '$1[REDACTED]')
    $out = [System.Text.RegularExpressions.Regex]::Replace($out, '\b[0-9A-Fa-f]{48,128}\b', '[REDACTED-HEX-KEY]')
    if ($out -ne $orig -and $null -ne $ScrubbedFlag) { $ScrubbedFlag.Value = $true }
    # Cap verbose PowerShell EID 4104 ScriptBlock messages at 512 chars + 16-char SHA-256 fingerprint.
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

function Read-CompiledXmlText {
    <#
    .SYNOPSIS
        Decodes .compiled XML bytes accurately across UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM,
        and BOM-less UTF-16LE/BE (NUL-byte heuristic) so [xml] & regex work on all encodings.
    #>
    param([byte[]]$RawBytes)
    if ($null -eq $RawBytes -or $RawBytes.Length -eq 0) { return '' }
    $ms = New-Object System.IO.MemoryStream(, $RawBytes)
    $sr = $null
    try {
        # Detect BOM-less UTF-16LE / UTF-16BE via alternating NUL bytes on ASCII XML headers.
        if ($RawBytes.Length -ge 4 -and -not ($RawBytes[0] -eq 0xFF -and $RawBytes[1] -eq 0xFE) -and -not ($RawBytes[0] -eq 0xFE -and $RawBytes[1] -eq 0xFF) -and -not ($RawBytes[0] -eq 0xEF -and $RawBytes[1] -eq 0xBB -and $RawBytes[2] -eq 0xBF)) {
            if ($RawBytes[1] -eq 0x00 -and $RawBytes[3] -eq 0x00) {
                return [System.Text.Encoding]::Unicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
            if ($RawBytes[0] -eq 0x00 -and $RawBytes[2] -eq 0x00) {
                return [System.Text.Encoding]::BigEndianUnicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
        }
        # Otherwise decode using StreamReader with BOM detection and strip any leading BOM char.
        $sr = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd().TrimStart([char]0xFEFF)
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $ms) { try { $ms.Dispose() } catch {} }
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
    # Stop copying once cumulative staged bytes hit -MaxZipSizeMB.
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
        # Ensure staged destination parent directory exists.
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
        # Preserve original UTC creation/write timestamps on the staged artifact for forensic timeline fidelity.
        try {
            [System.IO.File]::SetCreationTimeUtc($DestPath, $fi.CreationTimeUtc)
            [System.IO.File]::SetLastWriteTimeUtc($DestPath, $fi.LastWriteTimeUtc)
        } catch {}
        $script:StagedBytes += $copiedBytes
        return $true
    } catch {
        # Log copy errors in CollectionErrors.csv without stopping remaining artifacts.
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
    # Return empty list if root folder is blank or missing on this host.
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
            # Enumerate files in the current directory and filter by case-insensitive extension suffix when set.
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
            # Push child subdirectories onto the traversal stack up to MaxDepth.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $di.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Log genuine AccessDenied in CollectionErrors.csv without emitting red console errors
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage 'AccessDenied enumerating directory'
        } catch {
            # Capture other transient directory errors without aborting sibling folders.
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
    # Use caller override path if provided; otherwise inspect standard IIS applicationHost.config.
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    # Pre-initialize return object so non-IIS machines receive clean empty lists.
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
    # Read with FileShare.ReadWrite (15 MB cap) so active IIS config reads never fail on locks.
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
                # Record sites where W3C logging is explicitly disabled so analysts see blind spots.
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
            # Extract physical webroot paths for config auditing, .compiled correlation, and webshell checks.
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
            # Inspect every string column in the row and neutralize spreadsheet formula prefixes.
            foreach ($p in $r.PSObject.Properties) {
                $val = $p.Value
                if ($val -is [string] -and $val.Length -gt 0) {
                    # Prefix risky formula starters with a single quote while preserving negative numbers.
                    if ($val -match '^[=+\@\t\r]' -or ($val.StartsWith('-') -and $val -notmatch '^-[0-9]+(\.[0-9]+)?$')) {
                        $val = "'" + $val
                    }
                }
                $ht[$p.Name] = $val
            }
            $safeRows.Add([PSCustomObject]$ht)
        }
        # Write UTF-8 (no BOM) CSV consistently across PowerShell 5.1 and 7+.
        $csvLines = $safeRows.ToArray() | ConvertTo-Csv -NoTypeInformation
        [System.IO.File]::WriteAllLines($Path, $csvLines, (New-Object System.Text.UTF8Encoding($false)))
    } elseif ($null -ne $Headers -and $Headers.Count -gt 0) {
        # Emit header-only CSV when zero rows exist so downstream parsers always see expected columns.
        $headerLine = ($Headers | ForEach-Object { "`"$_`"" }) -join ','
        [System.IO.File]::WriteAllText($Path, ($headerLine + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
    }
}

# ---------------------------------------------------------------------------
# Validate Inputs, Staging Directory, ZipPath Collision & Free Disk Space
# ---------------------------------------------------------------------------

# Parse and validate -SinceDate strictly as UTC before creating any folders on disk.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}

# Normalize all optional comma-separated directory overrides and extra search roots.
$extraLogDirsList  = Resolve-CommaSeparatedList -InputValues $AdditionalLogDirs
$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$iisLogOverList    = Resolve-CommaSeparatedList -InputValues $OverrideIisLogDirs
$tempAspOverList   = Resolve-CommaSeparatedList -InputValues $OverrideTempAspNetDirs
$tempOverList      = Resolve-CommaSeparatedList -InputValues $OverrideTempDirs
$webOverList       = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots

# Create OutputRoot (expanding environment variables) and compute a unique UTC staging directory path.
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
$stagingName = "NemesIIS_Acquire_$($env:COMPUTERNAME)_$utcStamp"
$stagingDir = [System.IO.Path]::GetFullPath((Join-Path $expandedOutputRoot $stagingName))

$defaultZipPath = Join-Path $expandedOutputRoot "$stagingName.zip"
$targetZipRaw = if ([string]::IsNullOrWhiteSpace($ZipPath)) { $defaultZipPath } else { [Environment]::ExpandEnvironmentVariables($ZipPath) }
$resolvedZipPath = [System.IO.Path]::GetFullPath($targetZipRaw)

# Validate resolved $ZipPath is NOT inside the staging subfolder
$stagingPrefix = $stagingDir.TrimEnd('\') + '\'
if ($resolvedZipPath.StartsWith($stagingPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Output "[ERROR] ZipPath '$resolvedZipPath' must NOT be inside staging directory '$stagingDir'."
    exit 1
}

# Ensure parent directory of resolved ZipPath exists
$zipParentDir = Split-Path -Parent $resolvedZipPath
if (-not [string]::IsNullOrWhiteSpace($zipParentDir) -and -not (Test-Path -LiteralPath $zipParentDir -ErrorAction SilentlyContinue)) {
    try {
        New-Item -ItemType Directory -Path $zipParentDir -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Output "[ERROR] Cannot create ZipPath parent directory '$zipParentDir': $($_.Exception.Message)"
        exit 1
    }
}

# Handle existing target .zip collision cleanly without silent overwrite unless -Force
if (Test-Path -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue) {
    if ($Force) {
        try { Remove-Item -LiteralPath $resolvedZipPath -Force -ErrorAction Stop } catch {
            Write-Output "[ERROR] Cannot overwrite existing '$resolvedZipPath': $($_.Exception.Message)"
            exit 1
        }
    } else {
        # Without -Force, append _1, _2, ... so earlier evidence bundles are never overwritten.
        $baseNoExt = [System.IO.Path]::Combine($zipParentDir, [System.IO.Path]::GetFileNameWithoutExtension($resolvedZipPath))
        $idx = 1
        while (Test-Path -LiteralPath "${baseNoExt}_$idx.zip" -ErrorAction SilentlyContinue) { $idx++ }
        $resolvedZipPath = "${baseNoExt}_$idx.zip"
    }
}

# Free-disk-space precheck on both staging and zip target drives (requires at least MaxZipSizeMB)
try {
    $minRequiredBytes = [int64]([Math]::Max(20, $MaxZipSizeMB)) * 1MB
    $rootsToCheck = @(
        ([System.IO.Path]::GetPathRoot($stagingDir)),
        ([System.IO.Path]::GetPathRoot($resolvedZipPath))
    ) | Select-Object -Unique
    foreach ($drvRoot in $rootsToCheck) {
        if ([string]::IsNullOrWhiteSpace($drvRoot)) { continue }
        # Abort before writing artifacts if available free space is below the required safety floor.
        $driveInfo = New-Object System.IO.DriveInfo($drvRoot)
        if ($driveInfo.AvailableFreeSpace -lt $minRequiredBytes) {
            Write-Output "[ERROR] Insufficient free disk space on '$drvRoot' ($([Math]::Round($driveInfo.AvailableFreeSpace / 1MB, 1)) MB available; need at least $([Math]::Round($minRequiredBytes / 1MB, 1)) MB)."
            exit 1
        }
    }
} catch {}

# Create staging directory structure
foreach ($sub in @('triage', 'eventlogs', 'iis_logs', 'httperr', 'config', 'temp_aspnet', 'suspicious_artifacts', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS Evidence Acquisition Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"
Write-Output "StagingDir: $stagingDir"

# ---------------------------------------------------------------------------
# Step 1: Read-Only Triage Summary (triage\TriageSummary.txt & .json)
# ---------------------------------------------------------------------------
# Detect whether w3wp.exe is currently active (used for the final memory-dump reminder) and whether
# the companion Run-AllTriageChecks.ps1 script sits in the parent folder.
$triageTxtPath  = Join-Path $stagingDir 'triage\TriageSummary.txt'
$triageJsonPath = Join-Path $stagingDir 'triage\TriageSummary.json'
$colocatedTriage = if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) 'Run-AllTriageChecks.ps1' } else { '' }
$triageOverallVerdict = 'Unknown'
$w3wpRunning = ($null -ne (Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue))

if (-not [string]::IsNullOrWhiteSpace($colocatedTriage) -and (Test-Path -LiteralPath $colocatedTriage -ErrorAction SilentlyContinue)) {
    # Invoke colocated read-only triage suite and parse overall verdict + compromise indicators (Checks 02-08).
    try {
        $triageArgs = @{
            SinceDate = $sinceUtc.ToString('o')
            OutDir    = (Join-Path $stagingDir 'triage')
        }
        if ($extraWebRootsList.Count -gt 0) { $triageArgs['AdditionalWebRoots'] = $extraWebRootsList }
        if ($extraLogDirsList.Count -gt 0) { $triageArgs['AdditionalLogDirs'] = $extraLogDirsList }

        $triageOutput = & $colocatedTriage @triageArgs
        $triageLines = @($triageOutput | ForEach-Object { [string]$_ })
        [System.IO.File]::WriteAllLines($triageTxtPath, $triageLines, (New-Object System.Text.UTF8Encoding($false)))
        # Parse OverallVerdict and flag whether Checks 02-08 reported compromise indicators (excluding Check 01 patch status).
        $hasCompromiseIndicator = $false
        foreach ($tl in $triageLines) {
            if ($tl -match '^OverallVerdict\s*:\s*(Positive|Probable|Clear)') { $triageOverallVerdict = $Matches[1] }
            if ($tl -match '^\[(Positive|Probable)\]\s+(?!01-)') { $hasCompromiseIndicator = $true }
        }
        Add-StatusRecord -Category 'Triage' -Target $colocatedTriage -Status 'Completed' -Count 1 -Detail "OverallVerdict=$triageOverallVerdict"
    } catch {
        Add-ErrorRecord -Category 'Triage' -Target $colocatedTriage -ErrorMessage $_.Exception.Message
    }
} else {
    # Single-file RTR/LR fallback: emit self-contained host metadata summary when Run-AllTriageChecks.ps1 is not colocated
    $fallbackObj = [PSCustomObject]@{
        Hostname    = $env:COMPUTERNAME
        RunUtc      = (Get-Date).ToUniversalTime().ToString('o')
        SinceUtc    = $sinceUtc.ToString('o')
        OSVersion   = [Environment]::OSVersion.VersionString
        W3wpRunning = $w3wpRunning
        Note        = 'Standalone single-file acquisition summary (Run-AllTriageChecks.ps1 not colocated).'
    }
    # Build human-readable text lines matching the JSON summary above.
    $txtLines = @(
        "NemesIIS Standalone Acquisition Summary",
        "Host: $($fallbackObj.Hostname) | OS: $($fallbackObj.OSVersion)",
        "RunUtc: $($fallbackObj.RunUtc) | SinceUtc: $($fallbackObj.SinceUtc)",
        "W3wpRunning: $w3wpRunning"
    )
    # Write both plain-text and JSON summaries into triage\ for consistent archive layout.
    [System.IO.File]::WriteAllLines($triageTxtPath, $txtLines, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($triageJsonPath, ($fallbackObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Add-StatusRecord -Category 'Triage' -Target 'EmbeddedSummary' -Status 'Completed' -Count 1 -Detail 'Standalone acquisition mode'
}

# ---------------------------------------------------------------------------
# Step 2: Targeted Event Log Export to UTF-8 CSV (eventlogs\*.csv)
# ---------------------------------------------------------------------------
# Define core IIS/ASP.NET/PowerShell event channels; opt-in Security log only via -IncludeSecurityLog.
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
        # Stop exporting channels if cumulative staged bytes hit -MaxZipSizeMB.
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
                # Fall back to raw event Properties when Windows cannot resolve the provider message DLL.
                $msg = [string]$ev.Message
                if ([string]::IsNullOrEmpty($msg) -and $null -ne $ev.Properties) {
                    $msg = ($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
                }
                # Scrub secrets/hex keys and cap oversized PowerShell EID 4104 script blocks before staging.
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
            # Export formula-safe UTF-8 CSV and update staged-bytes budget tracker.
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
            # Classify Get-WinEvent exceptions cleanly: empty/absent channels go to Status only; real failures go to Errors.
            $errMsg = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $errMsg -match 'No events were found') {
                # Valid channel with 0 matching events since SinceDate -> clean 0-row status, NEVER CollectionErrors.csv
                Write-Utf8Csv -Rows @() -Path $destCsv -Headers $evHeaders
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'CompletedZeroEvents' -Count 0 -Detail 'No events since SinceDate'
            } elseif ($errMsg -match '(?i)could not be found|does not exist|not found|not an event log|no event log|is disabled|channel.*disabled' -or (-not $ch.Required -and $_.FullyQualifiedErrorId -match 'NoMatchingEventsFound|GetEventLog|EventLogNotFound')) {
                # Optional channel disabled/absent on stock WS2019 (e.g., IIS-Configuration/Operational) -> status only, 0 errors.
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'ChannelAbsent' -Count 0 -Detail $errMsg
            } elseif ($errMsg -match 'unauthorized|access is denied|privilege') {
                # Privilege denied (e.g., Security log without admin/SYSTEM) -> log in both status and errors.
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage "AccessDenied: $errMsg"
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'AccessDenied' -Count 0 -Detail $errMsg
            } else {
                Add-ErrorRecord -Category 'EventLogs' -Target $ch.LogName -ErrorMessage $errMsg
                Add-StatusRecord -Category 'EventLogs' -Target $ch.LogName -Status 'Error' -Count 0 -Detail $errMsg
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Step 3: IIS W3C Logs & HTTPERR Logs (FileShare.ReadWrite Safe Copy)
# ---------------------------------------------------------------------------
# Parse applicationHost.config once via pure XML to discover IIS log folders, webroots, and logging gaps.
$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig

# Assemble deduplicated IIS log directories (override takes precedence over auto-discovered + default + additional).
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

# Copy IIS W3C .log files modified on or after -SinceDate (newest first) using FileShare.ReadWrite.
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
    # Copy each unique recent .log file preserving relative folder structure and UTC timestamps.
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
        # Record whether HTTPERR logging is enabled, any custom directory, and file truncation limit.
        if ($null -ne $httpParams.EnableErrorLogging -and [int]$httpParams.EnableErrorLogging -eq 0) { $httpErrEnabled = $false }
        if (-not [string]::IsNullOrWhiteSpace([string]$httpParams.ErrorLoggingDir)) {
            $regHttpErrDir = [Environment]::ExpandEnvironmentVariables([string]$httpParams.ErrorLoggingDir)
        }
        if ($null -ne $httpParams.ErrorLogFileTruncateSize) { $httpErrTruncate = [int64]$httpParams.ErrorLogFileTruncateSize }
    }
} catch {}

# Resolve effective HTTPERR folder (override -> registry -> default) and copy recent .log files safely.
$httpErrDir = if (-not [string]::IsNullOrWhiteSpace($OverrideHttpErrDir)) {
    $OverrideHttpErrDir
} elseif (-not [string]::IsNullOrWhiteSpace($regHttpErrDir)) {
    $regHttpErrDir
} else {
    Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
}
# Copy HTTPERR .log files modified on or after -SinceDate (newest first) via FileShare.ReadWrite.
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
# Step 4: Redacted Configuration Copies & MachineKey Metadata Audit (config\)
# ---------------------------------------------------------------------------
# Build deduplicated IIS physical webroot list for web.config auditing, .compiled correlation, and webshell checks.
$webRootsAll = New-Object 'System.Collections.Generic.List[string]'
$seenWr = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($webOverList.Count -gt 0) {
    foreach ($r in $webOverList) { if ($seenWr.Add($r)) { $webRootsAll.Add($r) } }
} else {
    foreach ($r in $appHostInfo.WebRoots) { if ($seenWr.Add($r)) { $webRootsAll.Add($r) } }
    foreach ($defR in @(
        (Join-Path $env:SystemDrive 'inetpub\wwwroot'),
        (Join-Path $env:SystemRoot 'Web\RDWeb\Pages'),
        (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\Site')
    )) { if ($seenWr.Add($defR)) { $webRootsAll.Add($defR) } }
    # Append any analyst-supplied -AdditionalWebRoots directories.
    foreach ($r in $extraWebRootsList) { if ($seenWr.Add($r)) { $webRootsAll.Add($r) } }
}

$configAuditItems = New-Object 'System.Collections.Generic.List[object]'
$configsToCopyOnly = New-Object 'System.Collections.Generic.List[string]'
# Copy redacted applicationHost.config + redirection.config for site/AppPool forensics (do NOT search applicationHost.config for <machineKey>)
if ($appHostInfo.Exists) { $configsToCopyOnly.Add($appHostInfo.ConfigPath) }
$redirCfg = Join-Path $env:SystemRoot 'System32\inetsrv\Config\redirection.config'
if (Test-Path -LiteralPath $redirCfg -ErrorAction SilentlyContinue) { $configsToCopyOnly.Add($redirCfg) }

# Enumerate .NET v4.0/v2.0 (32/64-bit) machine/web configs plus every discovered site web.config.
$configsToAudit = New-Object 'System.Collections.Generic.List[string]'
foreach ($fwRel in @(
    'Microsoft.NET\Framework64\v4.0.30319\Config\web.config',
    'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
    'Microsoft.NET\Framework\v4.0.30319\Config\web.config',
    'Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
    # Legacy .NET Framework 2.0 / 3.5 (64-bit and 32-bit) machine and web configs
    'Microsoft.NET\Framework64\v2.0.50727\Config\web.config',
    'Microsoft.NET\Framework64\v2.0.50727\Config\machine.config',
    'Microsoft.NET\Framework\v2.0.50727\Config\web.config',
    'Microsoft.NET\Framework\v2.0.50727\Config\machine.config'
)) {
    $p = Join-Path $env:SystemRoot $fwRel
    if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $configsToAudit.Add($p) }
}
# Add every discovered IIS site root web.config to the audit list.
foreach ($wr in $webRootsAll) {
    $wc = Join-Path $wr 'web.config'
    if (Test-Path -LiteralPath $wc -ErrorAction SilentlyContinue) { $configsToAudit.Add($wc) }
}

# Stage redacted copies of applicationHost.config and redirection.config (fail-closed on malformed secret XML).
$cfgIdx = 0
foreach ($cp in ($configsToCopyOnly | Select-Object -Unique)) {
    $rawCfg = Read-TextFileShared -Path $cp
    if ($null -eq $rawCfg) { continue }
    $cfgFi = Get-Item -LiteralPath $cp -ErrorAction SilentlyContinue
    $cfgIdx++
    $redRes = Protect-ConfigSecretText -ConfigText $rawCfg
    # Fail closed if XML failed to parse with secret markers present.
    if (-not $redRes.SafeToStageRaw) {
        Add-StatusRecord -Category 'Config' -Target $cp -Status 'SkippedRawUnredacted' -Count 0 -Detail 'XML parse failed; raw copy withheld to prevent secret leak'
        continue
    }
    $safeName = ("{0:D2}_{1}" -f $cfgIdx, (Split-Path -Leaf $cp))
    $destCfg = Join-Path $stagingDir ("config\$safeName")
    # Write redacted config as UTF-8 (no BOM) and record source provenance timestamps.
    try {
        [System.IO.File]::WriteAllText($destCfg, $redRes.RedactedText, (New-Object System.Text.UTF8Encoding($false)))
        if ($null -ne $cfgFi) {
            # Store original source path and UTC timestamps for manifest\FileHashes.csv.
            $script:SourceMetadataByDest[$destCfg] = [PSCustomObject]@{ SourcePath = $cfgFi.FullName; SourceBytes = $cfgFi.Length; SourceCreationTimeUtc = $cfgFi.CreationTimeUtc.ToString('o'); SourceLastWriteTimeUtc = $cfgFi.LastWriteTimeUtc.ToString('o') }
            try { [System.IO.File]::SetCreationTimeUtc($destCfg, $cfgFi.CreationTimeUtc); [System.IO.File]::SetLastWriteTimeUtc($destCfg, $cfgFi.LastWriteTimeUtc) } catch {}
        }
        $script:StagedBytes += (Get-Item -LiteralPath $destCfg).Length
    } catch {
        Add-ErrorRecord -Category 'Config' -Target $cp -ErrorMessage $_.Exception.Message
    }
}

# Expand external configSource / file references (e.g., <machineKey configSource="...">, <connectionStrings configSource="...">, <appSettings file="...">)
$expandedConfigList = New-Object 'System.Collections.Generic.List[string]'
$seenCfgPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cp in $configsToAudit) {
    if ($seenCfgPaths.Add($cp)) { $expandedConfigList.Add($cp) }
    $rawC = Read-TextFileShared -Path $cp
    if ($null -ne $rawC) {
        try {
            [xml]$cxmlRef = $rawC
            # Resolve every external configSource="..." or file="..." path (relative or rooted) into the audit list.
            foreach ($refNode in $cxmlRef.SelectNodes('//*[@configSource or @file]')) {
                $relAttr = if ($refNode.HasAttribute('configSource')) { $refNode.GetAttribute('configSource') } else { $refNode.GetAttribute('file') }
                if (-not [string]::IsNullOrWhiteSpace($relAttr)) {
                    $relExp = [Environment]::ExpandEnvironmentVariables($relAttr)
                    # Support both rooted external configSource paths and relative paths under the parent config folder.
                    $fullRef = if ([System.IO.Path]::IsPathRooted($relExp)) { $relExp } else { Join-Path (Split-Path -Parent $cp) $relExp }
                    if ((Test-Path -LiteralPath $fullRef -PathType Leaf -ErrorAction SilentlyContinue) -and $seenCfgPaths.Add($fullRef)) {
                        $expandedConfigList.Add($fullRef)
                    }
                }
            }
        } catch {}
    }
}

# Redact and stage each .NET/site/external config, then extract redacted <machineKey> metadata for ConfigAudit.json.
foreach ($cp in $expandedConfigList) {
    $rawCfg = Read-TextFileShared -Path $cp
    if ($null -eq $rawCfg) { continue }
    $cfgFi = Get-Item -LiteralPath $cp -ErrorAction SilentlyContinue
    $cfgIdx++
    $redRes = Protect-ConfigSecretText -ConfigText $rawCfg
    $safeName = ("{0:D2}_{1}" -f $cfgIdx, (Split-Path -Leaf $cp))
    $destCfg = Join-Path $stagingDir ("config\$safeName")
    $stagedCopyLabel = ''
    # Fail closed: withhold raw copy if XML failed to parse AND secret markers exist.
    if ($redRes.SafeToStageRaw) {
        try {
            [System.IO.File]::WriteAllText($destCfg, $redRes.RedactedText, (New-Object System.Text.UTF8Encoding($false)))
            $stagedCopyLabel = "config\$safeName"
            if ($null -ne $cfgFi) {
                # Record source provenance and preserve original UTC timestamps on the staged copy.
                $script:SourceMetadataByDest[$destCfg] = [PSCustomObject]@{ SourcePath = $cfgFi.FullName; SourceBytes = $cfgFi.Length; SourceCreationTimeUtc = $cfgFi.CreationTimeUtc.ToString('o'); SourceLastWriteTimeUtc = $cfgFi.LastWriteTimeUtc.ToString('o') }
                try { [System.IO.File]::SetCreationTimeUtc($destCfg, $cfgFi.CreationTimeUtc); [System.IO.File]::SetLastWriteTimeUtc($destCfg, $cfgFi.LastWriteTimeUtc) } catch {}
            }
            $script:StagedBytes += (Get-Item -LiteralPath $destCfg).Length
        } catch {
            Add-ErrorRecord -Category 'Config' -Target $cp -ErrorMessage $_.Exception.Message
        }
    } else {
        $stagedCopyLabel = '[WITHHELD-UNPARSEABLE-XML-METADATA-ONLY]'
        Add-StatusRecord -Category 'Config' -Target $cp -Status 'WithheldMalformedXmlSecret' -Count 0 -Detail 'XML parse failed with secret markers present; metadata-only JSON recorded'
    }

    # Inspect <machineKey> (following external configSource if set) and hash keys into 12-char fingerprints.
    $hasExplicitMk = $false
    $valFp = '[UNSET]'; $decFp = '[UNSET]'; $valAlg = ''; $decAlg = ''
    try {
        [xml]$cxml = $rawCfg
        $mkNodes = $cxml.SelectNodes('//machineKey')
        foreach ($mk in $mkNodes) {
            $cs = [string]$mk.GetAttribute('configSource')
            $targetNode = $mk
            # Follow external <machineKey configSource="..."/> files so fingerprints reflect real active keys.
            if (-not [string]::IsNullOrWhiteSpace($cs)) {
                $csExp = [Environment]::ExpandEnvironmentVariables($cs)
                $csPath = if ([System.IO.Path]::IsPathRooted($csExp)) { $csExp } else { Join-Path (Split-Path -Parent $cp) $csExp }
                if (Test-Path -LiteralPath $csPath -ErrorAction SilentlyContinue) {
                    $csRaw = Read-TextFileShared -Path $csPath
                    if ($null -ne $csRaw) {
                        try { [xml]$csXml = $csRaw; if ($null -ne $csXml.machineKey) { $targetNode = $csXml.machineKey } } catch {}
                    }
                }
            }
            # Store only redacted SHA-256 fingerprints and algorithm names in ConfigAudit.json.
            $vk = [string]$targetNode.GetAttribute('validationKey')
            $dk = [string]$targetNode.GetAttribute('decryptionKey')
            $valAlg = [string]$targetNode.GetAttribute('validation')
            $decAlg = [string]$targetNode.GetAttribute('decryption')
            $valFp = Get-RedactedKeyFingerprint -Value $vk
            $decFp = Get-RedactedKeyFingerprint -Value $dk
            $hasExplicitMk = (-not [string]::IsNullOrWhiteSpace($vk) -and $vk -notmatch '(?i)AutoGenerate')
        }
    } catch {}
    # Record a redacted per-config summary entry for config\ConfigAudit.json.
    $configAuditItems.Add([PSCustomObject]@{
        SourcePath             = $cp
        SourceCreationTimeUtc  = if ($cfgFi) { $cfgFi.CreationTimeUtc.ToString('o') } else { '' }
        SourceLastWriteTimeUtc = if ($cfgFi) { $cfgFi.LastWriteTimeUtc.ToString('o') } else { '' }
        StagedRedactedCopy     = $stagedCopyLabel
        HasExplicitMachineKey  = $hasExplicitMk
        ValidationKeyRedacted  = $valFp
        DecryptionKeyRedacted  = $decFp
        ValidationAlg          = $valAlg
        DecryptionAlg          = $decAlg
    })
}

# Write the redacted configuration audit JSON summary.
$configAuditPath = Join-Path $stagingDir 'config\ConfigAudit.json'
$configAuditJson = ConvertTo-Json -InputObject @($configAuditItems.ToArray()) -Depth 4
[System.IO.File]::WriteAllText($configAuditPath, $configAuditJson, (New-Object System.Text.UTF8Encoding($false)))
Add-StatusRecord -Category 'Config' -Target 'IIS_And_DotNet_Configs' -Status 'Completed' -Count $configAuditItems.Count -Detail 'Redacted copies + ConfigAudit.json'

# ---------------------------------------------------------------------------
# Step 5: Full .compiled XML Inventory CSV (temp_aspnet\CompiledFilesInventory.csv)
#         + Flagged .compiled / App_Web_*.dll / Temp / Webroot Artifacts
# ---------------------------------------------------------------------------
# Discover 32/64-bit .NET v2.0/v4.0 Temporary ASP.NET Files plus any custom <compilation tempDirectory> paths.
$aspNetDirs = New-Object 'System.Collections.Generic.List[string]'
$seenAsp = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($tempAspOverList.Count -gt 0) {
    foreach ($d in $tempAspOverList) { if ($seenAsp.Add($d)) { $aspNetDirs.Add($d) } }
} else {
    # Check all four standard 32/64-bit .NET v4.0 and v2.0 Temporary ASP.NET Files locations.
    foreach ($rel in @(
        'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files',
        'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files',
        'Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files',
        'Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files'
    )) {
        $p = Join-Path $env:SystemRoot $rel
        if ($seenAsp.Add($p)) { $aspNetDirs.Add($p) }
    }
    # Parse <compilation tempDirectory="..."> from machine/Framework/site configs (expanding env vars)
    foreach ($cfgPath in ($configsToAudit | Select-Object -Unique)) {
        $rawC = Read-TextFileShared -Path $cfgPath
        if ($null -ne $rawC -and $rawC -match '(?i)<compilation[^>]*\btempDirectory\s*=\s*["'']([^"'']+)["'']') {
            $customTd = [Environment]::ExpandEnvironmentVariables($Matches[1])
            if ($seenAsp.Add($customTd)) { $aspNetDirs.Add($customTd) }
        }
    }
}

# Build normalized webroot prefix list so .compiled <filedep> paths outside IIS roots are flagged reliably
$allowedWebPrefixes = New-Object 'System.Collections.Generic.List[string]'
foreach ($wr in $webRootsAll) { if (-not [string]::IsNullOrWhiteSpace($wr)) { $allowedWebPrefixes.Add($wr.TrimEnd('\') + '\') } }
foreach ($stdWr in @((Join-Path $env:SystemDrive 'inetpub\'), (Join-Path $env:SystemRoot 'Web\'), (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\'))) {
    $allowedWebPrefixes.Add($stdWr)
}

# Match both explicit VB CodeDOM breakout keywords and quote-line-separator obfuscation payloads
$breakoutKeywordsRegex = '(?i)(#ExternalSource|Shared\s+Sub\s+New|HttpContext\.Current|#If\s+P=0|#Const\s+P=1|#EndIf|WinSxS|aspnet_webadmin|WScript\.Shell|Process\.Start)'
$breakoutQuoteLineRegex = '(?:"|&quot;|\u201C|\u201D|\uFF02)\s*(?:,|\uFF0C)\s*[-+]?\d+[^\r\n]*\)\s*(?:\u2028|\u2029|\u0085|\u2CD8|&#x[0-9A-Fa-f]+;|&#\d+;)'

$compiledInventory = New-Object 'System.Collections.Generic.List[object]'
$flaggedArtifacts = New-Object 'System.Collections.Generic.List[string]'

# Enumerate all discovered Temporary ASP.NET Files folders for preStartInitList.web & .compiled files
foreach ($ad in $aspNetDirs) {
    if (-not (Test-Path -LiteralPath $ad -ErrorAction SilentlyContinue)) { continue }

    # Inspect preStartInitList.web without timestamp FPs; stage only when suspicious assemblies/drop paths appear
    $preStartFiles = Get-SafeChildItems -RootPath $ad -IncludeExtensions @('.web') -Category 'TempAspNet' -MaxDepth 8 | Where-Object { $_.Name -ieq 'preStartInitList.web' }
    foreach ($psf in $preStartFiles) {
        $psBytes = Read-FileBytesShared -Path $psf.FullName -MaxBytes 1048576
        if ($null -eq $psBytes -or $psBytes.Length -eq 0) { continue }
        $psText = Read-CompiledXmlText -RawBytes $psBytes
        if ([string]::IsNullOrWhiteSpace($psText)) { continue }
        # Inspect each assembly entry line in preStartInitList.web for NemesIIS loader or drop-path IOCs.
        foreach ($pl in ($psText -split '\r?\n')) {
            $pt = $pl.Trim()
            if ([string]::IsNullOrWhiteSpace($pt)) { continue }
            $isSuspPreStart = ($pt -match '(?i)(yk_aio|NmsLoader|nmsldr|WinSxS|NEMESIIS|Windows\\Temp|SystemTemp|ProgramData|Users\\Public|RegisterVirtualPathProviderInternal)') -or
                              ($pt -match '(?i)App_Web_' -and $pt -match '(?i)((\\|/)(Temp|uploads|ProgramData|Users\\Public|App_Data)(\\|/)|WinSxS)')
            if ($isSuspPreStart) {
                $flaggedArtifacts.Add($psf.FullName)
                break
            }
        }
    }

    # Parse every .compiled metadata file in this Temporary ASP.NET Files tree.
    $cFiles = Get-SafeChildItems -RootPath $ad -IncludeExtensions @('.compiled') -Category 'TempAspNet' -MaxDepth 8
    foreach ($cf in $cFiles) {
        $rawBytes = Read-FileBytesShared -Path $cf.FullName -MaxBytes 5242880
        if ($null -eq $rawBytes) { continue }
        # Decode via BOM / NUL-byte detection (UTF-8 BOM, UTF-16LE, UTF-16BE) so [xml] & regex work on all encodings
        $decodedXmlText = Read-CompiledXmlText -RawBytes $rawBytes
        $utf8Text = [System.Text.Encoding]::UTF8.GetString($rawBytes).TrimStart([char]0xFEFF)
        $utf16Text = [System.Text.Encoding]::Unicode.GetString($rawBytes)
        $combinedText = "$decodedXmlText`n$utf8Text`n$utf16Text"

        # Parse <preserve> metadata and <filedep> list via XML first, falling back to regex on malformed CodeDOM output
        $virtualPath = ''; $assemblyName = ''; $typeName = ''; $hashAttr = ''; $fileHashAttr = ''
        $fileDeps = New-Object 'System.Collections.Generic.List[string]'
        try {
            [xml]$cxml = $decodedXmlText
            if ($null -ne $cxml.preserve) {
                # Extract core <preserve> compilation attributes and every <filedep name="..."> source path.
                $virtualPath  = [string]$cxml.preserve.GetAttribute('virtualPath')
                $assemblyName = [string]$cxml.preserve.GetAttribute('assembly')
                $typeName     = [string]$cxml.preserve.GetAttribute('type')
                $hashAttr     = [string]$cxml.preserve.GetAttribute('hash')
                $fileHashAttr = [string]$cxml.preserve.GetAttribute('filehash')
                foreach ($dn in $cxml.SelectNodes('//filedep[@name]')) {
                    $v = [string]$dn.GetAttribute('name')
                    if (-not [string]::IsNullOrWhiteSpace($v)) { $fileDeps.Add($v) }
                }
            }
        } catch {
            # Regex fallback extracts attributes even when CodeDOM breakout characters break strict XML parsing.
            if ($decodedXmlText -match 'virtualPath="([^"]*)"') { $virtualPath = $Matches[1] }
            if ($decodedXmlText -match 'assembly="([^"]*)"') { $assemblyName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match 'type="([^"]*)"') { $typeName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match '\bhash="([^"]*)"') { $hashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match '\bfilehash="([^"]*)"') { $fileHashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            foreach ($fm in [System.Text.RegularExpressions.Regex]::Matches($decodedXmlText, '<filedep\s+name="([^"]+)"')) {
                $fileDeps.Add([System.Net.WebUtility]::HtmlDecode($fm.Groups[1].Value))
            }
        }

        # Decode HTML entities in virtualPath and check for CodeDOM breakout payload signatures.
        $decodedVp = [System.Net.WebUtility]::HtmlDecode($virtualPath)
        $isRecent = ($cf.CreationTimeUtc -ge $sinceUtc -or $cf.LastWriteTimeUtc -ge $sinceUtc)
        $isBreakout = ($combinedText -match $breakoutKeywordsRegex) -or ($decodedVp -match $breakoutQuoteLineRegex) -or ($combinedText -match $breakoutQuoteLineRegex)

        # Correlate each .compiled artifact against IIS webroots and flag orphaned Dec 8+ source dependencies
        $anomalousDep = $false; $missingDep = $false; $outsideRoot = $false
        foreach ($dep in $fileDeps) {
            # Flag classic traversal, WinSxS, aspnet_webadmin, or cookieless session (X(...)) paths.
            if ($dep -match '(?i)(WinSxS|aspnet_webadmin|\(X\(|\.\.\\|/\.\.)') {
                $anomalousDep = $true
            }
            if ($dep -match '^[A-Za-z]:\\') {
                # Verify whether absolute source path sits under an authorized IIS webroot prefix.
                $matchedPrefix = $null
                foreach ($pref in $allowedWebPrefixes) {
                    if ($dep.StartsWith($pref, [System.StringComparison]::OrdinalIgnoreCase)) { $matchedPrefix = $pref; break }
                }
                if ($null -eq $matchedPrefix) {
                    $outsideRoot = $true
                    if ($dep -match '(?i)(\\Temp\\|\\App_Data\\|\\uploads\\|\\ProgramData\\|\\Users\\Public\\)') { $anomalousDep = $true }
                } else {
                    $relDep = $dep.Substring($matchedPrefix.Length)
                    if ($relDep -match '(?i)(^|\\)(App_Data|uploads|temp)(\\|$)|\.\.') { $anomalousDep = $true }
                }
                # Flag orphaned compiled handlers whose backing .aspx/.ashx/.asmx file is missing on disk.
                if ($dep -match '(?i)\.(aspx|ashx|asmx)$' -and ($isRecent -or $anomalousDep -or $outsideRoot) -and -not (Test-Path -LiteralPath $dep -ErrorAction SilentlyContinue)) {
                    $missingDep = $true
                }
            } elseif ($dep -match '^/') {
                # Standard IIS ASP.NET 4.x emits virtual paths (e.g., /health.aspx or /ghost_deleted_shell.aspx).
                if ($dep -match '(?i)(/Temp/|/App_Data/|/uploads/|/ProgramData/|/Users/Public/)') { $anomalousDep = $true }
                if ($dep -match '(?i)\.(aspx|ashx|asmx)$' -and ($isRecent -or $anomalousDep -or $outsideRoot)) {
                    $existingRoots = @($webRootsAll | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue) })
                    if ($existingRoots.Count -gt 0) {
                        $relVirt = $dep.TrimStart('/').Replace('/', '\')
                        $virtParts = @($dep.TrimStart('/') -split '/')
                        $foundPhys = $false
                        foreach ($er in $existingRoots) {
                            if (Test-Path -LiteralPath (Join-Path $er $relVirt) -ErrorAction SilentlyContinue) { $foundPhys = $true; break }
                            if ($virtParts.Count -ge 2 -and (Split-Path -Leaf $er) -ieq $virtParts[0]) {
                                $tailRel = ($virtParts[1..($virtParts.Count - 1)] -join '\')
                                if (Test-Path -LiteralPath (Join-Path $er $tailRel) -ErrorAction SilentlyContinue) { $foundPhys = $true; break }
                            }
                        }
                        if (-not $foundPhys) { $missingDep = $true }
                    }
                }
            } elseif ($dep -match '(?i)(\\Temp\\|\\App_Data\\|\\uploads\\|\\ProgramData\\|\\Users\\Public\\)') {
                $anomalousDep = $true
            }
        }
        if ($decodedVp -match '(?i)(\.\.|WinSxS|\(X\(|App_Data/|uploads/|/temp/|ProgramData|Users/Public)') {
            $outsideRoot = $true
        }

        # Verify whether the linked App_Web_*.dll exists alongside the .compiled file and compute its SHA-256
        $dllPath = ''; $dllExists = $false; $dllSha = ''
        if (-not [string]::IsNullOrWhiteSpace($assemblyName)) {
            $dllFileName = if ($assemblyName.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) { $assemblyName } else { "$assemblyName.dll" }
            $cand = Join-Path $cf.DirectoryName $dllFileName
            if (Test-Path -LiteralPath $cand -ErrorAction SilentlyContinue) {
                $dllExists = $true
                $dllPath = $cand
                $dllSha = Get-SafeFileSha256 -Path $cand
            }
        }

        # Classify entry (Positive for CodeDOM breakout, Probable for orphaned/anomalous deps) and stage suspicious artifacts
        $classification = 'Benign'
        $reason = 'Normal application compilation route'
        if ($isBreakout) {
            # High-confidence VB CodeDOM breakout payload detected inside .compiled metadata.
            $classification = 'Positive'
            $reason = 'VB CodeDOM #ExternalSource / WinSxS breakout signature'
            $flaggedArtifacts.Add($cf.FullName)
            if ($dllExists) { $flaggedArtifacts.Add($dllPath) }
        } elseif ($anomalousDep -or $outsideRoot -or $missingDep) {
            # Suspicious outside-webroot or orphaned Dec 8+ source dependency warranting analyst review.
            $classification = 'Probable'
            $rList = @()
            if ($anomalousDep -or $outsideRoot) { $rList += 'Anomalous/outside-webroot virtualPath or filedep' }
            if ($missingDep) { $rList += 'Orphaned Dec 8+ filedep missing on disk' }
            $reason = $rList -join '; '
            $flaggedArtifacts.Add($cf.FullName)
            if ($dllExists) { $flaggedArtifacts.Add($dllPath) }
        }

        # Append full forensic metadata row for temp_aspnet\CompiledFilesInventory.csv.
        $compiledInventory.Add([PSCustomObject]@{
            # File location and UTC timestamp metadata
            FilePath            = $cf.FullName
            CompiledFilePath    = $cf.FullName
            LastWriteTimeUtc    = $cf.LastWriteTimeUtc.ToString('o')
            CreationTimeUtc     = $cf.CreationTimeUtc.ToString('o')
            IsSinceCutoff       = $isRecent
            VirtualPath         = $decodedVp
            # Linked App_Web_*.dll assembly and SHA-256 verification fields
            Assembly            = $assemblyName
            AssemblyDllExists   = $dllExists
            AssemblySha256      = $dllSha
            ReferencedDllPath   = $dllPath
            ReferencedDllExists = $dllExists
            ReferencedDllSha256 = $dllSha
            # CodeDOM type/hash attributes, source dependencies, and triage verdict
            Type                = $typeName
            Hash                = $hashAttr
            FileHash            = $fileHashAttr
            FileDeps            = ($fileDeps -join '; ')
            AnyFileDepMissing   = $missingDep
            MissingFileDeps     = $missingDep
            Classification      = $classification
            Reason              = $reason
        })
    }
}

# Write formula-safe CompiledFilesInventory.csv and update cumulative staged-bytes budget.
$compiledCsvPath = Join-Path $stagingDir 'temp_aspnet\CompiledFilesInventory.csv'
$compiledHeaders = @('FilePath','CompiledFilePath','LastWriteTimeUtc','CreationTimeUtc','IsSinceCutoff','VirtualPath','Assembly','AssemblyDllExists','AssemblySha256','ReferencedDllPath','ReferencedDllExists','ReferencedDllSha256','Type','Hash','FileHash','FileDeps','AnyFileDepMissing','MissingFileDeps','Classification','Reason')
Write-Utf8Csv -Rows $compiledInventory.ToArray() -Path $compiledCsvPath -Headers $compiledHeaders
if (Test-Path -LiteralPath $compiledCsvPath) {
    $script:StagedBytes += (Get-Item -LiteralPath $compiledCsvPath).Length
    if ($script:StagedBytes -ge $script:MaxBytesBudget) { $script:SizeCapReached = $true }
}
Add-StatusRecord -Category 'TempAspNet' -Target 'CompiledFilesInventory.csv' -Status 'Completed' -Count $compiledInventory.Count

# Collect flagged Temp / Drop Dir & Webroot suspicious artifacts (never executed)
# Why: Known NemesIIS / post-exploitation staging folders and IOC filenames are copied read-only for offline analysis.
$tempDirsToCheck = if ($tempOverList.Count -gt 0) { $tempOverList } else {
    @(
        (Join-Path $env:SystemRoot 'Temp'),
        (Join-Path $env:ProgramData 'WinHost'),
        (Join-Path $env:ProgramData 'netsvc'),
        (Join-Path $env:SystemDrive 'Users\Public')
    )
}
$iocTempRegex = '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|NEMFLAG_.*|nemesis_url-main_.*\.txt|KB\d+\.tmp|s\.b64|gp\.exe|nms_stage\.exe|iisexpress_worker\.exe|cs_sync\.exe|cs\.out|zcj_sam\.hiv|zcj_sys\.hiv|winhost\.exe|netsrv\.exe|netsvc\.exe|whsvc\.bat|agent\.exe|DeviceHealth_marker_[0-9a-f]{10}\.txt|FinalNimAgent\.exe|GodPotato-NET4\.exe)$'

foreach ($td in $tempDirsToCheck) {
    if (-not (Test-Path -LiteralPath $td -ErrorAction SilentlyContinue)) { continue }
    $tFiles = Get-SafeChildItems -RootPath $td -Category 'SuspiciousArtifacts' -MaxDepth 4
    foreach ($tf in $tFiles) {
        if ($tf.Name -match $iocTempRegex -or $tf.FullName -match '(?i)(\\EdgeComponentStaging\\|\\ASPNET_Cache\\|\\DeviceHealth_[0-9a-f]{10}\\)') {
            $flaggedArtifacts.Add($tf.FullName)
        }
    }
}

# Scan discovered IIS webroots for known NemesIIS webshell names, hashes, NTFS ADS streams, or recent execution primitives.
$iocWebNames = '(?i)^(w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|settings_prod_.*\.aspx|nms_scheme_\d+\.aspx|Wolf\.aspx|sh\.aspx|default_jsbg\.ashx|vnrr0x\.aspx|Core_v\d+\.aspx|default_kohb\.ashx|inject_memshell\.aspx)$'
foreach ($wr in $webRootsAll) {
    if (-not (Test-Path -LiteralPath $wr -ErrorAction SilentlyContinue)) { continue }
    # Scan webroot scripts including .q7x custom webshell handlers and case-sensitive defauIt.aspx homoglyphs
    $wFiles = Get-SafeChildItems -RootPath $wr -IncludeExtensions @('.aspx', '.ashx', '.asmx', '.ascx', '.q7x') -Category 'SuspiciousArtifacts' -MaxDepth 6
    foreach ($wf in $wFiles) {
        if ($wf.Length -gt 2097152) { continue }
        # Check custom .q7x handler extension and known NemesIIS webshell SHA-256 first.
        $sha = Get-SafeFileSha256 -Path $wf.FullName
        if ($wf.Extension -ieq '.q7x' -or $sha -eq '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820') {
            $flaggedArtifacts.Add($wf.FullName)
            continue
        }
        # Inspect script text for shell/memory-injection primitives, keyed a.aspx headers, or homoglyph filenames.
        $txt = Read-TextFileShared -Path $wf.FullName -MaxBytes 2097152
        $hasPrim = ($null -ne $txt -and ($txt -match '(?i)(Process\.Start|WScript\.Shell|RegisterVirtualPathProviderInternal|VirtualAlloc.*CreateThread)' -or ($txt -match '(?i)FromBase64String' -and $txt -match '(?i)Assembly\.Load')))
        $isAAspxKeyed = ($wf.Name -ieq 'a.aspx' -and $null -ne $txt -and $txt -match '(?i)([''"])(X-K|X-Op)\1|\b(X-K|X-Op)\b')
        $isHomoglyphDefault = ($wf.Name -cmatch '^defauIt\.aspx$')
        # Check for hidden NTFS Alternate Data Streams (ignoring standard :$DATA and Zone.Identifier).
        $hasAds = $false
        try {
            $streams = Get-Item -LiteralPath $wf.FullName -Stream * -ErrorAction SilentlyContinue
            foreach ($st in $streams) {
                if ($st.Stream -and $st.Stream -notin @(':$DATA', 'Zone.Identifier')) { $hasAds = $true; break }
            }
        } catch {}
        if ($hasAds -or $isAAspxKeyed -or $isHomoglyphDefault -or $wf.Name -match $iocWebNames -or ($hasPrim -and ($wf.CreationTimeUtc -ge $sinceUtc -or $wf.LastWriteTimeUtc -ge $sinceUtc))) {
            $flaggedArtifacts.Add($wf.FullName)
        }
    }
}

# Stage unique flagged artifacts into suspicious_artifacts\ (capped at 25 MB each, strictly raw byte copy).
$copiedArtifacts = 0
$artIdx = 0
foreach ($ap in ($flaggedArtifacts | Select-Object -Unique)) {
    if ($script:SizeCapReached) { break }
    $artIdx++
    $leaf = Split-Path -Leaf $ap
    # Prefix with zero-padded index inside suspicious_artifacts\ to avoid filename collisions across folders.
    $dest = Join-Path $stagingDir ("suspicious_artifacts\{0:D3}_{1}" -f $artIdx, $leaf)
    if (Copy-FileSharedSafe -SourcePath $ap -DestPath $dest -Category 'SuspiciousArtifacts' -MaxFileBytes $script:MaxSingleArtifactBytes) {
        $copiedArtifacts++
    }
}
Add-StatusRecord -Category 'SuspiciousArtifacts' -Target 'FlaggedArtifacts' -Status 'Completed' -Count $copiedArtifacts

# ---------------------------------------------------------------------------
# Step 6: Manifests & SHA-256 FileHashes.csv (manifest\)
# ---------------------------------------------------------------------------
# Write CollectionStatus.csv and CollectionErrors.csv first so they are included in FileHashes.csv.
$statusCsvPath = Join-Path $stagingDir 'manifest\CollectionStatus.csv'
$errorsCsvPath = Join-Path $stagingDir 'manifest\CollectionErrors.csv'
$hashesCsvPath = Join-Path $stagingDir 'manifest\FileHashes.csv'
$manifestJsonPath = Join-Path $stagingDir 'manifest\AcquireManifest.json'

Write-Utf8Csv -Rows $script:CollectionStatus.ToArray() -Path $statusCsvPath -Headers @('Category','Target','Status','Count','Detail')
Write-Utf8Csv -Rows $script:CollectionErrors.ToArray() -Path $errorsCsvPath -Headers @('TimestampUtc','Category','Target','Error')

# Hash every staged file (excluding FileHashes.csv and AcquireManifest.json) with original source provenance.
$allStagedFiles = Get-SafeChildItems -RootPath $stagingDir -Category 'Manifest' -MaxDepth 10
$hashRows = New-Object 'System.Collections.Generic.List[object]'
foreach ($sf in $allStagedFiles) {
    if ($sf.FullName -ieq $hashesCsvPath -or $sf.FullName -ieq $manifestJsonPath) { continue }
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

# Write machine-readable AcquireManifest.json summarizing verdict, caps, counts, and per-step status.
$zipLeafName = Split-Path -Leaf $resolvedZipPath
$zipSidecarLeaf = "$zipLeafName.sha256"
$manifestObj = [PSCustomObject]@{
    # Host, verdict, and collection cap metadata
    Hostname         = $env:COMPUTERNAME
    AcquiredUtc      = (Get-Date).ToUniversalTime().ToString('o')
    SinceUtc         = $sinceUtc.ToString('o')
    TriageVerdict    = $triageOverallVerdict
    W3wpRunning      = $w3wpRunning
    MaxZipSizeMB     = $MaxZipSizeMB
    SizeCapReached   = $script:SizeCapReached
    # Artifact counts, sidecar filename, and per-step status array
    StagedFileCount  = $hashRows.Count
    ErrorCount       = $script:CollectionErrors.Count
    CompiledCount    = $compiledInventory.Count
    ZipSha256Sidecar = $zipSidecarLeaf
    CollectionStatus = $script:CollectionStatus.ToArray()
}
[System.IO.File]::WriteAllText($manifestJsonPath, ($manifestObj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))

# ---------------------------------------------------------------------------
# Step 7: Create .zip Archive & Cleanup Staging Directory
# ---------------------------------------------------------------------------
# Compress staging folder with .NET ZipFile (fast, avoids PS 5.1 Compress-Archive bugs), with fallback.
$zipSucceeded = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $resolvedZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $zipSucceeded = $true
} catch {
    try {
        # Fallback for environments where System.IO.Compression.FileSystem assembly load differs
        Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $resolvedZipPath -Force -ErrorAction Stop
        $zipSucceeded = $true
    } catch {
        Add-ErrorRecord -Category 'Archive' -Target $resolvedZipPath -ErrorMessage $_.Exception.Message
        Write-Output "[ERROR] Failed to create archive '$resolvedZipPath': $($_.Exception.Message)"
        exit 1
    }
}

# Remove temporary staging folder after successful compression unless -KeepStagingDir was requested.
if ($zipSucceeded -and -not $KeepStagingDir) {
    try {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    } catch {}
}

# Compute final .zip SHA-256 digest and write GNU-format .sha256 sidecar for post-download verification.
$zipBytes = (Get-Item -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue).Length
$zipMB = [Math]::Round(($zipBytes / 1MB), 3)
$zipSha256 = Get-SafeFileSha256 -Path $resolvedZipPath
$zipShaSidecarPath = "$resolvedZipPath.sha256"
if (-not [string]::IsNullOrWhiteSpace($zipSha256)) {
    try {
        [System.IO.File]::WriteAllText($zipShaSidecarPath, ("$zipSha256  $zipLeafName`n"), (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        Add-ErrorRecord -Category 'Archive' -Target $zipShaSidecarPath -ErrorMessage $_.Exception.Message
    }
}

# Print operator summary banner plus CRITICAL memory-dump reminder when w3wp.exe has compromise indicators.
Write-Output '------------------------------------------------------------------------'
Write-Output "AcquireStatus    : Success"
Write-Output "ZipPath          : $resolvedZipPath"
Write-Output "ZipSizeMB        : $zipMB ($zipBytes bytes)"
Write-Output "ZipSha256        : $zipSha256"
Write-Output "ZipSha256Sidecar : $zipShaSidecarPath"
Write-Output "LiveResponsePull : getfile `"$resolvedZipPath`""
Write-Output "FalconRtrPull    : get `"$resolvedZipPath`""
Write-Output "StagedFiles      : $($hashRows.Count) | CompiledInventoryRows: $($compiledInventory.Count) | Errors: $($script:CollectionErrors.Count)"
Write-Output "TriageVerdict    : $triageOverallVerdict"
# Warn responders not to recycle w3wp.exe or reboot until live memory is dumped on positive/probable hosts.
if ($w3wpRunning -and $hasCompromiseIndicator) {
    Write-Output "CRITICAL REMINDER: w3wp.exe is running on a host with compromise indicators (Checks 02-08). Capture w3wp.exe memory dump BEFORE recycling AppPools or rebooting!"
}
Write-Output "ElapsedSeconds   : $([Math]::Round($script:AcquireStopwatch.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

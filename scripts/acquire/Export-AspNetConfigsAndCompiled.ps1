<#
.SYNOPSIS
    Exports secret-redacted IIS/ASP.NET configuration files, a redacted <machineKey> audit JSON,
    and a full parsed Temporary ASP.NET Files .compiled XML inventory CSV into a compact .zip archive.

.DESCRIPTION
    READ-ONLY SOURCE EVIDENCE ACQUISITION SCRIPT (Windows PowerShell 5.1+ and PowerShell 7+).
    Designed for fast, low-bandwidth triage inside Microsoft Defender for Endpoint Live Response,
    CrowdStrike Falcon Real Time Response (RTR), or a local elevated PowerShell console during
    NemesIIS (CVE-2026-142748) investigations. Typical output size is under 1 MB.

    This script NEVER modifies IIS/ASP.NET configs, NEVER alters Temporary ASP.NET Files, and
    NEVER executes any compiled assembly or script. It reads source files via FileShare.ReadWrite
    and writes exclusively to a temporary staging folder, a final .zip archive, and a .sha256 sidecar.

    Step-by-step walkthrough of what this script reads and writes:
      1. Validates -SinceDate (UTC), creates a temporary staging folder under -OutputRoot, verifies
         -ZipPath is outside staging, prevents overwriting an existing .zip unless -Force is passed,
         and checks free disk space on the staging/output drives.
      2. Parses %SystemRoot%\System32\inetsrv\Config\applicationHost.config (no WebAdministration
         module required) to discover all IIS physical webroots (plus default wwwroot/RDWeb/WebApps
         and any -AdditionalWebRoots).
      3. Reads IIS configs (applicationHost.config, redirection.config), .NET v2.0/v4.0 32/64-bit
         machine.config + framework web.config, every discovered site web.config, and any external
         files referenced via configSource="..." or file="...".
         - Runs XML-aware + quote-paired regex secret redaction on every file before staging into
           config\<NN>_<filename> (replacing <machineKey> keys, connectionStrings, and credential
           appSettings with 12-char SHA-256 fingerprints).
         - If XML parsing fails AND secret markers are detected, withholds the raw file completely
           so plaintext secrets are NEVER leaked into the archive.
         - Writes config\ConfigAudit.json summarizing redacted <machineKey> fingerprints/algorithms
           and original UTC timestamps for every audited config file.
      4. Enumerates Temporary ASP.NET Files across 32/64-bit .NET v2.0/v4.0 plus any custom
         <compilation tempDirectory="..."> paths found in configs. Decodes every .compiled file
         across UTF-8/UTF-16LE/UTF-16BE encodings, extracts <preserve> and <filedep> metadata,
         checks for VB CodeDOM breakout patterns and orphaned/outside-webroot dependencies, hashes
         paired App_Web_*.dll binaries, and writes temp_aspnet\CompiledFilesInventory.csv.
      5. Writes formula-safe UTF-8 manifests inside manifest\:
           - manifest\CollectionStatus.csv (status counts and any withheld malformed-XML notices)
           - manifest\CollectionErrors.csv (genuine I/O or ACL read errors)
           - manifest\FileHashes.csv       (SHA-256 digest, byte size, original source path & UTC times)
      6. Compresses the staging folder into <ZipPath> (default: <OutputRoot>\NemesIIS_ConfigsCompiled_<HOST>_<UTC>.zip),
         removes staging (unless -KeepStagingDir is passed), and writes a <ZipPath>.sha256 sidecar.

    Security & EDR/AV Safety:
      - Strictly read-only on source configs and Temporary ASP.NET Files; zero payload execution.
      - Zero outbound network calls and zero external PowerShell module imports.
      - Defense-in-depth secret redaction (XML DOM + quote-paired regex) AND fail-closed malformed-XML
        withholding ensure plaintext <machineKey> keys, passwords, and connection strings NEVER enter the zip.
      - CSV spreadsheet formula neutralization protects SOC analysts opening CompiledFilesInventory.csv
        or manifests in Excel.
      - Locked-file safe reading & hashing via FileShare.ReadWrite (no IIS disruption).
      - Disk-space precheck, -MaxZipSizeMB budget, zip-inside-staging guard, and non-clobbering
        collision handling (_1, _2, ... unless -Force).

.PARAMETER SinceDate
    ISO-8601 UTC cutoff used to flag recent (.compiled IsSinceCutoff=True) and orphaned Dec 8+
    source file dependencies. Default: '2026-12-08T00:00:00Z'.

.PARAMETER OutputRoot
    Base directory where the temporary staging folder and default .zip archive are created.
    Default: '$env:SystemRoot\Temp\NemesIIS_IR' (C:\Windows\Temp\NemesIIS_IR).

.PARAMETER ZipPath
    Optional explicit destination path for the .zip archive (must not be inside staging).
    Default: '<OutputRoot>\NemesIIS_ConfigsCompiled_<COMPUTERNAME>_<UTCSTAMP>.zip'.

.PARAMETER MaxZipSizeMB
    Maximum staged payload budget in megabytes (minimum 10 MB; disk precheck requires at least
    max(20, MaxZipSizeMB) MB). Default: 50.

.PARAMETER KeepStagingDir
    When set, keeps the temporary staging directory on disk after creating the .zip archive.

.PARAMETER Force
    When set, overwrites an existing file at -ZipPath instead of appending _1, _2, ...

.PARAMETER AdditionalWebRoots
    Optional extra IIS physical webroot paths to audit for web.config and correlate with ASP.NET
    compiled (<filedep>) paths (supports arrays or comma-separated strings).

.PARAMETER OverrideTempAspNetDirs
    Optional override list (primarily for offline testing). Scans ONLY these folders for
    Temporary ASP.NET Files instead of default Framework paths + custom tempDirectory paths.

.PARAMETER OverrideWebRoots
    Optional override list (primarily for offline testing). Audits ONLY these webroots instead of
    auto-discovered IIS virtual directories and defaults.

.PARAMETER OverrideApplicationHostConfig
    Optional explicit path to an alternate applicationHost.config for offline verification.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Export-AspNetConfigsAndCompiled.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # CrowdStrike Falcon RTR (uploaded to Cloud Scripts):
    runscript -CloudFile="Export-AspNetConfigsAndCompiled.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -AdditionalWebRoots D:\WebApps\Portal"

.EXAMPLE
    # Local elevated Windows PowerShell:
    .\Export-AspNetConfigsAndCompiled.ps1 -SinceDate 2026-12-08T00:00:00Z -ZipPath C:\Windows\Temp\NemesIIS_IR\configs_compiled.zip
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$OutputRoot = (Join-Path $env:SystemRoot 'Temp\NemesIIS_IR'),
    [string]$ZipPath,
    [int]$MaxZipSizeMB = 50,
    [switch]$KeepStagingDir,
    [switch]$Force,
    # Optional extra webroot paths and read-only offline testability overrides.
    [string[]]$AdditionalWebRoots,
    [string[]]$OverrideTempAspNetDirs,
    [string[]]$OverrideWebRoots,
    [string]$OverrideApplicationHostConfig
)

# Why: Continue on non-fatal I/O errors so one restricted folder never aborts collection;
# disable progress bars for crisp Live Response / Falcon RTR output.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Script-wide telemetry, manifest collectors, provenance map, and size-budget guards.
$script:AcquireStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:CollectionStatus = New-Object 'System.Collections.Generic.List[object]'
$script:CollectionErrors = New-Object 'System.Collections.Generic.List[object]'
$script:StagedBytes = [int64]0
# Enforce a 10 MB minimum budget floor even if a lower -MaxZipSizeMB value is supplied.
$script:MaxBytesBudget = [int64]([Math]::Max(10, $MaxZipSizeMB)) * 1MB
$script:MaxSingleArtifactBytes = [int64](25 * 1MB)
$script:SizeCapReached = $false
# Maps staged destination paths back to original source paths/timestamps for manifest\FileHashes.csv.
$script:SourceMetadataByDest = @{}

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
    # Why: Falcon RTR / Live Response frequently pass multiple paths inside a single comma-delimited string.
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
    # Record non-fatal errors in manifest\CollectionErrors.csv without noisy console stderr.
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
        # Open read-only with FileShare.ReadWrite so active IIS/ASP.NET config files never throw lock errors.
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
        # Skip empty or oversized files before allocating a byte buffer.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -eq 0) { return $null }
        if ($fi.Length -gt $MaxBytes) {
            Add-StatusRecord -Category 'ReadSkip' -Target $Path -Status 'SkippedSizeCap' -Count 1 -Detail ("Length=$($fi.Length) > MaxBytes=$MaxBytes")
            return $null
        }
        # Why: FileShare.ReadWrite lets us inspect live .compiled and preStartInitList.web files safely.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] $fi.Length
        $offset = 0
        # Loop until the full file buffer is read (Stream.Read may return partial chunks).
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
        # Hash via FileShare.ReadWrite so locked App_Web_*.dll assemblies hash without sharing violations.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        # Release native handles explicitly in Windows PowerShell 5.1.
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
    # Preserve unset markers and ASP.NET AutoGenerate directives (which contain no secret material).
    if ([string]::IsNullOrWhiteSpace($Value)) { return '[UNSET]' }
    if ($Value -match '(?i)AutoGenerate') { return $Value.Trim() }
    # Hash static secret values into a non-reversible 12-char SHA-256 tag so analysts can still spot
    # shared machineKeys across web-farm servers without exposing plaintext keys.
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
    # Pass 1 (Primary): Parse as strict XML DOM and redact all known ASP.NET/IIS secret elements in place.
    try {
        [xml]$doc = $ConfigText
        $xmlParsed = $true
        # Redact <machineKey validationKey="..." decryptionKey="..." /> to 12-char SHA-256 fingerprints.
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
        # Redact <appSettings><add key="..." value="..." /> whenever the key name suggests a secret or token.
        foreach ($as in $doc.SelectNodes('//appSettings/add[@key and @value]')) {
            if ($as.GetAttribute('key') -match '(?i)(password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)') {
                $as.SetAttribute('value', (Get-RedactedKeyFingerprint -Value $as.GetAttribute('value')))
            }
        }
        # Redact inline passwords in Forms Auth, impersonation <identity>, and SMTP <mailSettings>.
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
        # Re-serialize the scrubbed XML DOM cleanly with indentation.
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

    # Pass 2 (Defense-in-depth): Quote-paired regex sweep over serialized/raw text to catch XML comments,
    # custom sections, or non-standard attribute placements missed by XPath rules above.
    # Rule A: validationKey / decryptionKey / connectionString attributes (double or single quoted).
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
    # Rule B: <add key="<secret-name>" value="..." /> (key before value).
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
    # Rule C (Order-independent appSettings fallback): handle value="..." appearing before key="...".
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
    # Rule D: Catch any remaining inline Password=... or Pwd=... pairs (quoted or unquoted).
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

    # Pass 3 (Fail-closed safety gate): If XML parse failed and the config appears to contain ANY secret
    # section, key, or password attribute, withhold the raw file entirely rather than risking partial regex leakage.
    $hasAnySecretIndicator = ($ConfigText -match '(?is)<(?:machineKey|connectionStrings|mailSettings|applicationSettings)\b') -or
        ($ConfigText -match '(?is)\b(?:validationKey|decryptionKey|connectionString)\s*=') -or
        ($ConfigText -match '(?is)<(?:credentials|user|identity|network)\b[^>]*\bpassword\s*=') -or
        ($ConfigText -match '(?is)<add\b[^>]*\bkey\s*=\s*["''][^"'']*(?:password|pwd|secret|token|apikey|api_key|privatekey|signingkey|conn|machinekey|credential)')
    $safeToStage = $xmlParsed -or (-not $hasAnySecretIndicator)
    return [PSCustomObject]@{ RedactedText = $workText; SafeToStageRaw = $safeToStage }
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
        # Detect BOM-less UTF-16LE / UTF-16BE by checking alternating NUL bytes on ASCII XML headers.
        if ($RawBytes.Length -ge 4 -and -not ($RawBytes[0] -eq 0xFF -and $RawBytes[1] -eq 0xFE) -and -not ($RawBytes[0] -eq 0xFE -and $RawBytes[1] -eq 0xFF) -and -not ($RawBytes[0] -eq 0xEF -and $RawBytes[1] -eq 0xBB -and $RawBytes[2] -eq 0xBF)) {
            if ($RawBytes[1] -eq 0x00 -and $RawBytes[3] -eq 0x00) {
                return [System.Text.Encoding]::Unicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
            if ($RawBytes[0] -eq 0x00 -and $RawBytes[2] -eq 0x00) {
                return [System.Text.Encoding]::BigEndianUnicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
        }
        # Otherwise let StreamReader auto-detect UTF-8/UTF-16 BOMs and strip any leading BOM character.
        $sr = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd().TrimStart([char]0xFEFF)
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $ms) { try { $ms.Dispose() } catch {} }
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
    # Return empty list if root folder is blank or does not exist.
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
            # Enumerate files in the current directory and filter by case-insensitive suffix when provided.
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
            # Push child folders onto stack up to MaxDepth.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $di.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Log genuine AccessDenied in CollectionErrors.csv without emitting red console errors
            Add-ErrorRecord -Category $Category -Target $curr.Path -ErrorMessage 'AccessDenied enumerating directory'
        } catch {
            # Capture other transient directory errors without stopping remaining folders.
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
    # Pre-initialize return object so non-IIS servers return clean empty lists.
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
    # Read with FileShare.ReadWrite (15 MB cap) so live IIS config reads never fail on locks.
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
            # Extract every physical virtual directory path to audit site web.config files and .compiled roots.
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
            # Inspect every string column in the row and escape spreadsheet formula prefixes.
            foreach ($p in $r.PSObject.Properties) {
                $val = $p.Value
                if ($val -is [string] -and $val.Length -gt 0) {
                    # Prefix risky leading formula characters with a single quote while preserving negative numbers.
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
        # Emit header-only CSV when zero rows are collected so parsers always see expected columns.
        $headerLine = ($Headers | ForEach-Object { "`"$_`"" }) -join ','
        [System.IO.File]::WriteAllText($Path, ($headerLine + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
    }
}

# ---------------------------------------------------------------------------
# Step 1: Validate -SinceDate, Staging Layout, Zip Collisions & Free Disk Space
# ---------------------------------------------------------------------------
# Parse -SinceDate strictly as UTC before creating staging folders on disk.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}

# Create OutputRoot (expanding env vars) and construct a unique UTC-stamped staging directory.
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

# Resolve both staging directory and target .zip path to full canonical paths.
$stagingName = "NemesIIS_ConfigsCompiled_$($env:COMPUTERNAME)_$utcStamp"
$stagingDir = [System.IO.Path]::GetFullPath((Join-Path $expandedOutputRoot $stagingName))

$defaultZipPath = Join-Path $expandedOutputRoot "$stagingName.zip"
$targetZipRaw = if ([string]::IsNullOrWhiteSpace($ZipPath)) { $defaultZipPath } else { [Environment]::ExpandEnvironmentVariables($ZipPath) }
$resolvedZipPath = [System.IO.Path]::GetFullPath($targetZipRaw)

# Ensure ZipPath is NOT inside staging directory (prevents recursive self-archiving).
$stagingPrefix = $stagingDir.TrimEnd('\') + '\'
if ($resolvedZipPath.StartsWith($stagingPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Output "[ERROR] ZipPath '$resolvedZipPath' must NOT be inside staging directory '$stagingDir'."
    exit 1
}

# Ensure destination parent directory for the output .zip exists.
$zipParentDir = Split-Path -Parent $resolvedZipPath
if (-not [string]::IsNullOrWhiteSpace($zipParentDir) -and -not (Test-Path -LiteralPath $zipParentDir -ErrorAction SilentlyContinue)) {
    try { New-Item -ItemType Directory -Path $zipParentDir -Force -ErrorAction Stop | Out-Null } catch {
        Write-Output "[ERROR] Cannot create ZipPath parent directory '$zipParentDir': $($_.Exception.Message)"
        exit 1
    }
}

# Prevent silent overwrite unless -Force is passed; otherwise append _1, _2, ... to preserve prior archives.
if (Test-Path -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue) {
    if ($Force) {
        try { Remove-Item -LiteralPath $resolvedZipPath -Force -ErrorAction Stop } catch {
            Write-Output "[ERROR] Cannot overwrite existing '$resolvedZipPath': $($_.Exception.Message)"
            exit 1
        }
    } else {
        # Without -Force, append _1, _2, ... so prior config/compiled exports are never clobbered.
        $baseNoExt = [System.IO.Path]::Combine($zipParentDir, [System.IO.Path]::GetFileNameWithoutExtension($resolvedZipPath))
        $idx = 1
        while (Test-Path -LiteralPath "${baseNoExt}_$idx.zip" -ErrorAction SilentlyContinue) { $idx++ }
        $resolvedZipPath = "${baseNoExt}_$idx.zip"
    }
}

# Free-disk-space precheck on staging and target drives so collection cannot fill a server volume.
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

# Create staged folder structure: config\, temp_aspnet\, and manifest\.
foreach ($sub in @('config', 'temp_aspnet', 'manifest')) {
    New-Item -ItemType Directory -Path (Join-Path $stagingDir $sub) -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Output "NemesIIS Redacted Config & .compiled XML Export Started"
Write-Output "Host: $env:COMPUTERNAME | SinceUtc: $($sinceUtc.ToString('o')) | MaxZipSizeMB: $MaxZipSizeMB"

# ---------------------------------------------------------------------------
# Step 2: Discover IIS Webroots & Export Secret-Redacted Configs + Audit JSON
# ---------------------------------------------------------------------------
# Normalize optional comma-separated arguments and parse IIS applicationHost.config.
$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$tempAspOverList   = Resolve-CommaSeparatedList -InputValues $OverrideTempAspNetDirs
$webOverList       = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots
$appHostInfo       = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig

# Assemble deduplicated physical webroot list (explicit override takes precedence over auto-discovery).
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
    # Append any analyst-supplied -AdditionalWebRoots paths.
    foreach ($r in $extraWebRootsList) { if ($seenWr.Add($r)) { $webRootsAll.Add($r) } }
}

$configAuditItems = New-Object 'System.Collections.Generic.List[object]'
$configsToCopyOnly = New-Object 'System.Collections.Generic.List[string]'
# Copy redacted applicationHost.config + redirection.config for site/AppPool forensics (do NOT search applicationHost.config for <machineKey>)
if ($appHostInfo.Exists) { $configsToCopyOnly.Add($appHostInfo.ConfigPath) }
$redirCfg = Join-Path $env:SystemRoot 'System32\inetsrv\Config\redirection.config'
if (Test-Path -LiteralPath $redirCfg -ErrorAction SilentlyContinue) { $configsToCopyOnly.Add($redirCfg) }

# Enumerate all .NET v4.0 and v2.0 (32/64-bit) machine/web configs plus each discovered site web.config.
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

# Stage redacted copies of IIS server configs (applicationHost.config / redirection.config), withholding malformed XML.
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
    # Write redacted text as UTF-8 (no BOM) and record original source timestamps for provenance.
    try {
        [System.IO.File]::WriteAllText($destCfg, $redRes.RedactedText, (New-Object System.Text.UTF8Encoding($false)))
        if ($null -ne $cfgFi) {
            # Preserve source path and original UTC timestamps for manifest\FileHashes.csv.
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

# Redact and stage each .NET/site/external config file, then record redacted <machineKey> metadata in ConfigAudit.json.
foreach ($cp in $expandedConfigList) {
    $rawCfg = Read-TextFileShared -Path $cp
    if ($null -eq $rawCfg) { continue }
    $cfgFi = Get-Item -LiteralPath $cp -ErrorAction SilentlyContinue
    $cfgIdx++
    $redRes = Protect-ConfigSecretText -ConfigText $rawCfg
    $safeName = ("{0:D2}_{1}" -f $cfgIdx, (Split-Path -Leaf $cp))
    $destCfg = Join-Path $stagingDir ("config\$safeName")
    $stagedCopyLabel = ''
    # Fail closed: only write the redacted config copy if XML parsed cleanly or contains zero secret markers.
    if ($redRes.SafeToStageRaw) {
        try {
            [System.IO.File]::WriteAllText($destCfg, $redRes.RedactedText, (New-Object System.Text.UTF8Encoding($false)))
            $stagedCopyLabel = "config\$safeName"
            if ($null -ne $cfgFi) {
                # Record source provenance and mirror original UTC creation/write times onto the staged copy.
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

    # Extract redacted <machineKey> algorithm and SHA-256 fingerprint metadata (following external configSource if set).
    $hasExplicitMk = $false
    $valFp = '[UNSET]'; $decFp = '[UNSET]'; $valAlg = ''; $decAlg = ''
    try {
        [xml]$cxml = $rawCfg
        $mkNodes = $cxml.SelectNodes('//machineKey')
        foreach ($mk in $mkNodes) {
            $cs = [string]$mk.GetAttribute('configSource')
            $targetNode = $mk
            # Follow external <machineKey configSource="..."/> files so fingerprints reflect the real active keys.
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
            # Replace plaintext key values with 12-char SHA-256 fingerprints before storing in audit JSON.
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

# Serialize the redacted configuration audit inventory to config\ConfigAudit.json.
$configAuditPath = Join-Path $stagingDir 'config\ConfigAudit.json'
$configAuditJson = ConvertTo-Json -InputObject @($configAuditItems.ToArray()) -Depth 4
[System.IO.File]::WriteAllText($configAuditPath, $configAuditJson, (New-Object System.Text.UTF8Encoding($false)))
Add-StatusRecord -Category 'Config' -Target 'IIS_And_DotNet_Configs' -Status 'Completed' -Count $configAuditItems.Count -Detail 'Redacted copies + ConfigAudit.json'


# ---------------------------------------------------------------------------
# Step 3: Enumerate Temporary ASP.NET Files & Build CompiledFilesInventory.csv
# ---------------------------------------------------------------------------
# Discover all 32/64-bit .NET v2.0/v4.0 Temporary ASP.NET Files paths plus custom <compilation tempDirectory>.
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

    # Inspect preStartInitList.web without timestamp FPs; flag only when suspicious assemblies/drop paths appear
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

    # Parse every .compiled XML metadata file across this Temporary ASP.NET Files tree.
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
            # Fallback regex extraction when a NemesIIS CodeDOM payload injects malformed XML characters.
            if ($decodedXmlText -match 'virtualPath="([^"]*)"') { $virtualPath = $Matches[1] }
            if ($decodedXmlText -match 'assembly="([^"]*)"') { $assemblyName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match 'type="([^"]*)"') { $typeName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match '\bhash="([^"]*)"') { $hashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            if ($decodedXmlText -match '\bfilehash="([^"]*)"') { $fileHashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
            foreach ($fm in [System.Text.RegularExpressions.Regex]::Matches($decodedXmlText, '<filedep\s+name="([^"]+)"')) {
                $fileDeps.Add([System.Net.WebUtility]::HtmlDecode($fm.Groups[1].Value))
            }
        }

        # Decode HTML entities in virtualPath and evaluate CodeDOM breakout indicators.
        $decodedVp = [System.Net.WebUtility]::HtmlDecode($virtualPath)
        $isRecent = ($cf.CreationTimeUtc -ge $sinceUtc -or $cf.LastWriteTimeUtc -ge $sinceUtc)
        $isBreakout = ($combinedText -match $breakoutKeywordsRegex) -or ($decodedVp -match $breakoutQuoteLineRegex) -or ($combinedText -match $breakoutQuoteLineRegex)

        # Correlate each .compiled artifact against IIS webroots and flag orphaned Dec 8+ source dependencies
        $anomalousDep = $false; $missingDep = $false; $outsideRoot = $false
        foreach ($dep in $fileDeps) {
            # Flag classic CVE-2026-142748 traversal / cookieless session (X(...)) / WinSxS dependency strings.
            if ($dep -match '(?i)(WinSxS|aspnet_webadmin|\(X\(|\.\.\\|/\.\.)') {
                $anomalousDep = $true
            }
            if ($dep -match '^[A-Za-z]:\\') {
                # Check whether absolute source path sits inside a legitimate IIS webroot.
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
                # Flag orphaned compiled handlers whose original .aspx/.ashx/.asmx file was deleted from disk.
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

# Export formula-safe CompiledFilesInventory.csv and update cumulative staged-bytes budget.
$compiledCsvPath = Join-Path $stagingDir 'temp_aspnet\CompiledFilesInventory.csv'
$compiledHeaders = @('FilePath','CompiledFilePath','LastWriteTimeUtc','CreationTimeUtc','IsSinceCutoff','VirtualPath','Assembly','AssemblyDllExists','AssemblySha256','ReferencedDllPath','ReferencedDllExists','ReferencedDllSha256','Type','Hash','FileHash','FileDeps','AnyFileDepMissing','MissingFileDeps','Classification','Reason')
Write-Utf8Csv -Rows $compiledInventory.ToArray() -Path $compiledCsvPath -Headers $compiledHeaders
if (Test-Path -LiteralPath $compiledCsvPath) {
    $script:StagedBytes += (Get-Item -LiteralPath $compiledCsvPath).Length
    if ($script:StagedBytes -ge $script:MaxBytesBudget) { $script:SizeCapReached = $true }
}
Add-StatusRecord -Category 'TempAspNet' -Target 'CompiledFilesInventory.csv' -Status 'Completed' -Count $compiledInventory.Count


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

# Compress staging folder with .NET ZipFile (fast, PS 5.1 safe), falling back to Compress-Archive.
$zipSucceeded = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $resolvedZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $zipSucceeded = $true
} catch {
    # Fallback to Compress-Archive if System.IO.Compression.FileSystem fails to load.
    try {
        Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $resolvedZipPath -Force -ErrorAction Stop
        $zipSucceeded = $true
    } catch {
        Write-Output "[ERROR] Failed to create archive '$resolvedZipPath': $($_.Exception.Message)"
        exit 1
    }
}

# Remove temporary staging folder after successful compression unless -KeepStagingDir was passed.
if ($zipSucceeded -and -not $KeepStagingDir) {
    try { Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

# Compute final .zip SHA-256 digest and write GNU-format .sha256 sidecar for transfer integrity verification.
$zipLeafName = Split-Path -Leaf $resolvedZipPath
$zipBytes = (Get-Item -LiteralPath $resolvedZipPath -ErrorAction SilentlyContinue).Length
$zipMB = [Math]::Round(($zipBytes / 1MB), 3)
$zipSha256 = Get-SafeFileSha256 -Path $resolvedZipPath
$zipShaSidecarPath = "$resolvedZipPath.sha256"
if (-not [string]::IsNullOrWhiteSpace($zipSha256)) {
    try { [System.IO.File]::WriteAllText($zipShaSidecarPath, ("$zipSha256  $zipLeafName`n"), (New-Object System.Text.UTF8Encoding($false))) } catch {}
}

# Print parseable summary banner for Live Response / Falcon RTR operators.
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

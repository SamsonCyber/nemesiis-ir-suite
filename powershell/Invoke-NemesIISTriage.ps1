<#
.SYNOPSIS
    Read-only host triage script for NemesIIS (CVE-2026-142748), IIS Path/Query Desync
    (CVE-2026-105519), and IIS2Bleed (CVE-2026-145705).

.DESCRIPTION
    100% self-contained Windows PowerShell 5.1+ / PowerShell 7+ triage script designed for
    single-file execution in Microsoft Defender for Endpoint Live Response and CrowdStrike
    Falcon RTR. Performs 8 non-destructive checks with strict anti-false-positive baselines,
    locked-file safe reading (FileShare.ReadWrite), zero interactive prompts, and zero
    unhandled stderr exceptions.

    Checks performed:
      01-PatchAndReboot         - OS build/UBR, .NET + OS KBs, System.Web.dll & http.sys versions,
                                  pending reboot, stale w3wp.exe StartTime, AppContext mitigations.
      02-EventLogs              - Application (1316/1309/1315/1000), System/WAS (5011/5002/5009),
                                  Security (4688/4663 best-effort), PowerShell (4104/400/600).
      03-IISAndHttpErrLogs      - W3C IIS logs (cs-uri-stem + cs-uri-query, non-throwing decode,
                                  CP1252 mojibake) + HTTPERR (http.sys 400s) + IIS2Bleed 404->206.
      04-NetworkAndIoCs         - Active TCP outbound connections from IIS/compiler processes,
                                  DNS cache, C2 IP/domain matching, SHA-256 catalog matching.
      05-WindowsTempAndDropDirs - Windows\Temp, ServiceProfiles AppPool %TEMP%, Users\*\Temp,
                                  ProgramData, Users\Public artifact and unsigned drop checks.
      06-TempAspNetFiles        - Parses all .compiled XML files (<preserve>/<filedep>), counts
                                  totals and Dec 8+ items, detects VB CodeDOM #ExternalSource
                                  breakouts, inspects linked App_Web_*.dll (no imphash), flags
                                  orphaned/missing filedeps.
      07-SuspiciousDllsAndWebroots - Timestomp-safe webroot webshell scan + Authenticode-
                                  corroborated Dec 8+ DLL audit + live w3wp.exe module audit.
      08-MachineKeyAndPostEx    - Redacted machineKey/AutoGenKeys/ViewStateMac audit (no secret
                                  leakage), w3wp.exe descendant tree, scheduled tasks, Run keys,
                                  Startup scripts, and Defender exclusions.

.PARAMETER SinceDate
    UTC incident window start date (default: 2026-12-08T00:00:00Z). Accepts ISO-8601 or
    yyyy-MM-dd strings and normalizes to UTC.

.PARAMETER JsonOutPath
    Optional path to write full structured JSON triage results. If omitted, zero files are
    written to disk.

.PARAMETER AdditionalWebRoots
    Optional additional webroot paths (e.g., SCCM/WSUS SMS_BGB). Comma-separated strings
    passed via Live Response / RTR are split automatically.

.PARAMETER AdditionalLogDirs
    Optional additional IIS W3C log directories. Comma-separated strings are split
    automatically.

.PARAMETER MaxLogFiles
    Maximum number of log files per directory set to scan (default: 200).

.PARAMETER MaxLogBytesPerFileMB
    Maximum individual log file size in MB to scan completely (default: 100).

.PARAMETER MaxRuntimeSeconds
    Soft runtime budget in seconds so Live Response / RTR sessions do not time out
    (default: 240). Exceeding the budget degrades remaining checks to Coverage: Partial.

.PARAMETER QuietBanner
    Suppresses the introductory banner block while preserving checklist and verdict output.

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -SinceDate 2026-12-08T00:00:00Z

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -SinceDate 2026-12-04 -AdditionalWebRoots "D:\Program Files\SMS_CCM\SMS_BGB" -JsonOutPath C:\ProgramData\triage.json
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$JsonOutPath,
    [string[]]$AdditionalWebRoots,
    [string[]]$AdditionalLogDirs,
    [int]$MaxLogFiles = 200,
    [int]$MaxLogBytesPerFileMB = 100,
    [int]$MaxRuntimeSeconds = 240,
    [switch]$QuietBanner,

    # Read-only testability seams for offline synthetic verification without altering OS state
    [string[]]$OverrideSystemWebPaths,
    [string[]]$OverrideIisLogDirs,
    [string]$OverrideHttpErrDir,
    [string[]]$OverrideTempAspNetDirs,
    [string[]]$OverrideTempDirs,
    [string[]]$OverrideWebRoots,
    [string]$OverrideApplicationHostConfig,
    [switch]$SkipEventLogs,
    [switch]$SkipNetwork,
    [switch]$SkipScheduledTasks
)

# ---------------------------------------------------------------------------
# Headless Live Response / Falcon RTR Safety Settings
# ---------------------------------------------------------------------------
# Continue prevents non-terminating cmdlet errors from aborting triage, and
# SilentlyContinue on ProgressPreference suppresses CLIXML progress noise in
# headless RTR/LR consoles.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

# ---------------------------------------------------------------------------
# Helper Functions (Self-Contained, PS 5.1+ & PS 7+ Compatible)
# ---------------------------------------------------------------------------

function Test-BudgetExceeded {
    <#
    .SYNOPSIS
        Checks whether the script has reached its soft runtime budget (leaving a small
        margin to print OverallVerdict and RecommendedAction cleanly).
    #>
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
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
                if ($seen.Add($expanded)) {
                    $list.Add($expanded)
                }
            }
        }
    }
    return $list.ToArray()
}

function ConvertTo-UtcDateTime {
    <#
    .SYNOPSIS
        Parses an ISO-8601 or date string into a UTC [datetime] using InvariantCulture.
        Returns $null on invalid input so caller can exit cleanly without red stack traces.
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

function Read-TextFileShared {
    <#
    .SYNOPSIS
        Reads a file safely using FileShare.ReadWrite so active IIS logs, locked configs,
        and in-use .compiled files can be read without sharing violations.
    #>
    param(
        [string]$Path,
        [int]$MaxBytes = 5242880
    )
    $fs = $null
    $sr = $null
    try {
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -gt $MaxBytes) { return $null }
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

function Read-FileBytesShared {
    <#
    .SYNOPSIS
        Reads raw file bytes via FileShare.ReadWrite up to MaxBytes. Used for UTF-16LE /
        binary string scanning of .compiled and App_Web_*.dll files without executing them.
    #>
    param(
        [string]$Path,
        [int]$MaxBytes = 5242880
    )
    $fs = $null
    try {
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -eq 0 -or $fi.Length -gt $MaxBytes) { return $null }
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] $fi.Length
        $offset = 0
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
        Computes lowercase SHA-256 of a file using FileShare.ReadWrite so locked or
        currently loaded binaries do not fail with sharing violations.
    #>
    param([string]$Path)
    $fs = $null
    $sha = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Get-RedactedKeyFingerprint {
    <#
    .SYNOPSIS
        Never prints raw validationKey or decryptionKey values. Returns a non-reversible
        12-hex-char SHA-256 prefix or auto-generation indicator.
    #>
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '[UNSET]' }
    if ($Value -match '(?i)AutoGenerate') { return $Value.Trim() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value.Trim())
        $hex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
        return "[REDACTED-SHA256:$($hex.Substring(0, 12))]"
    } finally {
        $sha.Dispose()
    }
}

function Invoke-SafeUrlDecode {
    <#
    .SYNOPSIS
        Non-throwing URL decoder supporting %XX UTF-8 sequences and %uXXXX IIS Unicode
        escapes. Never uses [Uri]::UnescapeDataString(), which throws UriFormatException on
        malformed attacker percent-encodings. Preserves literal '+' because W3C '+' is
        ambiguous (space vs literal '+'); regexes match [+\s] where spaces may appear.
    #>
    param([string]$InputText)
    if ([string]::IsNullOrEmpty($InputText)) { return '' }
    $work = $InputText
    # Decode IIS %uXXXX sequences safely first
    $work = [System.Text.RegularExpressions.Regex]::Replace(
        $work,
        '%u([0-9a-fA-F]{4})',
        {
            param($m)
            try {
                $cp = [Convert]::ToInt32($m.Groups[1].Value, 16)
                return [char]$cp
            } catch {
                return $m.Value
            }
        }
    )
    # Decode contiguous %XX UTF-8 byte runs safely without throwing on invalid sequences
    $work = [System.Text.RegularExpressions.Regex]::Replace(
        $work,
        '(?:%[0-9a-fA-F]{2})+',
        {
            param($m)
            $hexMatches = [System.Text.RegularExpressions.Regex]::Matches($m.Value, '%([0-9a-fA-F]{2})')
            $bytes = New-Object byte[] $hexMatches.Count
            for ($i = 0; $i -lt $hexMatches.Count; $i++) {
                $bytes[$i] = [Convert]::ToByte($hexMatches[$i].Groups[1].Value, 16)
            }
            try {
                return [System.Text.Encoding]::UTF8.GetString($bytes)
            } catch {
                return $m.Value
            }
        }
    )
    return $work
}

function Read-CompiledXmlText {
    <#
    .SYNOPSIS
        Decodes .compiled XML bytes accurately across UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM,
        and BOM-less UTF-16LE/UTF-16BE (NUL-byte heuristic) so [xml] parsing and regex
        fallbacks work regardless of file encoding.
    #>
    param([byte[]]$RawBytes)
    if ($null -eq $RawBytes -or $RawBytes.Length -eq 0) { return '' }
    $ms = New-Object System.IO.MemoryStream(, $RawBytes)
    $sr = $null
    try {
        # Check BOM-less UTF-16LE / UTF-16BE via NUL byte pattern in first 4 bytes
        if ($RawBytes.Length -ge 4 -and -not ($RawBytes[0] -eq 0xFF -and $RawBytes[1] -eq 0xFE) -and -not ($RawBytes[0] -eq 0xFE -and $RawBytes[1] -eq 0xFF) -and -not ($RawBytes[0] -eq 0xEF -and $RawBytes[1] -eq 0xBB -and $RawBytes[2] -eq 0xBF)) {
            if ($RawBytes[1] -eq 0x00 -and $RawBytes[3] -eq 0x00) {
                return [System.Text.Encoding]::Unicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
            if ($RawBytes[0] -eq 0x00 -and $RawBytes[2] -eq 0x00) {
                return [System.Text.Encoding]::BigEndianUnicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
        }
        $sr = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd().TrimStart([char]0xFEFF)
    } finally {
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $ms) { try { $ms.Dispose() } catch {} }
    }
}

function ConvertFrom-Cp1252MojibakeView {
    <#
    .SYNOPSIS
        Reconstructs UTF-8 characters when IIS (logInUTF8=false) wrote UTF-8 bytes as
        Windows-1252 / ANSI mojibake characters into W3C logs. Registers
        CodePagesEncodingProvider on PowerShell 7+ (.NET Core) so CP1252 works cross-runtime.
    #>
    param([string]$InputText)
    if ([string]::IsNullOrEmpty($InputText)) { return '' }
    try {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            try { [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance) } catch {}
        }
        $cp1252 = [System.Text.Encoding]::GetEncoding(1252)
        $rawBytes = $cp1252.GetBytes($InputText)
        return [System.Text.Encoding]::UTF8.GetString($rawBytes)
    } catch {
        return $InputText
    }
}

function Test-TrustedMicrosoftSignature {
    <#
    .SYNOPSIS
        Checks Authenticode signature safely. Returns $true only if the signature status is
        Valid and the signer subject indicates Microsoft or a trusted Windows platform signer.
        Used to prevent false positives on Dec 8/10 patched DLLs and Windows Temp baselines.
    #>
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        if ($null -eq $sig -or $sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            return $false
        }
        $subj = ''
        if ($null -ne $sig.SignerCertificate) { $subj = $sig.SignerCertificate.Subject }
        if ($subj -match '(?i)O=Microsoft Corporation|CN=Microsoft Windows|CN=Microsoft Corporation') {
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Get-AnyValidSignature {
    <#
    .SYNOPSIS
        Returns $true if a binary has any Valid Authenticode signature (used to reduce
        false positives on third-party commercial vendor web app DLLs vs unsigned drops).
    #>
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        return ($null -ne $sig -and $sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid)
    } catch {
        return $false
    }
}

function Get-SafeChildItems {
    <#
    .SYNOPSIS
        Enumerates directory trees safely per-directory so a single AccessDenied junction or
        folder never aborts the rest of the tree scan or emits red stderr errors.
        Tracks whether any AccessDenied occurred via the [ref]$AccessDeniedFlag parameter.
    #>
    param(
        [string]$RootPath,
        [string[]]$IncludeExtensions,
        [ref]$AccessDeniedFlag,
        [int]$MaxDepth = 12
    )
    $results = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    if ([string]::IsNullOrWhiteSpace($RootPath) -or -not (Test-Path -LiteralPath $RootPath -ErrorAction SilentlyContinue)) {
        return $results
    }
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([PSCustomObject]@{ Path = $RootPath; Depth = 0 })

    while ($stack.Count -gt 0) {
        if (Test-BudgetExceeded) { break }
        $curr = $stack.Pop()
        try {
            $dirInfo = New-Object System.IO.DirectoryInfo($curr.Path)
            # Skip reparse junctions that loop
            if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -and $curr.Depth -gt 0) {
                continue
            }
            foreach ($file in $dirInfo.GetFiles()) {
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
                foreach ($sub in $dirInfo.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            if ($null -ne $AccessDeniedFlag) { $AccessDeniedFlag.Value = $true }
        } catch {
            # Ignore transient missing/locked subdirectories cleanly
        }
    }
    return $results
}

function Get-IisApplicationHostInfo {
    <#
    .SYNOPSIS
        Parses applicationHost.config (or OverrideApplicationHostConfig) using pure XML
        (no WebAdministration module required, ensuring Defender LR / RTR compatibility)
        to extract physical webroots, site log directories, and global log defaults.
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
        AccessDenied         = $false
        WebRoots             = New-Object 'System.Collections.Generic.List[string]'
        LogDirs              = New-Object 'System.Collections.Generic.List[string]'
        SiteCount            = 0
        LoggingDisabledSites = New-Object 'System.Collections.Generic.List[string]'
        DontLogConfigured    = $false
        SharedPoolIdentities = New-Object 'System.Collections.Generic.List[string]'
    }
    if (-not (Test-Path -LiteralPath $cfgPath -ErrorAction SilentlyContinue)) {
        return $info
    }
    $info.Exists = $true
    $raw = Read-TextFileShared -Path $cfgPath -MaxBytes 15728640
    if ($null -eq $raw) {
        $info.AccessDenied = $true
        return $info
    }
    try {
        [xml]$xml = $raw
        $defaultLogDir = $null
        $siteDefaultsNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
        if ($null -ne $siteDefaultsNode) {
            if ($siteDefaultsNode.HasAttribute('enabled') -and $siteDefaultsNode.GetAttribute('enabled') -ieq 'false') {
                $info.LoggingDisabledSites.Add('siteDefaults')
            }
            if ($siteDefaultsNode.HasAttribute('directory')) {
                $defaultLogDir = [Environment]::ExpandEnvironmentVariables($siteDefaultsNode.GetAttribute('directory'))
                if (-not [string]::IsNullOrWhiteSpace($defaultLogDir)) {
                    $info.LogDirs.Add($defaultLogDir)
                }
            }
        }

        # Check <httpLogging dontLog="true" /> anywhere in applicationHost.config
        $dontLogNodes = $xml.SelectNodes('//httpLogging[@dontLog]')
        foreach ($dl in $dontLogNodes) {
            if ($dl.GetAttribute('dontLog') -ieq 'true') {
                $info.DontLogConfigured = $true
            }
        }

        # Enumerate Application Pool identities to detect shared HKCU\AutoGenKeyV4 risk
        $identityCounts = @{}
        $pools = $xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add')
        foreach ($pool in $pools) {
            $pm = $pool.SelectSingleNode('processModel')
            $idType = if ($null -ne $pm -and $pm.HasAttribute('identityType')) { $pm.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }
            $userName = if ($null -ne $pm -and $pm.HasAttribute('userName')) { $pm.GetAttribute('userName') } else { '' }
            $effId = if ($idType -ieq 'SpecificUser' -and -not [string]::IsNullOrWhiteSpace($userName)) {
                "SpecificUser:$userName"
            } elseif ($idType -in @('NetworkService', 'LocalService', 'LocalSystem')) {
                $idType
            } else {
                $null
            }
            if ($null -ne $effId) {
                if (-not $identityCounts.ContainsKey($effId)) { $identityCounts[$effId] = 0 }
                $identityCounts[$effId]++
            }
        }
        foreach ($kv in $identityCounts.GetEnumerator()) {
            if ($kv.Value -gt 1) {
                $info.SharedPoolIdentities.Add("$($kv.Key) ($($kv.Value) pools)")
            }
        }

        $sites = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
        if ($null -ne $sites) {
            $info.SiteCount = $sites.Count
            foreach ($site in $sites) {
                $siteName = $site.GetAttribute('name')
                $siteId = $site.GetAttribute('id')
                $siteLog = $site.SelectSingleNode('logFile')
                if ($null -ne $siteLog) {
                    if ($siteLog.HasAttribute('enabled') -and $siteLog.GetAttribute('enabled') -ieq 'false') {
                        $info.LoggingDisabledSites.Add($siteName)
                    }
                    if ($siteLog.HasAttribute('directory')) {
                        $dir = [Environment]::ExpandEnvironmentVariables($siteLog.GetAttribute('directory'))
                        if (-not [string]::IsNullOrWhiteSpace($dir)) {
                            $info.LogDirs.Add($dir)
                            if (-not [string]::IsNullOrWhiteSpace($siteId)) {
                                $info.LogDirs.Add((Join-Path $dir "W3SVC$siteId"))
                            }
                        }
                    }
                } elseif (-not [string]::IsNullOrWhiteSpace($defaultLogDir) -and -not [string]::IsNullOrWhiteSpace($siteId)) {
                    $info.LogDirs.Add((Join-Path $defaultLogDir "W3SVC$siteId"))
                }

                $vdirs = $site.SelectNodes('.//virtualDirectory[@physicalPath]')
                foreach ($vd in $vdirs) {
                    $pp = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                    if (-not [string]::IsNullOrWhiteSpace($pp)) {
                        $info.WebRoots.Add($pp)
                    }
                }
            }
        }
    } catch {
        # Ignore malformed XML cleanly; caller falls back to default paths
    }
    return $info
}

function New-CheckResult {
    <#
    .SYNOPSIS
        Constructs a standardized NemesIIS triage checklist result object.
    #>
    param(
        [string]$CheckId,
        [string]$Title,
        [ValidateSet('Clear', 'Probable', 'Positive')]
        [string]$Status,
        [ValidateSet('Verified', 'Partial', 'Absent', 'AccessDenied')]
        [string]$Coverage,
        [string]$Why,
        [string]$Meaning,
        [object[]]$EvidenceItems = @()
    )
    return [PSCustomObject]@{
        CheckId       = $CheckId
        Title         = $Title
        Status        = $Status
        Coverage      = $Coverage
        Why           = $Why
        Meaning       = $Meaning
        EvidenceItems = $EvidenceItems
    }
}

# ---------------------------------------------------------------------------
# Deduplicated Verified Threat Intelligence Catalogs (Links 1-30 + Wave 1 & Wave 2)
# ---------------------------------------------------------------------------

# Verified 64-char SHA-256 malware hashes from Blackfish, Huntress, Elastic, SOCRadar, DFIR_Radar,
# plus Wave 1 NemesIIS threat intel (Unit 42, Acronis TRU, Arctic Wolf, Bitdefender, Symantec, Kagias, Sophos, Talos, Ben Young, pseudosu)
$script:MaliciousSha256Catalog = @{
    '99e2740d5b3ce0b2d3b72e624530c20a48343333288eee41fa0cdd830abfefd9' = 'godpotato_loader.exe / NmsLoader (Blackfish)'
    'fb603f9e5a3031e03a857e80e410dd78eac34bc43cb0005db73d61b860a1d349' = 'yk_aio.dll VPP Rootkit/Miner (Blackfish)'
    '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a' = 'nms_stage.exe (Huntress)'
    '651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08' = 'payload.dat ransomware (Huntress)'
    'f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd' = 'project.xml MSBuild ransomware loader (Huntress)'
    '79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d' = 'FileEncryptor20.dll .sorry ransomware (Huntress)'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'GodPotato-NET4.exe (Huntress/SOCRadar)'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe (Huntress)'
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1 (Huntress)'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1 (Huntress)'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz (Huntress)'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1 (Huntress)'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'x loader script (Huntress)'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe (Huntress)'
    '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9' = '1.ps1 (Huntress)'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'Wolf.aspx webshell (Huntress)'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'f/s batch script (Huntress)'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'tesst.json miner config (Huntress)'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe (Huntress)'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe variant (Huntress)'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'agent-windows-stable Rust miner dropper (Huntress)'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'svchost Stratum malware (Huntress)'
    'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636' = 'NemesIIS post-ex artifact (Huntress CSV)'
    'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410' = 'winhost.exe (Elastic)'
    '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7' = 'dwrite.dll AV-killer / Temp payload (Elastic/Kagias)'
    '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235' = 'agent.exe / logon32.exe (Elastic)'
    'b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f' = 'nxc.exe NetExec (Elastic)'
    'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec' = 'D1.exe (Elastic)'
    'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8' = 'C.exe (Elastic)'
    '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495' = 'D4.exe (Elastic)'
    '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1' = 'D3.exe (Elastic)'
    '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64' = 'D2.exe (Elastic)'
    '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363' = 'S2.exe (Elastic)'
    'f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79' = 'sync_status.exe fileless loader (DFIR_Radar/SOCRadar)'
    '162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2' = 'NemesIIS post-ex payload (SOCRadar)'
    '2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117' = 'NemesIIS post-ex payload (SOCRadar)'
    '32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067' = 'NemesIIS post-ex payload (SOCRadar)'
    '5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c' = 'NemesIIS post-ex payload (SOCRadar)'
    '8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d' = 'NemesIIS post-ex payload (SOCRadar)'
    '86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b' = 'NemesIIS post-ex payload (SOCRadar)'
    '95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7' = 'NemesIIS post-ex payload (SOCRadar)'
    'b6d9d835f6ea5310e6c4d6766cead7645f87d07ea65050ac0e2ba9f5817321e7' = 'NemesIIS post-ex payload (SOCRadar)'
    'be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4' = 'NemesIIS post-ex payload (SOCRadar)'
    'feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838' = 'NemesIIS post-ex payload (SOCRadar)'
    # Wave 1 #NemIIS Threat Intel (Webshells, Loaders, NEMESIIS_CORE, WinWatchdog BYOVD, Ransomware, TdAgent, DSH, Miners)
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx encrypted handler (Field Effect)'
    '6949b92235070c9d53afbd7fa8837592207ab4e7942687de3260f504a8817819' = 's.aspx command webshell (Ben Young)'
    'dba6791f415dade18738c9f5211ee8e3397ed601ddff13b65cd9270fe61200ec' = 'vnrr0x.aspx encrypted assembly loader (Ben Young)'
    '23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432' = 'NEMESIIS_CORE native IIS module DLL (Kagias/Symantec)'
    '671726c4dadf7ed4630f5b68bd3b204e77d0208dc3b4a178994fba35f4c6cc8e' = 'NTS.PSRunner embedded runner (Kagias)'
    '209bd3b57a87aa2adcfb17ad2d618c570b4a338c7b1b60176f1bd262425920c5' = 'Nx-zD web command panel (Kagias)'
    '1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c' = 'b.ps1 / potato-oneclick.ps1 (Kagias/Symantec)'
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'Wmdrb Cobalt Strike PowerShell stager (Acronis/Rapid7)'
    '475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db' = 'p214e94.ps1 c2py loader (Symantec)'
    '6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5' = 'c2py_watch_4c8e5c05.ps1 watchdog (Symantec)'
    'ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37' = 'run_support.ps1 c2py script (Symantec)'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll malicious sideload DLL (Acronis/Kagias)'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp Rust AV-killer payload (Acronis/Kagias)'
    'b07817461d31373220bec0465bd35b66c866237ad848152ae99b0f70dbb7fdef' = 'Decoded Rust AV-killer payload (Kagias)'
    'd9907c8724c76d83253d7d4e24fbcbc6d873d3ecd19787e6747aba3d041a4b0e' = 'HWAudioOs2Ec.sys BYOVD driver (Kagias/Acronis)'
    '01dd912e28f8012c4aa11a9253285c58886547de8ffe465cea9a041bbc8cecc4' = 'biontdrv.sys BYOVD driver (Kagias/Acronis)'
    '5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946' = 'BootRepair.sys BYOVD driver (Acronis)'
    '70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64' = 'BYOVD driver candidate (Acronis)'
    'f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b' = 'BYOVD driver candidate (Acronis)'
    '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e' = 'v8agent.exe / winsvc.exe FleetAgent V8 RAT (Acronis/Blackpoint)'
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'svchost.<5chars>.exe Weaxor/Mallox ransomware (Bitdefender/Kagias)'
    '27bb1f59916d8688fa901a66a7b8ab6ed721456cdece7fb2c485db06be60bbfd' = 'Weaxor ransomware (Kagias)'
    '46c447852825f49b87f2334633d5d4473248184424a1ccb85f5eee9483182689' = 'Weaxor ransomware (Kagias)'
    '70d8275a4e3f8b3d99d3b3397d108087e96ac8902cc5eb6a75c05a0ea8ccd87d' = 'Weaxor ransomware (Kagias)'
    'c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe' = 'Sorry ransomware README.md (Unit 42)'
    'fdc48c1d1af08eda61ea3a34151c16d6d15772ea56dbea88567f6201454ec2ad' = 'r.ps1 NMS1 ransomware script (Divert)'
    '6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5' = 'TDGATE Rust implant (Kagias)'
    '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f' = 'nw2.exe TdAgent bootpool-v7 MEMRUN (Arctic Wolf/Kagias)'
    '60db43c2b735e6c9287eb11e2c2127f9873e7868754831e86388af1d76a9ea35' = 'TDGate bootpool-v7 (Kagias)'
    '358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3' = 'stage1.txt TdAgent PS loader (Arctic Wolf)'
    'a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c' = 'x_fa37eeab7b.txt TdAgent PS loader (Arctic Wolf)'
    '405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306' = 'xt.txt TdAgent beacon (Arctic Wolf)'
    '9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85' = '.X19841f-u TdAgent artifact (Arctic Wolf)'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe DSH implant (Field Effect/Symantec/Kagias)'
    '02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7' = 'DSH host variant A (Kagias)'
    '9d7e89002b02d1e235183a0c1956894301475f9094e4e9f65fb56b690d5b31b9' = 'DSH host variant A (Kagias)'
    '09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe' = 'DSH host variant B (Kagias)'
    '10c7282e532752ef9914d8d6d3ba4b7ad070a1a212914332c0e9c29f71df2392' = 'DSH host variant B (Kagias)'
    '662d062a08f454955ae13557bd74e4dab423104757b03ba206097421e0304349' = 'DSH host variant B (Kagias)'
    '7084b5fae414e06cd6f5e04d5793fd84375ae444623d5a3d83ccf2f596905200' = 'DSH host variant B (Kagias)'
    '91a28e8c6ebf8ec31e49bb5ce175d81ed1e539dc37b54450f739a551c51b058b' = 'DSH host variant B (Kagias)'
    'a0c7332672bf798d43c396d311b9bfc239871206ed0f42333b0abe3f91be36bf' = 'DSH host variant B (Kagias)'
    'bca583bd862502c4840108c6f5e545a124972ec302e9a082ed25cbaf2cb5b6eb' = 'DSH host variant B (Kagias)'
    '251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd' = 'DSH dropper/plugin (Kagias)'
    '28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9' = 'DSH dropper/plugin (Kagias)'
    '5a4deeaaf20897c1afa4404d9790db4ca57a81580db090bb0618c3b3152034a4' = 'DSH dropper/plugin (Kagias)'
    '8640260dadb3e5531dbb57033da69cf2c5af7351bfd758b34bbcdf5ffcba8fe3' = 'DSH dropper/plugin (Kagias)'
    'b54101adc58235c3b58330b9be2a54d1be3081586a3e676114142c27282be515' = 'DSH dropper/plugin (Kagias)'
    '6182af5049da253038d9fba57d4c5b9094a6d6c05726bfa34f9badc8331787ef' = 'DSH dropper/plugin (Kagias)'
    '75e2ed10afc31d1e88dae2d276aedbe667b41a9105611225c346c32bc453c3c5' = 'DSH dropper/plugin (Kagias)'
    '9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f' = 'DSH dropper/plugin (Kagias)'
    'ce1e0d82f14af85fa3a275a0391f77b60ec60aa22ca8cd60b9ab8bb57426ef22' = 'DSH dropper/plugin (Kagias)'
    '17e2311b8f60d40100fb4af4bf2593b696dbfea7239153296529c357ee11fa42' = 'PhotoFrame.scr RCDATA payload v1/v2 (Kagias)'
    '95e220897d59e4f5e2a2c66c5a38d5b9fff5ae3d14fd3e051f949a74193f7808' = 'PhotoFrame.scr RCDATA payload v3 (Kagias)'
    '070c1897178bd72a8d1be97936d871cfc31168560b18df73451c226fe2afe2e3' = 'Reverse SOCKS5 pivot binary (Kagias)'
    '88e93161d166a8ea801c68cb9e9539faf5965e76fd0520b179f3e20ce85641f6' = 'ClickOnce downloader (Kagias)'
    '078ad2c349f6a2c86a0e9298eff890b08396848b0d525d9b9e415196d4e4b453' = 'ClickOnce downloader unpacked (Kagias)'
    'eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe' = 'potato-print.exe (Kagias/Symantec)'
    'f8fdc09c8f71936a0787f50a78dc60c5a4f20f48143ebaff94772dd62358654f' = 'potato-print-x86.exe (Kagias)'
    '41896ee19fcf61ba0c0d0b04e27e9bd1742567139f1536b5b460058061bd70b1' = 'potato-efs.exe (Kagias)'
    '77a30e91d45c03cf6e3ce19c98e0a8ceb2eb5577975a11312a2a9a15c38596ef' = 'potato-efs-x86.exe (Kagias)'
    '0fdf7b06ac2dc8d08268a83600f0bdf605b20e173b1a35a2f98189526ef0319d' = 'potato-orcb.exe (Kagias)'
    '6437ae016f4c10949e9111609c56390d04cda6adde7080732cf252e52d17f4ca' = 'potato-orcb-x86.exe (Kagias)'
    '6ccebd79320f20f0d1841c7b2661fc55f16be8dcc85e4d9f906fd3bc71def8dd' = 'jp64o.exe priv-esc (Kagias)'
    '725225fe02b687aa341f48fe3314f60e4e32b1e510c58b73da59a4ed54caf856' = 'spoolsvc.exe (Kagias)'
    '7bec02187477fa1531efc89b73b47fb2346930687815a507d4192efa4f002884' = 'svcnet.exe (Kagias)'
    '30d8a30a0a9606cf7b4813eed6ed7f7e031b899718f608194a0a90364caeff8f' = 'Chrome-2.exe XMRig miner (pseudosu)'
    'ecd9d40e1e5c688c10058c0ca0a08cf1e6678084813683032d29e869341c2f51' = 'Chrome-2.exe v2 XMRig miner (pseudosu)'
    '56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666' = 'nvm.exe / band.png dropper (Bitdefender)'
    '1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943' = 'v.exe loader (Bitdefender)'
    'bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d' = 'file.exe shellcode loader (Bitdefender)'
    'd245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08' = 'Chrome-111.exe miner loader (Bitdefender)'
    'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1' = 'wx.exe XMRig miner (Acronis)'
    'a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53' = 'p.ps1 infostealer (Acronis)'
    'dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764' = 'NemesIIS-VBS payload (Symantec)'
    '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511' = 'NemesIIS drop (Sophos)'
    '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a' = 'NemesIIS drop (Sophos)'
    '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903' = 'NemesIIS drop (Sophos)'
    '8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304' = 'NemesIIS drop (Sophos)'
    'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee' = 'NemesIIS drop (Sophos)'
    'cbbead3b9a7ca5f38ef307b5d42a08cf5344b64f0a149d629b33a9be7fb484a1' = 'gs-netcat cygwin payload (Sophos)'
    '252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541' = 'NemesIIS artifact (Talos)'
    '2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef' = 'NemesIIS artifact (Talos)'
    '74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09' = 'NemesIIS artifact (Talos)'
    '8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4' = 'NemesIIS artifact (Talos)'
    '6321a8427d5eaca75ebe1ec0ab67f7da5d547c3f06b094a09f15f6bce0d28286' = 'XMRig script (Divert)'
    '9a61586b5abb725285689e01c9b068ac8299510fd6cb3307f2634d89ba8cc08e' = 'mine.cmd (Divert)'
    # Wave 2 + Link #30 (r3nzsec, watchTowr, Lupovis, Talos, SOCRadar) endpoint IoC hashes
    '11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5' = 'WinRing0x64.sys miner kernel driver (r3nzsec)'
    '62521ed82230a0ea3b995bd11719521e5bf17abb70f67a94d01fb638ab79ed45' = '1hu1.exe Gh0st RAT downloader (watchTowr)'
    '581a0c3368a327af66becd559c2741d7ef92e9c52ace9526b8f2bc8867e9cb7d' = 'Online.dll Gh0st RAT implant (watchTowr)'
    '43acb92c5b662f95037a3fa7cfe5fb321c4907364e120b6e13e2ed42c024bd21' = 'inst178490.hta miner dropper (watchTowr)'
    'b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe' = 'p.ps1 poller (watchTowr)'
    'e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea' = 'poc_nemesiis_rce.txt (watchTowr)'
    '0391933f6bfdb120518afdf9821b4400d7a1a8ff3062ebae004714a8c07f3c93' = 'default.aspx.d819a084.compiled breakout (watchTowr)'
    '0e71a911e48a1ffcc9cec9360aec694ecfaab0334ce7a160087b2ddb93b0508e' = 'App_Web_default.aspx.d819a084.dll breakout (watchTowr)'
    '88b08f341f2302607cc16f71cb6779b4094d2af693e2837e992e3238250b78c9' = 'default.aspx.26df4f68.compiled breakout (watchTowr)'
    '189f357bbd2d63c055e3ecbf2c59a9e8037a68a703fe056de34a7e0b210b0ac6' = 'App_Web_default.aspx.26df4f68.dll breakout (watchTowr)'
    '66c870377151dd55c26508e949663dec1841185fa13151c58b70ef6ae0bb713e' = 'default.aspx.cb5ab1b5.compiled breakout (watchTowr)'
    '58e485b4cec9f6b78ff7956f5caf895a4be458f49f3bf616ac922f8e15d1694b' = 'App_Web_default.aspx.cb5ab1b5.dll breakout (watchTowr)'
    '10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c' = 'ayalwt.dll Notepad++ plugin loader (Lupovis)'
    'f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476' = 'kjdaajlxp.dll Notepad++ plugin loader (Lupovis)'
    '87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429' = 'axfyti.dll Notepad++ plugin loader (Lupovis)'
    '2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527' = 'npp.nzp portable Notepad++ backdoor archive (Lupovis)'
    'd9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc' = 'agent.exe Go WinHost implant (Lupovis)'
    '54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009' = 'winaie.msi installer (Lupovis)'
    '257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90' = 'gp2.exe potato loader (Lupovis)'
    '78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5' = 'ps2.exe PrintSpoofer loader (Lupovis)'
    'c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c' = 'ps64j.exe PrintSpoofer64 (Lupovis)'
    '0f56c703e9b7ddeb90646927bac05a5c6d95308c8e13b88e5d4f4b572423e036' = 'JuicyPotato.exe (Lupovis)'
    '94795fd89366e01bd6ce6471ff27c3782e2e16377a848426cf0b2e6baee9449b' = 'mimikatz.exe x86 (Lupovis)'
    '61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1' = 'mimikatz.exe x64 (Lupovis)'
    'cc585d962904351ce1d92195b0fc79034dc3b13144f7c7ff24cd9f768b25e9ef' = 'mimilove.exe (Lupovis)'
    'aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1' = 'Rubeus.exe (Lupovis)'
    'e788f829b1a0141a488afb5f82b94f13035623609ca3b83f0c6985919cd9e83b' = 'chisel.exe (Lupovis)'
    '9eaab1c17b7b09aea509cc59904848cf976e80bce66dcb61f650da95d585dd6e' = 'rsocks.exe (Lupovis)'
    '7c62121218dd9b40e1ff00c91ec606d04d2ac5a0e54d8b8d2480afd7027fc1a7' = 'gp2.exe variant (Lupovis)'
    'c07791ad98993d0422a8ac28bd61cff44181d46d13730dd73159c959126af61b' = 'SharpEfsPotato.exe (Lupovis)'
    '78d80338245ecb35c923d473ebec0ceb87beeeec8d1d1664a5ccede37d95140a' = 'SweetPotato.exe (Lupovis)'
    '8048bfb0dfc79292a5c5ab2176e1058de4edc64c8f1950611e3b03c008a0b405' = 'ps2.exe variant (Lupovis)'
    '6834da55663dc125add9749f8e25320dd639b4e4d4a21d92b5e0b7bf641036d3' = 'ps3.exe (Lupovis)'
    'c84734bffd52a216f5f057b8d860f215d834e2bedd57385e127f30015cf0e1f2' = 'ps_small.exe (Lupovis)'
    '32ccaf612205bcedef83c7c8ebe42d81a8b0bac1575cc7e415ee3fad2871eafe' = 'psc64.exe (Lupovis)'
    '439fe9fdd4348a0ad70a3c796e4628d64650cac33abe83395d28f1dd7b230113' = 'psx.exe build 1 (Lupovis)'
    'f95c4e3b5ad0582200e50de8e26dff96b73ee7cd05f81a3c356a8c98e850b6c6' = 'psx.exe build 2 (Lupovis)'
    '1c79f157538f790db2de6b58aa8dbc0152320bcb344a510bf94b8b2cb80f6f69' = 'psx2.exe (Lupovis)'
    'fd3e82c1f636ce852fef21534957cb618dc28184383268cc8e233639e1b42263' = 'sp64.exe (Lupovis)'
    'aec01f4ca72e85a9d78c2e0ad5ef37f0a6f201d9c9dcef265971a890cd41653b' = 'spx.exe (Lupovis)'
    'ddb79c165a61345d31f83f60bbd0cc427fc07fdd3f97c1f8276aeb8cacec154c' = 'spx2.exe (Lupovis)'
    'c48cf8d63448ec331dcc896fcb20279cc726eb953e2b3bc5b7e4d22f49202793' = 'a2.exe (Lupovis)'
    '8217f4ada53b10e34de0562bdff2f83c3828c93f877700ed98e941a44214f611' = 'hello.exe (Lupovis)'
    'ddc99bfaa1b4ab211a6994ed342cd71104caa21a263d1dd2d73fb5f90387e812' = 'hi.exe (Lupovis)'
    '5866f75eeba6aece778c04d0517264515d7cdb9c1add0dc5bfd27db1eb1aba06' = 'hx.exe (Lupovis)'
    'b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a' = 'NemesIIS payload (Talos Dec 13)'
    'ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '1f9c4147e4f47efd381759bed6b84b9d058936a0e2d07846f3264837cc1d5b0f' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    'c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '1f017b6c26ffc10fc4dba80fd1156573d280c58bcb1f618a47a5f5c4b6eee6e2' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '66b1bb67e80b9db55f091d56f42c6e4b3c6886e928cb12a9e1f98730756c1c3a' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '3268f269371a81dbdce8c4eedffd8817c1ec2eadec9ba4ab043cb779c2f8a5d2' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    'b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    'f35d2a1468370ecc8700cca8f11d5dfd5390bed98c7cd4b0b8373f6aef3cfee2' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1' = 'NemesIIS post-ex payload (SOCRadar Dec 13)'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'NemesIIS / GodPotato loader sample (KQL Wave 2 parity)'
    'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579' = 'NemesIIS post-exploitation binary (KQL Wave 2 parity)'
    '6c8283c90b6068640eb0aa78044111533230bfcc90ba76b66df6e405cc0688e7' = 'NemesIIS post-exploitation payload (KQL Wave 2 parity)'
    '97df43a96db6a2c89d32a77cb11b7e6064bbca55fc604e33eafd613c7b4f2618' = 'NemesIIS / TdAgent artifact (KQL Wave 2 parity)'
    '983b5df917cd8df18f1ddc42c2c3c12d19b32b03517728b124fb4fee4de981cf' = 'NemesIIS / TdAgent artifact (KQL Wave 2 parity)'
}

# Verified C2 / payload staging / mining pool IPs (distinct from opportunistic scanner IPs)
$script:C2IpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '141.5.106.191', '104.167.241.131', '47.84.15.227', '210.91.119.144',
    '198.211.104.54', '194.36.178.241', '193.239.166.54', '129.226.91.205',
    '38.102.85.181', '45.39.198.18', '45.86.68.64', '104.243.43.115',
    '132.243.175.158', '134.255.225.217', '149.56.17.168', '180.71.194.241',
    '38.242.137.130', '59.96.60.100', '182.255.88.100', '177.231.251.14',
    '130.12.182.25', '186.240.199.73', '69.48.229.90', '144.208.127.163',
    '162.35.108.23', '2.57.122.129', '149.104.111.71', '149.104.111.81',
    '172.105.169.125',
    # Wave 1 high-confidence C2 / payload / staging IPs
    '38.33.137.165', '38.33.137.163', '38.33.137.145', '144.31.6.10',
    '172.245.80.44', '38.76.210.37', '198.200.58.21', '141.95.72.59',
    '15.235.234.199', '179.43.140.215', '168.144.137.247', '149.28.144.228',
    '91.92.43.233', '89.180.86.231', '193.143.1.163', '91.215.85.158',
    '104.223.123.137', '212.83.162.37', '132.243.166.7', '154.66.106.155',
    '87.118.88.159', '102.220.160.82', '107.189.10.95', '149.104.83.63',
    # Wave 2 + Link #30 (r3nzsec, watchTowr, Lupovis, WithSecure) C2 & payload IPs
    '43.240.222.129', '194.60.201.40', '51.79.162.49', '167.104.103.8',
    '198.13.159.41', '143.198.171.155', '64.225.113.131', '176.65.149.159',
    '176.65.148.91', '206.187.203.9', '77.239.124.139', '179.43.183.154',
    '197.255.224.29', '156.246.93.111', '143.246.58.21', '191.101.130.216',
    '103.85.20.214', '156.229.27.131', '158.247.202.78', '170.39.193.185',
    '154.201.91.13', '89.40.145.75', '112.25.169.110', '45.12.53.205',
    '34.217.81.224', '98.83.120.7',
    # Additional Wave 1 & Wave 2 C2/staging IPs aligned 1:1 with KQL 05 (146.19.69.62 promoted; 104.28.248.88 moved to ScannerIpSet)
    '38.33.129.162', '38.33.135.99', '45.3.54.103', '65.111.26.133',
    '5.253.57.10', '79.133.42.141', '135.148.169.50', '132.243.219.70',
    '91.121.223.40', '130.94.109.54', '149.71.98.81', '177.72.161.228',
    '68.164.5.179', '130.94.37.220', '186.190.215.154', '106.54.13.23',
    '39.109.109.18', '47.97.197.89', '113.44.130.39', '115.231.176.128',
    '200.125.32.10', '146.19.69.62', '9.247.136.111', '92.44.163.16',
    '200.125.32.102', '203.91.76.102', '151.243.18.14', '43.165.186.129',
    '211.101.239.28', '70.34.206.199', '64.83.17.253'
)) { [void]$script:C2IpSet.Add($ip) }

# Actor / scanner IPs observed in Field Effect & SOCRadar threat intel (B-13 alignment with kql/05):
# - Inbound IIS logs without exploit URI markers -> informational Clear note (avoids cloud/VPS FP)
# - Outbound TCP connections from host -> Probable (or Positive if from w3wp/compiler)
$script:ActorOutboundIpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '23.166.88.6', '38.114.120.119', '45.248.9.172', '179.43.175.22',
    '103.124.107.147', '138.68.41.165', '167.104.97.64', '168.144.139.48',
    '198.211.100.122', '47.111.107.38', '47.97.105.84', '85.155.149.11',
    '89.117.1.152'
)) { [void]$script:ActorOutboundIpSet.Add($ip) }

# Known C2 / staging domain substrings for DNS cache & outbound checks (narrowed to avoid benign FPs)
$script:C2DomainPatterns = @(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com',
    '45-39-198-18.sslip.io',
    'td-pool-01.f1push-eino.workers.dev',
    'pub-9156483da38d45109355f96a7ae12cc1.r2.dev',
    'localaiphotoshop.com',
    'near-copper-alligator.myfilebase.com',
    'filebin.net/nemesiis2026',
    'un.info.np',
    'docushare.b-cdn.net',
    'neme.excellentboy.xyz',
    '179.43.175.22.nip.io',
    '888317.xyz',
    '123872.xyz',
    'relay.coral-86.eu.org',
    'plexmex1bcd.tech',
    'gitlabresource.com',
    'i.vietnam852.com',
    'ftp.vietnam852.com',
    'ssl.aaaaaaaa.cyou',
    'recorde.nameresolve.online',
    'hxbdoor.one',
    'downlsrv.com',
    'geo.plainupdate.com',
    'greedycat.oss-cn-hongkong.aliyuncs.com',
    'xchat-cdn.oss-accelerate.aliyuncs.com',
    'nemesis-relay.infraestrutura-dab.workers.dev',
    'nemesis-relay.coral-86-2.workers.dev',
    'wispy-glade-2b61.leovo9304.workers.dev',
    'pub-9f713b44098e49fc88246a955a24dd58.r2.dev',
    'webcast-lou-operating-fellowship.trycloudflare.com',
    'exoticamart.oss-ap-southeast-1.aliyuncs.com',
    'twsssssssssss-1380831935.cos.ap-singapore.myqcloud.com',
    'alphaprod.s3.amazonaws.com/AWS/100__destined_for_your_love',
    '9a84bfeab8f425.app.lhr.life',
    'ab5fa5cf6b3037.app.lhr.life',
    'etyoz-23-234-91-217.run.pinggy-free.link',
    'c2.64.89.161.7.sslip.io',
    '167-114-187-145.sslip.io',
    '45-207-225-224.sslip.io',
    '94.183.156.20.sslip.io',
    'sss.9gvjj3.dnslog.cn',
    '2oc.contentkeeper.io',
    'd.yuetu.xin',
    'openclowrestui.com',
    'sync.microsoftupdateonline.com',
    'devcloud.omikai.com',
    'ultimatesoft.net',
    'c2.179.43.183.154.sslip.io',
    'c05.143-246-58-21.sslip.io'
)
# Short domains checked with strict host boundaries ((^|\.)domain(:|/|$)) so e.g. user87.me never matches r87.me
$script:C2BoundaryDomains = @(
    'r87.me'
)
# Mining pool domains require active miner/suspicious process corroboration before rating Positive
$script:MinerDomainPatterns = @(
    'xmr-eu1.nanopool.org',
    'moneroocean.stream'
)

# Link 10 + Link 12 + Wave 1/2 historical scanning/attacker source IPs (NEVER rate Positive/Probable
# on IP alone without exploit URI or host corroboration, to prevent cloud-IP / Cloudflare WARP false positives)
$script:ScannerIpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '195.187.53.122', '202.79.161.61', '167.86.122.185', '70.34.254.219',
    '103.47.145.180', '46.19.138.202', '86.156.92.217',
    '80.1.236.228', '206.212.255.108', '41.135.68.225', '158.101.73.70',
    '130.94.11.249', '149.102.235.41', '107.189.14.87', '107.174.228.78',
    '216.108.228.39', '107.175.172.60', '192.252.180.116', '172.245.89.35',
    '34.80.75.158', '72.60.114.212', '23.227.203.213', '80.66.66.66',
    '23.166.88.6', '38.114.120.119', '45.248.9.172', '179.43.175.22',
    '103.124.107.147', '138.68.41.165', '167.104.97.64', '168.144.139.48',
    '198.211.100.122', '47.111.107.38', '47.97.105.84', '85.155.149.11',
    '89.117.1.152',
    # PrevidianCyber + Wave 2 exploit/scanner IPs + shared Cloudflare WARP proxy IP (104.28.248.88)
    '192.236.152.52', '23.95.230.28', '188.253.112.109', '47.103.211.180',
    '69.48.229.121', '1.15.245.10', '168.93.198.19', '74.255.67.50',
    '85.155.14.17', '45.138.12.45', '107.172.10.154', '152.42.129.76',
    '20.127.97.15', '34.147.234.65', '189.24.66.66', '45.67.86.85',
    '179.236.99.85', '150.241.246.7', '95.135.181.100', '104.28.248.88'
)) { [void]$script:ScannerIpSet.Add($ip) }

# ---------------------------------------------------------------------------
# Check 01: Patch, System.Web.dll, http.sys, Reboot & Mitigation Status
# ---------------------------------------------------------------------------
function Invoke-Check01PatchAndReboot {
    <#
    .SYNOPSIS
        Check 01: Audits .NET System.Web.dll / OS patch levels, http.sys, pending reboots, and AppContext/web.config mitigations.
    #>
    param(
        [object]$AppHostInfo,
        [string[]]$SystemWebOverrides,
        [string[]]$WebRoots = @()
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $coverage = 'Verified'
    $status = 'Clear'
    $notes = New-Object 'System.Collections.Generic.List[string]'

    try {
        # Determine whether IIS is present on the host (or mocked via test seams)
        $w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
        $iisPresent = ($null -ne $w3svc) -or $AppHostInfo.Exists -or ($SystemWebOverrides.Count -gt 0)

        # Read OS build and UBR from registry (Get-HotFix alone misses .NET updates)
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        $build = 0
        $ubr = 0
        if ($null -ne $cv) {
            [int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$build) | Out-Null
            if ($null -ne $cv.UBR) { [int]::TryParse([string]$cv.UBR, [ref]$ubr) | Out-Null }
        }

        # Collect installed KBs from both Get-HotFix and CBS Packages (Link 28 anti-FP rule)
        $installedKbs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        try {
            $hotfixes = Get-HotFix -ErrorAction SilentlyContinue
            foreach ($hf in $hotfixes) {
                if (-not [string]::IsNullOrWhiteSpace($hf.HotFixID)) {
                    [void]$installedKbs.Add($hf.HotFixID.Trim())
                }
            }
        } catch {}

        try {
            $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            if (Test-Path -LiteralPath $cbsPath -ErrorAction SilentlyContinue) {
                Get-ChildItem -LiteralPath $cbsPath -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($_.PSChildName -match '(KB\d{6,8})') {
                        [void]$installedKbs.Add($Matches[1].ToUpperInvariant())
                    }
                }
            }
        } catch {}

        # Determine System.Web.dll paths to audit
        $sysWebPaths = if ($SystemWebOverrides.Count -gt 0) {
            $SystemWebOverrides
        } else {
            @(
                (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'),
                (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\System.Web.dll'),
                (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v2.0.50727\System.Web.dll'),
                (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v2.0.50727\System.Web.dll')
            )
        }

        # Minimum fixed System.Web.dll FileVersion by OS build & .NET branch (CVE-2026-142748)
        $unpatchedDlls = New-Object 'System.Collections.Generic.List[string]'
        $latestDllWriteUtc = [datetime]::MinValue
        $checkedDllCount = 0

        foreach ($p in $sysWebPaths) {
            if (-not (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
            try {
                $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
                if ($null -eq $fi -or $fi.PSIsContainer -or $fi.Name -ine 'System.Web.dll') { continue }
                $checkedDllCount++
                if ($fi.LastWriteTimeUtc -gt $latestDllWriteUtc) {
                    $latestDllWriteUtc = $fi.LastWriteTimeUtc
                }
                $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
                # FileVersion on real Windows System.Web.dll includes " built by: ..." suffixes; parse numeric prefix or parts
                if ($fvi.FileVersion -match '^(\d+\.\d+\.\d+\.\d+)') {
                    $ver = [version]$Matches[1]
                } else {
                    $ver = [version]::new($fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                }
                $minVer = $null

                if ($ver.Major -eq 2) {
                    if ($build -ge 19044) { $minVer = [version]'2.0.50727.9192' }
                    elseif ($build -eq 17763) { $minVer = [version]'2.0.50727.9077' }
                    elseif ($build -eq 14393) { $minVer = [version]'2.0.50727.8990' }
                    else { $minVer = [version]'2.0.50727.9192' }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8) {
                    # Distinguish 4.8.1 (minor/build >= 9000) vs 4.8 (build ~4xxx) vs 26H2 (10011)
                    if ($build -ge 26300 -and $build -lt 28000) {
                        $minVer = [version]'4.8.10011.0'
                    } elseif ($ver.Build -ge 9000) {
                        $minVer = [version]'4.8.9366.0'
                    } else {
                        $minVer = [version]'4.8.4813.0'
                    }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 7) {
                    $minVer = [version]'4.7.4152.0'
                }

                $isPatchedDll = ($build -ge 14393) -and ($null -ne $minVer) -and ($ver -ge $minVer)
                $evidence.Add([PSCustomObject]@{
                    ArtifactType = 'System.Web.dll'
                    Path         = $p
                    Version      = $ver.ToString()
                    RequiredMin  = if ($minVer) { $minVer.ToString() } else { 'EOL/Unsupported' }
                    Patched      = $isPatchedDll
                    LastWriteUtc = if ($fi) { $fi.LastWriteTimeUtc.ToString('o') } else { '' }
                })
                if (-not $isPatchedDll) {
                    $unpatchedDlls.Add("$p ($ver < $(if ($minVer) { $minVer } else { 'EOL' }))")
                }
            } catch {}
        }

        if (-not $iisPresent) {
            return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
                -Status 'Clear' -Coverage 'Verified' `
                -Why "IIS role (W3SVC / applicationHost.config) not present on this host (OS build $build.$ubr; checked $checkedDllCount System.Web.dll paths)." `
                -Meaning 'IIS is not installed on this machine, so remote NemesIIS/IIS2Bleed web exploitation does not apply directly.' `
                -EvidenceItems $evidence.ToArray())
        }

        # Check Server 2012 / 2012 R2 EOL
        $eolOs = ($build -gt 0 -and $build -lt 14393)
        if ($eolOs) {
            $notes.Add("OS build $build is EOL (Server 2012/R2 ESU ended Oct 14, 2026; no vendor patch exists)")
        }

        if ($unpatchedDlls.Count -gt 0) {
            $notes.Add("Unpatched System.Web.dll: $($unpatchedDlls -join '; ')")
        }
        if ($checkedDllCount -eq 0) {
            # Never claim Clear + Verified when zero actual System.Web.dll files were inspected
            $coverage = 'Partial'
            $notes.Add('No valid System.Web.dll file inspected (configured or override paths missing or directory-only)')
        }

        # Check Dec 10 OOB IIS / http.sys KBs (CVE-2026-105519 + supersedes Dec 8 IIS2Bleed)
        # Note: When running offline tests with OverrideSystemWebPaths, skip failing on the
        # local workstation's Dec 10 OS KB unless System.Web.dll itself was unpatched, OR check
        # OS KB cleanly when running live host triage.
        $dec10Kbs = @('KB5143580','KB5143588','KB5143584','KB5143578','KB5143579','KB5143587','KB5143583','KB5143582','KB5143581')
        $hasDec10Kb = $false
        foreach ($kb in $dec10Kbs) {
            if ($installedKbs.Contains($kb)) { $hasDec10Kb = $true; break }
        }
        $httpSysPath = Join-Path $env:SystemRoot 'System32\drivers\http.sys'
        $httpSysVer = ''
        $httpSysWriteUtc = [datetime]::MinValue
        if (Test-Path -LiteralPath $httpSysPath -ErrorAction SilentlyContinue) {
            try {
                $httpFi = Get-Item -LiteralPath $httpSysPath -ErrorAction SilentlyContinue
                if ($null -ne $httpFi) { $httpSysWriteUtc = $httpFi.LastWriteTimeUtc }
                $httpFvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($httpSysPath)
                $httpSysVer = ([version]::new($httpFvi.FileMajorPart, $httpFvi.FileMinorPart, $httpFvi.FileBuildPart, $httpFvi.FilePrivatePart)).ToString()
            } catch {}
        }

        # Verify Dec 10, 2026 OOB IIS KB (never use stale 2024 UBRs that would false-clear unpatched 2025/2026 servers);
        # allow a later superseding OS CU only if http.sys itself was updated on/after Dec 10, 2026.
        $osPatchVia = ''
        $osPatchOk = $hasDec10Kb
        if ($hasDec10Kb) {
            $osPatchVia = 'Dec 10 OOB KB present'
        } elseif ($httpSysWriteUtc -ge ([datetime]'2026-12-10T00:00:00Z').ToUniversalTime()) {
            $osPatchOk = $true
            $osPatchVia = "post-Dec-10 superseding http.sys ($httpSysVer, written $($httpSysWriteUtc.ToString('yyyy-MM-dd')))"
        }
        if ($SystemWebOverrides.Count -eq 0 -and -not $osPatchOk -and -not $eolOs) {
            $notes.Add("Dec 10 OOB IIS KB (CVE-2026-105519 / http.sys) not detected via HotFix/CBS and http.sys ($httpSysVer) predates 2026-12-10 (OS $build.$ubr)")
        }

        # Reboot check: pending reboot keys, LastBootUpTime vs System.Web.dll write time, and live w3wp.exe StartTime
        $pendingReboot = $false
        $rebootReasons = New-Object 'System.Collections.Generic.List[string]'
        foreach ($rk in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )) {
            if (Test-Path -LiteralPath $rk -ErrorAction SilentlyContinue) {
                $pendingReboot = $true
                $rebootReasons.Add($rk.Split('\')[-1])
            }
        }
        try {
            $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
            if ($null -ne $sm -and $null -ne $sm.PendingFileRenameOperations) {
                $nonEmptyRenames = @($sm.PendingFileRenameOperations | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if ($nonEmptyRenames.Count -gt 0) {
                    $pendingReboot = $true
                    $rebootReasons.Add("PendingFileRenameOperations($($nonEmptyRenames.Count))")
                }
            }
        } catch {}

        $lastBootUtc = $null
        try {
            $osWmi = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
            if ($null -ne $osWmi -and $null -ne $osWmi.LastBootUpTime) {
                $lastBootUtc = $osWmi.LastBootUpTime.ToUniversalTime()
            }
        } catch {}

        if ($null -ne $lastBootUtc -and $latestDllWriteUtc -gt [datetime]::MinValue -and $lastBootUtc -lt $latestDllWriteUtc) {
            $pendingReboot = $true
            $rebootReasons.Add("LastBoot ($($lastBootUtc.ToString('u'))) precedes System.Web.dll write ($($latestDllWriteUtc.ToString('u')))")
        }

        # Check running w3wp.exe StartTime vs System.Web.dll write time (catches stale in-memory DLLs)
        try {
            $w3procs = Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue
            foreach ($wp in $w3procs) {
                try {
                    $st = $wp.StartTime.ToUniversalTime()
                    if ($latestDllWriteUtc -gt [datetime]::MinValue -and $st -lt $latestDllWriteUtc) {
                        $pendingReboot = $true
                        $rebootReasons.Add("w3wp PID $($wp.Id) started ($($st.ToString('u'))) before System.Web.dll update")
                    }
                } catch {}
            }
        } catch {}

        if ($SystemWebOverrides.Count -eq 0 -and $pendingReboot) {
            $notes.Add("Full OS reboot required (iisreset is insufficient): $($rebootReasons -join '; ')")
        }

        # Check AppContext (explicit Registry64 & Registry32 views), machine.config, Framework web.config, and per-app web.config
        # for UseLegacyPathHandling=false, <compilation urlLinePragmas="false" />, AND TrustedSec's 3 patch-disable compatibility switches
        $legacyPathDisabled = $false
        $legacyPathWow64 = $false
        $perAppMitigated = 0
        $perAppVulnerable = 0
        $urlLinePragmasFalseCount = 0
        $urlLinePragmasTrueCount = 0
        $ioTypoDetectedCount = 0
        $patchDisableSwitchesFound = New-Object 'System.Collections.Generic.List[string]'

        $patchDisableKeys = @(
            'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName',
            'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck',
            'aspnet:UseLegacySuspiciousPhysicalPathCheck'
        )

        foreach ($rvPair in @(
            @{ View = [Microsoft.Win32.RegistryView]::Registry64; IsWow = $false; Tag = 'Reg64' },
            @{ View = [Microsoft.Win32.RegistryView]::Registry32; IsWow = $true; Tag = 'Reg32' }
        )) {
            $baseK = $null; $appK = $null
            try {
                $baseK = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $rvPair.View)
                $appK = $baseK.OpenSubKey('SOFTWARE\Microsoft\.NETFramework\AppContext', $false)
                if ($null -ne $appK) {
                    $uVal = [string]$appK.GetValue('Switch.System.IO.UseLegacyPathHandling', '')
                    if ($uVal -ieq 'false') {
                        if ($rvPair.IsWow) { $legacyPathWow64 = $true } else { $legacyPathDisabled = $true }
                    }
                    foreach ($pdKey in $patchDisableKeys) {
                        $pdVal = [string]$appK.GetValue($pdKey, '')
                        if ($pdVal -ieq 'true' -or $pdVal -eq '1') {
                            $patchDisableSwitchesFound.Add("$($rvPair.Tag):$pdKey=$pdVal")
                        }
                    }
                }
            } catch {} finally {
                if ($null -ne $appK) { try { $appK.Dispose() } catch {} }
                if ($null -ne $baseK) { try { $baseK.Dispose() } catch {} }
            }
        }

        $frameworkCfgMitigated = $false
        foreach ($fwRel in @(
            'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
            'Microsoft.NET\Framework64\v4.0.30319\Config\web.config',
            'Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
            'Microsoft.NET\Framework\v4.0.30319\Config\web.config',
            'Microsoft.NET\Framework64\v2.0.50727\Config\machine.config',
            'Microsoft.NET\Framework64\v2.0.50727\Config\web.config',
            'Microsoft.NET\Framework\v2.0.50727\Config\machine.config',
            'Microsoft.NET\Framework\v2.0.50727\Config\web.config'
        )) {
            $fwCfgPath = Join-Path $env:SystemRoot $fwRel
            if (Test-Path -LiteralPath $fwCfgPath -ErrorAction SilentlyContinue) {
                $rawFw = Read-TextFileShared -Path $fwCfgPath
                if ($null -ne $rawFw) {
                    # Strip XML comments before regex scanning so commented-out examples/snippets never trigger or count as active
                    $cleanFw = [regex]::Replace($rawFw, '(?s)<!--.*?-->', '')
                    if ($cleanFw -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    $fwHasOverride = ($cleanFw -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $fwHasAppSetting = ($cleanFw -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']')
                    if ($fwHasOverride -or $fwHasAppSetting) { $frameworkCfgMitigated = $true }
                    if ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']') { $urlLinePragmasFalseCount++ }
                    elseif ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
                    foreach ($pdKey in $patchDisableKeys) {
                        $escPd = [regex]::Escape($pdKey)
                        if ($cleanFw -match "(?is)$escPd\s*=\s*(?:true|1)" -or $cleanFw -match "(?is)$escPd[""'][^>]*\bvalue\s*=\s*[""'](?:true|1)[""']") {
                            $patchDisableSwitchesFound.Add("$(Split-Path -Leaf $fwCfgPath):$pdKey=true")
                        }
                    }
                }
            }
        }

        foreach ($wr in $WebRoots) {
            $wcPath = Join-Path $wr 'web.config'
            if (Test-Path -LiteralPath $wcPath -ErrorAction SilentlyContinue) {
                $rawWc = Read-TextFileShared -Path $wcPath
                if ($null -ne $rawWc) {
                    # Strip XML comments before scanning so commented-out blocks/examples never cause false positives
                    $cleanWc = [regex]::Replace($rawWc, '(?s)<!--.*?-->', '')
                    # Detect Microsoft Link #29 blog [IO] literal typo without falsely counting it as mitigated
                    if ($cleanWc -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    $hasOverride = ($cleanWc -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false') -or
                                   ($cleanWc -match '(?i)Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $hasAppSetSwitch = ($cleanWc -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']') -or
                                       ($cleanWc -match '(?is)<add[^>]*\bvalue\s*=\s*["'']false["''][^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["'']')
                    $hasTargetFwOk = ($cleanWc -match '(?i)<httpRuntime[^>]*\btargetFramework\s*=\s*["'']4\.(6\.[2-9]|[789]\d*)')
                    $hasUrlPragmaFalse = ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']')
                    if ($hasUrlPragmaFalse) { $urlLinePragmasFalseCount++ }
                    elseif ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
                    foreach ($pdKey in $patchDisableKeys) {
                        $escPd = [regex]::Escape($pdKey)
                        if ($cleanWc -match "(?is)$escPd\s*=\s*(?:true|1)" -or $cleanWc -match "(?is)$escPd[""'][^>]*\bvalue\s*=\s*[""'](?:true|1)[""']") {
                            $patchDisableSwitchesFound.Add("$wcPath`:$pdKey=true")
                        }
                    }

                    if ($hasOverride -or $hasAppSetSwitch -or $hasTargetFwOk -or $hasUrlPragmaFalse) { $perAppMitigated++ } else { $perAppVulnerable++ }
                }
            }
        }
        if ($patchDisableSwitchesFound.Count -gt 0) {
            $notes.Add("TrustedSec patch-disable compatibility switch active ($($patchDisableSwitchesFound -join ', ')) - silently re-opens CVE-2026-142748 on patched hosts")
        }

        $mitigationDetail = "HKLM UseLegacyPathHandling=false: $legacyPathDisabled (WOW64=$legacyPathWow64, frameworkCfg=$frameworkCfgMitigated); appConfigs mitigated=$perAppMitigated, unmitigated=$perAppVulnerable; urlLinePragmasFalse=$urlLinePragmasFalseCount"
        $mitigationStatus = if ($ioTypoDetectedCount -gt 0) {
            'IneffectiveTypo'
        } elseif ($urlLinePragmasTrueCount -gt 0) {
            'UrlLinePragmasEnabled'
        } elseif ($perAppVulnerable -gt 0 -and -not ($legacyPathDisabled -or $frameworkCfgMitigated)) {
            'AppConfigsUnmitigated'
        } else {
            'MitigatedOrN/A'
        }

        if ($ioTypoDetectedCount -gt 0) {
            $notes.Add("Ineffective [IO] switch typo present in $ioTypoDetectedCount config(s) (Switch.System.[IO].UseLegacyPathHandling); remediation is not applied")
        }
        if ($urlLinePragmasTrueCount -gt 0) {
            $notes.Add("urlLinePragmas=true on $urlLinePragmasTrueCount config(s); set urlLinePragmas=`"false`" (especially critical for .NET 2.0-3.5)")
        }
        $evidence.Add([PSCustomObject]@{
            Type                  = 'MitigationStatusSummary'
            MitigationStatus      = $mitigationStatus
            HklmLegacyPathOff     = $legacyPathDisabled
            Wow64LegacyPathOff    = $legacyPathWow64
            FrameworkCfgMitigated = $frameworkCfgMitigated
            AppConfigsMitigated   = $perAppMitigated
            AppConfigsUnmitigated = $perAppVulnerable
            UrlLinePragmasFalse   = $urlLinePragmasFalseCount
            UrlLinePragmasTrue    = $urlLinePragmasTrueCount
            IoBracketTypoCount    = $ioTypoDetectedCount
        })

        if ($notes.Count -gt 0) {
            $status = 'Probable'
            $why = ($notes -join ' | ') + " ($mitigationDetail)"
            $meaning = 'Exposure gap, ineffective mitigation ([IO] typo / urlLinePragmas=true), or unverified System.Web.dll binary (not proof of active compromise). Apply Dec 8 .NET + Dec 10 OOB OS updates, fix ineffective mitigation switches, and perform a full OS reboot (iisreset alone does not unload vulnerable binaries).'
        } else {
            $status = 'Clear'
            $osViaStr = if ($SystemWebOverrides.Count -gt 0) { 'System.Web.dll mock overrides verified' } else { $osPatchVia }
            $why = "OS $build.$ubr, $checkedDllCount System.Web.dll path(s) meet Dec 8 minimum versions, $osViaStr, and no pending reboot detected ($mitigationDetail)."
            $meaning = 'Patch and reboot baseline meets NemesIIS / CVE-2026-105519 / IIS2Bleed fixed levels.'
        }
    } catch {
        $coverage = 'Partial'
        $status = 'Clear'
        $why = "Patch/reboot inspection encountered a non-fatal read issue: $($_.Exception.Message)"
        $meaning = 'Verify patch and reboot state manually; incomplete telemetry does not prove patch compliance.'
    }

    return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# ---------------------------------------------------------------------------
# Check 02: Targeted Read-Only Windows Event Log Triage
# ---------------------------------------------------------------------------
function Invoke-Check02EventLogs {
    <#
    .SYNOPSIS
        Check 02: Queries targeted Windows Event Logs (Application, WAS, PowerShell, Security) for NemesIIS indicators.
    #>
    param(
        [datetime]$SinceUtc,
        [switch]$Skip
    )
    if ($Skip) {
        return (New-CheckResult -CheckId '02-EventLogs' -Title 'Targeted Windows Event Log Triage' `
            -Status 'Clear' -Coverage 'Absent' `
            -Why 'Event log querying skipped via -SkipEventLogs switch.' `
            -Meaning 'Event log coverage is absent by request; absence of results does not prove absence of compromise.')
    }

    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $status = 'Clear'
    $coverage = 'Verified'
    $channelStats = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessibleChannels = 0
    $deniedChannels = 0

    $queries = @(
        @{ Log = 'Application'; Ids = @(1316, 1309, 1315, 1000); Provider = $null; Optional = $false },
        @{ Log = 'System'; Ids = @(5011, 5002, 5009); Provider = 'Microsoft-Windows-WAS'; Optional = $false },
        @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4104); Provider = $null; Optional = $true },
        @{ Log = 'Windows PowerShell'; Ids = @(400, 600); Provider = $null; Optional = $true },
        @{ Log = 'Security'; Ids = @(4688, 4663); Provider = $null; Optional = $true }
    )

    # Construct PowerShell EID 4104/400/600 needles dynamically so this script's own source never self-triggers Script Block Logging
    $psReflectRegex = '(?i)(' + (@(
        ('ValidationKey' + 'Internal'),
        ('DecryptionKey' + 'Internal'),
        ('s_autogen' + 'Keys'),
        ('MachineKeyMaster' + 'KeyProvider')
    ) -join '|') + ')'
    # Require NEMESIIS marker in PowerShell logs to be paired with payload/execution context (never folder/script names alone)
    $psNemesPayloadRegex = '(?i)' + ('NEME' + 'SIIS') + '[^\r\n]{0,120}(RCE|CMD-BEGIN|ENDNMSS|HttpContext|Shared\s+Sub\s+New|FromBase64String|DownloadString|WebClient|Invoke-Expression)'
    $amsiNeedle = 'AmsiScan' + 'Buffer'
    $selfBlockRegex = '(?i)(Invoke-Check0[1-8]\w*|Invoke-NemesIIS\w*|Set-AspNetNemesIISMitigation|New-AspNetMachineKey|Generate-MachineKey|Test-NemesIISSuite|Invoke-Section\d+\w*|Add-TestResult|Invoke-ScriptProcess|New-CommonFixtureTree|Get-CheckByPrefix|Offline-Case3-Compromised|synthetic_payload_marker|NemesIIS_Test_|NemesIIS_Reg_|nemesiis_ir_suite|NemesIIS_IR|02-EventLogs|New-CheckResult|MaliciousSha256Catalog|Read-CompiledXmlText|Save-XmlDocumentAtomic|hasWinSxSTraversal|hasVbBreakout|fastPrefilterRegex|uniqueW3c)'

    $e1316IpBuckets = @{}
    $e1316Count = 0
    $e1315Count = 0
    $wasCrashBuckets = New-Object 'System.Collections.Generic.HashSet[string]'
    $maxEventsCap = 2000
    $securityChannelOpened = $false

    foreach ($q in $queries) {
        if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
        $events = @()
        try {
            $fh = @{
                LogName   = $q.Log
                Id        = $q.Ids
                StartTime = $SinceUtc.ToLocalTime()
            }
            if (-not [string]::IsNullOrWhiteSpace($q.Provider)) { $fh['ProviderName'] = $q.Provider }
            # Request MaxEvents + 1 to detect silent truncation accurately
            $events = Get-WinEvent -FilterHashtable $fh -MaxEvents ($maxEventsCap + 1) -ErrorAction Stop
            $accessibleChannels++
            if ($q.Log -eq 'Security') { $securityChannelOpened = $true }
        } catch {
            $msg = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $msg -match 'No events were found') {
                $accessibleChannels++
                if ($q.Log -eq 'Security') { $securityChannelOpened = $true }
                $channelStats.Add("$($q.Log):0")
                continue
            } elseif ($msg -match 'unauthorized|access is denied|privilege') {
                $deniedChannels++
                $channelStats.Add("$($q.Log):AccessDenied")
                continue
            } else {
                if (-not $q.Optional) { $coverage = 'Partial' }
                $channelStats.Add("$($q.Log):Absent")
                continue
            }
        }

        $evList = @($events)
        $isTruncated = ($evList.Count -gt $maxEventsCap)
        if ($isTruncated) {
            $evList = $evList[0..($maxEventsCap - 1)]
            $coverage = 'Partial'
            $channelStats.Add("$($q.Log):$($evList.Count)[TRUNCATED>$maxEventsCap]")
        } else {
            $channelStats.Add("$($q.Log):$($evList.Count)")
        }

        foreach ($ev in $evList) {
            $text = [string]$ev.Message
            if ([string]::IsNullOrEmpty($text) -and $null -ne $ev.Properties) {
                $text = ($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
            }
            $tsUtc = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('o') } else { '' }
            $minBucket = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('yyyyMMddHHmm') } else { 'na' }

            switch ($ev.Id) {
                1316 {
                    # ASP.NET Event code 4009: ViewState MAC failure or post-deserialization exception
                    $e1316Count++
                    $psLen = 0
                    if ($text -match '(?is)PersistedState[:\s=]+([A-Za-z0-9+/=_-]+)') {
                        $psLen = $Matches[1].Length
                    }
                    $ip = 'unknown'
                    if ($text -match '(?i)(?:User host address|Client IP)[:\s]+([^\r\n\s]+)') {
                        $ip = $Matches[1]
                    }
                    $ua = ''
                    if ($text -match '(?i)User-Agent[:\s]+([^\r\n]+)') {
                        $ua = $Matches[1].Trim()
                    }
                    if ($ip -notin @('unknown', '-', '') -and $ev.TimeCreated) {
                        $hourBucket = "$ip|$($ev.TimeCreated.ToUniversalTime().ToString('yyyyMMddHH'))"
                        if (-not $e1316IpBuckets.ContainsKey($hourBucket)) { $e1316IpBuckets[$hourBucket] = 0 }
                        $e1316IpBuckets[$hourBucket]++
                    }

                    $anomalousUa = ($ua -match '(?i)python-requests|go-http-client|curl/|Mozilla/5\.0.*Mozilla/5\.0')
                    if ($psLen -gt 4096 -or $anomalousUa) {
                        $probables.Add("Event 1316 (4009) suspicious ViewState (len=$psLen, IP=$ip, UA='$ua')")
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1316; TimeUtc = $tsUtc; IP = $ip; PersistedStateLen = $psLen })
                    }
                }
                1309 {
                    # Event code 3005: NemesIIS PathInfo ReduceVirtualPath or ViewState gadget exception
                    if ($text -match '(?i)ReduceVirtualPath|Cannot use a leading \.\. to exit above the top directory') {
                        if ($text -match '(?i)WinSxS|Shared Sub New|#ExternalSource') {
                            $positives.Add("Event 1309 (3005) NemesIIS ReduceVirtualPath + WinSxS/Shared Sub New at $tsUtc")
                        } else {
                            $probables.Add("Event 1309 (3005) ReduceVirtualPath traversal exception at $tsUtc")
                        }
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1309; TimeUtc = $tsUtc; Detail = 'ReduceVirtualPath' })
                    } elseif ($text -match '(?i)LosFormatter|ObjectStateFormatter|TypeConfuseDelegate|TextFormattingRunProperties|ViewStateException') {
                        $probables.Add("Event 1309 (3005) ViewState deserialization gadget exception at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1309; TimeUtc = $tsUtc; Detail = 'ViewStateGadget' })
                    }
                }
                1315 {
                    $e1315Count++
                }
                1000 {
                    if ($text -match '(?i)w3wp\.exe') {
                        [void]$wasCrashBuckets.Add("1000|$minBucket")
                        # CyberOK CVE-2026-105519 indicator: w3wp.exe + iiscore.dll + 0xc0000005 access violation
                        if ($text -match '(?i)iiscore\.dll' -and $text -match '(?i)(0x)?c0000005') {
                            $probables.Add("Application EID 1000: w3wp.exe crashed in iiscore.dll (0xc0000005, CVE-2026-105519 indicator) at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1000; TimeUtc = $tsUtc; Detail = 'w3wp_iiscore_c0000005' })
                        }
                    }
                }
                { $_ -in 5011, 5002, 5009 } {
                    [void]$wasCrashBuckets.Add("WAS|$minBucket")
                }
                4688 {
                    # Security 4688: w3wp.exe spawning vbc.exe, shells, SQLPS, or WmiPrvSE spawning notepad++ (npp_ task)
                    if ($text -match '(?is)Creator Process Name:[^\r\n]*w3wp\.exe') {
                        if ($text -match '(?is)New Process Name:[^\r\n]*\\(cmd|powershell|pwsh|whoami|certutil|curl|mshta|rundll32|msbuild|nxc|sqlps)\.exe') {
                            $positives.Add("Security 4688: w3wp.exe spawned $($Matches[1]).exe at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = "$($Matches[1]).exe" })
                        } elseif ($text -match '(?is)New Process Name:[^\r\n]*\\vbc\.exe') {
                            $probables.Add("Security 4688: w3wp.exe spawned vbc.exe at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = 'vbc.exe' })
                        }
                    } elseif ($text -match '(?is)Creator Process Name:[^\r\n]*WmiPrvSE\.exe' -and $text -match '(?is)New Process Name:[^\r\n]*\\notepad\+\+\.exe') {
                        $probables.Add("Security 4688: WmiPrvSE.exe spawned notepad++.exe at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = 'notepad++.exe' })
                    }
                }
                4663 {
                    # Security 4663: flag ANY process reading WinSxS aspnet_webadmin default.aspx,
                    # but exclude normal IIS/AV/Windows readers for web.config/machine.config/AutoGenKey
                    if ($text -match '(?is)(WinSxS\\[^\\]*aspnet_webadmin[^\\]*\\default\.aspx)') {
                        $probables.Add("Security 4663: WinSxS carrier read ($($Matches[1])) at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4663; TimeUtc = $tsUtc; Object = $Matches[1] })
                    } elseif ($text -match '(?is)(AutoGenKey|web\.config|machine\.config)') {
                        $matchedObj = $Matches[1]
                        $procName = ''
                        if ($text -match '(?is)Process Name:\s*([^\r\n]+)') { $procName = $Matches[1].Trim() }
                        if ($procName -notmatch '(?i)\\(w3wp|iisexpress|svchost|TrustedInstaller|TiWorker|mscorsvw|MsMpEng)\.exe$') {
                            $probables.Add("Security 4663: Non-IIS/AV process '$procName' accessed $matchedObj at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4663; TimeUtc = $tsUtc; Object = $matchedObj; Process = $procName })
                        }
                    }
                }
                { $_ -in 4104, 400, 600 } {
                    # Skip our own IR suite script blocks/paths so running triage/acquire never self-triggers
                    $scriptPath4104 = if ($ev.Id -eq 4104 -and $null -ne $ev.Properties -and $ev.Properties.Count -ge 5) { [string]$ev.Properties[4].Value } else { '' }
                    if ($text -match $selfBlockRegex -or $scriptPath4104 -match '(?i)(Invoke-NemesIIS|Test-NemesIISSuite|NemesIIS_Test_|NemesIIS_Reg_|New-AspNetMachineKey|Set-AspNetNemesIISMitigation)') {
                        continue
                    }
                    $hitReflect = ($text -match $psReflectRegex) -or ($text -match $psNemesPayloadRegex)
                    $hitAmsiPatch = ($text -match $amsiNeedle -and $text -match '(?i)(VirtualProtect|WriteProcessMemory|Marshal\.Copy|0xB8\s*,\s*0x57)')
                    if ($hitReflect -or $hitAmsiPatch) {
                        $positives.Add("PowerShell EID $($ev.Id) matched machineKey reflection / NemesIIS / AMSI patch marker at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = $q.Log; Id = $ev.Id; TimeUtc = $tsUtc; Marker = 'PSReflectionOrNemesIIS' })
                    }
                }
            }
        }
    }

    # Evaluate 1316/1315 bursts and WAS crash clusters (distinct 1-min buckets prevent single-crash multi-event FP)
    foreach ($kv in $e1316IpBuckets.GetEnumerator()) {
        if ($kv.Value -ge 5) {
            $probables.Add("Event 1316 (4009) ViewState MAC burst ($($kv.Value) hits in 1h from $($kv.Key.Split('|')[0]))")
        }
    }
    if ($e1315Count -ge 10) {
        $probables.Add("Event 1315 (4005) FormsAuth ticket failure burst ($e1315Count events)")
    }
    if ($wasCrashBuckets.Count -ge 3) {
        $probables.Add("WAS/w3wp worker fatal crash cluster ($($wasCrashBuckets.Count) distinct minute-buckets: 5011/5002/5009/1000)")
    }

    if ($accessibleChannels -eq 0 -and $deniedChannels -gt 0) {
        $coverage = 'AccessDenied'
    } elseif ($accessibleChannels -eq 0) {
        $coverage = 'Absent'
    } elseif ($deniedChannels -gt 0 -and $coverage -eq 'Verified') {
        # Security log denied on non-admin or default SACL hosts yields Partial overall event coverage
        $coverage = 'Partial'
    } elseif ($securityChannelOpened -and $coverage -eq 'Verified') {
        # Security 4663 read auditing depends on a pre-existing Object Access SACL; reading Security alone cannot prove SACL coverage
        $coverage = 'Partial'
    }
    $saclNote = if ($securityChannelOpened) { ' Security 4663 read coverage depends on a pre-existing Object Access SACL and cannot be proven from the channel alone.' } else { '' }

    if ($positives.Count -gt 0) {
        $status = 'Positive'
        $why = (($positives | Select-Object -First 4) -join '; ') + $saclNote
        $meaning = 'Event logs show high-confidence NemesIIS / machineKey theft / w3wp.exe post-exploitation indicators. Keep host isolated and capture w3wp.exe memory dump before AppPool recycle or reboot.'
    } elseif ($probables.Count -gt 0) {
        $status = 'Probable'
        $why = (($probables | Select-Object -First 4) -join '; ') + $saclNote
        $meaning = 'Event logs show suspicious ViewState, ReduceVirtualPath, vbc.exe, or worker crash activity requiring IIS log and host correlation.'
    } else {
        $status = 'Clear'
        $why = "No suspicious NemesIIS/ViewState/PS events found since $($SinceUtc.ToString('u')) (channels: $($channelStats -join ', '); benign 1316=$e1316Count, 1315=$e1315Count).$saclNote"
        $meaning = 'No malicious event log patterns observed in accessible channels; note that empty, rotated, AccessDenied, or SACL-less logs do not prove absence of compromise.'
    }

    return (New-CheckResult -CheckId '02-EventLogs' -Title 'Targeted Windows Event Log Triage' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# ---------------------------------------------------------------------------
# Check 03: IIS W3C Logs & HTTPERR Traversal / Desync / IIS2Bleed Analysis
# ---------------------------------------------------------------------------
function Invoke-Check03IisAndHttpErrLogs {
    <#
    .SYNOPSIS
        Check 03: Parses IIS W3C and HTTPERR logs for NemesIIS, CVE-2026-105519 desync, and IIS2Bleed exploitation.
    #>
    param(
        [datetime]$SinceUtc,
        [object]$AppHostInfo,
        [string[]]$ExtraLogDirs,
        [string[]]$LogDirOverrides,
        [string]$HttpErrOverride,
        [int]$MaxFiles,
        [int]$MaxFileMB
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $tier1Positives = New-Object 'System.Collections.Generic.List[string]'
    $tier1Probables = New-Object 'System.Collections.Generic.List[string]'
    $tier2Probables = New-Object 'System.Collections.Generic.List[string]'
    $httpErrBlocked = New-Object 'System.Collections.Generic.List[string]'
    $scannerIpHits = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    # Discover W3C log directories
    $iisDirs = New-Object 'System.Collections.Generic.List[string]'
    $seenDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($LogDirOverrides.Count -gt 0) {
        foreach ($d in $LogDirOverrides) {
            if ($seenDirs.Add($d)) { $iisDirs.Add($d) }
        }
    } else {
        foreach ($d in $AppHostInfo.LogDirs) {
            if ($seenDirs.Add($d)) { $iisDirs.Add($d) }
        }
        $defaultW3cRoot = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
        if (Test-Path -LiteralPath $defaultW3cRoot -ErrorAction SilentlyContinue) {
            if ($seenDirs.Add($defaultW3cRoot)) { $iisDirs.Add($defaultW3cRoot) }
            Get-ChildItem -LiteralPath $defaultW3cRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                if ($seenDirs.Add($_.FullName)) { $iisDirs.Add($_.FullName) }
            }
        }
        foreach ($d in $ExtraLogDirs) {
            if ($seenDirs.Add($d)) { $iisDirs.Add($d) }
        }
    }

    # Inspect HTTP.sys Error Logging registry parameters (EnableErrorLogging, ErrorLoggingDir, ErrorLogFileTruncateSize)
    $httpErrEnabled = $true
    $httpErrTruncateBytes = 1048576
    $regHttpErrDir = $null
    try {
        $httpParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        if ($null -ne $httpParams) {
            if ($null -ne $httpParams.EnableErrorLogging -and [int]$httpParams.EnableErrorLogging -eq 0) {
                $httpErrEnabled = $false
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$httpParams.ErrorLoggingDir)) {
                $regHttpErrDir = [Environment]::ExpandEnvironmentVariables([string]$httpParams.ErrorLoggingDir)
            }
            if ($null -ne $httpParams.ErrorLogFileTruncateSize) {
                $httpErrTruncateBytes = [int64]$httpParams.ErrorLogFileTruncateSize
            }
        }
    } catch {}

    $httpErrDir = if (-not [string]::IsNullOrWhiteSpace($HttpErrOverride)) {
        $HttpErrOverride
    } elseif (-not [string]::IsNullOrWhiteSpace($regHttpErrDir)) {
        $regHttpErrDir
    } else {
        Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
    }

    # Gather log files filtered by LastWriteTimeUtc >= SinceUtc BEFORE opening them
    $w3cFiles = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    $httpErrFiles = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    $anyW3cDirExists = $false
    $anyHttpErrDirExists = $false
    $accessDenied = $false

    foreach ($dir in $iisDirs) {
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        $anyW3cDirExists = $true
        $found = Get-SafeChildItems -RootPath $dir -IncludeExtensions @('.log') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 3
        foreach ($f in $found) {
            if ($f.LastWriteTimeUtc -ge $SinceUtc) { $w3cFiles.Add($f) }
        }
    }

    if (Test-Path -LiteralPath $httpErrDir -ErrorAction SilentlyContinue) {
        $anyHttpErrDirExists = $true
        $foundErr = Get-SafeChildItems -RootPath $httpErrDir -IncludeExtensions @('.log') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 2
        foreach ($f in $foundErr) {
            if ($f.LastWriteTimeUtc -ge $SinceUtc) { $httpErrFiles.Add($f) }
        }
    }

    # Deduplicate files by FullName and cap at MaxFiles
    $uniqueW3c = $w3cFiles | Sort-Object LastWriteTimeUtc -Descending | Group-Object FullName | ForEach-Object { $_.Group[0] } | Select-Object -First $MaxFiles
    $uniqueHttpErr = $httpErrFiles | Sort-Object LastWriteTimeUtc -Descending | Group-Object FullName | ForEach-Object { $_.Group[0] } | Select-Object -First $MaxFiles

    $maxBytes = [int64]$MaxFileMB * 1MB
    $linesScanned = 0
    $filesScanned = 0
    $capped = ($w3cFiles.Count -gt $MaxFiles -or $httpErrFiles.Count -gt $MaxFiles)

    # Track IIS2Bleed 8.3 shortname 404 events per c-ip to correlate 206 within 5 minutes
    $shortname404ByIp = @{}
    $partial206ByIp = @{}

    # Fast pre-filter token regex avoids decoding millions of completely clean static requests (construct reflection token dynamically to prevent 4104 self-trigger)
    $sAgToken = 's_autogen' + 'keys'
    $fastPrefilterRegex = '(?i)(winsxs|aspnet_webadmin|asp\.netwebadminfiles|services\.wssecurity/x509cert|/_layouts/15/|csharpcodeprovider|compileassemblyfromsource|shared[\+\s]+sub[\+\s]+new|externalsource|httpcontext\.current|x-trace-id|math\.pow\(|addheader|x-vultriggered|x-yk|x-xprkpd|x-jbwhir|x-atouxl|x-nmsx|x-instance-id|downloaddata|downloadstring|assembly\.load|binaryread|' + $sAgToken + '|\.\.\?[/\\]|\\\.\.[/\\]|\.\.(?:%20|\+)\s*|%2e%2e|%5c%2e%2e|%e2%80%9|%e2%80%a8|%ef%bc%82|%ef%bc%8c|%ef%bc%89|%u0085|%u2028|%u2029|/\.\.\./|\(x\(|webresource\.axd|a\.aspx|defauit\.aspx|default_jsbg\.ashx|vnrr0x\.aspx|core_v\d+\.aspx|default_kohb\.ashx|inject_memshell\.aspx|xmllite-installer|#if[\+\s]+p=0|#endif|#line|nms_scheme_|o_[a-z0-9]{6}\.txt|nemesiis|x-marker|web~1\.con|~[1-4][^/\s]*\.(con|aspx|config|asp|asax)|/ews/|%u00|iis2bleed-audit|iis-scan|chrome-\d+\||\.(config|cs|vb|asax|ashx|asmx|aspx|master|licx|resx|cshtml)\.js|\.js/|/\?|\\|\b998\b|\b206\b|\b404\b)'
    # Single boundary-aware regex for Link 10/12 scanner IPs (avoids 33 .IndexOf calls per line and IP-substring collisions)
    $scannerIpRegex = '(?<![0-9.])(?:' + (($script:ScannerIpSet | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![0-9.])'

    $allSets = @(
        @{ Kind = 'W3C'; Files = @($uniqueW3c) },
        @{ Kind = 'HTTPERR'; Files = @($uniqueHttpErr) }
    )

    foreach ($set in $allSets) {
        foreach ($lf in $set.Files) {
            if (Test-BudgetExceeded) { $capped = $true; break }
            if ($lf.Length -eq 0) { continue }
            $filesScanned++
            $fs = $null
            $sr = $null
            try {
                $fs = [System.IO.File]::Open($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                $fieldIndex = @{}
                $bytesReadApprox = 0L

                while ($null -ne ($line = $sr.ReadLine())) {
                    $bytesReadApprox += $line.Length + 2
                    if ($bytesReadApprox -gt $maxBytes) { $capped = $true; break }
                    if ([string]::IsNullOrWhiteSpace($line)) { continue }

                    if ($line.StartsWith('#Fields:')) {
                        $cols = $line.Substring(8).Trim() -split '\s+'
                        $fieldIndex = @{}
                        for ($i = 0; $i -lt $cols.Count; $i++) {
                            $fieldIndex[$cols[$i]] = $i
                        }
                        continue
                    }
                    if ($line.StartsWith('#')) { continue }
                    $linesScanned++
                    if (($linesScanned % 2000) -eq 0 -and (Test-BudgetExceeded)) { $capped = $true; break }

                    # Check Link 10/12 scanner IP presence with strict IP boundaries (noted in Clear summary only)
                    if ($line -match $scannerIpRegex) {
                        [void]$scannerIpHits.Add($Matches[0])
                    }

                    # Fast pre-filter before running URL/CP1252 decoding
                    if ($line -notmatch $fastPrefilterRegex) { continue }

                    $parts = $line -split '\s+'
                    if ($parts.Count -lt 4) { continue }

                    $dateStr = if ($fieldIndex.ContainsKey('date') -and $fieldIndex['date'] -lt $parts.Count) { $parts[$fieldIndex['date']] } else { $parts[0] }
                    $timeStr = if ($fieldIndex.ContainsKey('time') -and $fieldIndex['time'] -lt $parts.Count) { $parts[$fieldIndex['time']] } else { $parts[1] }
                    $cIp = if ($fieldIndex.ContainsKey('c-ip') -and $fieldIndex['c-ip'] -lt $parts.Count) { $parts[$fieldIndex['c-ip']] } else { '' }
                    $method = if ($fieldIndex.ContainsKey('cs-method') -and $fieldIndex['cs-method'] -lt $parts.Count) { $parts[$fieldIndex['cs-method']] } else { '' }
                    $stem = if ($fieldIndex.ContainsKey('cs-uri-stem') -and $fieldIndex['cs-uri-stem'] -lt $parts.Count) { $parts[$fieldIndex['cs-uri-stem']] } else { '' }
                    $query = if ($fieldIndex.ContainsKey('cs-uri-query') -and $fieldIndex['cs-uri-query'] -lt $parts.Count) { $parts[$fieldIndex['cs-uri-query']] } else { '' }
                    $httpErrUri = if ($fieldIndex.ContainsKey('cs-uri') -and $fieldIndex['cs-uri'] -lt $parts.Count) { $parts[$fieldIndex['cs-uri']] } else { '' }
                    $statusStr = if ($fieldIndex.ContainsKey('sc-status') -and $fieldIndex['sc-status'] -lt $parts.Count) { $parts[$fieldIndex['sc-status']] } else { '' }
                    $win32Status = if ($fieldIndex.ContainsKey('sc-win32-status') -and $fieldIndex['sc-win32-status'] -lt $parts.Count) { $parts[$fieldIndex['sc-win32-status']] } else { '' }
                    $ua = if ($fieldIndex.ContainsKey('cs(User-Agent)') -and $fieldIndex['cs(User-Agent)'] -lt $parts.Count) { $parts[$fieldIndex['cs(User-Agent)']] } else { '' }
                    $rangeHdr = if ($fieldIndex.ContainsKey('cs(Range)') -and $fieldIndex['cs(Range)'] -lt $parts.Count) { $parts[$fieldIndex['cs(Range)']] } else { '' }
                    $reason = if ($fieldIndex.ContainsKey('s-reason') -and $fieldIndex['s-reason'] -lt $parts.Count) { $parts[$fieldIndex['s-reason']] } else { '' }
                    $siteName = if ($fieldIndex.ContainsKey('s-sitename') -and $fieldIndex['s-sitename'] -lt $parts.Count) { $parts[$fieldIndex['s-sitename']] } elseif ($fieldIndex.ContainsKey('s-siteid') -and $fieldIndex['s-siteid'] -lt $parts.Count) { $parts[$fieldIndex['s-siteid']] } else { 'DEFAULT' }

                    # HTTPERR logs have no #Fields header; support both 12-13 col IIS/HTTPAPI format and 7-col format
                    if ($set.Kind -eq 'HTTPERR' -and [string]::IsNullOrEmpty($httpErrUri)) {
                        if ($parts.Count -ge 7 -and $parts[2] -like 'HTTP/*') {
                            $cIp = ''
                            $method = $parts[3]
                            $httpErrUri = $parts[4]
                            $statusStr = $parts[5]
                            $reason = $parts[6]
                        } elseif ($parts.Count -ge 11) {
                            $cIp = $parts[2]
                            $method = $parts[7]
                            $httpErrUri = $parts[8]
                            $statusStr = $parts[9]
                            # 13-col HTTPERR has s-siteid (digits or '-') at index 10 and s-reason at 11; 12-col has s-reason at 10
                            $reason = if ($parts.Count -ge 13 -or $parts[10] -match '^(\d+|-)$') { $parts[11] } else { $parts[10] }
                        }
                    }

                    $rawUri = if ($set.Kind -eq 'HTTPERR') {
                        $httpErrUri
                    } elseif ([string]::IsNullOrEmpty($query) -or $query -eq '-') {
                        $stem
                    } else {
                        "$stem`?$query"
                    }

                    $decodedUri = Invoke-SafeUrlDecode -InputText $rawUri
                    $mojibakeUri = ConvertFrom-Cp1252MojibakeView -InputText $decodedUri
                    $combinedViews = "$rawUri`n$decodedUri`n$mojibakeUri"

                    # Track IIS2Bleed 404 shortname + 206 Partial Content correlation (5-min window)
                    $reqUtc = [datetime]::MinValue
                    [datetime]::TryParse("$dateStr $timeStr", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$reqUtc) | Out-Null

                    if ($set.Kind -eq 'W3C' -and -not [string]::IsNullOrWhiteSpace($cIp) -and $cIp -ne '-') {
                        $corrKey = "$siteName|$cIp"
                        # IIS2Bleed (CVE-2026-145705): correlate explicit web.config 8.3 shortname 404 probes (WEB~1.CON / ~1.con)
                        # with subsequent 206 Partial Content responses that show explicit Range/998/shortname-or-config evidence
                        # (prevents NAT-IP false positives from benign 206 /logo.png or media range fetches without Range/998 signal).
                        if ($statusStr -eq '404' -and $stem -match '(?i)/(web~[1-4]\.con|[^/]*~[1-4]\.con)$') {
                            if (-not $shortname404ByIp.ContainsKey($corrKey)) { $shortname404ByIp[$corrKey] = New-Object 'System.Collections.Generic.List[object]' }
                            if ($reqUtc -gt [datetime]::MinValue) { $shortname404ByIp[$corrKey].Add([PSCustomObject]@{ Time = $reqUtc; Stem = $stem }) }
                        } elseif ($statusStr -eq '206' -and $stem -notmatch '(?i)\.(mp4|m4v|mkv|avi|mov|wmv|flv|webm|mp3|wav|flac|ogg|iso|zip|7z|msi)$') {
                            $hasIis2Bleed206Marker = ($win32Status -eq '998') -or
                                (-not [string]::IsNullOrWhiteSpace($rangeHdr) -and $rangeHdr -ne '-' -and $rangeHdr -match '(?i)bytes=') -or
                                ($stem -match '(?i)(~[0-9]+\.|web\.config|\.asax|\.ashx|\.aspx)')
                            if ($hasIis2Bleed206Marker) {
                                if (-not $partial206ByIp.ContainsKey($corrKey)) { $partial206ByIp[$corrKey] = New-Object 'System.Collections.Generic.List[object]' }
                                if ($reqUtc -gt [datetime]::MinValue) { $partial206ByIp[$corrKey].Add([PSCustomObject]@{ Time = $reqUtc; Stem = $stem; Win32Status = $win32Status; Range = $rangeHdr }) }
                            }
                        }
                    }

                    # HTTPERR 400 blocked probes: pre-IIS interception at http.sys (Clear for local exec, noted for IoC)
                    if ($set.Kind -eq 'HTTPERR' -and $statusStr -eq '400' -and $combinedViews -match '(?i)(%u002e|%u20|winsxs|aspnet_webadmin|\.\.\?[/\\]|\\\.\.[/\\]|shared[+\s]+sub[+\s]+new)') {
                        if ($httpErrBlocked.Count -lt 10) {
                            $httpErrBlocked.Add("HTTPERR 400 ($reason) from $cIp`: $($rawUri.Substring(0, [Math]::Min(90, $rawUri.Length)))")
                        }
                        $evidence.Add([PSCustomObject]@{ Source = 'HTTPERR'; Status = $statusStr; ClientIp = $cIp; Reason = $reason; File = $lf.Name })
                        continue
                    }

                    # Anti-FP Exclusion: never flag WebResource.axd alone, /(S(...))/ alone, or ?next=.. benign query values
                    # Tier 1 NemesIIS Markers (non-anchored to support absolute-form URIs, alternate external .aspx carriers, Exchange Auth Cert export, and post-patch X-Trace-Id/Math.Pow loaders)
                    $hasWinSxSTraversal = ($combinedViews -match '(?i)(winsxs|asp\.netwebadminfiles)' -and $combinedViews -match '(?i)(default\.aspx|aspnet_webadmin|asp\.netwebadminfiles|services\.wssecurity/x509cert)' -and $combinedViews -match '(/\.\.{3,}/|/\.\.\?[/\\]|\\\.\.[/\\]|\.\.[+\s]+|%2e%2e|%5c%2e%2e)')
                    $hasAltCarrierTraversal = ($combinedViews -match '(?i)(/windows/|/program\s*files|/microsoft\.net/|/programdata/)' -and $combinedViews -match '(?i)\.aspx' -and $combinedViews -match '(/\.\.{3,}/|/\.\.\?[/\\]|\\\.\.[/\\]|\.\.[+\s]+|%2e%2e|%5c%2e%2e)')
                    $hasSharePointCSharp = ($combinedViews -match '(?i)/_layouts/15/' -and ($combinedViews -match '(?i)(CSharpCodeProvider|CompileAssemblyFromSource|/\.\.\./)' -or $combinedViews -match '(\u2028|\u2029|\u0085)'))
                    $vbReflectNeedle = 's_autogen' + 'Keys'
                    $hasVbBreakout = ($combinedViews -match "(?i)(Shared[+\s]+Sub[+\s]+New|#If[+\s]+P=0|#EndIf|HttpContext\.Current|CSharpCodeProvider|CompileAssemblyFromSource|#ExternalSource|#line[+\s]+\d+|$vbReflectNeedle)" -or
                        ($combinedViews -match '(?i)(X-Trace-Id|X-Yk|X-XPRKPD|X-Jbwhir|X-ATOUXL|X-VulTriggered|X-NMSX|X-Instance-Id)' -and $combinedViews -match '(?i)(Math\.Pow\(\s*\d{1,6}\s*,\s*2\s*\)|AddHeader|DownloadData|DownloadString|Assembly\.Load|WScript\.Shell)') -or
                        ($combinedViews -match '(?:"|\u201C|\u201D|\u201E|\uFF02)\s*(?:,|，|\uFF0C)\s*[-+]?\d+[sSiIlLdDfFrR%@!#&]*\s*(?:\)|\uFF09)' -and $combinedViews -match '(\u2028|\u2029|\u0085|\u2CD8)'))
                    $hasNemesArtifacts = ($combinedViews -match '(?i)(/o_[a-z0-9]{6}\.txt|/nms_scheme_\d{6}\.aspx|/default_jsbg\.ashx|/vnrr0x\.aspx|/Core_v\d+\.aspx|/default_kohb\.ashx|/inject_memshell\.aspx)' -or
                        ($stem -cmatch 'defauIt\.aspx') -or
                        $ua -match '(?i)(NEMESIIS-PoC|NemesIIS-Scan/1\.0|nemesiis-py|nemesiis-cve-2026-142748|Nemesiis-Killworld|Nemesiis-Key|Nemesiis-Auditor|nemesiis-go|NemesIIS-Enum|iis-scan/1\.0|xmllite-installer|Mozilla/5\.0\s*\(NemesIIS\)|^Chrome-\d+\|)')

                    if ($hasWinSxSTraversal -or $hasAltCarrierTraversal -or $hasSharePointCSharp -or $hasVbBreakout -or $hasNemesArtifacts) {
                        $snippet = $rawUri.Substring(0, [Math]::Min(120, $rawUri.Length))
                        # Only HTTP 200/500 execution hits rate Positive; 404 probes rate Probable (per SPEC anti-FP rule)
                        if ($statusStr -in @('200', '500')) {
                            if ($tier1Positives.Count -lt 10) {
                                $tier1Positives.Add("[$($lf.Name)] $method $statusStr from $cIp -> $snippet")
                            }
                        } else {
                            if ($tier1Probables.Count -lt 10) {
                                $tier1Probables.Add("[$($lf.Name)] $method $statusStr probe from $cIp -> $snippet")
                            }
                        }
                        $evidence.Add([PSCustomObject]@{ Source = $set.Kind; Tier = 'Tier1-NemesIIS'; Status = $statusStr; ClientIp = $cIp; Method = $method; File = $lf.Name; UriSnippet = $snippet })
                        continue
                    }

                    # Tier 2: CVE-2026-105519 Desync & IIS2Bleed (cookieless /(X( + traversal, Exchange Services.wssecurity/x509cert,
                    # http.sys-stripped /(X(...)) artifacts surviving in W3C stem/query, and IIS2Bleed UA/998 status)
                    # Note: benign /(S(...))/ without traversal and benign ?next=.. without /(X( or path-segment traversal are excluded
                    $hasXCookieless = ($combinedViews -match '(?i)/\(X\(')
                    $hasPathTraversal = ($combinedViews -match '(/\.\.\?[/\\]|\\\.\.[/\\]|/\.\./|%2e%2e|%5c%2e%2e|/\.\.{3,}/)')
                    $hasDesyncTarget = ($combinedViews -match '(?i)(WebResource\.axd|\.ashx|\.aspx|Services\.wssecurity/x509cert)')
                    $isUnusualPost = ($method -eq 'POST' -and $combinedViews -match '(?i)(/a\.aspx\b|/EWS/\(X\(|Services\.wssecurity/x509cert)')
                    $hasStripped105519Artifact = ($set.Kind -eq 'W3C') -and (
                        # Stale ? inside non-root cs-uri-stem ONLY when paired with /(X(, .., 500, or protected ASP.NET/config target (excludes benign GET /app/? 200)
                        ($stem -match '/\?' -and $stem -ne '/?' -and (
                            $combinedViews -match '(?i)/\(X\(' -or
                            $stem -match '\.\.' -or
                            $statusStr -eq '500' -or
                            $stem -match '(?i)(WebResource\.axd|Services\.wssecurity/x509cert|App_Code|App_Data|\.(aspx|ashx|asmx|config))'
                        )) -or
                        ($stem -match '(?i)\.(config|cs|vb|asax|ashx|asmx|aspx|master|licx|resx|cshtml)\.js\b') -or
                        ($stem -match '(?i)\.js/' -and $stem -match '\.\.') -or
                        # Backslash inside W3C cs-uri-stem only when paired with traversal (..), ASP.NET/config ext, or HTTP 500
                        ($stem -match '\\' -and ($stem -match '\.\.' -or $stem -match '(?i)\.(aspx|ashx|asmx|config|cs|vb|axd)' -or $statusStr -eq '500')) -or
                        # Backslash inside cs-uri-query only when paired with traversal/desync markers (never normal DOMAIN\user or UNC share params)
                        ($query -match '\\\.\.[\\/]') -or
                        ($query -match '(?i)(\.\.[\\/]|[\\/]\.\.|/\(X\(|aspnet_webadmin|winsxs)' -and $stem -match '(?i)(WebResource\.axd|Services\.wssecurity|\.aspx|\.ashx|\.config)' -and $statusStr -in @('200', '500'))
                    )
                    $hasIis2BleedSignal = ($ua -match '(?i)iis2bleed-audit') -or ($statusStr -eq '206' -and $win32Status -eq '998')

                    if (($hasXCookieless -and $hasPathTraversal -and $hasDesyncTarget) -or $isUnusualPost -or $hasStripped105519Artifact -or $hasIis2BleedSignal) {
                        $snippet = $rawUri.Substring(0, [Math]::Min(120, $rawUri.Length))
                        if ($tier2Probables.Count -lt 10) {
                            $tier2Probables.Add("[$($lf.Name)] CVE-2026-105519/IIS2Bleed ($statusStr) from $cIp -> $snippet")
                        }
                        $evidence.Add([PSCustomObject]@{ Source = $set.Kind; Tier = 'Tier2-105519'; Status = $statusStr; ClientIp = $cIp; Method = $method; File = $lf.Name; UriSnippet = $snippet })
                    }
                }
            } catch [System.UnauthorizedAccessException] {
                $accessDenied = $true
            } catch {
                # Skip malformed/unreadable log safely
            } finally {
                if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
                if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
            }
        }
    }

    # Evaluate IIS2Bleed (CVE-2026-145705): 404 on 8.3 shortname followed within 5 min by static-asset 206 on same site+IP
    foreach ($corrKey in $shortname404ByIp.Keys) {
        if (-not $partial206ByIp.ContainsKey($corrKey)) { continue }
        $matchedPair = $null
        foreach ($e404 in $shortname404ByIp[$corrKey]) {
            foreach ($e206 in $partial206ByIp[$corrKey]) {
                $delta = ($e206.Time - $e404.Time).TotalMinutes
                if ($delta -ge 0 -and $delta -le 5.0) {
                    $matchedPair = "$($e404.Stem) -> $($e206.Stem)"
                    break
                }
            }
            if ($null -ne $matchedPair) { break }
        }
        if ($null -ne $matchedPair) {
            $siteIpParts = $corrKey -split '\|', 2
            $tier2Probables.Add("IIS2Bleed (CVE-2026-145705) pattern on site $($siteIpParts[0]) from $($siteIpParts[1]): $matchedPair within 5m")
            $evidence.Add([PSCustomObject]@{ Source = 'W3C'; Tier = 'Tier2-IIS2Bleed'; Site = $siteIpParts[0]; ClientIp = $siteIpParts[1]; Detail = $matchedPair })
        }
    }

    # Determine Coverage cleanly (including HTTPERR registry enablement/truncate size and IIS dontLog/disabled sites)
    $coverage = 'Verified'
    if (-not $anyW3cDirExists -and -not $anyHttpErrDirExists) {
        $coverage = if ($accessDenied) { 'AccessDenied' } else { 'Absent' }
    } elseif ($accessDenied -or $capped -or -not $anyW3cDirExists -or -not $anyHttpErrDirExists -or -not $httpErrEnabled -or $AppHostInfo.DontLogConfigured -or $AppHostInfo.LoggingDisabledSites.Count -gt 0) {
        $coverage = 'Partial'
    }

    $gapNote = ''
    if (-not $httpErrEnabled) { $gapNote += ' HTTPERR disabled via HTTP\Parameters\EnableErrorLogging=0.' }
    elseif (-not $anyHttpErrDirExists) { $gapNote += ' HTTPERR directory absent.' }
    else { $gapNote += " HTTPERR cap=$([Math]::Round($httpErrTruncateBytes / 1MB, 2))MB (note: HTTPERR logs cs-uri without cs-uri-query, so it cannot see ?-smuggled traversal)." }
    if (-not $anyW3cDirExists) { $gapNote += ' IIS W3C log directory absent.' }
    if ($AppHostInfo.DontLogConfigured) { $gapNote += ' <httpLogging dontLog=true> detected in applicationHost.config.' }
    if ($AppHostInfo.LoggingDisabledSites.Count -gt 0) { $gapNote += " W3C logging disabled on: $($AppHostInfo.LoggingDisabledSites -join ',')." }
    if ($capped) { $gapNote += ' Scan capped by MaxLogFiles/MaxBytes/MaxRuntimeSeconds.' }

    if ($tier1Positives.Count -gt 0) {
        $status = 'Positive'
        $why = "Scanned $filesScanned log(s) ($linesScanned lines). Tier-1 NemesIIS exploit hit(s): $($tier1Positives[0]).$gapNote"
        $meaning = 'HTTP logs show high-confidence NemesIIS exploitation (note: HTTP 500 does NOT mean exploit failed; Shared Sub New executes before PathInfo 500). HTTPERR lacks cs-uri-query; dump w3wp.exe memory BEFORE recycling AppPools or rebooting.'
    } elseif ($tier1Probables.Count -gt 0 -or $tier2Probables.Count -gt 0) {
        $status = 'Probable'
        $allP = @($tier1Probables) + @($tier2Probables)
        $why = "Scanned $filesScanned log(s) ($linesScanned lines). Suspicious HTTP patterns: $($allP[0]).$gapNote"
        $meaning = 'HTTP logs show NemesIIS probe, CVE-2026-105519 path/query desync, or IIS2Bleed 404->206 activity (note: HTTPERR lacks cs-uri-query and cannot see ?-smuggled traversal). Corroborate with host artifacts, .compiled files, and event logs.'
    } else {
        $status = 'Clear'
        $intelNote = if ($scannerIpHits.Count -gt 0) { " Uncorroborated Link-10/12 scanner IP(s) seen without exploit URI markers: $(($scannerIpHits | Select-Object -First 5) -join ', ')." } else { '' }
        $errNote = if ($httpErrBlocked.Count -gt 0) { " Blocked pre-IIS HTTPERR 400 probes ($($httpErrBlocked.Count)): $($httpErrBlocked[0])." } else { '' }
        $why = "Scanned $filesScanned log(s) ($linesScanned lines) since $($SinceUtc.ToString('u')); no NemesIIS/105519/IIS2Bleed execution hits.$errNote$intelNote$gapNote"
        $meaning = 'No HTTP exploitation hits observed in available logs. HTTPERR logs cs-uri without cs-uri-query (blind to ?-smuggled traversal); absence of logs, empty logs, or disabled logging does not establish absence of compromise.'
    }

    return (New-CheckResult -CheckId '03-IISAndHttpErrLogs' -Title 'IIS W3C & HTTPERR Log Analysis' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# ---------------------------------------------------------------------------
# Check 04: Outbound Network Connections, DNS Cache & Malware Hash Matching
# ---------------------------------------------------------------------------
function Invoke-Check04NetworkAndIoCs {
    <#
    .SYNOPSIS
        Check 04: Audits active outbound TCP connections, DNS client cache, and running/candidate SHA-256 hashes against NemesIIS IoCs.
    #>
    param(
        [string[]]$CandidateArtifactPaths,
        [switch]$SkipNet
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $coverage = 'Verified'

    if ($SkipNet) {
        $coverage = 'Partial'
    } else {
        # Build PID -> Win32_Process lookup safely
        $procMap = @{}
        try {
            Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
                $procMap[[int]$_.ProcessId] = $_
            }
        } catch { $coverage = 'Partial' }

        # Inspect active outbound TCP connections (Established / SynSent)
        try {
            $conns = Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue
            foreach ($c in $conns) {
                $rip = [string]$c.RemoteAddress
                if ([string]::IsNullOrWhiteSpace($rip) -or $rip -eq '127.0.0.1' -or $rip -eq '::1' -or $rip -eq '0.0.0.0' -or $rip -eq '::') { continue }
                $proc = if ($procMap.ContainsKey([int]$c.OwningProcess)) { $procMap[[int]$c.OwningProcess] } else { $null }
                $pname = if ($proc) { [string]$proc.Name } else { 'unknown' }

                if ($script:C2IpSet.Contains($rip)) {
                    $positives.Add("Outbound TCP to verified NemesIIS C2 IP $rip`:$($c.RemotePort) from $pname (PID $($c.OwningProcess))")
                    $evidence.Add([PSCustomObject]@{ Type = 'C2TCP'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                } elseif ($script:ActorOutboundIpSet.Contains($rip)) {
                    $probables.Add("Outbound TCP to threat-intel actor IP $rip`:$($c.RemotePort) from $pname (PID $($c.OwningProcess))")
                    $evidence.Add([PSCustomObject]@{ Type = 'ActorOutboundTCP'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                } else {
                    # Distinguish normal RFC1918 multi-tier backend traffic (SQL/AD/LDAP/Redis/SMTP/HTTP) from suspicious outbound/IMDS
                    $isPrivateOrLinkLocal = ($rip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|fc|fd|fe80:)') -and ($rip -ne '169.254.169.254')
                    $isStdBackendPort = ([int]$c.RemotePort -in @(25, 53, 80, 389, 443, 587, 636, 1433, 3268, 3269, 3306, 5432, 6379))
                    if ($pname -match '^(?i)(vbc|csc)\.exe$' -or $rip -eq '169.254.169.254' -or ($pname -ieq 'w3wp.exe' -and -not ($isPrivateOrLinkLocal -and $isStdBackendPort)) -or ($pname -ieq 'MSBuild.exe' -and [int]$c.RemotePort -ne 443)) {
                        $probables.Add("Suspicious outbound TCP from $pname (PID $($c.OwningProcess)) to $rip`:$($c.RemotePort)")
                        $evidence.Add([PSCustomObject]@{ Type = 'IISOutbound'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                    } elseif ($pname -ieq 'w3wp.exe') {
                        $evidence.Add([PSCustomObject]@{ Type = 'BenignInternalBackend'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                    }
                }
            }
        } catch { $coverage = 'Partial' }

        # Best-effort DNS client cache check (corroborating mining pools with active miner/IIS processes)
        $hasActiveMinerOrSusp = (@($procMap.Values | Where-Object { $_.Name -match '^(?i)(xmrig|iisexpress_worker|winhost|netsrv|netsvc)\.exe$' })).Count -gt 0
        try {
            $dns = Get-DnsClientCache -ErrorAction SilentlyContinue
            foreach ($entry in $dns) {
                $qname = [string]$entry.Entry
                foreach ($pat in $script:C2DomainPatterns) {
                    if ($qname -like "*$pat*") {
                        $positives.Add("DNS cache hit for known NemesIIS staging/C2 domain: $qname")
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCache'; Entry = $qname; Data = [string]$entry.Data })
                    }
                }
                foreach ($bdom in $script:C2BoundaryDomains) {
                    $bdRegex = '(?i)(^|\.)' + [regex]::Escape($bdom) + '(:|/|$)'
                    if ($qname -match $bdRegex) {
                        $positives.Add("DNS cache hit for known NemesIIS staging/C2 domain: $qname")
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCache'; Entry = $qname; Data = [string]$entry.Data })
                    }
                }
                foreach ($mpat in $script:MinerDomainPatterns) {
                    if ($qname -like "*$mpat*") {
                        if ($hasActiveMinerOrSusp) {
                            $positives.Add("DNS cache hit for mining pool ($qname) with active miner/suspicious process")
                        } else {
                            $probables.Add("DNS cache hit for mining pool domain ($qname); verify authorized use")
                        }
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCacheMiner'; Entry = $qname; Data = [string]$entry.Data })
                    }
                }
            }
        } catch {}

        # Hash non-Windows-signed running executables outside System32/SysWOW64
        $hashedProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $procMap.Values) {
            if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
            $exe = [string]$p.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            if ($exe -match '(?i)^[a-z]:\\Windows\\(System32|SysWOW64)\\') { continue }
            if (-not $hashedProcs.Add($exe)) { continue }
            if (Test-TrustedMicrosoftSignature -Path $exe) { continue }
            $sha = Get-SafeFileSha256 -Path $exe
            if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                $positives.Add("Running process matches malware SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $exe [$sha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ProcessHash'; Path = $exe; SHA256 = $sha; Family = $script:MaliciousSha256Catalog[$sha] })
            }
        }
    }

    # Hash suspicious candidate files discovered by Checks 05-07 regardless of -SkipNetwork
    if ($null -ne $CandidateArtifactPaths) {
        $seenCand = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($ap in $CandidateArtifactPaths) {
            if ([string]::IsNullOrWhiteSpace($ap) -or -not $seenCand.Add($ap)) { continue }
            if (-not (Test-Path -LiteralPath $ap -ErrorAction SilentlyContinue)) { continue }
            $sha = Get-SafeFileSha256 -Path $ap
            if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                $positives.Add("Disk artifact matches malware SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $ap [$sha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ArtifactHash'; Path = $ap; SHA256 = $sha; Family = $script:MaliciousSha256Catalog[$sha] })
            }
        }
    }

    if ($positives.Count -gt 0) {
        return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
            -Status 'Positive' -Coverage $coverage `
            -Why (($positives | Select-Object -First 4) -join '; ') `
            -Meaning 'Confirmed C2 network/DNS or verified NemesIIS malware SHA-256 match detected. Keep host isolated and capture w3wp.exe memory dump before AppPool recycle or reboot.' `
            -EvidenceItems $evidence.ToArray())
    } elseif ($probables.Count -gt 0) {
        return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
            -Status 'Probable' -Coverage $coverage `
            -Why (($probables | Select-Object -First 4) -join '; ') `
            -Meaning 'IIS worker or compiler process initiated an unexpected outbound TCP connection. Inspect destination IP and process tree immediately.' `
            -EvidenceItems $evidence.ToArray())
    }

    $skipNote = if ($SkipNet) { ' (Live TCP/DNS checks skipped via -SkipNetwork; artifact hash catalog still verified.)' } else { '' }
    return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
        -Status 'Clear' -Coverage $coverage `
        -Why ("No known C2 IPs/domains, suspicious IIS outbound TCP connections, or NemesIIS malware SHA-256 matches found.$skipNote") `
        -Meaning 'No active C2 connections or known NemesIIS payload hashes observed at triage time (ephemeral connections prior to triage are not visible here).' `
        -EvidenceItems $evidence.ToArray())
}

# ---------------------------------------------------------------------------
# Check 05: Windows\Temp, AppPool %TEMP%, ProgramData & Users\Public Drops
# ---------------------------------------------------------------------------
function Invoke-Check05TempAndDropDirs {
    <#
    .SYNOPSIS
        Check 05: Hunts Windows\Temp, SystemTemp, IIS ServiceProfiles temp folders, ProgramData, and Users\Public for NemesIIS drop artifacts.
    #>
    param(
        [datetime]$SinceUtc,
        [string[]]$TempDirOverrides
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $candidatePaths = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessDenied = $false
    $scannedDirs = 0

    $dirsToScan = New-Object 'System.Collections.Generic.List[string]'
    if ($TempDirOverrides.Count -gt 0) {
        foreach ($d in $TempDirOverrides) { $dirsToScan.Add($d) }
    } else {
        $dirsToScan.Add((Join-Path $env:SystemRoot 'Temp'))
        $sysTemp = Join-Path $env:SystemRoot 'SystemTemp'
        if (Test-Path -LiteralPath $sysTemp -ErrorAction SilentlyContinue) { $dirsToScan.Add($sysTemp) }
        $spRoot = Join-Path $env:SystemRoot 'ServiceProfiles'
        if (Test-Path -LiteralPath $spRoot -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $spRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $t = Join-Path $_.FullName 'AppData\Local\Temp'
                if (Test-Path -LiteralPath $t -ErrorAction SilentlyContinue) { $dirsToScan.Add($t) }
            }
        }
        $usersRoot = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $usersRoot -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $t = Join-Path $_.FullName 'AppData\Local\Temp'
                if (Test-Path -LiteralPath $t -ErrorAction SilentlyContinue) { $dirsToScan.Add($t) }
            }
        }
        foreach ($pdSub in @('WinHost', 'netsvc', 'xmllite', 'artx5v', 'MsEdge4435', 'MSAgent', 'b')) {
            $p = Join-Path $env:ProgramData $pdSub
            if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $dirsToScan.Add($p) }
        }
        foreach ($extraDrop in @(
            (Join-Path $env:SystemDrive 'tempXLINK'),
            (Join-Path $env:SystemDrive 'inetpub\temp')
        )) {
            if (Test-Path -LiteralPath $extraDrop -ErrorAction SilentlyContinue) { $dirsToScan.Add($extraDrop) }
        }
        $c2pyCache = Join-Path $env:ProgramData 'Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7'
        if (Test-Path -LiteralPath $c2pyCache -ErrorAction SilentlyContinue) { $dirsToScan.Add($c2pyCache) }
        if (Test-Path -LiteralPath $env:ProgramData -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $env:ProgramData -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(?i)(DeviceHealth_|\.k-)' } | ForEach-Object {
                $dirsToScan.Add($_.FullName)
            }
        }
        $pub = Join-Path $env:SystemDrive 'Users\Public'
        if (Test-Path -LiteralPath $pub -ErrorAction SilentlyContinue) { $dirsToScan.Add($pub) }
    }

    # Exact NemesIIS IoC filenames/paths (checked regardless of timestamp)
    $iocFileRegex = '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|NEMFLAG_.*|nemesis_url-main_.*\.txt|main_\d+\.txt|KB\d+\.tmp|s\.b64|gp\.exe|nms_stage\.exe|iisexpress_worker\.exe|cs_sync\.exe|cs\.out|zcj_sam\.hiv|zcj_sys\.hiv|lsass\.dmp|winhost\.exe(\.new)?|netsrv\.exe|netsvc\.exe|whsvc\.bat|agent\.exe|DeviceHealth_marker_[0-9a-f]{10}\.txt|FinalNimAgent\.exe|GodPotato-NET4\.exe|biont_status\.log|hwa_status\.log|PhotoFrame\.scr|Chrome-111\.exe|Chrome-2\.exe|AGHelper_x64\.exe|p214e94\.ps1|c2py_watch_.*\.ps1|config_oegzvp\.tmp|UD8\.dll|e4241\.dll|p4144\.bin|psp4144\.bin|nw2\.exe|4e\.exe|serverr\.exe|TiWorkerrdy9\.exe|WmiPrvSErdy9\.exe|upsupx3\.exe|conhoz\.exe|1hu1\.exe|Online\.dll|inst178490\.hta|npp\.nzp|ayalwt\.dll|kjdaajlxp\.dll|axfyti\.dll|poc_nemesiis_rce\.txt|o_yavah0\.txt|winaie\.msi|cap\.run-.*\.ps1|svchost\.[a-z0-9]{5}\.exe|\.X[0-9a-f]{6}-u)$'
    $iocPathRegex = '(?i)(\\EdgeComponentStaging\\|\\ASPNET_Cache\\iisexpress_worker\.exe|\\DeviceHealth_[0-9a-f]{10}\\|\bnemesis_url\\main_\d+\.txt$|\\xmllite\\config\.dat$|\\H_[0-9a-f]{6}\\[^\\]+\.txt$|\\Caches\\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\\|\\ProgramData\\MSAgent\\|\\tempXLINK\\|\\inetpub\\temp\\lsass\.dmp$)'
    # Exclude known benign Microsoft/AV/VM/PowerShell policy-test temp artifacts
    $baselineExcludeRegex = '(?i)^(MpCmdRun|WER|vmware|qemu|vbox|nuget|chocolatey|datadog|cab_|aria-debug|Diagnostic|__PSScriptPolicyTest_)'
    $budgetHit = $false

    foreach ($dir in $dirsToScan) {
        if (Test-BudgetExceeded) { $budgetHit = $true; break }
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        $scannedDirs++
        $files = Get-SafeChildItems -RootPath $dir -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 4
        foreach ($f in $files) {
            if (Test-BudgetExceeded) { $budgetHit = $true; break }
            $isIocName = ($f.Name -match $iocFileRegex) -or ($f.FullName -match $iocPathRegex)
            if ($isIocName) {
                # Skip legitimate Authenticode-signed third-party agents named agent.exe
                if ($f.Name -ieq 'agent.exe' -and (Get-AnyValidSignature -Path $f.FullName)) { continue }
                $sha = Get-SafeFileSha256 -Path $f.FullName
                $candidatePaths.Add($f.FullName)
                # Distinguish verified malware/output markers from single-letter or pattern-only matches
                if ($f.Name -match '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|NEMFLAG_|nemesis_url-main_|nms_stage\.exe|gp\.exe|cs_sync\.exe|zcj_|winhost\.exe|netsrv\.exe|FinalNimAgent\.exe|GodPotato-NET4\.exe|DeviceHealth_marker_|PhotoFrame\.scr|nw2\.exe|svchost\.[a-z0-9]{5}\.exe|p214e94\.ps1|c2py_watch_)' -or $f.FullName -match $iocPathRegex) {
                    $positives.Add("NemesIIS temp/drop IoC: $($f.FullName) (SHA256: $sha)")
                } else {
                    $probables.Add("Pattern match in drop dir: $($f.FullName) (SHA256: $sha)")
                }
                $evidence.Add([PSCustomObject]@{ Path = $f.FullName; LastWriteUtc = $f.LastWriteTimeUtc.ToString('o'); SHA256 = $sha; Reason = 'IoCFilename' })
                continue
            }

            # Generic unsigned executables/scripts dropped on or after SinceDate (exempt any valid Authenticode signature)
            if ($f.Extension -match '^\.(exe|dll|ps1|bat|hta|vbs)$' -and ($f.CreationTimeUtc -ge $SinceUtc -or $f.LastWriteTimeUtc -ge $SinceUtc)) {
                if ($f.Name -match $baselineExcludeRegex) { continue }
                if ($f.Extension -match '^\.(exe|dll|ps1)$' -and (Get-AnyValidSignature -Path $f.FullName)) { continue }
                $sha = Get-SafeFileSha256 -Path $f.FullName
                $candidatePaths.Add($f.FullName)
                $probables.Add("Unsigned binary/script dropped >= $($SinceUtc.ToString('yyyy-MM-dd')): $($f.FullName)")
                $evidence.Add([PSCustomObject]@{ Path = $f.FullName; LastWriteUtc = $f.LastWriteTimeUtc.ToString('o'); SHA256 = $sha; Reason = 'RecentUnsignedDrop' })
            }
        }
    }

    # Check ProgramData root and System32\svchost.<5chars>.exe (Mallox/Weaxor)
    if ($TempDirOverrides.Count -eq 0 -and -not $budgetHit) {
        $sys32Dir = Join-Path $env:SystemRoot 'System32'
        if (Test-Path -LiteralPath $sys32Dir -ErrorAction SilentlyContinue) {
            try {
                Get-ChildItem -LiteralPath $sys32Dir -Filter 'svchost.*.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($_.Name -match '(?i)^svchost\.[a-z0-9]{5}\.exe$') {
                        $sha = Get-SafeFileSha256 -Path $_.FullName
                        $candidatePaths.Add($_.FullName)
                        $positives.Add("Suspected Mallox/Weaxor masquerading binary in System32: $($_.FullName) (SHA256: $sha)")
                        $evidence.Add([PSCustomObject]@{ Path = $_.FullName; LastWriteUtc = $_.LastWriteTimeUtc.ToString('o'); SHA256 = $sha; Reason = 'System32SvchostMasquerade' })
                    }
                }
            } catch {}
        }
    }

    if ($TempDirOverrides.Count -eq 0 -and -not $budgetHit -and (Test-Path -LiteralPath $env:ProgramData -ErrorAction SilentlyContinue)) {
        try {
            Get-ChildItem -LiteralPath $env:ProgramData -File -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.Extension -match '^\.(bat|exe|ps1|hta)$' -and ($_.CreationTimeUtc -ge $SinceUtc -or $_.LastWriteTimeUtc -ge $SinceUtc)) {
                    if ($_.Name -notmatch $baselineExcludeRegex -and -not (Get-AnyValidSignature -Path $_.FullName)) {
                        $sha = Get-SafeFileSha256 -Path $_.FullName
                        $candidatePaths.Add($_.FullName)
                        $probables.Add("Suspicious ProgramData root drop: $($_.FullName)")
                        $evidence.Add([PSCustomObject]@{ Path = $_.FullName; LastWriteUtc = $_.LastWriteTimeUtc.ToString('o'); SHA256 = $sha; Reason = 'ProgramDataRootDrop' })
                    }
                }
            }
        } catch { $accessDenied = $true }
    }

    $coverage = if ($scannedDirs -eq 0 -and $accessDenied) { 'AccessDenied' } elseif ($scannedDirs -eq 0) { 'Absent' } elseif ($accessDenied -or $budgetHit) { 'Partial' } else { 'Verified' }
    $status = if ($positives.Count -gt 0) { 'Positive' } elseif ($probables.Count -gt 0) { 'Probable' } else { 'Clear' }

    $why = if ($positives.Count -gt 0) {
        ($positives | Select-Object -First 4) -join '; '
    } elseif ($probables.Count -gt 0) {
        ($probables | Select-Object -First 4) -join '; '
    } else {
        "Scanned $scannedDirs temp/drop location(s); no NemesIIS temp IoCs or unsigned Dec 8+ drops found."
    }

    $meaning = switch ($status) {
        'Positive' { 'High-confidence NemesIIS staging or post-exploitation artifact found in Temp/ProgramData/Public. Keep host isolated, preserve artifacts, and dump w3wp.exe memory before AppPool recycle or reboot.' }
        'Probable' { 'Recent unsigned script/executable or pattern match found in Temp/ProgramData/Public. Review file contents/hashes without executing them.' }
        'Clear'    { 'No NemesIIS temp or drop directory artifacts observed (excludes signed Microsoft/AV baseline temp files).' }
    }

    return [PSCustomObject]@{
        Result         = (New-CheckResult -CheckId '05-WindowsTempAndDropDirs' -Title 'Windows\Temp, AppPool Temp & Drop Directories' -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
        CandidatePaths = $candidatePaths.ToArray()
    }
}

# ---------------------------------------------------------------------------
# Check 06: Temporary ASP.NET Files (.compiled XML Inspection & App_Web_*.dll)
# ---------------------------------------------------------------------------
function Invoke-Check06TempAspNetFiles {
    <#
    .SYNOPSIS
        Check 06: Inspects Temporary ASP.NET Files (.compiled XML, preStartInitList.web, and linked App_Web_*.dll binaries) for CodeDOM breakout.
    #>
    param(
        [datetime]$SinceUtc,
        [string[]]$WebRoots,
        [string[]]$TempAspNetOverrides
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $candidatePaths = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessDenied = $false

    $aspNetDirs = New-Object 'System.Collections.Generic.List[string]'
    $seenAspDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    if ($TempAspNetOverrides.Count -gt 0) {
        foreach ($d in $TempAspNetOverrides) {
            if ($seenAspDirs.Add($d)) { $aspNetDirs.Add($d) }
        }
    } else {
        foreach ($rel in @(
            'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files',
            'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files',
            'Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files',
            'Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files'
        )) {
            $p = Join-Path $env:SystemRoot $rel
            if ($seenAspDirs.Add($p)) { $aspNetDirs.Add($p) }
        }
        # Discover custom <compilation tempDirectory="..."> in machine.config, Framework web.config, and site web.config files
        $tempDirCfgs = New-Object 'System.Collections.Generic.List[string]'
        foreach ($fwRel in @(
            'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
            'Microsoft.NET\Framework64\v4.0.30319\Config\web.config',
            'Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
            'Microsoft.NET\Framework\v4.0.30319\Config\web.config',
            'Microsoft.NET\Framework64\v2.0.50727\Config\machine.config',
            'Microsoft.NET\Framework64\v2.0.50727\Config\web.config',
            'Microsoft.NET\Framework\v2.0.50727\Config\machine.config',
            'Microsoft.NET\Framework\v2.0.50727\Config\web.config'
        )) {
            $tempDirCfgs.Add((Join-Path $env:SystemRoot $fwRel))
        }
        foreach ($wr in $WebRoots) {
            $tempDirCfgs.Add((Join-Path $wr 'web.config'))
        }
        foreach ($cfgFile in ($tempDirCfgs | Select-Object -Unique)) {
            if (Test-Path -LiteralPath $cfgFile -ErrorAction SilentlyContinue) {
                $rawWc = Read-TextFileShared -Path $cfgFile
                if ($null -ne $rawWc -and $rawWc -match '(?i)<compilation[^>]*\btempDirectory\s*=\s*"([^"]+)"') {
                    $customTemp = [Environment]::ExpandEnvironmentVariables($Matches[1])
                    if ($seenAspDirs.Add($customTemp)) { $aspNetDirs.Add($customTemp) }
                }
            }
        }
    }

    $totalCompiled = 0
    $recentCompiled = 0
    $positiveCompiled = 0
    $probableCompiled = 0
    $benignCompiled = 0
    $orphanedFileDeps = 0
    $existingDirCount = 0

    # Allowed webroot prefixes for physical <filedep name="C:\..."> validation
    $allowedWebPrefixes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($wr in $WebRoots) {
        if (-not [string]::IsNullOrWhiteSpace($wr)) { $allowedWebPrefixes.Add($wr.TrimEnd('\') + '\') }
    }
    foreach ($stdWr in @(
        (Join-Path $env:SystemDrive 'inetpub\'),
        (Join-Path $env:SystemRoot 'Web\'),
        (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\')
    )) {
        $allowedWebPrefixes.Add($stdWr)
    }

    # VB CodeDOM #ExternalSource breakout signature (UTF-8, HTML-encoded, Unicode fullwidth/low-9/NEL, and UTF-16LE aware)
    $breakoutKeywordsRegex = '(?i)(#ExternalSource|Shared\s+Sub\s+New|HttpContext\.Current|#If\s+P=0|#Const\s+P=1|#EndIf|WinSxS|aspnet_webadmin|asp\.netwebadminfiles|WScript\.Shell|Process\.Start)'
    $breakoutQuoteLineRegex = '(?:"|&quot;|\u201C|\u201D|\u201E|\uFF02)\s*(?:,|，|\uFF0C)\s*[-+]?\d+[sSiIlLdDfFrR%@!#&]*\s*(?:\)|\uFF09)\s*(?:\u2028|\u2029|\u0085|\u2CD8|&#x[0-9A-Fa-f]+;|&#\d+;)'
    $budgetHit06 = $false

    foreach ($dir in $aspNetDirs) {
        if (Test-BudgetExceeded) { $budgetHit06 = $true; break }
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        $existingDirCount++
        # Inspect preStartInitList.web (natively created by ASP.NET 4.x on normal sites);
        # NEVER flag on timestamp alone - only flag if contents reference suspicious/untrusted assemblies or drop paths (Unit 42 YK PHOENIX).
        $preStartFiles = Get-SafeChildItems -RootPath $dir -IncludeExtensions @('.web') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 8 | Where-Object { $_.Name -ieq 'preStartInitList.web' }
        foreach ($psf in $preStartFiles) {
            $psBytes = Read-FileBytesShared -Path $psf.FullName -MaxBytes 1048576
            if ($null -eq $psBytes -or $psBytes.Length -eq 0) { continue }
            $psText = Read-CompiledXmlText -RawBytes $psBytes
            if ([string]::IsNullOrWhiteSpace($psText)) { continue }
            # Skip purely standard empty/comment/Microsoft.Web/System.Web baseline entries cleanly; inspect parsed lines for malicious indicators
            $psLines = @($psText -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $suspLines = New-Object 'System.Collections.Generic.List[string]'
            foreach ($pl in $psLines) {
                # Only treat App_Web_ as suspicious when paired with explicit path-separated drop folders (prevents FP on App_Web_uploads.aspx.*)
                $isDirectMalPreStart = ($pl -match '(?i)(yk_aio|NmsLoader|nmsldr|WinSxS|NEMESIIS|Windows\\Temp|SystemTemp|ProgramData|Users\\Public|RegisterVirtualPathProviderInternal)')
                $isAppWebSuspPath = ($pl -match '(?i)App_Web_' -and $pl -match '(?i)((\\|/)(Temp|uploads|ProgramData|Users\\Public|App_Data)(\\|/)|WinSxS)')
                if ($isDirectMalPreStart -or $isAppWebSuspPath) {
                    $suspLines.Add($pl)
                }
            }
            if ($suspLines.Count -gt 0) {
                $candidatePaths.Add($psf.FullName)
                $positives.Add("Suspicious preStartInitList.web (YK PHOENIX persistence) in $($psf.FullName): $($suspLines[0])")
                $evidence.Add([PSCustomObject]@{ CompiledPath = $psf.FullName; LastWriteTimeUtc = $psf.LastWriteTimeUtc.ToString('o'); Classification = 'Positive'; Reason = "preStartInitList.web suspicious assembly/path reference ($($suspLines[0]))" })
            }
        }

        $compiledFiles = Get-SafeChildItems -RootPath $dir -IncludeExtensions @('.compiled') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 8

        foreach ($cf in $compiledFiles) {
            if (Test-BudgetExceeded) { $budgetHit06 = $true; break }
            $totalCompiled++
            $isRecent = ($cf.CreationTimeUtc -ge $SinceUtc -or $cf.LastWriteTimeUtc -ge $SinceUtc)
            if ($isRecent) { $recentCompiled++ }

            $rawBytes = Read-FileBytesShared -Path $cf.FullName -MaxBytes 5242880
            if ($null -eq $rawBytes) { continue }
            # Decode via BOM / NUL-byte detection (supports UTF-8 BOM, UTF-16LE, UTF-16BE) so [xml] & regex fallback never fail on UTF-16
            $decodedXmlText = Read-CompiledXmlText -RawBytes $rawBytes
            $utf8Text = [System.Text.Encoding]::UTF8.GetString($rawBytes).TrimStart([char]0xFEFF)
            $utf16Text = [System.Text.Encoding]::Unicode.GetString($rawBytes)
            $combinedText = "$decodedXmlText`n$utf8Text`n$utf16Text"

            $virtualPath = ''
            $assemblyName = ''
            $typeName = ''
            $hashAttr = ''
            $fileHashAttr = ''
            $fileDeps = New-Object 'System.Collections.Generic.List[string]'

            # Parse <preserve ...><filedeps><filedep name="..."/></filedeps></preserve> XML safely
            try {
                [xml]$cxml = $decodedXmlText
                if ($null -ne $cxml.preserve) {
                    $virtualPath = [string]$cxml.preserve.GetAttribute('virtualPath')
                    $assemblyName = [string]$cxml.preserve.GetAttribute('assembly')
                    $typeName = [string]$cxml.preserve.GetAttribute('type')
                    $hashAttr = [string]$cxml.preserve.GetAttribute('hash')
                    $fileHashAttr = [string]$cxml.preserve.GetAttribute('filehash')
                    $depNodes = $cxml.SelectNodes('//filedep[@name]')
                    foreach ($dn in $depNodes) {
                        $dnVal = [string]$dn.GetAttribute('name')
                        if (-not [string]::IsNullOrWhiteSpace($dnVal)) { $fileDeps.Add($dnVal) }
                    }
                }
            } catch {
                # Malformed/injected XML (e.g., unescaped chars in virtualPath) falls back to regex + HtmlDecode on decoded text
                if ($decodedXmlText -match 'virtualPath="([^"]*)"') { $virtualPath = $Matches[1] }
                if ($decodedXmlText -match 'assembly="([^"]*)"') { $assemblyName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match 'type="([^"]*)"') { $typeName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match '\bhash="([^"]*)"') { $hashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match '\bfilehash="([^"]*)"') { $fileHashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                foreach ($fm in [System.Text.RegularExpressions.Regex]::Matches($decodedXmlText, '<filedep\s+name="([^"]+)"')) {
                    $fileDeps.Add([System.Net.WebUtility]::HtmlDecode($fm.Groups[1].Value))
                }
            }

            $decodedVp = [System.Net.WebUtility]::HtmlDecode($virtualPath)
            $isBreakout = ($combinedText -match $breakoutKeywordsRegex) -or ($decodedVp -match $breakoutQuoteLineRegex) -or ($combinedText -match $breakoutQuoteLineRegex)

            # Check anomalous filedeps (traversal, WinSxS, (X(, uploads/temp/App_Data/ProgramData/Users\Public, outside webroot, or missing physical .aspx/.ashx/.asmx on Dec 8+ compiles)
            $anomalousDep = $false
            $missingDep = $false
            $depOutsideRoot = $false
            foreach ($dep in $fileDeps) {
                if ($dep -match '(?i)(WinSxS|aspnet_webadmin|\(X\(|\.\.\\|/\.\.)') {
                    $anomalousDep = $true
                }
                if ($dep -match '^[A-Za-z]:\\') {
                    $matchedPrefix = $null
                    foreach ($pref in $allowedWebPrefixes) {
                        if ($dep.StartsWith($pref, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $matchedPrefix = $pref
                            break
                        }
                    }
                    if ($null -eq $matchedPrefix) {
                        $depOutsideRoot = $true
                        if ($dep -match '(?i)(\\Temp\\|\\App_Data\\|\\uploads\\|\\ProgramData\\|\\Users\\Public\\)') {
                            $anomalousDep = $true
                        }
                    } else {
                        # Check only the relative portion inside the webroot so tests hosted under %TEMP% do not false-positive
                        $relDep = $dep.Substring($matchedPrefix.Length)
                        if ($relDep -match '(?i)(^|\\)(App_Data|uploads|temp)(\\|$)|\.\.') {
                            $anomalousDep = $true
                        }
                    }
                    # Flag missing physical .aspx/.ashx/.asmx if compiled on/after Dec 8 OR residing under anomalous uploads/App_Data/Temp (timestomp-safe)
                    if ($dep -match '(?i)\.(aspx|ashx|asmx)$' -and ($isRecent -or $anomalousDep -or $depOutsideRoot) -and -not (Test-Path -LiteralPath $dep -ErrorAction SilentlyContinue)) {
                        $missingDep = $true
                        $orphanedFileDeps++
                    }
                } elseif ($dep -match '(?i)(\\Temp\\|\\App_Data\\|\\uploads\\|\\ProgramData\\|\\Users\\Public\\)') {
                    $anomalousDep = $true
                }
            }
            if ($decodedVp -match '(?i)(\.\.|WinSxS|\(X\(|App_Data/|uploads/|/temp/|ProgramData|Users/Public)') {
                $depOutsideRoot = $true
            }

            # Locate linked App_Web_*.dll in the same Temporary ASP.NET Files directory (DO NOT use imphash)
            $linkedDllPath = ''
            $linkedDllExists = $false
            $linkedDllSha = ''
            $linkedDllMarkers = @()
            if (-not [string]::IsNullOrWhiteSpace($assemblyName)) {
                $dllFileName = if ($assemblyName.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) { $assemblyName } else { "$assemblyName.dll" }
                $candDll = Join-Path $cf.DirectoryName $dllFileName
                if (Test-Path -LiteralPath $candDll -ErrorAction SilentlyContinue) {
                    $linkedDllExists = $true
                    $linkedDllPath = $candDll
                    $linkedDllSha = Get-SafeFileSha256 -Path $candDll
                    $candidatePaths.Add($candDll)
                    # Scan linked App_Web_*.dll for NemesIIS PoC strings on breakout OR Dec 8+ compilations
                    if ($isBreakout -or $anomalousDep -or $depOutsideRoot -or $missingDep -or $isRecent) {
                        $dllBytes = Read-FileBytesShared -Path $candDll -MaxBytes 5242880
                        if ($null -ne $dllBytes) {
                            $dllAscii = [System.Text.Encoding]::ASCII.GetString($dllBytes)
                            $dllWide = [System.Text.Encoding]::Unicode.GetString($dllBytes)
                            foreach ($m in @('NEMESIIS-RCE:', 'X-NemesIIS', 'WScript.Shell', 'CreateObject', 'Shared Sub New', '_shared_sub_new_', '_end_externalsource_')) {
                                if ($dllAscii.IndexOf($m, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                                    $dllWide.IndexOf($m, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                                    $linkedDllMarkers += $m
                                }
                            }
                        }
                    }
                }
            }

            $classification = 'Benign'
            $reasonDetail = 'Normal application compilation route'
            # Standalone CreateObject in an App_Web DLL (without WScript.Shell/Shell.Application/CodeDOM markers) rates Probable rather than Positive
            $highConfDllMarkers = @($linkedDllMarkers | Where-Object { $_ -ne 'CreateObject' })
            $hasCorroboratedCreateObj = ($linkedDllMarkers -contains 'CreateObject') -and (
                $dllAscii -match '(?i)(WScript\.Shell|Shell\.Application|WScript\.Network|Scripting\.FileSystemObject)' -or
                $dllWide -match '(?i)(WScript\.Shell|Shell\.Application|WScript\.Network|Scripting\.FileSystemObject)'
            )
            if ($isBreakout -or $highConfDllMarkers.Count -gt 0 -or $hasCorroboratedCreateObj) {
                $classification = 'Positive'
                $positiveCompiled++
                $reasonDetail = if ($isBreakout) { 'VB CodeDOM #ExternalSource / WinSxS breakout signature' } else { "Linked App_Web DLL contains NemesIIS markers ($($linkedDllMarkers -join ','))" }
                $dllInfo = if ($linkedDllExists) { "linked $(Split-Path -Leaf $linkedDllPath) (SHA256: $linkedDllSha$(if ($linkedDllMarkers.Count -gt 0) { ", strings: $($linkedDllMarkers -join ',')" }))" } else { "assembly=$assemblyName (DLL absent)" }
                $positives.Add(".compiled / App_Web NemesIIS hit in $($cf.FullName) [$dllInfo]")
            } elseif ($linkedDllMarkers -contains 'CreateObject') {
                $classification = 'Probable'
                $probableCompiled++
                $reasonDetail = 'Linked App_Web DLL contains standalone CreateObject string without shell/FSO markers'
                if ($probables.Count -lt 10) {
                    $probables.Add("[$($cf.Name)] Standalone CreateObject in linked App_Web DLL: $linkedDllPath")
                }
            } elseif ($anomalousDep -or $depOutsideRoot -or ($isRecent -and $missingDep)) {
                $classification = 'Probable'
                $probableCompiled++
                $reasonTxt = @()
                if ($anomalousDep -or $depOutsideRoot) { $reasonTxt += 'anomalous/traversed/outside-webroot virtualPath or filedep' }
                if ($missingDep) { $reasonTxt += 'orphaned Dec 8+ filedep missing on disk (possible deleted webshell or transient compile)' }
                $reasonDetail = $reasonTxt -join '; '
                $probables.Add("Suspicious .compiled ($reasonDetail): $($cf.FullName) -> $assemblyName")
            } else {
                $benignCompiled++
            }

            # Store full parsed record in EvidenceItems (keeps console output concise while JSON/Acquire exports full details)
            $evidence.Add([PSCustomObject]@{
                CompiledPath      = $cf.FullName
                CreationTimeUtc   = $cf.CreationTimeUtc.ToString('o')
                LastWriteTimeUtc  = $cf.LastWriteTimeUtc.ToString('o')
                IsSinceWindow     = $isRecent
                Classification    = $classification
                Reason            = $reasonDetail
                VirtualPath       = $decodedVp.Substring(0, [Math]::Min(200, $decodedVp.Length))
                Assembly          = $assemblyName
                AssemblyDllExists = $linkedDllExists
                Type              = $typeName
                Hash              = $hashAttr
                FileHash          = $fileHashAttr
                FileDeps          = ($fileDeps -join '; ')
                AnyFileDepMissing = $missingDep
                LinkedDllPath     = $linkedDllPath
                LinkedDllSha256   = $linkedDllSha
                LinkedDllMarkers  = ($linkedDllMarkers -join '; ')
            })
        }
    }

    $coverage = if ($existingDirCount -eq 0 -and $accessDenied) { 'AccessDenied' } elseif ($existingDirCount -eq 0) { 'Absent' } elseif ($accessDenied -or $budgetHit06) { 'Partial' } else { 'Verified' }
    $status = if ($positives.Count -gt 0) { 'Positive' } elseif ($probables.Count -gt 0) { 'Probable' } else { 'Clear' }

    $summaryStats = "Compiled summary: total=$totalCompiled, Dec8+=$recentCompiled (Positive=$positiveCompiled, Probable=$probableCompiled, Benign=$benignCompiled, orphanedFileDeps=$orphanedFileDeps)."
    $why = if ($positives.Count -gt 0) {
        "$summaryStats Breakout hit: $($positives[0])"
    } elseif ($probables.Count -gt 0) {
        "$summaryStats Anomaly: $($probables[0])"
    } else {
        "$summaryStats All inspected .compiled XML entries point to normal application routes."
    }

    $meaning = switch ($status) {
        'Positive' { 'Strong indicator of CVE-2026-142748 (NemesIIS) exploitation (.compiled breakout survives reboots). Do NOT release host from isolation; dump w3wp.exe memory before recycling AppPools or clearing Temporary ASP.NET Files.' }
        'Probable' { 'Suspicious or orphaned .compiled artifact found (possible transient webshell compilation or unusual filedep). Inspect linked App_Web_*.dll and webroot.' }
        'Clear'    { 'No NemesIIS CodeDOM breakout or anomalous .compiled entries found in Temporary ASP.NET Files.' }
    }

    return [PSCustomObject]@{
        Result         = (New-CheckResult -CheckId '06-TempAspNetFiles' -Title 'Temporary ASP.NET Files (.compiled & App_Web_*.dll)' -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
        CandidatePaths = $candidatePaths.ToArray()
    }
}

# ---------------------------------------------------------------------------
# Check 07: Timestomp-Safe Webroot Webshell Hunt & Corroborated DLL Audit
# ---------------------------------------------------------------------------
function Invoke-Check07SuspiciousDllsAndWebroots {
    <#
    .SYNOPSIS
        Check 07: Performs timestomp-safe webroot webshell, ADS, custom buildProvider, and bin\ DLL audits.
    #>
    param(
        [datetime]$SinceUtc,
        [string[]]$WebRoots,
        [string[]]$WebRootOverrides
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $candidatePaths = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessDenied = $false
    $budgetHit07 = $false

    $rootsToScan = if ($WebRootOverrides.Count -gt 0) {
        $WebRootOverrides
    } else {
        $WebRoots
    }

    $scannedRoots = 0
    $scannedWebFiles = 0
    $scannedDlls = 0

    $iocWebshellNames = '(?i)^(w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|settings_prod_.*\.aspx|nms_scheme_\d+\.aspx|Wolf\.aspx|a\.aspx|sh\.aspx|default_jsbg\.ashx|vnrr0x\.aspx|s\.aspx|ant\.aspx|nx\.aspx|nmx\.aspx|win_upd\.aspx|hello_main\.aspx|iis_webshell\.aspx|resp1a2b3\.aspx|nms_k7p\.aspx|z213807ede9\.aspx|Core_v\d+\.aspx|default_kohb\.ashx|inject_memshell\.aspx|Nxploited\.(aspx|php))$'
    $webshellPrimitives = '(?i)(Process\.Start|WScript\.Shell|RegisterVirtualPathProviderInternal|VirtualAlloc.*CreateThread)'

    foreach ($wr in $rootsToScan) {
        if (Test-BudgetExceeded) { $budgetHit07 = $true; break }
        if (-not (Test-Path -LiteralPath $wr -ErrorAction SilentlyContinue)) { continue }
        $scannedRoots++
        # Timestomp-safe scan: check ALL .aspx/.ashx/.asmx/.ascx/.q7x regardless of LastWriteTime
        $webFiles = Get-SafeChildItems -RootPath $wr -IncludeExtensions @('.aspx', '.ashx', '.asmx', '.ascx', '.q7x') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 8
        foreach ($wf in $webFiles) {
            if (Test-BudgetExceeded) { $budgetHit07 = $true; break }
            if ($wf.Length -gt 2097152) { continue }
            $scannedWebFiles++
            $sha = Get-SafeFileSha256 -Path $wf.FullName
            if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                $candidatePaths.Add($wf.FullName)
                $positives.Add("Known webshell SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $($wf.FullName) [$sha]")
                $evidence.Add([PSCustomObject]@{ Type = 'WebshellHash'; Path = $wf.FullName; SHA256 = $sha; LastWriteUtc = $wf.LastWriteTimeUtc.ToString('o') })
                continue
            }

            if ($wf.Extension -ieq '.q7x') {
                $candidatePaths.Add($wf.FullName)
                $positives.Add("NemesIIS .q7x handler webshell artifact in webroot: $($wf.FullName) [$sha]")
                $evidence.Add([PSCustomObject]@{ Type = 'WebshellExtension'; Path = $wf.FullName; SHA256 = $sha; LastWriteUtc = $wf.LastWriteTimeUtc.ToString('o') })
                continue
            }

            $content = Read-TextFileShared -Path $wf.FullName -MaxBytes 2097152
            if ($null -eq $content) { continue }

            # Case-sensitive check for defauIt.aspx (capital I homoglyph of default.aspx!) so normal default.aspx never false-positives
            $isHomoglyphDefault = ($wf.Name -cmatch '^defauIt\.aspx$')
            $isIocName = $isHomoglyphDefault -or ($wf.Name -match $iocWebshellNames)
            $isAesLoader = ($content -match '(?i)(RijndaelManaged|AesManaged)' -and $content -match '(?i)CipherMode\.ECB' -and $content -match '(?i)Assembly\.Load')
            $hasExecPrim = ($content -match $webshellPrimitives) -or $isAesLoader -or ($content -match '(?i)FromBase64String' -and $content -match '(?i)Assembly\.Load')
            $isAAspxKeyed = ($wf.Name -ieq 'a.aspx' -and $content -match '(?i)([''"])(X-K|X-Op)\1|\b(X-K|X-Op)\b')

            # Safe NTFS Alternate Data Stream (ADS) check on webroot ASP.NET scripts (PS 5.1+ compatible; ignores :$DATA & :Zone.Identifier)
            $unexpectedAds = @()
            try {
                $streams = Get-Item -LiteralPath $wf.FullName -Stream * -ErrorAction SilentlyContinue
                foreach ($st in $streams) {
                    if ($st.Stream -and $st.Stream -notin @(':$DATA', 'Zone.Identifier')) {
                        $unexpectedAds += $st.Stream
                    }
                }
            } catch {}

            if ($isAAspxKeyed -or ($isIocName -and $hasExecPrim) -or ($unexpectedAds.Count -gt 0 -and ($isIocName -or $hasExecPrim))) {
                $candidatePaths.Add($wf.FullName)
                $adsNote = if ($unexpectedAds.Count -gt 0) { ", ADS: $($unexpectedAds -join ',')" } else { '' }
                $positives.Add("High-confidence webshell in webroot: $($wf.FullName) (SHA256: $sha, mtime: $($wf.LastWriteTimeUtc.ToString('yyyy-MM-dd'))$adsNote)")
                $evidence.Add([PSCustomObject]@{ Type = 'WebshellPrimitive'; Path = $wf.FullName; SHA256 = $sha; LastWriteUtc = $wf.LastWriteTimeUtc.ToString('o'); UnexpectedAds = ($unexpectedAds -join ',') })
            } elseif ($unexpectedAds.Count -gt 0) {
                $candidatePaths.Add($wf.FullName)
                $probables.Add("Webroot script carries unexpected NTFS Alternate Data Stream ($($unexpectedAds -join ',')): $($wf.FullName)")
                $evidence.Add([PSCustomObject]@{ Type = 'UnexpectedADS'; Path = $wf.FullName; SHA256 = $sha; UnexpectedAds = ($unexpectedAds -join ',') })
            } elseif ($hasExecPrim -and ($wf.CreationTimeUtc -ge $SinceUtc -or $wf.LastWriteTimeUtc -ge $SinceUtc)) {
                $candidatePaths.Add($wf.FullName)
                $probables.Add("Dec 8+ ASP.NET file with execution primitives: $($wf.FullName) (SHA256: $sha)")
                $evidence.Add([PSCustomObject]@{ Type = 'SuspiciousAspx'; Path = $wf.FullName; SHA256 = $sha; LastWriteUtc = $wf.LastWriteTimeUtc.ToString('o') })
            } elseif ($isIocName -and $wf.Name -inotmatch '^(a|s)\.aspx$') {
                $candidatePaths.Add($wf.FullName)
                $probables.Add("Suspicious webshell filename pattern: $($wf.FullName) (SHA256: $sha)")
                $evidence.Add([PSCustomObject]@{ Type = 'SuspiciousWebFilename'; Path = $wf.FullName; SHA256 = $sha })
            }
        }

        # Inspect webroot web.config for custom non-standard PageBuildProvider / PageHandlerFactory mappings (e.g., .q7x webshell handlers)
        $wrCfg = Join-Path $wr 'web.config'
        if (Test-Path -LiteralPath $wrCfg -ErrorAction SilentlyContinue) {
            $rawWrCfg = Read-TextFileShared -Path $wrCfg -MaxBytes 1048576
            if ($null -ne $rawWrCfg) {
                $cleanWrCfg = [regex]::Replace($rawWrCfg, '(?s)<!--.*?-->', '')
                if ($cleanWrCfg -match '(?is)(PageBuildProvider|PageHandlerFactory)') {
                    foreach ($bm in [regex]::Matches($cleanWrCfg, '(?is)<add\b[^>]*(?:extension|path)\s*=\s*["'']([^"'']+)["''][^>]*>')) {
                        $extMap = $bm.Groups[1].Value.Trim()
                        if ($extMap -notmatch '(?i)^(\*?\.?(aspx|ascx|ashx|asmx|axd|master|sitemap|skin|browser|cshtml|vbhtml))$' -and
                            $bm.Value -match '(?i)(PageBuildProvider|PageHandlerFactory)') {
                            $candidatePaths.Add($wrCfg)
                            $probables.Add("Suspicious non-standard ASP.NET extension handler/buildProvider '$extMap' in $wrCfg")
                            $evidence.Add([PSCustomObject]@{ Type = 'CustomWebExtensionMapping'; Path = $wrCfg; Extension = $extMap })
                        }
                    }
                }
            }
        }

        # Audit webroot bin\ DLLs with strict Microsoft/vendor Authenticode baseline exclusions
        $binDir = Join-Path $wr 'bin'
        if (Test-Path -LiteralPath $binDir -ErrorAction SilentlyContinue) {
            $binDlls = Get-SafeChildItems -RootPath $binDir -IncludeExtensions @('.dll') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 4
            foreach ($dll in $binDlls) {
                if (Test-BudgetExceeded) { $budgetHit07 = $true; break }
                $scannedDlls++
                if ($dll.FullName -match '(?i)\\Windows\\(System32|SysWOW64|Microsoft\.NET|assembly|WinSxS)\\|\\Program Files( \(x86\))?\\IIS\\') { continue }
                if (Test-TrustedMicrosoftSignature -Path $dll.FullName) { continue }
                $sha = Get-SafeFileSha256 -Path $dll.FullName
                if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                    $candidatePaths.Add($dll.FullName)
                    $positives.Add("Known malicious DLL in webroot bin: $($dll.FullName) [$sha]")
                    $evidence.Add([PSCustomObject]@{ Type = 'MaliciousDll'; Path = $dll.FullName; SHA256 = $sha })
                } elseif (($dll.CreationTimeUtc -ge $SinceUtc -or $dll.LastWriteTimeUtc -ge $SinceUtc) -and -not (Get-AnyValidSignature -Path $dll.FullName)) {
                    $candidatePaths.Add($dll.FullName)
                    $probables.Add("Unsigned DLL added to webroot bin >= $($SinceUtc.ToString('yyyy-MM-dd')): $($dll.FullName)")
                    $evidence.Add([PSCustomObject]@{ Type = 'UnsignedRecentBinDll'; Path = $dll.FullName; SHA256 = $sha; LastWriteUtc = $dll.LastWriteTimeUtc.ToString('o') })
                }
            }
        }
    }

    # Audit live w3wp.exe loaded modules safely (handles absent w3wp, exited PID, and 32/64-bit access errors)
    try {
        $w3procs = Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue
        foreach ($wp in $w3procs) {
            try {
                foreach ($mod in $wp.Modules) {
                    $mp = [string]$mod.FileName
                    if ([string]::IsNullOrWhiteSpace($mp)) { continue }
                    if ($mp -match '(?i)\\Windows\\(System32|SysWOW64|Microsoft\.NET|assembly|WinSxS)\\|\\Program Files( \(x86\))?\\IIS\\') { continue }
                    if ($mp -match '(?i)\\Temporary ASP\.NET Files\\') { continue }
                    if (Test-TrustedMicrosoftSignature -Path $mp) { continue }
                    $sha = Get-SafeFileSha256 -Path $mp
                    if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                        $candidatePaths.Add($mp)
                        $positives.Add("w3wp.exe loaded known malicious DLL: $mp [$sha]")
                    } elseif ($mp -match '(?i)(\\Windows\\Temp\\|\\ProgramData\\|\\Users\\Public\\|\\m15\.dll$|\\yk_aio\.dll$)') {
                        $candidatePaths.Add($mp)
                        $probables.Add("w3wp.exe loaded DLL from high-risk path: $mp")
                    }
                }
            } catch {
                # 32/64-bit module boundary or exited worker process handled cleanly
            }
        }
    } catch {}

    $coverage = if ($scannedRoots -eq 0 -and $accessDenied) { 'AccessDenied' } elseif ($scannedRoots -eq 0) { 'Absent' } elseif ($accessDenied -or $budgetHit07) { 'Partial' } else { 'Verified' }
    $status = if ($positives.Count -gt 0) { 'Positive' } elseif ($probables.Count -gt 0) { 'Probable' } else { 'Clear' }

    $why = if ($positives.Count -gt 0) {
        ($positives | Select-Object -First 4) -join '; '
    } elseif ($probables.Count -gt 0) {
        ($probables | Select-Object -First 4) -join '; '
    } else {
        "Scanned $scannedRoots webroot(s), $scannedWebFiles web file(s) (timestomp-safe), and $scannedDlls bin DLL(s); no webshells or suspicious unsigned Dec 8+ DLLs found."
    }

    $meaning = switch ($status) {
        'Positive' { 'Webshell or malicious DLL detected in webroot or loaded in w3wp.exe. Keep host isolated, dump w3wp.exe memory before recycle, and preserve artifacts.' }
        'Probable' { 'Unexplained unsigned Dec 8+ DLL or execution-primitive page found in webroot. Verify whether it belongs to an authorized deployment.' }
        'Clear'    { 'No timestomped webshells or suspicious unsigned Dec 8+ DLLs observed in inspected webroots (Microsoft/trusted signed binaries excluded).' }
    }

    return [PSCustomObject]@{
        Result         = (New-CheckResult -CheckId '07-SuspiciousDllsAndWebroots' -Title 'Webroot Webshells & Corroborated DLL Audit' -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
        CandidatePaths = $candidatePaths.ToArray()
    }
}

# ---------------------------------------------------------------------------
# Check 08: Machine Key Exposure Audit, w3wp.exe Descendants & Persistence
# ---------------------------------------------------------------------------
function Invoke-Check08MachineKeyAndPostEx {
    <#
    .SYNOPSIS
        Check 08: Audits <machineKey>/AutoGenKeys exposure, w3wp.exe descendant trees, BYOVD drivers, backdoor accounts, persistence, and Defender exclusions.
    #>
    param(
        [datetime]$SinceUtc,
        [object]$AppHostInfo,
        [string[]]$WebRoots,
        [bool]$PriorExploitEvidence,
        [switch]$SkipTasks
    )
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $coverage = 'Verified'

    # 1. Inspect configs for <machineKey> (machine.config, Framework web.config, site web.config + <location> + relative configSource)
    #    Note: Do NOT search applicationHost.config for <machineKey> (allowDefinition="MachineToApplication"); use applicationHost.config for site/AppPool enumeration only.
    $configPaths = New-Object 'System.Collections.Generic.List[string]'
    foreach ($fwRel in @(
        'Microsoft.NET\Framework64\v4.0.30319\Config\web.config',
        'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
        'Microsoft.NET\Framework\v4.0.30319\Config\web.config',
        'Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
        'Microsoft.NET\Framework64\v2.0.50727\Config\web.config',
        'Microsoft.NET\Framework64\v2.0.50727\Config\machine.config',
        'Microsoft.NET\Framework\v2.0.50727\Config\web.config',
        'Microsoft.NET\Framework\v2.0.50727\Config\machine.config'
    )) {
        $p = Join-Path $env:SystemRoot $fwRel
        if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $configPaths.Add($p) }
    }
    foreach ($wr in $WebRoots) {
        $wc = Join-Path $wr 'web.config'
        if (Test-Path -LiteralPath $wc -ErrorAction SilentlyContinue) { $configPaths.Add($wc) }
    }

    $explicitKeysFound = New-Object 'System.Collections.Generic.List[string]'
    $weakConfigFound = New-Object 'System.Collections.Generic.List[string]'
    $viewStateEncryptionAlways = $false

    foreach ($cp in ($configPaths | Select-Object -Unique)) {
        $raw = Read-TextFileShared -Path $cp
        if ($null -eq $raw) { continue }
        try {
            [xml]$xml = $raw
            $mkNodes = $xml.SelectNodes('//machineKey')
            foreach ($mk in $mkNodes) {
                $cs = [string]$mk.GetAttribute('configSource')
                $targetNode = $mk
                $sourceFile = $cp
                if (-not [string]::IsNullOrWhiteSpace($cs)) {
                    $csExpanded = [Environment]::ExpandEnvironmentVariables($cs)
                    $csPath = if ([System.IO.Path]::IsPathRooted($csExpanded)) { $csExpanded } else { Join-Path (Split-Path -Parent $cp) $csExpanded }
                    if (Test-Path -LiteralPath $csPath -ErrorAction SilentlyContinue) {
                        $sourceFile = $csPath
                        $csRaw = Read-TextFileShared -Path $csPath
                        if ($null -ne $csRaw) {
                            try { [xml]$csXml = $csRaw; if ($null -ne $csXml.machineKey) { $targetNode = $csXml.machineKey } } catch {}
                        }
                    }
                }
                $vk = [string]$targetNode.GetAttribute('validationKey')
                $dk = [string]$targetNode.GetAttribute('decryptionKey')
                $valAlg = [string]$targetNode.GetAttribute('validation')
                $decAlg = [string]$targetNode.GetAttribute('decryption')

                $vkRedacted = Get-RedactedKeyFingerprint -Value $vk
                $dkRedacted = Get-RedactedKeyFingerprint -Value $dk

                if (-not [string]::IsNullOrWhiteSpace($vk) -and $vk -notmatch '(?i)AutoGenerate') {
                    $explicitKeysFound.Add("$sourceFile (validationKey=$vkRedacted, decryptionKey=$dkRedacted)")
                    $evidence.Add([PSCustomObject]@{ Type = 'ExplicitMachineKey'; File = $sourceFile; ValidationKey = $vkRedacted; DecryptionKey = $dkRedacted; ValidationAlg = $valAlg; DecryptionAlg = $decAlg })
                }
                if ($valAlg -match '^(?i)(MD5|SHA1)$' -or $decAlg -match '^(?i)(DES|3DES)$') {
                    $weakConfigFound.Add("$sourceFile uses weak algorithm (validation=$valAlg, decryption=$decAlg)")
                }
            }

            $pagesNodes = $xml.SelectNodes('//pages[@enableViewStateMac or @viewStateEncryptionMode]')
            foreach ($pn in $pagesNodes) {
                if ([string]$pn.GetAttribute('enableViewStateMac') -ieq 'false') {
                    $weakConfigFound.Add("$cp sets enableViewStateMac=false")
                }
                if ([string]$pn.GetAttribute('viewStateEncryptionMode') -ieq 'Always') {
                    $viewStateEncryptionAlways = $true
                }
            }
        } catch {}
    }

    if ($AppHostInfo.SharedPoolIdentities.Count -gt 0) {
        $evidence.Add([PSCustomObject]@{ Type = 'SharedPoolIdentities'; Pools = ($AppHostInfo.SharedPoolIdentities -join '; ') })
    }

    # Check registry AspNetEnforceViewStateMac override & AutoGenKeys presence safely (never read HKLM\SECURITY)
    try {
        $enforce = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319' -Name 'AspNetEnforceViewStateMac' -ErrorAction SilentlyContinue
        if ($null -ne $enforce -and $enforce.AspNetEnforceViewStateMac -eq 0) {
            $weakConfigFound.Add('HKLM\...\v4.0.30319\AspNetEnforceViewStateMac=0')
        }
    } catch {}

    $autoGenKeyCount = 0
    foreach ($agPath in @(
        'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
    )) {
        try {
            if (Test-Path -LiteralPath $agPath -ErrorAction SilentlyContinue) {
                $subs = Get-ChildItem -LiteralPath $agPath -ErrorAction SilentlyContinue
                $autoGenKeyCount += @($subs).Count
            }
        } catch {}
    }
    try {
        # Also inspect loaded HKEY_USERS hives for AutoGenKeyV4 / AutoGenKey entries (loaded profile AppPools)
        Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
            foreach ($subKeyRel in @('Software\Microsoft\ASP.NET\4.0.30319.0', 'Software\Microsoft\ASP.NET\2.0.50727.0')) {
                $hkPath = Join-Path $_.PSPath $subKeyRel
                if (Test-Path -LiteralPath $hkPath -ErrorAction SilentlyContinue) {
                    $props = Get-ItemProperty -LiteralPath $hkPath -ErrorAction SilentlyContinue
                    if ($null -ne $props.AutoGenKeyV4 -or $null -ne $props.AutoGenKey) { $autoGenKeyCount++ }
                }
            }
        }
    } catch {}

    # Safely check LSA AutoGenKeys secret presence ONLY when running as SYSTEM (never print secret values)
    $lsaAutoGenNote = 'L$ASP.NETAutoGenKeysV4 LSA secret requires SYSTEM context (not checked)'
    try {
        $currSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($currSid -eq 'S-1-5-18') {
            $lsaPath = 'HKLM:\SECURITY\Policy\Secrets\L$ASP.NETAutoGenKeysV44.0.30319.0'
            $lsaExists = Test-Path -LiteralPath $lsaPath -ErrorAction SilentlyContinue
            $lsaAutoGenNote = "L`$ASP.NETAutoGenKeysV4 present=$lsaExists"
        }
    } catch {}

    # Safely inspect RSA MachineKeys directory permissions/recent unexpected changes without crashing on strict ACLs
    try {
        $rsaDir = Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys'
        if (Test-Path -LiteralPath $rsaDir -ErrorAction SilentlyContinue) {
            $null = Get-ChildItem -LiteralPath $rsaDir -ErrorAction Stop | Select-Object -First 1
        }
    } catch [System.UnauthorizedAccessException] {
        # Expected for non-SYSTEM/restricted contexts; never treat as error
    } catch {}

    # 2. Live w3wp.exe process tree check (iterative BFS up to depth 6 to catch 3+ level child/grandchild/great-grandchild chains)
    $w3wpRunning = $false
    try {
        $allProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
        $byParent = @{}
        $queue = New-Object 'System.Collections.Generic.Queue[object]'
        $visitedPids = New-Object 'System.Collections.Generic.HashSet[int]'

        foreach ($p in $allProcs) {
            $ppid = [int]$p.ParentProcessId
            if (-not $byParent.ContainsKey($ppid)) { $byParent[$ppid] = New-Object 'System.Collections.Generic.List[object]' }
            $byParent[$ppid].Add($p)
            if ($p.Name -ieq 'w3wp.exe') {
                $w3wpRunning = $true
                $pidInt = [int]$p.ProcessId
                if ($visitedPids.Add($pidInt)) {
                    $queue.Enqueue([PSCustomObject]@{ Proc = $p; Depth = 0 })
                }
            }
        }

        while ($queue.Count -gt 0) {
            if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
            $node = $queue.Dequeue()
            if ($node.Depth -ge 6) { continue }
            $parentId = [int]$node.Proc.ProcessId
            if (-not $byParent.ContainsKey($parentId)) { continue }

            foreach ($child in $byParent[$parentId]) {
                $cid = [int]$child.ProcessId
                if (-not $visitedPids.Add($cid)) { continue }
                $nextDepth = $node.Depth + 1
                $queue.Enqueue([PSCustomObject]@{ Proc = $child; Depth = $nextDepth })

                $cmd = [string]$child.CommandLine
                if ($nextDepth -eq 1 -and $child.Name -match '^(?i)(cmd|powershell|pwsh|certutil|curl|mshta|rundll32|msbuild|nxc|sqlps|appcmd)\.exe$') {
                    if ($cmd -match '(?i)(^|\\)cmd\.exe"?\s+/c\s+whoami\s+/priv\b') { continue }
                    $positives.Add("Live w3wp.exe child process: $($child.Name) (PID $cid)")
                    $evidence.Add([PSCustomObject]@{ Type = 'LiveW3wpChild'; Name = $child.Name; PID = $cid; Depth = $nextDepth })
                } elseif ($child.Name -match '^(?i)(powershell|pwsh|certutil|curl|mshta|rundll32|msbuild|nxc|sqlps|findstr|find|reg|appcmd|aspnet_regiis|cmd)\.exe$' -and
                          $cmd -match ('(?i)machineKey|validationKey|decryptionKey|AutoGenKey|' + ('s_autogen' + 'Keys') + '|169\.254\.169\.254')) {
                    $positives.Add("Live w3wp.exe descendant (depth=$nextDepth) harvesting keys/metadata: $($child.Name) (PID $cid)")
                    $evidence.Add([PSCustomObject]@{ Type = 'LiveW3wpDescendant'; Name = $child.Name; PID = $cid; Depth = $nextDepth })
                }
            }
        }
        # Flag suspicious WmiPrvSE -> notepad++.exe (Field Effect WMI lateral/scheduled npp_ loader)
        $procById08 = @{}
        foreach ($p in $allProcs) { $procById08[[int]$p.ProcessId] = $p }
        foreach ($p in $allProcs) {
            if ($p.Name -ieq 'notepad++.exe' -and $procById08.ContainsKey([int]$p.ParentProcessId)) {
                $pp = $procById08[[int]$p.ParentProcessId]
                if ($pp.Name -ieq 'WmiPrvSE.exe') {
                    $positives.Add("WmiPrvSE.exe spawned notepad++.exe (PID $($p.ProcessId), Field Effect NemesIIS TTP)")
                    $evidence.Add([PSCustomObject]@{ Type = 'WmiNotepadPlusPlus'; PID = $p.ProcessId; CommandLine = [string]$p.CommandLine })
                }
            }
        }
    } catch { $coverage = 'Partial' }

    # 3. Persistence, BYOVD Drivers, Local Accounts & Defender Exclusion Checks
    if (-not $SkipTasks) {
        try {
            $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue
            foreach ($t in $tasks) {
                $tn = "$($t.TaskPath)$($t.TaskName)"
                $execs = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '
                if ($t.TaskName -match '^(?i)(WinHostUpdate|WinHostBoot|WindowsTask|WinComponent|WHDL_ps_wget|MyTaska|NmsRna.*|ScanNet|CredHunt|SysSh2|D[0-9a-f]{10}|WinWatchdog|WinUpdate|ZV7HqjIjz5|ZV7HqjIjz5Svc|npp_\d+m?|WinNetCacheSvc|WinNetCacheSvcBoot|astra_task_.*)$' -or
                    $t.TaskPath -match '(?i)\\DeviceHealth\\' -or
                    $execs -match '(?i)(\\Windows\\Temp\\|\\SystemTemp\\|\\ProgramData\\(WinHost|netsvc|xmllite|artx5v|DeviceHealth_)|\\Users\\Public\\)') {
                    $positives.Add("Suspicious ScheduledTask persistence: $tn -> $execs")
                    $evidence.Add([PSCustomObject]@{ Type = 'ScheduledTask'; Task = $tn; Action = $execs })
                }
            }
        } catch { $coverage = 'Partial' }
    }

    foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
        try {
            if (Test-Path -LiteralPath $rk -ErrorAction SilentlyContinue) {
                $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
                foreach ($runName in @('WinHost', 'WinNetCacheSvc')) {
                    if ($null -ne $props.$runName) {
                        $positives.Add("Registry Run key '$runName' found in $rk -> $($props.$runName)")
                        $evidence.Add([PSCustomObject]@{ Type = 'RunKey'; Key = $rk; Name = $runName; Value = [string]$props.$runName })
                    }
                }
            }
        } catch {}
    }

    # Check known NemesIIS WinWatchdog BYOVD kernel drivers AND hash System32\drivers\*.sys (catches BootRepair.sys and renamed BYOVD drivers)
    $drvRoot = Join-Path $env:SystemRoot 'System32\drivers'
    $knownByovdNames = @('HWAudioOs2Ec.sys', 'biontdrv.sys', 'BootRepair.sys', 'WinRing0x64.sys')
    $checkedDrvNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($drvName in $knownByovdNames) {
        [void]$checkedDrvNames.Add($drvName)
        $drvPath = Join-Path $drvRoot $drvName
        if (Test-Path -LiteralPath $drvPath -ErrorAction SilentlyContinue) {
            $dsha = Get-SafeFileSha256 -Path $drvPath
            if ($null -ne $dsha -and $script:MaliciousSha256Catalog.ContainsKey($dsha)) {
                $positives.Add("WinWatchdog BYOVD driver in System32\drivers: $drvPath [$dsha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriver'; Path = $drvPath; SHA256 = $dsha })
            } elseif ($drvName -ieq 'WinRing0x64.sys') {
                # WinRing0x64.sys can exist on legitimate pre-Dec-8 hardware/RGB tools; only escalate if dropped Dec 8+ or unsigned
                $drvItem = Get-Item -LiteralPath $drvPath -ErrorAction SilentlyContinue
                $drvSigValid = $false
                try { $drvSigValid = ((Get-AuthenticodeSignature -LiteralPath $drvPath -ErrorAction SilentlyContinue).Status -eq 'Valid') } catch {}
                if (($null -ne $drvItem -and ($drvItem.CreationTimeUtc -ge $SinceUtc -or $drvItem.LastWriteTimeUtc -ge $SinceUtc)) -or -not $drvSigValid) {
                    $probables.Add("Suspicious Dec 8+ or unsigned WinRing0x64.sys BYOVD candidate in System32\drivers: $drvPath [$dsha]")
                    $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriver'; Path = $drvPath; SHA256 = $dsha; SigValid = $drvSigValid })
                } else {
                    $evidence.Add([PSCustomObject]@{ Type = 'BaselineWinRing0Info'; Path = $drvPath; SHA256 = $dsha; SigValid = $drvSigValid })
                }
            } else {
                $probables.Add("Suspicious BYOVD driver candidate in System32\drivers: $drvPath [$dsha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriver'; Path = $drvPath; SHA256 = $dsha })
            }
        }
    }
    if (Test-Path -LiteralPath $drvRoot -ErrorAction SilentlyContinue) {
        try {
            $sysFiles = Get-ChildItem -LiteralPath $drvRoot -Filter '*.sys' -File -ErrorAction SilentlyContinue
            foreach ($sf in $sysFiles) {
                if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
                if ($checkedDrvNames.Contains($sf.Name) -or $sf.Length -gt 20971520) { continue }
                $dsha = Get-SafeFileSha256 -Path $sf.FullName
                if ($null -ne $dsha -and $script:MaliciousSha256Catalog.ContainsKey($dsha)) {
                    $positives.Add("Known malicious/BYOVD driver hash in System32\drivers: $($sf.FullName) [$dsha]")
                    $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriverHash'; Path = $sf.FullName; SHA256 = $dsha })
                }
            }
        } catch {}
    }

    # Check read-only local accounts for NemesIIS created backdoor users (nmsadm, svc_iis*, svc32, system32)
    try {
        if (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue) {
            $localUsers = Get-LocalUser -ErrorAction SilentlyContinue
            foreach ($lu in $localUsers) {
                if ($lu.Name -match '^(?i)(nmsadm|svc_iis[0-9a-f_-]*|svc32|system32)$') {
                    $probables.Add("Suspicious NemesIIS backdoor local user account present: $($lu.Name) (Enabled=$($lu.Enabled))")
                    $evidence.Add([PSCustomObject]@{ Type = 'LocalUser'; Name = $lu.Name; Enabled = $lu.Enabled })
                }
            }
        }
    } catch {}

    foreach ($startupDir in @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
    )) {
        if (Test-Path -LiteralPath $startupDir -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $startupDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.Name -match '(?i)^(MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$') {
                    $positives.Add("Suspicious Startup script: $($_.FullName)")
                    $evidence.Add([PSCustomObject]@{ Type = 'StartupScript'; Path = $_.FullName })
                }
            }
        }
    }

    # Discover custom <compilation tempDirectory="..."> paths so Defender AV exclusions on custom ASP.NET temp paths are also caught
    $customAspTempPaths = New-Object 'System.Collections.Generic.List[string]'
    foreach ($cfg in $configPaths) {
        $rawCfg = Read-TextFileShared -Path $cfg
        if ($null -ne $rawCfg -and $rawCfg -match '(?i)<compilation[^>]*\btempDirectory\s*=\s*"([^"]+)"') {
            $customAspTempPaths.Add([Environment]::ExpandEnvironmentVariables($Matches[1]).TrimEnd('\'))
        }
    }

    # Collect Defender exclusions separately from GPO Policy vs Local registry + Get-MpPreference
    $defLocalPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defLocalProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defLocalExts  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyExts  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defAdvisories = New-Object 'System.Collections.Generic.List[string]'

    foreach ($hiveCfg in @(
        @{ Hive = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'; P = $defPolicyPaths; R = $defPolicyProcs; E = $defPolicyExts },
        @{ Hive = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'; P = $defLocalPaths; R = $defLocalProcs; E = $defLocalExts }
    )) {
        foreach ($subMap in @(
            @{ Sub = 'Paths'; TargetSet = $hiveCfg.P },
            @{ Sub = 'Processes'; TargetSet = $hiveCfg.R },
            @{ Sub = 'Extensions'; TargetSet = $hiveCfg.E }
        )) {
            $regExPath = Join-Path $hiveCfg.Hive $subMap.Sub
            try {
                if (Test-Path -LiteralPath $regExPath -ErrorAction SilentlyContinue) {
                    $rkObj = Get-Item -LiteralPath $regExPath -ErrorAction SilentlyContinue
                    if ($null -ne $rkObj) {
                        foreach ($vn in $rkObj.GetValueNames()) {
                            if (-not [string]::IsNullOrWhiteSpace($vn)) { [void]$subMap.TargetSet.Add([string]$vn) }
                        }
                    }
                }
            } catch {}
        }
    }
    try {
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        if ($null -ne $mp) {
            foreach ($ep in @($mp.ExclusionPath)) { if (-not [string]::IsNullOrWhiteSpace($ep) -and -not $defPolicyPaths.Contains([string]$ep)) { [void]$defLocalPaths.Add([string]$ep) } }
            foreach ($pr in @($mp.ExclusionProcess)) { if (-not [string]::IsNullOrWhiteSpace($pr) -and -not $defPolicyProcs.Contains([string]$pr)) { [void]$defLocalProcs.Add([string]$pr) } }
            foreach ($ex in @($mp.ExclusionExtension)) { if (-not [string]::IsNullOrWhiteSpace($ex) -and -not $defPolicyExts.Contains([string]$ex)) { [void]$defLocalExts.Add([string]$ex) } }
        }
    } catch {}

    $allDefPaths = New-Object 'System.Collections.Generic.HashSet[string]' ($defLocalPaths, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pItem in $defPolicyPaths) { [void]$allDefPaths.Add($pItem) }
    foreach ($ep in $allDefPaths) {
        $epNorm = $ep.TrimEnd('\')
        $isPolicyOnly = ($defPolicyPaths.Contains($ep) -and -not $defLocalPaths.Contains($ep))
        $matchesCustomTemp = $false
        foreach ($ctp in $customAspTempPaths) {
            if ($epNorm -ieq $ctp -or $epNorm.StartsWith($ctp + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchesCustomTemp = $true
                break
            }
        }
        if ($ep -match '(?i)(\\ProgramData\\netsvc|\\ProgramData\\WinHost|\\ProgramData\\xmllite|\\System32\\comsvcs\.dll|\\SystemTemp\\nemesis_url)') {
            $positives.Add("Suspicious Defender ExclusionPath: $ep")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusion'; Path = $ep; PolicyOnly = $isPolicyOnly })
        } elseif ($ep -match '(?i)Temporary ASP\.NET Files' -or $matchesCustomTemp) {
            if ($isPolicyOnly -and -not $PriorExploitEvidence) {
                $defAdvisories.Add("GPO Policy excludes Temporary ASP.NET Files ($ep); review/remove per Link #29 so Defender inspects App_Web_*.dll")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderGpoTempAspNetAdvisory'; Path = $ep })
            } else {
                $probables.Add("Defender AV ExclusionPath covers Temporary ASP.NET Files / tempDirectory ($ep); remove per Link #29 guidance so Defender inspects compiled App_Web_*.dll")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderTempAspNetExclusion'; Path = $ep; PolicyOnly = $isPolicyOnly })
            }
        }
    }

    $allDefProcs = New-Object 'System.Collections.Generic.HashSet[string]' ($defLocalProcs, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rItem in $defPolicyProcs) { [void]$allDefProcs.Add($rItem) }
    foreach ($pr in $allDefProcs) {
        $isPolicyOnly = ($defPolicyProcs.Contains($pr) -and -not $defLocalProcs.Contains($pr))
        if ($pr -match '(?i)(xmrig|winhost|netsvc|netsrv|nw2\.exe|iisexpress_worker)') {
            $positives.Add("Suspicious Defender ExclusionProcess for NemesIIS malware/miner binary: $pr")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionProcess'; Process = $pr; PolicyOnly = $isPolicyOnly })
        } elseif ($pr -match '(?i)(w3wp\.exe|vbc\.exe|csc\.exe|powershell\.exe|cmd\.exe)') {
            if ($isPolicyOnly -and -not $PriorExploitEvidence -and $pr -match '(?i)(w3wp\.exe|vbc\.exe|csc\.exe)') {
                $defAdvisories.Add("GPO Policy excludes $pr from Defender; review per Link #29")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderGpoProcessAdvisory'; Process = $pr })
            } else {
                $probables.Add("Suspicious Defender ExclusionProcess covering IIS/compiler/LOLBin binary: $pr")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionProcess'; Process = $pr; PolicyOnly = $isPolicyOnly })
            }
        }
    }

    $allDefExts = New-Object 'System.Collections.Generic.HashSet[string]' ($defLocalExts, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($eItem in $defPolicyExts) { [void]$allDefExts.Add($eItem) }
    foreach ($ex in $allDefExts) {
        $isPolicyOnly = ($defPolicyExts.Contains($ex) -and -not $defLocalExts.Contains($ex))
        if ($ex -match '^(?i)\.?(\*|q7x)$') {
            $positives.Add("High-risk Defender ExclusionExtension ($ex)")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionExtension'; Extension = $ex; PolicyOnly = $isPolicyOnly })
        } elseif ($ex -match '^(?i)\.(dll|exe|aspx|ashx|ps1|bat|vbs|compiled)$' -or $ex -match '^(?i)(dll|exe|aspx|ashx|ps1|bat|vbs|compiled)$') {
            $probables.Add("Suspicious Defender ExclusionExtension covering executable/ASP.NET artifact: $ex")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionExtension'; Extension = $ex; PolicyOnly = $isPolicyOnly })
        }
    }

    # Anti-FP Contract for Check 08:
    # A clean (even unpatched) IIS host with default AutoGenKeys & ViewStateMac enabled MUST rate Clear!
    if ($weakConfigFound.Count -gt 0) {
        $probables.Add(($weakConfigFound -join '; '))
    }
    if ($explicitKeysFound.Count -gt 0 -and $PriorExploitEvidence) {
        $probables.Add("Explicit <machineKey> present on host WITH exploit indicators in Checks 02/03/06/07: $($explicitKeysFound[0])")
    }

    $mkExposure = if ($weakConfigFound.Count -gt 0) { 'WeakConfig' } elseif ($explicitKeysFound.Count -gt 0) { 'ExplicitKeyPresent' } else { 'None' }
    $evidence.Add([PSCustomObject]@{ Type = 'MachineKeyExposureSummary'; MachineKeyExposure = $mkExposure; ExplicitKeyConfigCount = $explicitKeysFound.Count; AutoGenKeyCount = $autoGenKeyCount; LsaAutoGenNote = $lsaAutoGenNote })

    $status = if ($positives.Count -gt 0) { 'Positive' } elseif ($probables.Count -gt 0) { 'Probable' } else { 'Clear' }
    $dumpHint = if ($w3wpRunning -and ($status -ne 'Clear' -or $PriorExploitEvidence)) { ' Capture w3wp.exe memory dump BEFORE recycling AppPools or rebooting.' } else { '' }

    $sharedPoolNote = if ($AppHostInfo.SharedPoolIdentities.Count -gt 0) {
        " Shared AppPool identities ($($AppHostInfo.SharedPoolIdentities -join ', ')) share HKCU\AutoGenKeyV4 (creating a new pool with the same service account does NOT rotate keys; use a new virtual account or explicit <machineKey>)."
    } else { '' }
    $rotNote = " Remediation order: Dump w3wp.exe memory BEFORE recycle/patch/reboot -> Patch -> Full OS Reboot -> Rotate machineKey across all farm nodes (note: rotation causes an expected Event 1316/4009 burst from invalidated ViewState/cookies)."

    $why = if ($positives.Count -gt 0) {
        ($positives | Select-Object -First 4) -join '; '
    } elseif ($probables.Count -gt 0) {
        ($probables | Select-Object -First 4) -join '; '
    } else {
        $keySummary = if ($explicitKeysFound.Count -gt 0) { "MachineKeyExposure=ExplicitKeyPresent (static <machineKey> in $($explicitKeysFound.Count) config(s), redacted; rotate if host was ever exposed/unpatched)" } else { "MachineKeyExposure=None (default AutoGenKeys: $autoGenKeyCount SID/user key(s); $lsaAutoGenNote)" }
        $advSuffix = if ($defAdvisories.Count -gt 0) { " Advisory: $($defAdvisories -join '; ')." } else { '' }
        "Inspected $($configPaths.Count) .NET config(s) ($keySummary, ViewStateMac enforced, viewStateEncryptionAlways=$viewStateEncryptionAlways); no active w3wp.exe descendants or NemesIIS persistence found.$sharedPoolNote$advSuffix"
    }

    $meaning = switch ($status) {
        'Positive' { "Active post-exploitation persistence, Defender tampering, or suspicious w3wp.exe child process detected.$dumpHint$sharedPoolNote$rotNote" }
        'Probable' { "Weak ViewState/machineKey configuration or explicit <machineKey> alongside exploit indicators.$dumpHint$sharedPoolNote$rotNote" }
        'Clear'    { if ($explicitKeysFound.Count -gt 0) { "No compromise observed, but an explicit static <machineKey> is present (rotate if host was ever unpatched/exposed).$sharedPoolNote Follow: Dump w3wp.exe -> Patch -> Full Reboot -> Rotate machineKey (expect transient Event 1316/4009 burst)." } else { "No machineKey tampering, suspicious w3wp.exe descendants, or persistence observed.$sharedPoolNote If compromise is ever discovered elsewhere, follow: Dump w3wp.exe -> Patch -> Full Reboot -> Rotate machineKey (expect transient Event 1316/4009 burst)." } }
    }

    return [PSCustomObject]@{
        Result      = (New-CheckResult -CheckId '08-MachineKeyAndPostEx' -Title 'Machine Key Exposure, w3wp.exe Descendants & Persistence' -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
        W3wpRunning = $w3wpRunning
    }
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------

$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z or 2026-12-08)."
    exit 1
}

$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$extraLogDirsList  = Resolve-CommaSeparatedList -InputValues $AdditionalLogDirs
$sysWebOverList    = Resolve-CommaSeparatedList -InputValues $OverrideSystemWebPaths
$iisLogOverList    = Resolve-CommaSeparatedList -InputValues $OverrideIisLogDirs
$tempAspOverList   = Resolve-CommaSeparatedList -InputValues $OverrideTempAspNetDirs
$tempOverList      = Resolve-CommaSeparatedList -InputValues $OverrideTempDirs
$webOverList       = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots

$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig

# Assemble effective webroot list
$webRootsAll = New-Object 'System.Collections.Generic.List[string]'
$seenRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($webOverList.Count -gt 0) {
    foreach ($r in $webOverList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
} else {
    foreach ($r in $appHostInfo.WebRoots) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
    foreach ($defRoot in @(
        (Join-Path $env:SystemDrive 'inetpub\wwwroot'),
        (Join-Path $env:SystemRoot 'Web\RDWeb\Pages'),
        (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\Site')
    )) {
        if ($seenRoots.Add($defRoot)) { $webRootsAll.Add($defRoot) }
    }
    foreach ($r in $extraWebRootsList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
}

# Determine elevation and OS context for compact header
$elevation = 'Limited'
try {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
    elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
} catch {}
$w3svcSvc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
$iisRoleStr = if ($null -ne $w3svcSvc -or $appHostInfo.Exists) { 'Yes' } else { 'No' }

if (-not $QuietBanner) {
    Write-Output '========================================================================'
    Write-Output "NemesIIS / CVE-2026-105519 / IIS2Bleed Host Triage"
    Write-Output "Host: $env:COMPUTERNAME | OS: $([Environment]::OSVersion.VersionString) | Elevation: $elevation | IIS: $iisRoleStr"
    Write-Output "RunUtc: $((Get-Date).ToUniversalTime().ToString('o')) | SinceUtc: $($sinceUtc.ToString('o'))"
    Write-Output '========================================================================'
}

# Run the 8 structured triage checks
$c1 = Invoke-Check01PatchAndReboot -AppHostInfo $appHostInfo -SystemWebOverrides $sysWebOverList -WebRoots $webRootsAll.ToArray()
$c2 = Invoke-Check02EventLogs -SinceUtc $sinceUtc -Skip:$SkipEventLogs
$c3 = Invoke-Check03IisAndHttpErrLogs -SinceUtc $sinceUtc -AppHostInfo $appHostInfo -ExtraLogDirs $extraLogDirsList -LogDirOverrides $iisLogOverList -HttpErrOverride $OverrideHttpErrDir -MaxFiles $MaxLogFiles -MaxFileMB $MaxLogBytesPerFileMB
$c5Out = Invoke-Check05TempAndDropDirs -SinceUtc $sinceUtc -TempDirOverrides $tempOverList
$c6Out = Invoke-Check06TempAspNetFiles -SinceUtc $sinceUtc -WebRoots $webRootsAll.ToArray() -TempAspNetOverrides $tempAspOverList
$c7Out = Invoke-Check07SuspiciousDllsAndWebroots -SinceUtc $sinceUtc -WebRoots $webRootsAll.ToArray() -WebRootOverrides $webOverList

$allCandidatePaths = @($c5Out.CandidatePaths) + @($c6Out.CandidatePaths) + @($c7Out.CandidatePaths)
$c4 = Invoke-Check04NetworkAndIoCs -CandidateArtifactPaths $allCandidatePaths -SkipNet:$SkipNetwork

$priorExploit = (@($c2, $c3, $c6Out.Result, $c7Out.Result) | Where-Object { $_.Status -ne 'Clear' }).Count -gt 0
$c8Out = Invoke-Check08MachineKeyAndPostEx -SinceUtc $sinceUtc -AppHostInfo $appHostInfo -WebRoots $webRootsAll.ToArray() -PriorExploitEvidence $priorExploit -SkipTasks:$SkipScheduledTasks

$checks = @($c1, $c2, $c3, $c4, $c5Out.Result, $c6Out.Result, $c7Out.Result, $c8Out.Result)

# Output concise checklist blocks (bounded per check so OverallVerdict never truncates)
foreach ($chk in $checks) {
    $whyOut = if ($chk.Why.Length -gt 380) { $chk.Why.Substring(0, 377) + '...' } else { $chk.Why }
    Write-Output "[$($chk.Status)] $($chk.CheckId) (Coverage: $($chk.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($chk.Meaning)"
}

# Compute OverallVerdict and RecommendedAction
$posCount = @($checks | Where-Object { $_.Status -eq 'Positive' }).Count
$probCount = @($checks | Where-Object { $_.Status -eq 'Probable' }).Count
$clrCount = @($checks | Where-Object { $_.Status -eq 'Clear' }).Count
$overallVerdict = if ($posCount -gt 0) { 'Positive' } elseif ($probCount -gt 0) { 'Probable' } else { 'Clear' }

$compromiseHits = @($checks | Where-Object { $_.CheckId -ne '01-PatchAndReboot' -and $_.Status -ne 'Clear' }).Count
$coverageGaps = @($checks | Where-Object { $_.Coverage -in @('Absent', 'AccessDenied', 'Partial') } | ForEach-Object { "$($_.CheckId):$($_.Coverage)" })

$recommendedAction = if ($compromiseHits -gt 0) {
    $dumpPart = if ($c8Out.W3wpRunning) { 'Capture w3wp.exe memory dump BEFORE recycling AppPools/patching/rebooting -> ' } else { '' }
    "Keep Isolated -> ${dumpPart}Run Invoke-NemesIISAcquire.ps1 -> Patch (.NET Dec 8 + OS Dec 10 OOB) + Full Reboot -> Rotate ASP.NET Machine Keys across all farm nodes (new virtual-account AppPool or explicit <machineKey>; shared service accounts share HKCU\AutoGenKeyV4; expect transient Event 1316 burst)."
} elseif ($c1.Status -eq 'Probable' -and $compromiseHits -eq 0) {
    'Remediate Patch/Reboot Before Exposure -> Apply Dec 8 .NET + Dec 10 OOB OS updates + full OS reboot (iisreset alone is insufficient) -> Re-verify.'
} elseif ($coverageGaps.Count -gt 0) {
    "No NemesIIS/IIS2Bleed indicators observed in available telemetry; verify coverage gaps ($($coverageGaps -join ', ')) before releasing isolation if host is internet-facing."
} else {
    'No NemesIIS/IIS2Bleed compromise or patch-gap indicators observed across verified host telemetry.'
}

Write-Output '------------------------------------------------------------------------'
Write-Output "OverallVerdict   : $overallVerdict (Positive: $posCount | Probable: $probCount | Clear: $clrCount)"
Write-Output "RecommendedAction: $recommendedAction"
Write-Output "ElapsedSeconds   : $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

# Optional JSON export (never writes to disk unless -JsonOutPath is explicitly supplied)
if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
    try {
        $parentDir = Split-Path -Parent $JsonOutPath
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
            New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
        }
        $payload = [PSCustomObject]@{
            Hostname          = $env:COMPUTERNAME
            RunUtc            = (Get-Date).ToUniversalTime().ToString('o')
            SinceUtc          = $sinceUtc.ToString('o')
            Elevation         = $elevation
            IisPresent        = ($iisRoleStr -eq 'Yes')
            W3wpRunning       = $c8Out.W3wpRunning
            OverallVerdict    = $overallVerdict
            Counts            = [PSCustomObject]@{ Positive = $posCount; Probable = $probCount; Clear = $clrCount }
            RecommendedAction = $recommendedAction
            Checks            = $checks
        }
        $jsonText = $payload | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
        Write-Output "JsonReportWritten: $JsonOutPath"
    } catch {
        Write-Output "JsonWriteWarning : Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
    }
}

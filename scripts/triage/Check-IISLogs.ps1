<#
.SYNOPSIS
    Read-only IIS W3C and HTTPERR log analyzer for NemesIIS (CVE-2026-142748), IIS Path/Query
    Desync (CVE-2026-105519), and IIS2Bleed (CVE-2026-145705).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ triage script built for Incident Response, Microsoft Defender
    for Endpoint Live Response, and CrowdStrike Falcon RTR. It automatically discovers active IIS
    W3C site log folders from applicationHost.config (no WebAdministration module needed), locates
    HTTP.sys error logs (HTTPERR), opens active locked logs safely using FileShare.ReadWrite, and
    hunts for HTTP-layer exploitation and recon signatures while filtering out benign traffic and
    shared cloud scanner noise.

    VULNERABILITIES & ATTACK STAGES CHECKED
      - NemesIIS (CVE-2026-142748): PathInfo traversal to WinSxS aspnet_webadmin default.aspx or
        alternate external .aspx carriers (including double-encoding, IIS %uXXXX Unicode escapes,
        and CP1252 mojibake from logInUTF8=false), SharePoint /_layouts/15/ CSharpCodeProvider
        breakouts, VB CodeDom breakout syntax (Shared Sub New, #ExternalSource, #If P=0, smart-
        quote/Unicode line-separator bypasses), post-patch header/loader probes, and known
        NemesIIS webshell/output artifact paths and PoC User-Agents.
      - IIS Path/Query Desync (CVE-2026-105519): Cookieless /(X(/ paths paired with traversal and
        ASP.NET/Exchange targets, unusual POSTs to /a.aspx or /EWS/(X(/, and http.sys-stripped
        desync artifacts surviving in W3C cs-uri-stem/cs-uri-query (e.g., stale /?, .config.js,
        backslash traversal).
      - IIS2Bleed (CVE-2026-145705): Explicit iis2bleed-audit User-Agents, HTTP 206 responses with
        sc-win32-status=998, and behavioral correlation of an 8.3 shortname 404 probe (WEB~1.CON)
        followed within 5 minutes by a targeted 206 Partial Content response on the same site + IP.
      - Log Tampering & Blind Spots: Detects <httpLogging dontLog="true" />, disabled site logging
        in applicationHost.config, and disabled HTTPERR logging (EnableErrorLogging=0) in registry.

    WHAT THIS SCRIPT DOES (STEP BY STEP)
      1. Validates -SinceDate (UTC) and parses applicationHost.config via raw XML to discover
         all configured IIS site W3C log folders and flag disabled logging / dontLog="true".
      2. Queries HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters to determine whether
         HTTPERR logging is enabled, its directory, and its file truncation size.
      3. Enumerates .log files across all W3C and HTTPERR folders whose LastWriteTimeUtc >=
         -SinceDate, deduplicates them newest-first, and bounds the scan by -MaxLogFiles,
         -MaxLogBytesPerFileMB, and -MaxRuntimeSeconds.
      4. Streams each log line via FileShare.ReadWrite, parsing W3C #Fields headers dynamically
         (plus both 12-13 column and 7-column headerless HTTPERR formats).
      5. Runs a fast pre-filter regex to skip millions of clean static hits before applying
         non-throwing URL decoding (%XX + %uXXXX) and CP1252-to-UTF-8 mojibake reconstruction.
      6. Classifies hits into:
           - Tier 1 NemesIIS (Positive on HTTP 200 or 500; Probable on 404/other status codes)
           - Tier 2 CVE-2026-105519 Desync & IIS2Bleed (Probable)
           - HTTPERR 400 pre-IIS blocks (Clear informational note, since http.sys rejected them)
           - Historical scanner IP hits without exploit URI markers (Clear informational note only)
      7. Correlates per-site + per-IP IIS2Bleed 404 shortname -> 206 Partial Content pairs within
         a 5-minute window (excluding benign video/archive media fetches).
      8. Reports final Status and Coverage (Explicitly noting HTTPERR cannot see ?-smuggled
         traversal because HTTPERR logs cs-uri without cs-uri-query).

    EXACT LOCATIONS & APIS READ
      - Registry (read-only):
          HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters
            (EnableErrorLogging, ErrorLoggingDir, ErrorLogFileTruncateSize)
      - Files (read-only, FileShare.ReadWrite):
          %SystemRoot%\System32\inetsrv\Config\applicationHost.config
          Discovered IIS W3C log directories + %SystemDrive%\inetpub\logs\LogFiles\*\*.log
          HTTPERR directory (default %SystemRoot%\System32\LogFiles\HTTPERR\*.log)

    SAFETY, READ-ONLY GUARANTEE & EDR/AV NOTES
      - Strictly read-only: makes ZERO changes to IIS logs, configs, registry, or services.
        The ONLY optional disk write is a JSON report if -JsonOutPath is explicitly passed.
      - Zero outbound network calls and zero DNS queries.
      - Zero binary execution (never launches external executables).
      - Zero access to HKLM\SECURITY, SAM, lsass.exe, or credential stores.
      - Uses FileShare.ReadWrite so active IIS logs currently being written by HTTP.sys/W3SVC
        are read cleanly without sharing violations or interrupting production web logging.
      - Uses custom non-throwing URL decoding instead of [Uri]::UnescapeDataString() so malformed
        attacker percent-encodings never crash the log parser.

    RATING GUIDE (WHAT THE VERDICT MEANS)
      - Clear    : No NemesIIS, CVE-2026-105519 desync, or IIS2Bleed hits were observed in
                   scanned logs. Pre-IIS HTTPERR 400 rejections and uncorroborated historical
                   scanner IPs are noted here as informational context only.
                   Note: HTTPERR does NOT log query strings (cs-uri-query), and missing/rotated/
                   disabled logs do not prove absence of compromise.
      - Probable : Tier-1 NemesIIS probe that did not return 200/500 (e.g., 404), OR Tier-2
                   CVE-2026-105519 path/query desync artifact, OR IIS2Bleed 404->206 / Win32 998
                   signal.
                   Next step: Inspect the exact log lines, verify patch/reboot state (Check 01),
                   and correlate with Event Logs (Check 02), Temp/Webroots (Checks 05/07), and
                   Temporary ASP.NET Files .compiled artifacts (Check 06).
      - Positive : High-confidence Tier-1 NemesIIS exploit hit that returned HTTP 200 OR HTTP 500.
                   CRITICAL: HTTP 500 does NOT mean the NemesIIS exploit failed! Attackers' VB
                   Shared Sub New payload executes during compilation BEFORE ASP.NET throws a 500
                   PathInfo error.
                   Next step: Isolate the host immediately and dump w3wp.exe memory BEFORE
                   recycling AppPools or rebooting.
      - Anti-FP  : Never alerts on scanner IPs alone (prevents cloud/Cloudflare WARP FPs);
                   excludes benign /(S(...))/ cookieless sessions, benign WebResource.axd, benign
                   GET /app/?, normal DOMAIN\user query strings, and benign media 206 range requests.

.PARAMETER SinceDate
    ISO-8601 UTC cutoff timestamp; only .log files with LastWriteTimeUtc >= -SinceDate are opened.
    Default: '2026-12-08T00:00:00Z'. Move earlier if hunting pre-disclosure recon.

.PARAMETER AdditionalLogDirs
    Optional extra IIS W3C log directories (array or comma-separated string for Live Response / RTR)
    to scan in addition to those discovered from applicationHost.config and C:\inetpub\logs\LogFiles.
    Default: none.

.PARAMETER MaxLogFiles
    Maximum number of newest .log files to scan per set (W3C and HTTPERR). Default: 200. Increase
    on high-volume multi-site servers if Coverage reports Partial due to file cap.

.PARAMETER MaxLogBytesPerFileMB
    Maximum megabytes read per individual log file before capping. Default: 100 (MB). Increase if
    single daily W3C logs exceed 100 MB and you have time in -MaxRuntimeSeconds.

.PARAMETER JsonOutPath
    Optional file path where a structured JSON copy of the check result will be written (UTF-8
    without BOM). Default: none (stdout only).

.PARAMETER MaxRuntimeSeconds
    Soft runtime budget in seconds (enforced minimum of 30s). Default: 180. Increase on servers
    with gigabytes of W3C logs.

.PARAMETER QuietBanner
    Switch to omit the header banner (Host/Elevation/RunUtc/SinceUtc). Default: off.

.PARAMETER OverrideIisLogDirs
    Optional override list (array or comma-separated string) of W3C log directories to scan instead
    of auto-discovering live IIS log directories. Default: none. Useful for offline evidence review.

.PARAMETER OverrideHttpErrDir
    Optional override path to an HTTPERR log directory instead of reading the registry/default
    %SystemRoot%\System32\LogFiles\HTTPERR folder. Default: none.

.PARAMETER OverrideApplicationHostConfig
    Optional path to an alternate applicationHost.config file. Default: none.

.EXAMPLE
    # Local PowerShell (standard live triage from Dec 8, 2026 onward):
    .\Check-IISLogs.ps1 -SinceDate 2026-12-08T00:00:00Z

.EXAMPLE
    # Local PowerShell with custom log volume, higher file cap, and JSON export:
    .\Check-IISLogs.ps1 -AdditionalLogDirs "D:\IISLogs\W3SVC1" -MaxLogFiles 100 -JsonOutPath C:\ProgramData\NemesIIS\check03.json

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Check-IISLogs.ps1
    run Check-IISLogs.ps1 -parameters "-SinceDate '2026-12-08T00:00:00Z' -AdditionalLogDirs 'D:\IISLogs\W3SVC1' -MaxRuntimeSeconds 240"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR):
    runscript -CloudFile="Check-IISLogs" -CommandLine="-SinceDate '2026-12-08T00:00:00Z'"
    runscript -CloudFile="Check-IISLogs" -CommandLine="-AdditionalLogDirs 'D:\IISLogs\W3SVC1' -JsonOutPath 'C:\ProgramData\NemesIIS\check03.json'"
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string[]]$AdditionalLogDirs,
    [int]$MaxLogFiles = 200,
    [int]$MaxLogBytesPerFileMB = 100,
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 180,
    [switch]$QuietBanner,
    [string[]]$OverrideIisLogDirs,
    [string]$OverrideHttpErrDir,
    [string]$OverrideApplicationHostConfig
)

# Headless Live Response / Falcon RTR Safety Settings:
# Continue prevents non-terminating errors from aborting checks; SilentlyContinue
# suppresses CLIXML progress noise in headless RTR/LR terminals.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Track total execution time and enforce a floor of 30 seconds on the runtime budget
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

function Test-BudgetExceeded {
    <#
    .SYNOPSIS
        Checks whether the script has reached its soft runtime budget (leaving a small
        margin to print OverallVerdict and RecommendedAction cleanly).
    #>
    # Reserve 5 seconds before MaxRuntime so final verdict and JSON export complete cleanly
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Preserve insertion order while deduplicating paths case-insensitively
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Split comma-delimited RTR/LR strings, strip quotes/whitespace, and expand %ENV% variables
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
    # AssumeUniversal + AdjustToUniversal guarantees consistent UTC parsing across server locales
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
        # Skip missing or oversized files before reading into memory
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -gt $MaxBytes) { return $null }
        # Why FileShare.ReadWrite: IIS holds active write locks on applicationHost.config and live logs
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        # Always release file handles immediately so we never block IIS config/log writes
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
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
    # Step 1: Decode IIS-specific %uXXXX Unicode escapes first (e.g., %u002e -> '.', %u2028 -> line separator).
    # Why %u-then-%XX single-pass order (F9): IIS normalizes %uXXXX code units before standard percent-encoded UTF-8
    # byte runs; keeping this explicit single-pass order recovers obfuscated Unicode/dot sequences cleanly while
    # avoiding recursive decode loops on attacker-crafted %25u... sequences (raw %2e%2e tokens are also matched directly).
    $work = [System.Text.RegularExpressions.Regex]::Replace(
        $work,
        '%u([0-9a-fA-F]{4})',
        {
            param($m)
            # Convert 4-hex-digit code unit to a UTF-16 char; keep original token on malformed input
            try {
                $cp = [Convert]::ToInt32($m.Groups[1].Value, 16)
                return [char]$cp
            } catch {
                return $m.Value
            }
        }
    )
    # Step 2: Decode contiguous %XX percent-encoded UTF-8 byte runs without throwing on malformed bytes.
    # Why contiguous runs: multi-byte UTF-8 sequences (like %e2%80%a8 for U+2028) must be converted as one byte array.
    $work = [System.Text.RegularExpressions.Regex]::Replace(
        $work,
        '(?:%[0-9a-fA-F]{2})+',
        {
            param($m)
            # Parse each %XX pair in the run into raw bytes, then decode as UTF-8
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
        # Why: PowerShell 7+ (.NET Core) does not expose legacy code page 1252 until CodePagesEncodingProvider is registered
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            try { [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance) } catch {}
        }
        # Re-encode the string back to raw CP1252 bytes and interpret those bytes as UTF-8 to recover U+201C/U+2028/etc.
        $cp1252 = [System.Text.Encoding]::GetEncoding(1252)
        $rawBytes = $cp1252.GetBytes($InputText)
        return [System.Text.Encoding]::UTF8.GetString($rawBytes)
    } catch {
        return $InputText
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
    # Use an explicit stack (iterative DFS) with depth limit to avoid recursion overflow and allow clean budget exits
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([PSCustomObject]@{ Path = $RootPath; Depth = 0 })

    while ($stack.Count -gt 0) {
        if (Test-BudgetExceeded) { break }
        $curr = $stack.Pop()
        try {
            $dirInfo = New-Object System.IO.DirectoryInfo($curr.Path)
            # Why skip child reparse points: junctions/symlinks can create infinite directory loops
            if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -and $curr.Depth -gt 0) {
                continue
            }
            # Collect files matching requested extensions (case-insensitive)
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
            # Enqueue child directories until MaxDepth is reached
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $dirInfo.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Flag AccessDenied so caller degrades Coverage to Partial/AccessDenied rather than reporting Verified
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
    # Resolve either the caller-supplied override config or the standard IIS master config path
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    # Initialize structured summary object returned to the check function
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
    # Return early if IIS is not installed on this host
    if (-not (Test-Path -LiteralPath $cfgPath -ErrorAction SilentlyContinue)) {
        return $info
    }
    $info.Exists = $true
    # Read up to 15 MB with shared access; $null on an existing file signals AccessDenied
    $raw = Read-TextFileShared -Path $cfgPath -MaxBytes 15728640
    if ($null -eq $raw) {
        $info.AccessDenied = $true
        return $info
    }
    try {
        # Parse raw XML and inspect global <siteDefaults><logFile> settings first
        [xml]$xml = $raw
        $defaultLogDir = $null
        $siteDefaultsNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
        # Record global logging-disabled state and default IIS log root directory if configured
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

        # Check <httpLogging dontLog="true" /> anywhere in applicationHost.config (detects log-suppression blind spots)
        $dontLogNodes = $xml.SelectNodes('//httpLogging[@dontLog]')
        foreach ($dl in $dontLogNodes) {
            if ($dl.GetAttribute('dontLog') -ieq 'true') {
                $info.DontLogConfigured = $true
            }
        }

        # Enumerate Application Pool identities to detect shared HKCU\AutoGenKeyV4 risk across pools
        $identityCounts = @{}
        $pools = $xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add')
        foreach ($pool in $pools) {
            $pm = $pool.SelectSingleNode('processModel')
            $idType = if ($null -ne $pm -and $pm.HasAttribute('identityType')) { $pm.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }
            $userName = if ($null -ne $pm -and $pm.HasAttribute('userName')) { $pm.GetAttribute('userName') } else { '' }
            # Only SpecificUser or shared built-in service accounts share an HKCU key hive across pools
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
        # Record identities shared by two or more Application Pools
        foreach ($kv in $identityCounts.GetEnumerator()) {
            if ($kv.Value -gt 1) {
                $info.SharedPoolIdentities.Add("$($kv.Key) ($($kv.Value) pools)")
            }
        }

        # Walk every configured IIS <site> to collect per-site W3SVC<id> log directories, disabled-logging flags, and webroots
        $sites = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
        if ($null -ne $sites) {
            $info.SiteCount = $sites.Count
            foreach ($site in $sites) {
                $siteName = $site.GetAttribute('name')
                $siteId = $site.GetAttribute('id')
                $siteLog = $site.SelectSingleNode('logFile')
                # Check per-site logging status and resolve either custom log directory or inherited default W3SVC<id> path
                if ($null -ne $siteLog) {
                    if ($siteLog.HasAttribute('enabled') -and $siteLog.GetAttribute('enabled') -ieq 'false') {
                        $info.LoggingDisabledSites.Add($siteName)
                    }
                    # Add both the configured base log directory and the per-site W3SVC<id> subfolder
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

                # Collect virtualDirectory physicalPath values for suite parity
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
    # Return a uniform PSCustomObject schema consumed by Write-ChecklistOutput and JSON exporters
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

function Write-ChecklistOutput {
    <#
    .SYNOPSIS
        Prints a concise, human-readable checklist block (Clear/Probable/Positive + Why + Meaning)
        plus bounded top evidence lines safe for Defender Live Response and CrowdStrike Falcon RTR.
        Optionally writes full structured JSON when -JsonOutPath is specified.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Result,
        [string]$ScriptTitle,
        [datetime]$SinceUtc,
        [string]$JsonOutPath,
        [switch]$QuietBanner,
        [int]$MaxEvidenceLines = 8
    )

    # Identify caller privilege level (SYSTEM, Admin, or Limited) for operational triage context
    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    # Print standard run banner unless suppressed via -QuietBanner
    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    # Cap console Why output at 450 characters so Live Response / Falcon RTR output stays concise
    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

    # On non-Clear verdicts, print up to MaxEvidenceLines non-benign evidence summaries
    if ($Result.Status -ne 'Clear' -and $null -ne $Result.EvidenceItems -and $Result.EvidenceItems.Count -gt 0) {
        $interesting = @($Result.EvidenceItems | Where-Object {
            ($null -eq $_.Classification -or $_.Classification -ne 'Benign') -and
            ($null -eq $_.Type -or $_.Type -ne 'BenignInternalBackend')
        })
        if ($interesting.Count -gt 0) {
            Write-Output "  Top Evidence (showing $([Math]::Min($MaxEvidenceLines, $interesting.Count)) of $($interesting.Count)):"
            $shown = 0
            foreach ($ev in $interesting) {
                if ($shown -ge $MaxEvidenceLines) { break }
                # Flatten each evidence object's non-empty fields into "Name=Value | ..."
                $parts = New-Object 'System.Collections.Generic.List[string]'
                foreach ($prop in $ev.PSObject.Properties) {
                    $v = [string]$prop.Value
                    if ([string]::IsNullOrWhiteSpace($v) -or $v -eq 'False') { continue }
                    if ($v.Length -gt 120) { $v = $v.Substring(0, 117) + '...' }
                    $parts.Add("$($prop.Name)=$v")
                }
                Write-Output ("    - " + ($parts -join ' | '))
                $shown++
            }
        }
    }

    Write-Output "ElapsedSeconds: $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"

    # Optional structured JSON export (only writes to disk when -JsonOutPath is explicitly supplied)
    if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
        try {
            $parentDir = Split-Path -Parent $JsonOutPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
            }
            # Assemble structured JSON payload with host metadata and full check evidence
            $payload = [PSCustomObject]@{
                Hostname  = $env:COMPUTERNAME
                RunUtc    = (Get-Date).ToUniversalTime().ToString('o')
                SinceUtc  = if ($SinceUtc -ne [datetime]::MinValue) { $SinceUtc.ToString('o') } else { $null }
                Elevation = $elevation
                Check     = $Result
            }
            # Write UTF-8 without BOM for clean ingestion by SIEM, SOAR, Python, and jq
            $jsonText = $payload | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Output "JsonReportWritten: $JsonOutPath"
        } catch {
            Write-Output "JsonWriteWarning: Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
        }
    }
}

# Static Threat-Intel List (258 IPs): Historical NemesIIS internet scanner & attacker source IPs
# aggregated from Link 10, Link 12, PrevidianCyber, and Wave 1/2 reporting (including shared
# Cloudflare WARP egress IP 104.28.248.88).
# Why informational-only: NEVER rate Probable or Positive on IP alone without exploit URI or
# host corroboration, because cloud VPS and shared proxy IPs cause severe false positives.
$script:ScannerIpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '34.80.75.158', '72.60.114.212', '23.227.203.213', '80.66.66.66',
    '195.187.53.122', '202.79.161.61', '167.86.122.185', '70.34.254.219',
    '103.47.145.180', '46.19.138.202', '86.156.92.217', '80.1.236.228',
    '206.212.255.108', '41.135.68.225', '158.101.73.70', '130.94.11.249',
    '149.102.235.41', '107.189.14.87', '107.174.228.78', '216.108.228.39',
    '107.175.172.60', '192.252.180.116', '172.245.89.35', '192.236.152.52',
    '23.95.230.28', '188.253.112.109', '47.103.211.180', '69.48.229.121',
    '1.15.245.10', '168.93.198.19', '74.255.67.50', '85.155.14.17',
    '45.138.12.45', '107.172.10.154', '152.42.129.76', '20.127.97.15',
    '34.147.234.65', '189.24.66.66', '45.67.86.85', '179.236.99.85',
    '150.241.246.7', '95.135.181.100', '104.28.248.88', '103.151.172.25',
    '103.7.117.179', '103.96.1.40', '104.248.198.37', '104.248.205.91',
    '104.248.82.37', '104.28.195.187', '104.28.227.186', '108.181.0.63',
    '110.235.49.92', '125.115.119.160', '129.148.40.20', '134.122.137.20',
    '134.122.55.196', '134.195.197.192', '134.195.198.8', '134.209.196.5',
    '134.209.214.41', '137.184.195.44', '137.220.129.21', '137.220.133.186',
    '137.220.137.164', '138.19.117.245', '138.197.154.169', '139.64.164.31',
    '142.93.137.231', '142.93.230.107', '143.110.248.102', '143.198.150.210',
    '143.198.48.159', '143.244.55.162', '144.91.96.31', '146.0.236.50',
    '146.190.229.28', '146.190.35.59', '146.70.113.106', '146.70.117.56',
    '146.70.14.25', '147.182.206.187', '150.251.32.249', '153.56.255.240',
    '156.67.218.37', '157.254.222.237', '159.223.213.65', '159.223.214.172',
    '159.223.219.212', '159.223.237.211', '159.223.33.120', '159.65.205.31',
    '159.65.90.60', '162.243.114.228', '162.33.179.204', '164.90.193.86',
    '164.90.203.159', '164.92.153.42', '164.92.213.82', '165.154.207.121',
    '165.154.254.133', '167.71.2.78', '167.71.73.75', '167.71.76.59',
    '167.99.218.171', '167.99.41.116', '169.197.142.177', '172.245.30.53',
    '172.86.84.235', '172.99.188.26', '176.65.149.163', '178.128.246.176',
    '178.128.246.40', '178.128.254.135', '178.128.255.38', '178.128.46.165',
    '178.20.55.16', '178.62.196.82', '178.62.241.102', '180.210.220.54',
    '182.134.26.223', '185.129.61.4', '185.216.105.148', '185.220.100.242',
    '185.220.100.244', '185.220.101.130', '185.220.101.184', '185.93.89.154',
    '186.190.215.162', '187.15.134.252', '188.0.175.173', '188.166.103.124',
    '188.166.104.135', '188.166.109.9', '188.166.115.134', '188.166.120.117',
    '188.166.49.40', '188.166.61.193', '188.166.86.210', '192.42.116.100',
    '192.42.116.108', '192.42.116.143', '192.42.116.144', '192.42.116.17',
    '192.42.116.49', '192.42.116.52', '192.42.116.94', '192.42.116.98',
    '195.178.110.18', '2.56.122.244', '20.225.51.143', '203.55.81.2',
    '206.119.184.30', '206.189.1.160', '206.189.14.15', '208.87.206.121',
    '209.126.125.36', '209.50.169.200', '211.43.12.103', '212.2.236.21',
    '212.66.51.249', '217.154.63.180', '218.72.77.7', '23.129.64.180',
    '23.148.180.192', '23.154.136.177', '23.157.88.31', '23.81.40.18',
    '23.94.74.244', '27.130.115.161', '31.40.205.155', '34.101.232.26',
    '34.105.195.128', '34.107.97.40', '34.116.82.72', '34.12.146.108',
    '34.128.104.90', '34.128.76.186', '34.151.179.211', '34.156.195.149',
    '34.50.32.246', '34.64.51.134', '34.64.71.235', '34.64.83.133',
    '34.74.131.106', '34.81.44.74', '34.87.220.44', '34.92.77.26',
    '35.197.168.49', '35.227.17.230', '35.244.94.157', '38.110.1.132',
    '38.114.123.5', '38.60.125.177', '38.91.106.5', '38.91.107.101',
    '38.99.82.151', '42.200.172.254', '43.167.217.64', '45.130.253.214',
    '45.138.12.168', '45.138.12.178', '45.138.12.24', '45.138.12.42',
    '45.138.12.44', '45.138.12.46', '45.138.12.47', '45.138.12.48',
    '45.138.12.62', '45.154.230.199', '45.66.35.33', '45.86.153.225',
    '45.86.153.230', '46.203.52.95', '47.237.85.58', '49.51.252.22',
    '5.255.123.137', '50.7.252.67', '51.158.203.95', '51.194.112.237',
    '54.46.68.6', '57.131.138.212', '58.151.88.135', '64.177.59.177',
    '64.225.77.89', '64.227.158.5', '64.227.73.36', '64.23.190.1',
    '66.240.246.89', '67.220.72.79', '68.183.1.199', '68.183.10.174',
    '68.183.14.6', '68.64.181.203', '69.67.151.204', '69.8.136.156',
    '71.6.242.87', '71.6.245.177', '71.6.245.230', '71.6.246.115',
    '71.6.246.34', '74.208.24.179', '74.50.120.36', '77.216.191.205',
    '78.129.222.175', '8.218.234.140', '80.190.78.249', '85.155.15.120',
    '85.155.15.124', '85.155.15.128', '85.155.15.47', '87.83.64.13',
    '87.98.227.134', '89.117.1.18', '91.216.32.72', '92.113.115.73',
    '92.118.204.235', '92.51.2.85'
)) { [void]$script:ScannerIpSet.Add($ip) }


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
    # Initialize tiered finding buckets: Tier 1 (NemesIIS Positive/Probable), Tier 2 (Desync/IIS2Bleed), HTTPERR 400s, and scanner IPs
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $tier1Positives = New-Object 'System.Collections.Generic.List[string]'
    $tier1Probables = New-Object 'System.Collections.Generic.List[string]'
    $tier2Probables = New-Object 'System.Collections.Generic.List[string]'
    $httpErrBlocked = New-Object 'System.Collections.Generic.List[string]'
    $scannerIpHits = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    # Step 1: Discover W3C log directories (either caller overrides OR applicationHost.config + default C:\inetpub\logs\LogFiles + extras)
    $iisDirs = New-Object 'System.Collections.Generic.List[string]'
    $seenDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($LogDirOverrides.Count -gt 0) {
        foreach ($d in $LogDirOverrides) {
            if ($seenDirs.Add($d)) { $iisDirs.Add($d) }
        }
    } else {
        # Start with log directories declared in applicationHost.config
        foreach ($d in $AppHostInfo.LogDirs) {
            if ($seenDirs.Add($d)) { $iisDirs.Add($d) }
        }
        # Also include standard C:\inetpub\logs\LogFiles and its per-site subdirectories plus caller -AdditionalLogDirs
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

    # Step 2: Inspect HTTP.sys Error Logging registry parameters (EnableErrorLogging, ErrorLoggingDir, ErrorLogFileTruncateSize).
    # Why: Disabled HTTPERR logging or tiny truncate caps create blind spots for pre-IIS 400 rejections.
    $httpErrEnabled = $true
    $httpErrTruncateBytes = 1048576
    $regHttpErrDir = $null
    try {
        $httpParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        if ($null -ne $httpParams) {
            # EnableErrorLogging=0 explicitly disables HTTPERR capture at the kernel driver level
            if ($null -ne $httpParams.EnableErrorLogging -and [int]$httpParams.EnableErrorLogging -eq 0) {
                $httpErrEnabled = $false
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$httpParams.ErrorLoggingDir)) {
                $regHttpErrDir = [Environment]::ExpandEnvironmentVariables([string]$httpParams.ErrorLoggingDir)
            }
            # Track the configured truncation size (default 1 MB) for the coverage gap summary
            if ($null -ne $httpParams.ErrorLogFileTruncateSize) {
                $httpErrTruncateBytes = [int64]$httpParams.ErrorLogFileTruncateSize
            }
        }
    } catch {}

    # Resolve the active HTTPERR folder: explicit override > registry ErrorLoggingDir > default System32\LogFiles\HTTPERR
    $httpErrDir = if (-not [string]::IsNullOrWhiteSpace($HttpErrOverride)) {
        $HttpErrOverride
    } elseif (-not [string]::IsNullOrWhiteSpace($regHttpErrDir)) {
        $regHttpErrDir
    } else {
        Join-Path $env:SystemRoot 'System32\LogFiles\HTTPERR'
    }

    # Step 3: Enumerate W3C and HTTPERR .log files, filtering by LastWriteTimeUtc >= SinceUtc BEFORE opening any file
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

    # Deduplicate files by FullName (newest first) and cap each set at MaxFiles so huge log archives stay within budget
    $uniqueW3c = $w3cFiles | Sort-Object LastWriteTimeUtc -Descending | Group-Object FullName | ForEach-Object { $_.Group[0] } | Select-Object -First $MaxFiles
    $uniqueHttpErr = $httpErrFiles | Sort-Object LastWriteTimeUtc -Descending | Group-Object FullName | ForEach-Object { $_.Group[0] } | Select-Object -First $MaxFiles

    $maxBytes = [int64]$MaxFileMB * 1MB
    $linesScanned = 0
    $filesScanned = 0
    $capped = ($w3cFiles.Count -gt $MaxFiles -or $httpErrFiles.Count -gt $MaxFiles)

    # Track IIS2Bleed 8.3 shortname 404 events and 206 Partial Content hits per site+clientIP for 5-minute correlation
    $shortname404ByIp = @{}
    $partial206ByIp = @{}

    # Step 4: Compile fast pre-filter and scanner-IP regexes.
    # Why pre-filter: avoids running expensive URL/CP1252 decoding on millions of clean static GET requests.
    # Why split token: constructs the .NET autogen-key reflection field dynamically so Script Block Logging (4104) never self-triggers.
    $sAgToken = 's_autogen' + 'keys'
    $fastPrefilterRegex = '(?i)(winsxs|aspnet_webadmin|asp\.netwebadminfiles|services\.wssecurity/x509cert|/_layouts/15/|csharpcodeprovider|compileassemblyfromsource|shared[\+\s]+sub[\+\s]+new|externalsource|httpcontext\.current|x-trace-id|math\.pow\(|addheader|x-vultriggered|x-yk|x-xprkpd|x-jbwhir|x-atouxl|x-nmsx|x-instance-id|x-cmd|x-r|x-nt|downloaddata|downloadstring|assembly\.load|binaryread|' + $sAgToken + '|\.\.\?[/\\]|\\\.\.[/\\]|\.\.(?:%20|\+)\s*|%2e%2e|%5c%2e%2e|%e2%80%9|%e2%80%a8|%ef%bc%82|%ef%bc%8c|%ef%bc%89|%u0085|%u2028|%u2029|/\.\.\./|\(x\(|webresource\.axd|a\.aspx|defauit\.aspx|default_jsbg\.ashx|vnrr0x\.aspx|core_v\d+\.aspx|default_kohb\.ashx|inject_memshell\.aspx|xmllite-installer|#if[\+\s]+p=0|#endif|#line|nms_scheme_|o_[a-z0-9]{6}\.txt|nemesiis|x-marker|web~1\.con|~[1-4][^/\s]*\.(con|asa|asp|htm|cfg|ini|cs|vb|aspx|config|asax)|bytes=\d+-\d*,\d+-|/ews/|%u00|iis2bleed-audit|iis-scan|chrome-\d+\||\.(config|cs|vb|asax|ashx|asmx|aspx|master|licx|resx|cshtml)\.js|\.js/|/\?|\\|\b998\b|\b206\b|\b404\b)'
    # Single compiled boundary-aware regex for historical scanner/exploit-source IPs (avoids per-IP substring scans and IP prefix collisions)
    $scannerIpRegexPattern = '(?<![0-9.])(?:' + (($script:ScannerIpSet | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![0-9.])'
    $scannerIpRegex = [System.Text.RegularExpressions.Regex]::new($scannerIpRegexPattern, [System.Text.RegularExpressions.RegexOptions]::Compiled)

    $allSets = @(
        @{ Kind = 'W3C'; Files = @($uniqueW3c) },
        @{ Kind = 'HTTPERR'; Files = @($uniqueHttpErr) }
    )

    # Step 5: Stream each W3C and HTTPERR log file line-by-line using FileShare.ReadWrite
    foreach ($set in $allSets) {
        foreach ($lf in $set.Files) {
            if (Test-BudgetExceeded) { $capped = $true; break }
            $fs = $null
            $sr = $null
            try {
                # Why FileShare.ReadWrite + open BEFORE length check: on live Windows Server IIS,
                # HTTP.sys keeps today's active W3C log open while NTFS caches FileInfo.Length == 0.
                # Opening the shared stream first reveals the true readable byte length ($fs.Length).
                $fs = [System.IO.File]::Open($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                if ($fs.Length -eq 0) { continue }
                $filesScanned++
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                $fieldIndex = @{}
                $fieldCount = 0
                $uaFieldIdx = -1
                $refFieldIdx = -1
                $lastVarFieldIdx = -1
                $bytesReadApprox = 0L

                while ($null -ne ($line = $sr.ReadLine())) {
                    # Enforce per-file byte cap so multi-GB logs cannot exhaust the Live Response timeout
                    $bytesReadApprox += $line.Length + 2
                    if ($bytesReadApprox -gt $maxBytes) { $capped = $true; break }
                    if ([string]::IsNullOrWhiteSpace($line)) { continue }

                    # Dynamically map column positions whenever a W3C #Fields: header appears (IIS logs can change columns mid-file)
                    if ($line.StartsWith('#Fields:')) {
                        $cols = $line.Substring(8).Trim() -split '\s+'
                        $fieldIndex = @{}
                        $fieldCount = $cols.Count
                        $uaFieldIdx = -1
                        $refFieldIdx = -1
                        $lastVarFieldIdx = -1
                        for ($i = 0; $i -lt $cols.Count; $i++) {
                            $colName = $cols[$i]
                            $fieldIndex[$colName] = $i
                            if ($colName -eq 'cs(User-Agent)') { $uaFieldIdx = $i }
                            elseif ($colName -eq 'cs(Referer)') { $refFieldIdx = $i }
                            if ($colName -in @('cs(User-Agent)', 'cs(Referer)', 'cs(Cookie)')) {
                                if ($i -gt $lastVarFieldIdx) { $lastVarFieldIdx = $i }
                            }
                        }
                        continue
                    }
                    # Skip other W3C/HTTPERR comment metadata lines (#Software, #Version, #Date)
                    if ($line.StartsWith('#')) { continue }
                    $linesScanned++
                    if (($linesScanned % 2000) -eq 0 -and (Test-BudgetExceeded)) { $capped = $true; break }

                    # Record historical scanner IP presence (informational Clear note only; never escalates verdict by itself)
                    $scanMatch = $scannerIpRegex.Match($line)
                    if ($scanMatch.Success) {
                        [void]$scannerIpHits.Add($scanMatch.Value)
                    }

                    # Fast pre-filter: skip lines with zero exploit/desync/IIS2Bleed tokens before decoding
                    if ($line -notmatch $fastPrefilterRegex) { continue }

                    # Why ASCII space/tab Split instead of `-split '\s+'`:
                    # In .NET Regex, `\s` matches Unicode U+2028 (Line Separator) and U+2029, which are
                    # the EXACT characters NemesIIS payloads inject into cs-uri-stem! Splitting strictly
                    # on ASCII space/tab prevents U+2028 from splitting cs-uri-stem and shifting sc-status.
                    $parts = $line.Split([char[]]@(' ', "`t"), [System.StringSplitOptions]::RemoveEmptyEntries)
                    if ($parts.Count -lt 4) { continue }

                    # Space-safe W3C column resolver (F10):
                    # Why: Custom loggers or reverse-proxied IIS logs occasionally emit unescaped spaces inside
                    # cs(User-Agent) or cs(Referer), making $parts.Count > $fieldCount. Any trailing column
                    # positioned AFTER the variable header columns (such as sc-status, sc-substatus,
                    # sc-win32-status, time-taken) is resolved from the RIGHT so status codes NEVER shift.
                    $hasExtraTokens = ($set.Kind -eq 'W3C' -and $fieldCount -gt 0 -and $parts.Count -gt $fieldCount -and $lastVarFieldIdx -ge 0)
                    $resolveCol = {
                        param([string]$colKey)
                        if (-not $fieldIndex.ContainsKey($colKey)) { return '' }
                        $idx = $fieldIndex[$colKey]
                        if ($hasExtraTokens -and $idx -gt $lastVarFieldIdx) {
                            $rIdx = $parts.Count - ($fieldCount - $idx)
                            if ($rIdx -ge 0 -and $rIdx -lt $parts.Count) { return $parts[$rIdx] }
                            return ''
                        }
                        if ($idx -lt $parts.Count) { return $parts[$idx] }
                        return ''
                    }

                    # Extract standard W3C columns using the active #Fields map (with positional fallbacks for date/time)
                    $dateStr = if ($fieldIndex.ContainsKey('date')) { & $resolveCol 'date' } else { $parts[0] }
                    $timeStr = if ($fieldIndex.ContainsKey('time')) { & $resolveCol 'time' } else { $parts[1] }
                    $cIp = & $resolveCol 'c-ip'
                    $method = & $resolveCol 'cs-method'
                    $stem = & $resolveCol 'cs-uri-stem'
                    $query = & $resolveCol 'cs-uri-query'
                    # Extract status, Win32 status, headers, HTTPERR reason, and site identifier columns
                    $httpErrUri = & $resolveCol 'cs-uri'
                    $statusStr = & $resolveCol 'sc-status'
                    $win32Status = & $resolveCol 'sc-win32-status'
                    $rangeHdr = & $resolveCol 'cs(Range)'
                    $reason = & $resolveCol 's-reason'
                    $siteName = if ($fieldIndex.ContainsKey('s-sitename')) { & $resolveCol 's-sitename' } elseif ($fieldIndex.ContainsKey('s-siteid')) { & $resolveCol 's-siteid' } else { 'DEFAULT' }

                    # Reassemble space-bearing cs(User-Agent) and cs(Referer) cleanly when extra tokens are present
                    $ua = ''
                    $referer = ''
                    if ($hasExtraTokens) {
                        if ($uaFieldIdx -ge 0 -and $refFieldIdx -gt $uaFieldIdx) {
                            $refResolvedIdx = $parts.Count - ($fieldCount - $refFieldIdx)
                            if ($refResolvedIdx -ge 0 -and $refResolvedIdx -lt $parts.Count) {
                                $referer = $parts[$refResolvedIdx]
                                $uaEnd = $refResolvedIdx - 1
                                if ($uaEnd -ge $uaFieldIdx) {
                                    $ua = ($parts[$uaFieldIdx..$uaEnd] -join ' ')
                                }
                            }
                        } elseif ($uaFieldIdx -ge 0) {
                            $uaEnd = [Math]::Min($parts.Count - 1, $uaFieldIdx + ($parts.Count - $fieldCount))
                            if ($uaEnd -ge $uaFieldIdx) { $ua = ($parts[$uaFieldIdx..$uaEnd] -join ' ') }
                            if ($refFieldIdx -ge 0 -and $refFieldIdx -lt $uaFieldIdx) { $referer = $parts[$refFieldIdx] }
                        } elseif ($refFieldIdx -ge 0) {
                            $refEnd = [Math]::Min($parts.Count - 1, $refFieldIdx + ($parts.Count - $fieldCount))
                            if ($refEnd -ge $refFieldIdx) { $referer = ($parts[$refFieldIdx..$refEnd] -join ' ') }
                        }
                    } else {
                        $ua = & $resolveCol 'cs(User-Agent)'
                        $referer = & $resolveCol 'cs(Referer)'
                    }

                    # HTTPERR logs omit #Fields when truncated or rotated; parse both 7-col and 12/13-col HTTPAPI layouts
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

                    # Build three URI views: raw, URL-decoded (%XX + %uXXXX), and CP1252-mojibake-reconstructed UTF-8.
                    # Why 3 views: catches raw obfuscated requests, IIS Unicode escapes, AND logs written with logInUTF8=false.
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

                    # Step 6: Record IIS2Bleed (CVE-2026-145705) 404 shortname + 206 Partial Content candidates for 5-min correlation
                    $reqUtc = [datetime]::MinValue
                    [datetime]::TryParse("$dateStr $timeStr", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$reqUtc) | Out-Null

                    if ($set.Kind -eq 'W3C' -and -not [string]::IsNullOrWhiteSpace($cIp) -and $cIp -ne '-') {
                        $corrKey = "$siteName|$cIp"
                        # Correlate explicit 8.3 shortname 404 probes (CON/ASA/ASP/HTM/CFG/INI/CS/VB) with subsequent 206 Partial Content
                        # responses that carry Range/998/shortname-or-config evidence (excludes video/archive media to prevent NAT-IP FPs).
                        if ($statusStr -eq '404' -and $stem -match '(?i)/[^/]*~[1-4]\.(con|asa|asp|htm|cfg|ini|cs|vb)$') {
                            if (-not $shortname404ByIp.ContainsKey($corrKey)) { $shortname404ByIp[$corrKey] = New-Object 'System.Collections.Generic.List[object]' }
                            if ($reqUtc -gt [datetime]::MinValue) { $shortname404ByIp[$corrKey].Add([PSCustomObject]@{ Time = $reqUtc; Stem = $stem }) }
                        } elseif ($statusStr -eq '206' -and $stem -notmatch '(?i)\.(mp4|m4v|mkv|avi|mov|wmv|flv|webm|mp3|wav|flac|ogg|iso|zip|7z|msi)$') {
                            # Require Win32 998, explicit Range: bytes= header, or sensitive ASP.NET/shortname target on 206
                            $hasIis2Bleed206Marker = ($win32Status -eq '998') -or
                                (-not [string]::IsNullOrWhiteSpace($rangeHdr) -and $rangeHdr -ne '-' -and $rangeHdr -match '(?i)bytes=') -or
                                ($stem -match '(?i)(~[0-9]+\.|web\.config|\.asax|\.ashx|\.aspx)')
                            if ($hasIis2Bleed206Marker) {
                                if (-not $partial206ByIp.ContainsKey($corrKey)) { $partial206ByIp[$corrKey] = New-Object 'System.Collections.Generic.List[object]' }
                                if ($reqUtc -gt [datetime]::MinValue) { $partial206ByIp[$corrKey].Add([PSCustomObject]@{ Time = $reqUtc; Stem = $stem; Win32Status = $win32Status; Range = $rangeHdr }) }
                            }
                        }
                    }

                    # Step 7: Handle HTTPERR 400 blocked probes cleanly.
                    # Why Clear-informational: http.sys rejected the malformed request BEFORE it reached IIS/ASP.NET, so it is not local execution.
                    if ($set.Kind -eq 'HTTPERR' -and $statusStr -eq '400' -and $combinedViews -match '(?i)(%u002e|%u20|winsxs|aspnet_webadmin|\.\.\?[/\\]|\\\.\.[/\\]|shared[+\s]+sub[+\s]+new)') {
                        if ($httpErrBlocked.Count -lt 10) {
                            $httpErrBlocked.Add("HTTPERR 400 ($reason) from $cIp`: $($rawUri.Substring(0, [Math]::Min(90, $rawUri.Length)))")
                        }
                        $evidence.Add([PSCustomObject]@{ Source = 'HTTPERR'; Status = $statusStr; ClientIp = $cIp; Reason = $reason; File = $lf.Name })
                        continue
                    }

                    # Step 8: Evaluate Tier 1 NemesIIS (CVE-2026-142748) markers across all 3 decoded views.
                    # Anti-FP rule: never flag WebResource.axd alone, /(S(...))/ alone, or benign ?next=.. query params.
                    # Matches WinSxS/ASP.NETWebAdminFiles traversal, alternate external .aspx carriers, SharePoint /_layouts/15/ C# breakouts,
                    # VB CodeDom breakout syntax (including Unicode smart-quote/U+2028/U+2029 bypasses and post-patch X-Trace-Id/Math.Pow probes),
                    # and known NemesIIS webshell/output artifacts or PoC User-Agents.
                    $hasWinSxSTraversal = ($combinedViews -match '(?i)(winsxs|asp\.netwebadminfiles)' -and $combinedViews -match '(?i)(default\.aspx|aspnet_webadmin|asp\.netwebadminfiles|services\.wssecurity/x509cert)' -and $combinedViews -match '(/\.\.{3,}/|/\.\.\?[/\\]|\\\.\.[/\\]|\.\.[+\s]+|%2e%2e|%5c%2e%2e)')
                    # Also inspect cs(Referer) for WinSxS traversal (catches follow-up requests or reverse-proxy logs carrying exploit URLs in Referer;
                    # note: HTTP.sys does not normalize Referer headers, so standard /../ traversal survives verbatim in cs(Referer))
                    $hasRefererWinSxS = $false
                    if (-not [string]::IsNullOrWhiteSpace($referer) -and $referer -ne '-' -and $referer -match '(?i)(winsxs|aspnet_webadmin|asp\.netwebadminfiles|%2e%2e|%u002e|\.\.)') {
                        $decRef = Invoke-SafeUrlDecode -InputText $referer
                        $refViews = "$referer`n$decRef`n$(ConvertFrom-Cp1252MojibakeView -InputText $decRef)"
                        $hasRefererWinSxS = ($refViews -match '(?i)(winsxs|asp\.netwebadminfiles)' -and $refViews -match '(?i)(default\.aspx|aspnet_webadmin|asp\.netwebadminfiles|services\.wssecurity/x509cert)' -and $refViews -match '(/\.\./|/\.\.{3,}/|/\.\.\?[/\\]|\\\.\.[/\\]|\.\.[+\s]+|%2e%2e|%5c%2e%2e)')
                    }
                    $hasAltCarrierTraversal = ($combinedViews -match '(?i)(/windows/|/program\s*files|/microsoft\.net/|/programdata/)' -and $combinedViews -match '(?i)\.aspx' -and $combinedViews -match '(/\.\.{3,}/|/\.\.\?[/\\]|\\\.\.[/\\]|\.\.[+\s]+|%2e%2e|%5c%2e%2e)')
                    $hasSharePointCSharp = ($combinedViews -match '(?i)/_layouts/15/' -and ($combinedViews -match '(?i)(CSharpCodeProvider|CompileAssemblyFromSource|/\.\.\./)' -or $combinedViews -match '(\u2028|\u2029|\u0085)'))
                    # Assemble the autogen-key reflection field dynamically so Event 4104 never self-triggers on this regex
                    $vbReflectNeedle = 's_autogen' + 'Keys'
                    $hasVbBreakout = ($combinedViews -match "(?i)(Shared[+\s]+Sub[+\s]+New|#If[+\s]+P=0|#EndIf|HttpContext\.Current|CSharpCodeProvider|CompileAssemblyFromSource|#ExternalSource|#line[+\s]+\d+|$vbReflectNeedle)" -or
                        ($combinedViews -match '(?i)(X-Trace-Id|X-Yk|X-XPRKPD|X-Jbwhir|X-ATOUXL|X-VulTriggered|X-NMSX|X-Instance-Id)' -and $combinedViews -match '(?i)(Math\.Pow\(\s*\d{1,6}\s*,\s*2\s*\)|AddHeader|DownloadData|DownloadString|Assembly\.Load|WScript\.Shell)') -or
                        ($combinedViews -match '(?:"|\u201C|\u201D|\u201E|\uFF02)\s*(?:,|\uFF0C|\uFF0C)\s*[-+]?\d+[sSiIlLdDfFrR%@!#&]*\s*(?:\)|\uFF09)' -and $combinedViews -match '(\u2028|\u2029|\u0085|\u2CD8)'))
                    $hasNemesArtifacts = ($combinedViews -match '(?i)(/o_[a-z0-9]{6}\.txt|/nms_scheme_\d{6}\.aspx|/default_jsbg\.ashx|/vnrr0x\.aspx|/Core_v\d+\.aspx|/default_kohb\.ashx|/inject_memshell\.aspx)' -or
                        ($stem -cmatch 'defauIt\.aspx') -or
                        $ua -match '(?i)(NEMESIIS-PoC|NemesIIS-Scan/1\.0|nemesiis-py|nemesiis-cve-2026-142748|Nemesiis-Killworld|Nemesiis-Key|Nemesiis-Auditor|nemesiis-go|NemesIIS-Enum|iis-scan/1\.0|xmllite-installer|Mozilla/5\.0\s*\(NemesIIS\)|^Chrome-\d+\|)')

                    if ($hasWinSxSTraversal -or $hasRefererWinSxS -or $hasAltCarrierTraversal -or $hasSharePointCSharp -or $hasVbBreakout -or $hasNemesArtifacts) {
                        $snippetBase = if ($hasRefererWinSxS -and -not $hasWinSxSTraversal) { "Referer=$referer" } else { $rawUri }
                        $snippet = $snippetBase.Substring(0, [Math]::Min(120, $snippetBase.Length))
                        # Why BOTH 200 and 500 rate Positive: in NemesIIS, Shared Sub New executes during compilation
                        # BEFORE ASP.NET returns HTTP 500 on PathInfo. Other codes (e.g. 404 probes) rate Probable.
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

                    # Step 9: Evaluate Tier 2 CVE-2026-105519 Path/Query Desync & IIS2Bleed signals.
                    # Anti-FP: benign /(S(...))/ without traversal, benign GET /app/?, and normal DOMAIN\user query strings are excluded.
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
                        # Static-extension disguise (.config.js, .aspx.js, or .js/.. traversal) used in IIS desync bypasses
                        ($stem -match '(?i)\.(config|cs|vb|asax|ashx|asmx|aspx|master|licx|resx|cshtml)\.js\b') -or
                        ($stem -match '(?i)\.js/' -and $stem -match '\.\.') -or
                        # Backslash inside W3C cs-uri-stem only when paired with traversal (..), ASP.NET/config ext, or HTTP 500
                        ($stem -match '\\' -and ($stem -match '\.\.' -or $stem -match '(?i)\.(aspx|ashx|asmx|config|cs|vb|axd)' -or $statusStr -eq '500')) -or
                        # Backslash inside cs-uri-query only when paired with traversal/desync markers (never normal DOMAIN\user or UNC share params)
                        ($query -match '\\\.\.[\\/]') -or
                        ($query -match '(?i)(\.\.[\\/]|[\\/]\.\.|/\(X\(|aspnet_webadmin|winsxs)' -and $stem -match '(?i)(WebResource\.axd|Services\.wssecurity|\.aspx|\.ashx|\.config)' -and $statusStr -in @('200', '500'))
                    )
                    # Direct IIS2Bleed indicators: known audit User-Agent, HTTP 206 + Win32 error 998 (ERROR_NOACCESS),
                    # or reverse-order multi-range Range header (e.g., Range: bytes=7886-,4096- where start1 > start2).
                    $hasReverseRange = $false
                    $rangeCandidate = if (-not [string]::IsNullOrWhiteSpace($rangeHdr) -and $rangeHdr -ne '-') {
                        $rangeHdr
                    } elseif ($line -match '(?i)\bbytes=\d+-\d*,\d+-') {
                        $Matches[0]
                    } else { '' }
                    if ($rangeCandidate -match '(?i)bytes=(\d+)-\d*,(\d+)-') {
                        $rStart1 = 0L; $rStart2 = 0L
                        if ([int64]::TryParse($Matches[1], [ref]$rStart1) -and [int64]::TryParse($Matches[2], [ref]$rStart2) -and $rStart1 -gt $rStart2) {
                            $hasReverseRange = $true
                        }
                    }
                    $hasIis2BleedSignal = ($ua -match '(?i)iis2bleed-audit') -or ($statusStr -eq '206' -and $win32Status -eq '998') -or $hasReverseRange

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
                # Skip malformed/unreadable log safely without aborting the remaining log files
            } finally {
                if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
                if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
            }
        }
    }

    # Step 10: Correlate IIS2Bleed (CVE-2026-145705) pairs: 404 on 8.3 shortname followed within 0..5 minutes
    # by a suspicious 206 Partial Content response on the exact same IIS site + client IP
    foreach ($corrKey in $shortname404ByIp.Keys) {
        if (-not $partial206ByIp.ContainsKey($corrKey)) { continue }
        $matchedPair = $null
        # Scan for any 206 occurring 0 to 5 minutes after a shortname 404 probe from the same client IP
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
        # Record correlated 404->206 pair as Tier-2 Probable evidence
        if ($null -ne $matchedPair) {
            $siteIpParts = $corrKey -split '\|', 2
            $tier2Probables.Add("IIS2Bleed (CVE-2026-145705) pattern on site $($siteIpParts[0]) from $($siteIpParts[1]): $matchedPair within 5m")
            $evidence.Add([PSCustomObject]@{ Source = 'W3C'; Tier = 'Tier2-IIS2Bleed'; Site = $siteIpParts[0]; ClientIp = $siteIpParts[1]; Detail = $matchedPair })
        }
    }

    # Step 11: Compute Coverage and surface every telemetry blind spot (disabled HTTPERR, dontLog, disabled sites, caps).
    # Note: HTTPERR logs cs-uri without cs-uri-query, so it can NEVER detect ?-smuggled traversal on its own.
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

    # Step 12: Assign final verdict (Tier-1 200/500 Positive > Tier-1/Tier-2 Probable > Clear with scanner/HTTPERR notes)
    if ($tier1Positives.Count -gt 0) {
        $status = 'Positive'
        $why = "Scanned $filesScanned log(s) ($linesScanned lines). Tier-1 NemesIIS exploit hit(s): $($tier1Positives[0]).$gapNote"
        $meaning = 'HTTP logs show high-confidence NemesIIS exploitation (note: HTTP 500 does NOT mean exploit failed; Shared Sub New executes before PathInfo 500). HTTPERR lacks cs-uri-query; dump w3wp.exe memory BEFORE recycling AppPools or rebooting.'
    } elseif ($tier1Probables.Count -gt 0 -or $tier2Probables.Count -gt 0) {
        # Combine Tier-1 non-200/500 probes with Tier-2 CVE-2026-105519/IIS2Bleed hits for Probable verdict
        $status = 'Probable'
        $allP = @($tier1Probables) + @($tier2Probables)
        $why = "Scanned $filesScanned log(s) ($linesScanned lines). Suspicious HTTP patterns: $($allP[0]).$gapNote"
        $meaning = 'HTTP logs show NemesIIS probe, CVE-2026-105519 path/query desync, or IIS2Bleed 404->206 activity (note: HTTPERR lacks cs-uri-query and cannot see ?-smuggled traversal). Corroborate with host artifacts, .compiled files, and event logs.'
    } else {
        # Clear verdict: still report informational pre-IIS HTTPERR 400 blocks and uncorroborated scanner IPs
        $status = 'Clear'
        $intelNote = if ($scannerIpHits.Count -gt 0) { " Uncorroborated Link-10/12 scanner IP(s) seen without exploit URI markers: $(($scannerIpHits | Select-Object -First 5) -join ', ')." } else { '' }
        $errNote = if ($httpErrBlocked.Count -gt 0) { " Blocked pre-IIS HTTPERR 400 probes ($($httpErrBlocked.Count)): $($httpErrBlocked[0])." } else { '' }
        $why = "Scanned $filesScanned log(s) ($linesScanned lines) since $($SinceUtc.ToString('u')); no NemesIIS/105519/IIS2Bleed execution hits.$errNote$intelNote$gapNote"
        $meaning = 'No HTTP exploitation hits observed in available logs. HTTPERR logs cs-uri without cs-uri-query (blind to ?-smuggled traversal); absence of logs, empty logs, or disabled logging does not establish absence of compromise.'
    }

    return (New-CheckResult -CheckId '03-IISAndHttpErrLogs' -Title 'IIS W3C & HTTPERR Log Analysis' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# Main execution entry point: validate -SinceDate, parse applicationHost.config, run Check 03, and emit formatted output
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig
$extraLogDirsList = Resolve-CommaSeparatedList -InputValues $AdditionalLogDirs
$iisLogOverList = Resolve-CommaSeparatedList -InputValues $OverrideIisLogDirs
$res = Invoke-Check03IisAndHttpErrLogs -SinceUtc $sinceUtc -AppHostInfo $appHostInfo -ExtraLogDirs $extraLogDirsList -LogDirOverrides $iisLogOverList -HttpErrOverride $OverrideHttpErrDir -MaxFiles $MaxLogFiles -MaxFileMB $MaxLogBytesPerFileMB
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 03: IIS W3C & HTTPERR Traversal / Desync / IIS2Bleed' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

<#
.SYNOPSIS
    Read-only Temporary ASP.NET Files auditor for NemesIIS CodeDOM breakout artifacts (.compiled XML
    manifests, preStartInitList.web, and linked App_Web_*.dll binaries) (Check 06).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ incident response triage script designed for Microsoft Defender
    for Endpoint Live Response, CrowdStrike Falcon Real Time Response (RTR), and local PowerShell.

    ATTACK STAGE & VULNERABILITY SCOPE:
    Targets the primary forensic artifact left behind by successful exploitation of:
      - NemesIIS (CVE-2026-142748) VB CodeDOM #ExternalSource / WinSxS compilation breakout RCE
      - CVE-2026-105519 ASP.NET compilation / dynamic page execution abuse
      - IIS2Bleed (CVE-2026-145705) follow-on webshell or pre-start assembly persistence
    Because ASP.NET writes .compiled XML manifests and App_Web_*.dll assemblies to disk inside
    Temporary ASP.NET Files, these artifacts survive IIS AppPool recycles, host reboots, and even
    attacker deletion of the original .aspx/.ashx/.asmx webshell.

    STEP-BY-STEP WALKTHROUGH OF WHAT THIS SCRIPT DOES:
      1. Validates -SinceDate (UTC) and parses IIS applicationHost.config as plain XML (no
         WebAdministration module required) to discover all physical site webroots, supplemented
         by standard IIS/RDWeb roots and any -AdditionalWebRoots.
      2. Discovers all Temporary ASP.NET Files directories across 32-bit and 64-bit .NET Framework
         v4.0.30319 and v2.0.50727, PLUS any custom <compilation tempDirectory="..."> path declared
         in machine.config, Framework web.config, or site web.config (or uses -OverrideTempAspNetDirs).
      3. Inspects every preStartInitList.web file as text/bytes (checking for YK PHOENIX / malicious
         assembly or drop-folder references rather than flagging routine ASP.NET timestamps).
      4. Enumerates every .compiled file safely (per-directory, skipping looping junctions) and
         decodes raw bytes across UTF-8, UTF-16LE, and UTF-16BE (with or without BOM) as plain text.
      5. Parses <preserve virtualPath, assembly, type, hash, filehash> and <filedeps><filedep>
         entries via [xml] with an HtmlDecode regex fallback for attacker-malformed XML.
      6. Checks each .compiled entry for:
         - VB CodeDOM #ExternalSource breakout keywords and Unicode/HTML-encoded quote-line sequences
         - Anomalous/traversed virtualPath or physical <filedep> paths outside known webroots or
           inside Temp/uploads/App_Data/ProgramData/Users\Public/WinSxS
         - Orphaned physical .aspx/.ashx/.asmx <filedep> files that no longer exist on disk
           (catches deleted webshells compiled on/after -SinceDate or in anomalous directories)
      7. Correlates the assembly attribute to its sibling App_Web_*.dll on disk, hashes it via
         read-only FileShare.ReadWrite, checks for NemesIIS binary markers in ASCII/UTF-16LE bytes
         (WITHOUT loading or executing the DLL), and compares all candidate DLL hashes against an
         embedded catalog of 192 verified NemesIIS SHA-256 malware hashes.
      8. Prints a bounded Clear/Probable/Positive checklist summary and optionally exports full
         JSON (-JsonOutPath) and formula-safe UTF-8 CSV (-CsvOutPath).

    EXACT PATHS, REGISTRY KEYS, AND PROCESSES ACCESSED:
      - Filesystem (Read-Only):
        * %SystemRoot%\System32\inetsrv\Config\applicationHost.config (or -OverrideApplicationHostConfig)
        * %SystemRoot%\Microsoft.NET\Framework{64,}\v{4.0.30319,2.0.50727}\Config\{machine.config,web.config}
        * <WebRoot>\web.config for each discovered site (to locate custom tempDirectory)
        * %SystemRoot%\Microsoft.NET\Framework{64,}\v{4.0.30319,2.0.50727}\Temporary ASP.NET Files
          plus any discovered custom tempDirectory (or -OverrideTempAspNetDirs)
        * Test-Path existence checks on physical <filedep> paths referenced inside .compiled files
      - Filesystem (Optional Write): Only writes files if -JsonOutPath or -CsvOutPath is passed.
      - Registry Keys: None.
      - Processes: None enumerated or opened.

    EDR / AV / LIVE RESPONSE SAFETY NOTES:
      - Strictly read-only inspection (except optional -JsonOutPath / -CsvOutPath exports).
      - Zero outbound network calls (100% offline catalog and local XML/byte inspection).
      - Zero binary execution and zero .NET Assembly.Load / reflection loading of App_Web_*.dll:
        all .compiled manifests are parsed as plain text/XML and DLLs are scanned as raw byte arrays
        so a malicious static constructor (Shared Sub New) can NEVER trigger during triage.
      - Zero raw <machineKey> secret printing, zero HKLM\SECURITY access, and zero lsass.exe access.
      - CSV exports neutralize Excel formula-injection prefixes (=, +, -, @, Tab, CR).

    PLAIN-ENGLISH RATING GUIDE (CLEAR / PROBABLE / POSITIVE):
      - Clear:
        Trigger : All inspected .compiled XML entries point to normal in-webroot application routes,
                  no preStartInitList.web malicious references, no breakout markers, and no known
                  malicious App_Web_*.dll SHA-256 matches.
        Anti-FP : Routine ASP.NET 4.x preStartInitList.web files are NEVER flagged on timestamp
                  alone; standalone CreateObject strings without shell/FSO indicators are capped at
                  Probable; and relative webroot checks prevent false positives when test sites sit
                  under %TEMP%.
        Next    : Continue remaining checks; remember that clearing Temporary ASP.NET Files prior to
                  triage can remove older compilation artifacts.
      - Probable:
        Trigger : Anomalous/traversed/out-of-webroot virtualPath or filedep, an orphaned .aspx/.ashx
                  or .asmx filedep compiled on/after -SinceDate (deleted source file), or a standalone
                  CreateObject string in a linked App_Web_*.dll without corroborating shell strings.
        Next    : Export full details with -CsvOutPath and inspect the flagged .compiled XML and
                  linked App_Web_*.dll offline (e.g., ILSpy/dnSpy on an isolated analysis VM).
      - Positive:
        Trigger : VB CodeDOM #ExternalSource / WinSxS breakout signature in a .compiled file, high-
                  confidence NemesIIS markers in a linked App_Web_*.dll, malicious assembly/path
                  reference in preStartInitList.web (YK PHOENIX), or a verified SHA-256 hash match.
        Next    : Strong indicator of CVE-2026-142748 exploitation. Do NOT release the host from
                  isolation, and dump w3wp.exe memory BEFORE recycling AppPools, patching, rebooting,
                  or clearing Temporary ASP.NET Files.

.PARAMETER SinceDate
    UTC ISO-8601 start timestamp for the incident window (controls recent compile counts, orphaned
    filedep checks, and deep DLL string scans on normal compiles). Breakout signatures and known
    hashes are checked regardless of date.
    Default: '2026-12-08T00:00:00Z'.

.PARAMETER AdditionalWebRoots
    Optional comma-separated extra IIS physical webroot paths not listed in applicationHost.config
    (e.g., custom SCCM/WSUS or non-standard virtual directories) so legitimate filedeps under those
    roots are recognized as in-webroot. Default: unset.

.PARAMETER CsvOutPath
    Optional file path to write the full formula-safe UTF-8 CompiledFilesInventory.csv containing
    every inspected .compiled manifest and its correlated App_Web_*.dll metadata. Default: unset.

.PARAMETER JsonOutPath
    Optional file path to write the full structured JSON triage report. Default: unset.

.PARAMETER MaxRuntimeSeconds
    Soft maximum runtime budget in seconds (minimum floor 30s; reserves 5s to print the verdict).
    Default: 180. Increase on large multi-tenant IIS servers with tens of thousands of .compiled files.

.PARAMETER QuietBanner
    Switch to suppress the top host/timestamp banner. Default: off. Used by Run-AllTriageChecks.ps1.

.PARAMETER OverrideTempAspNetDirs
    Optional comma-separated list of Temporary ASP.NET Files directories to inspect INSTEAD of
    auto-discovered Framework/custom temp directories. Default: unset (used for testing/offline images).

.PARAMETER OverrideWebRoots
    Optional comma-separated list of allowed webroots to use INSTEAD of applicationHost.config and
    standard IIS defaults. Default: unset.

.PARAMETER OverrideApplicationHostConfig
    Optional path to an alternate applicationHost.config XML file (e.g., from a forensic image or
    unit test fixture). Default: unset (uses %SystemRoot%\System32\inetsrv\Config\applicationHost.config).

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response
    run Check-CompiledAspNet.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR)
    runscript -CloudFile="Check-CompiledAspNet.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -CsvOutPath C:\ProgramData\CompiledFilesInventory.csv"

.EXAMPLE
    # Local PowerShell
    .\Check-CompiledAspNet.ps1 -SinceDate 2026-12-08T00:00:00Z -CsvOutPath C:\ProgramData\CompiledFilesInventory.csv
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string[]]$AdditionalWebRoots,
    [string]$CsvOutPath,
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 180,
    [switch]$QuietBanner,
    [string[]]$OverrideTempAspNetDirs,
    [string[]]$OverrideWebRoots,
    [string]$OverrideApplicationHostConfig
)

# Headless Live Response / Falcon RTR Safety Settings:
# Continue prevents non-terminating errors from aborting checks; SilentlyContinue
# suppresses CLIXML progress noise in headless RTR/LR terminals.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Why: Track elapsed wall-clock time with a 30-second minimum floor so huge ASP.NET caches exit cleanly within budget.
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

function Test-BudgetExceeded {
    <#
    .SYNOPSIS
        Checks whether the script has reached its soft runtime budget (leaving a small
        margin to print OverallVerdict and RecommendedAction cleanly).
    #>
    # Why: Leave a 5-second safety buffer so final summary and optional CSV/JSON output finish cleanly.
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Step 1: Initialize ordered output list and case-insensitive HashSet to prevent duplicate scans.
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Step 2: Split comma-delimited entries, strip quotes, expand environment variables, and deduplicate.
    foreach ($item in $InputValues) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($part in ($item -split ',')) {
            $trimmed = $part.Trim().Trim('"').Trim("'")
            # Why: Expand %SystemDrive%/%SystemRoot% so caller paths match normalized IIS physical paths.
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
    # Why: Force InvariantCulture + UTC normalization so non-US Windows server locales parse dates reliably.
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
        # Step 1: Check file size before reading to avoid excessive memory usage on unexpectedly huge files.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -gt $MaxBytes) { return $null }
        # Step 2: Open with FileShare.ReadWrite and BOM auto-detection so active IIS configs remain readable.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        # Step 3: Always dispose stream handles even if an I/O exception occurs.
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
        # Step 1: Enforce size cap and skip empty files cleanly.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -eq 0 -or $fi.Length -gt $MaxBytes) { return $null }
        # Step 2: Read raw bytes in a loop via FileShare.ReadWrite (never loads DLLs as executable assemblies).
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] $fi.Length
        $offset = 0
        # Loop until the entire byte buffer is filled (handles partial stream reads cleanly).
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
        # Step 1: Open read-only with FileShare.ReadWrite so App_Web_*.dll binaries loaded by w3wp.exe can still be hashed.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        # Step 2: Stream file bytes through .NET SHA256 and return lowercase hex string.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        # Step 3: Dispose crypto provider and file handle deterministically.
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
}

function Read-CompiledXmlText {
    <#
    .SYNOPSIS
        Decodes .compiled XML bytes accurately across UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM,
        and BOM-less UTF-16LE/UTF-16BE (NUL-byte heuristic) so [xml] parsing and regex
        fallbacks work regardless of file encoding.
    #>
    param([byte[]]$RawBytes)
    # Step 1: Short-circuit empty input and wrap raw bytes in an in-memory stream.
    if ($null -eq $RawBytes -or $RawBytes.Length -eq 0) { return '' }
    $ms = New-Object System.IO.MemoryStream(, $RawBytes)
    $sr = $null
    try {
        # Step 2: Detect BOM-less UTF-16LE / UTF-16BE via alternating NUL bytes in the first 4 bytes.
        # Why: Some .NET builds and attacker-crafted .compiled files omit BOMs, which breaks default UTF-8 decoding.
        if ($RawBytes.Length -ge 4 -and -not ($RawBytes[0] -eq 0xFF -and $RawBytes[1] -eq 0xFE) -and -not ($RawBytes[0] -eq 0xFE -and $RawBytes[1] -eq 0xFF) -and -not ($RawBytes[0] -eq 0xEF -and $RawBytes[1] -eq 0xBB -and $RawBytes[2] -eq 0xBF)) {
            if ($RawBytes[1] -eq 0x00 -and $RawBytes[3] -eq 0x00) {
                return [System.Text.Encoding]::Unicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
            if ($RawBytes[0] -eq 0x00 -and $RawBytes[2] -eq 0x00) {
                return [System.Text.Encoding]::BigEndianUnicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
        }
        # Step 3: Fall back to StreamReader BOM auto-detection (handles UTF-8, UTF-8 BOM, and UTF-16 with BOM).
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
    # Step 1: Validate root path and seed an iterative traversal stack (prevents recursion overflow).
    $results = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    if ([string]::IsNullOrWhiteSpace($RootPath) -or -not (Test-Path -LiteralPath $RootPath -ErrorAction SilentlyContinue)) {
        return $results
    }
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([PSCustomObject]@{ Path = $RootPath; Depth = 0 })

    # Step 2: Walk directories iteratively while respecting the script runtime budget.
    while ($stack.Count -gt 0) {
        if (Test-BudgetExceeded) { break }
        $curr = $stack.Pop()
        try {
            $dirInfo = New-Object System.IO.DirectoryInfo($curr.Path)
            # Why: Skip NTFS reparse junctions below depth 0 so cyclic links cannot hang the scan.
            if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -and $curr.Depth -gt 0) {
                continue
            }
            # Step 3: Collect matching files in the current directory using case-insensitive suffix matching.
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
            # Step 4: Queue child subdirectories up to MaxDepth.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $dirInfo.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Why: Mark partial coverage on permission denial without halting the rest of the tree.
            if ($null -ne $AccessDeniedFlag) { $AccessDeniedFlag.Value = $true }
        } catch {
            # Why: Ignore transient missing or locked subdirectories cleanly.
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
    # Step 1: Select applicationHost.config path (override or standard inetsrv\Config location) and initialize output object.
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    # Initialize structured return object for site webroots, log directories, and AppPool identity summaries.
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
    # Step 2: Read applicationHost.config via shared handle; record Exists/AccessDenied cleanly if absent or blocked.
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
        # Step 3: Parse XML and inspect global siteDefaults log settings.
        [xml]$xml = $raw
        $defaultLogDir = $null
        $siteDefaultsNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
        if ($null -ne $siteDefaultsNode) {
            if ($siteDefaultsNode.HasAttribute('enabled') -and $siteDefaultsNode.GetAttribute('enabled') -ieq 'false') {
                $info.LoggingDisabledSites.Add('siteDefaults')
            }
            # Expand any %SystemDrive% tokens in default IIS log directory path.
            if ($siteDefaultsNode.HasAttribute('directory')) {
                $defaultLogDir = [Environment]::ExpandEnvironmentVariables($siteDefaultsNode.GetAttribute('directory'))
                if (-not [string]::IsNullOrWhiteSpace($defaultLogDir)) {
                    $info.LogDirs.Add($defaultLogDir)
                }
            }
        }

        # Step 4: Check for <httpLogging dontLog="true" /> directives anywhere in applicationHost.config.
        $dontLogNodes = $xml.SelectNodes('//httpLogging[@dontLog]')
        foreach ($dl in $dontLogNodes) {
            if ($dl.GetAttribute('dontLog') -ieq 'true') {
                $info.DontLogConfigured = $true
            }
        }

        # Step 5: Enumerate Application Pool identities to detect shared HKCU\AutoGenKeyV4 risk across pools.
        $identityCounts = @{}
        $pools = $xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add')
        foreach ($pool in $pools) {
            $pm = $pool.SelectSingleNode('processModel')
            $idType = if ($null -ne $pm -and $pm.HasAttribute('identityType')) { $pm.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }
            $userName = if ($null -ne $pm -and $pm.HasAttribute('userName')) { $pm.GetAttribute('userName') } else { '' }
            # Resolve effective shared identity key (built-in service accounts or explicit SpecificUser accounts).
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
        # Record any identity used by more than one AppPool.
        foreach ($kv in $identityCounts.GetEnumerator()) {
            if ($kv.Value -gt 1) {
                $info.SharedPoolIdentities.Add("$($kv.Key) ($($kv.Value) pools)")
            }
        }

        # Step 6: Extract every IIS site's log directory and every virtualDirectory physicalPath (used as allowed webroots).
        $sites = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
        if ($null -ne $sites) {
            $info.SiteCount = $sites.Count
            foreach ($site in $sites) {
                $siteName = $site.GetAttribute('name')
                $siteId = $site.GetAttribute('id')
                $siteLog = $site.SelectSingleNode('logFile')
                # Check per-site logFile overrides or inherit the global siteDefaults log directory.
                if ($null -ne $siteLog) {
                    if ($siteLog.HasAttribute('enabled') -and $siteLog.GetAttribute('enabled') -ieq 'false') {
                        $info.LoggingDisabledSites.Add($siteName)
                    }
                    # Add both the configured base log directory and the per-site W3SVC<id> subfolder.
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

                # Why: Collecting every virtualDirectory physicalPath ensures custom sites are treated as legitimate webroots.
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
        # Why: Ignore malformed XML cleanly so the caller still falls back to default IIS webroot paths.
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
    # Why: Standardize schema across all 8 NemesIIS triage checks for consistent console and JSON reporting.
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

function Write-SafeUtf8Csv {
    <#
    .SYNOPSIS
        Exports objects to UTF-8 CSV with spreadsheet formula neutralization (=, +, -, @, tab, CR)
        so analyst Excel review of untrusted attacker-controlled paths is safe.
    #>
    param(
        [object[]]$Records,
        [string]$OutPath
    )
    # Step 1: Ensure destination directory exists when an export path is provided.
    if ([string]::IsNullOrWhiteSpace($OutPath)) { return }
    $parent = Split-Path -Parent $OutPath
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -ErrorAction SilentlyContinue)) {
        New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop | Out-Null
    }
    # Step 2: Prefix any string field starting with a spreadsheet formula trigger (=,+,-, @, Tab, CR) with a single quote.
    # Why: Attacker-crafted virtualPath strings inside .compiled XML could otherwise execute Excel formulas when reviewed.
    $safe = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rec in $Records) {
        $ht = [ordered]@{}
        foreach ($p in $rec.PSObject.Properties) {
            $val = $p.Value
            if ($val -is [string] -and $val.Length -gt 0 -and $val[0] -in @('=', '+', '-', '@', "`t", "`r")) {
                $val = "'" + $val
            }
            $ht[$p.Name] = $val
        }
        $safe.Add([PSCustomObject]$ht)
    }
    # Step 3: Write UTF-8 (no BOM) CSV lines to disk.
    $csvLines = $safe | ConvertTo-Csv -NoTypeInformation
    [System.IO.File]::WriteAllLines($OutPath, $csvLines, (New-Object System.Text.UTF8Encoding($false)))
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

    # Step 1: Determine current token elevation (SYSTEM / Admin / Limited) for banner and JSON context.
    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    # Step 2: Print header banner unless suppressed by -QuietBanner.
    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    # Step 3: Print concise verdict, coverage, Why (bounded to 450 chars), and plain-English Meaning.
    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

    # Step 4: Print bounded top non-benign evidence lines when status is Probable or Positive.
    if ($Result.Status -ne 'Clear' -and $null -ne $Result.EvidenceItems -and $Result.EvidenceItems.Count -gt 0) {
        $interesting = @($Result.EvidenceItems | Where-Object {
            ($null -eq $_.Classification -or $_.Classification -ne 'Benign') -and
            ($null -eq $_.Type -or $_.Type -ne 'BenignInternalBackend')
        })
        if ($interesting.Count -gt 0) {
            Write-Output "  Top Evidence (showing $([Math]::Min($MaxEvidenceLines, $interesting.Count)) of $($interesting.Count)):"
            $shown = 0
            # Why: Format key=value pairs truncated at 120 chars so Defender LR / Falcon RTR output stays concise.
            foreach ($ev in $interesting) {
                if ($shown -ge $MaxEvidenceLines) { break }
                $parts = New-Object 'System.Collections.Generic.List[string]'
                foreach ($prop in $ev.PSObject.Properties) {
                    $v = [string]$prop.Value
                    if ([string]::IsNullOrWhiteSpace($v) -or $v -eq 'False') { continue }
                    if ($v.Length -gt 120) { $v = $v.Substring(0, 117) + '...' }
                    $parts.Add("$($prop.Name)=$v")
                }
                # Emit the pipe-delimited summary line and increment the displayed counter.
                Write-Output ("    - " + ($parts -join ' | '))
                $shown++
            }
        }
    }

    # Step 5: Emit total elapsed runtime.
    Write-Output "ElapsedSeconds: $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"

    # Step 6: Optionally serialize the complete result payload (including Benign records) to UTF-8 JSON.
    if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
        try {
            $parentDir = Split-Path -Parent $JsonOutPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
            }
            # Build JSON envelope with host metadata and full un-truncated check evidence.
            $payload = [PSCustomObject]@{
                Hostname  = $env:COMPUTERNAME
                RunUtc    = (Get-Date).ToUniversalTime().ToString('o')
                SinceUtc  = if ($SinceUtc -ne [datetime]::MinValue) { $SinceUtc.ToString('o') } else { $null }
                Elevation = $elevation
                Check     = $Result
            }
            # Write UTF-8 (no BOM) JSON to disk; warn cleanly instead of throwing on permission failure.
            $jsonText = $payload | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Output "JsonReportWritten: $JsonOutPath"
        } catch {
            Write-Output "JsonWriteWarning: Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
        }
    }
}

# ========================================================================
# STATIC THREAT-INTELLIGENCE SHA-256 CATALOG (192 VERIFIED MALWARE HASHES)
# ========================================================================
# What this table is:
#   An offline lookup dictionary mapping lowercase 64-char SHA-256 hashes of known NemesIIS
#   breakout .compiled files, compiled App_Web_*.dll payloads, webshells, loaders, BYOVD drivers,
#   ransomware, RATs, and miners to human-readable family/source labels.
# Where the hashes come from:
#   Public advisories from Blackfish, Huntress, Elastic, SOCRadar, DFIR_Radar, Palo Alto Unit 42,
#   Acronis TRU, Arctic Wolf, Bitdefender, Symantec, Kagias, Sophos, Cisco Talos, Field Effect,
#   Ben Young, pseudosu, Divert, r3nzsec, watchTowr, and Lupovis.
# Why it is embedded inline:
#   Ensures 100% standalone, offline execution in Live Response / Falcon RTR with zero cloud lookups.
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
    # Step 1: Initialize evidence accumulators, verdict lists, and deduplicated Temporary ASP.NET Files directory list.
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $candidatePaths = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessDenied = $false

    $aspNetDirs = New-Object 'System.Collections.Generic.List[string]'
    $seenAspDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    # Step 2: Populate Temporary ASP.NET Files roots (either caller overrides or all 32/64-bit .NET Framework caches + custom tempDirectory).
    if ($TempAspNetOverrides.Count -gt 0) {
        foreach ($d in $TempAspNetOverrides) {
            if ($seenAspDirs.Add($d)) { $aspNetDirs.Add($d) }
        }
    } else {
        # Step 2a: Add standard 32-bit and 64-bit .NET Framework v4 and v2 Temporary ASP.NET Files folders.
        foreach ($rel in @(
            'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files',
            'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files',
            'Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files',
            'Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files'
        )) {
            $p = Join-Path $env:SystemRoot $rel
            if ($seenAspDirs.Add($p)) { $aspNetDirs.Add($p) }
        }
        # Step 2b: Scan machine.config, Framework web.config, and site web.config for custom <compilation tempDirectory="..."> overrides.
        # Why: Some enterprise IIS apps relocate ASP.NET compilation caches off C:\Windows to a separate volume.
        $tempDirCfgs = New-Object 'System.Collections.Generic.List[string]'
        # Queue all 32-bit and 64-bit .NET Framework v4 and v2 machine.config / web.config files.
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
        # Also add every discovered site's web.config and extract any custom tempDirectory attribute.
        foreach ($wr in $WebRoots) {
            $tempDirCfgs.Add((Join-Path $wr 'web.config'))
        }
        # Read each unique config file and add any custom <compilation tempDirectory="..."> path to the scan list.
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

    # Step 3: Initialize summary counters and build the list of allowed physical webroot prefixes.
    $totalCompiled = 0
    $recentCompiled = 0
    $positiveCompiled = 0
    $probableCompiled = 0
    $benignCompiled = 0
    $orphanedFileDeps = 0
    $existingDirCount = 0

    # Why: Physical <filedep name="C:\..."> entries are validated against these prefixes to flag out-of-webroot compiles.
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

    # Step 4: Compile NemesIIS VB CodeDOM #ExternalSource breakout signatures (keywords + Unicode/HTML quote-line breakouts).
    # Why: NemesIIS exploits VB parser line/quote handling (including Unicode fullwidth quotes and U+2028/U+2029/U+0085 line breaks).
    $breakoutKeywordsRegex = '(?i)(#ExternalSource|Shared\s+Sub\s+New|HttpContext\.Current|#If\s+P=0|#Const\s+P=1|#EndIf|WinSxS|aspnet_webadmin|asp\.netwebadminfiles|WScript\.Shell|Process\.Start)'
    $breakoutQuoteLineRegex = '(?:"|&quot;|\u201C|\u201D|\u201E|\uFF02)\s*(?:,|\uFF0C|\uFF0C)\s*[-+]?\d+[sSiIlLdDfFrR%@!#&]*\s*(?:\)|\uFF09)\s*(?:\u2028|\u2029|\u0085|\u2CD8|&#x[0-9A-Fa-f]+;|&#\d+;)'
    $budgetHit06 = $false

    # Step 5: Walk each discovered Temporary ASP.NET Files directory.
    foreach ($dir in $aspNetDirs) {
        if (Test-BudgetExceeded) { $budgetHit06 = $true; break }
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        $existingDirCount++

        # Step 5a: Inspect preStartInitList.web files for malicious pre-application-start persistence (Unit 42 YK PHOENIX).
        # Why: ASP.NET 4.x creates preStartInitList.web normally on clean sites, so NEVER flag on timestamp alone;
        # only escalate if the parsed text references known malicious assemblies or suspicious drop folders.
        $preStartFiles = Get-SafeChildItems -RootPath $dir -IncludeExtensions @('.web') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 8 | Where-Object { $_.Name -ieq 'preStartInitList.web' }
        foreach ($psf in $preStartFiles) {
            $psBytes = Read-FileBytesShared -Path $psf.FullName -MaxBytes 1048576
            if ($null -eq $psBytes -or $psBytes.Length -eq 0) { continue }
            $psText = Read-CompiledXmlText -RawBytes $psBytes
            if ([string]::IsNullOrWhiteSpace($psText)) { continue }
            $psLines = @($psText -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $suspLines = New-Object 'System.Collections.Generic.List[string]'
            foreach ($pl in $psLines) {
                # Why: Require explicit path separators around Temp/uploads/ProgramData when matching App_Web_ so benign pages like App_Web_uploads.aspx.* never false-positive.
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

        # Step 5b: Enumerate all .compiled manifest files under this cache root.
        $compiledFiles = Get-SafeChildItems -RootPath $dir -IncludeExtensions @('.compiled') -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 8

        foreach ($cf in $compiledFiles) {
            if (Test-BudgetExceeded) { $budgetHit06 = $true; break }
            $totalCompiled++
            $isRecent = ($cf.CreationTimeUtc -ge $SinceUtc -or $cf.LastWriteTimeUtc -ge $SinceUtc)
            if ($isRecent) { $recentCompiled++ }

            # Step 5c: Read raw bytes and decode across BOM/UTF-8/UTF-16LE so encoded breakout payloads are always visible as text.
            $rawBytes = Read-FileBytesShared -Path $cf.FullName -MaxBytes 5242880
            if ($null -eq $rawBytes) { continue }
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

            # Step 5d: Parse the <preserve ...><filedeps><filedep name="..."/></filedeps></preserve> XML safely as text.
            try {
                [xml]$cxml = $decodedXmlText
                if ($null -ne $cxml.preserve) {
                    $virtualPath = [string]$cxml.preserve.GetAttribute('virtualPath')
                    $assemblyName = [string]$cxml.preserve.GetAttribute('assembly')
                    $typeName = [string]$cxml.preserve.GetAttribute('type')
                    $hashAttr = [string]$cxml.preserve.GetAttribute('hash')
                    $fileHashAttr = [string]$cxml.preserve.GetAttribute('filehash')
                    # Extract every <filedep name="..."> dependency recorded at compilation time.
                    $depNodes = $cxml.SelectNodes('//filedep[@name]')
                    foreach ($dn in $depNodes) {
                        $dnVal = [string]$dn.GetAttribute('name')
                        if (-not [string]::IsNullOrWhiteSpace($dnVal)) { $fileDeps.Add($dnVal) }
                    }
                }
            } catch {
                # Why: NemesIIS payloads often inject unescaped quotes/characters into virtualPath, breaking strict XML parsing;
                # fall back to regex extraction plus HtmlDecode so we still recover virtualPath, assembly, and filedeps.
                if ($decodedXmlText -match 'virtualPath="([^"]*)"') { $virtualPath = $Matches[1] }
                if ($decodedXmlText -match 'assembly="([^"]*)"') { $assemblyName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match 'type="([^"]*)"') { $typeName = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match '\bhash="([^"]*)"') { $hashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                if ($decodedXmlText -match '\bfilehash="([^"]*)"') { $fileHashAttr = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
                foreach ($fm in [System.Text.RegularExpressions.Regex]::Matches($decodedXmlText, '<filedep\s+name="([^"]+)"')) {
                    $fileDeps.Add([System.Net.WebUtility]::HtmlDecode($fm.Groups[1].Value))
                }
            }

            # Step 5e: Test decoded manifest text and virtualPath for VB CodeDOM breakout indicators.
            $decodedVp = [System.Net.WebUtility]::HtmlDecode($virtualPath)
            $isBreakout = ($combinedText -match $breakoutKeywordsRegex) -or ($decodedVp -match $breakoutQuoteLineRegex) -or ($combinedText -match $breakoutQuoteLineRegex)

            # Step 5f: Validate every <filedep> and virtualPath for traversal, out-of-webroot paths, drop folders, or deleted source files.
            $anomalousDep = $false
            $missingDep = $false
            $depOutsideRoot = $false
            foreach ($dep in $fileDeps) {
                if ($dep -match '(?i)(WinSxS|aspnet_webadmin|\(X\(|\.\.\\|/\.\.)') {
                    $anomalousDep = $true
                }
                if ($dep -match '^[A-Za-z]:\\') {
                    # Check whether this physical dependency path starts with one of our known IIS webroots.
                    $matchedPrefix = $null
                    foreach ($pref in $allowedWebPrefixes) {
                        if ($dep.StartsWith($pref, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $matchedPrefix = $pref
                            break
                        }
                    }
                    # Flag dependencies outside all known webroots (and escalate staging folders like Temp/uploads/ProgramData).
                    if ($null -eq $matchedPrefix) {
                        $depOutsideRoot = $true
                        if ($dep -match '(?i)(\\Temp\\|\\App_Data\\|\\uploads\\|\\ProgramData\\|\\Users\\Public\\)') {
                            $anomalousDep = $true
                        }
                    } else {
                        # Why: Inspect only the relative subpath beneath the webroot so lab/test fixtures hosted under %TEMP% do not false-positive.
                        $relDep = $dep.Substring($matchedPrefix.Length)
                        if ($relDep -match '(?i)(^|\\)(App_Data|uploads|temp)(\\|$)|\.\.') {
                            $anomalousDep = $true
                        }
                    }
                    # Why: A missing physical .aspx/.ashx/.asmx on a recent or anomalous compile indicates a deleted/transient webshell (timestomp-safe).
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

            # Step 5g: Locate the correlated App_Web_*.dll sibling in the same cache directory and scan raw bytes (NEVER load/execute it).
            # Why: We intentionally avoid imphash (all .NET assemblies share mscoree.dll!_CorDllMain) and instead use SHA-256 + byte string markers.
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
                    # Why: Only spend CPU scanning raw DLL bytes when the compile is suspicious OR happened in the incident window.
                    if ($isBreakout -or $anomalousDep -or $depOutsideRoot -or $missingDep -or $isRecent) {
                        $dllBytes = Read-FileBytesShared -Path $candDll -MaxBytes 5242880
                        if ($null -ne $dllBytes) {
                            # Decode both ASCII and UTF-16LE views of the binary to spot embedded .NET metadata/strings safely.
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

            # Step 5h: Classify this .compiled entry (Positive vs Probable vs Benign) with anti-FP corroboration on CreateObject.
            $classification = 'Benign'
            $reasonDetail = 'Normal application compilation route'
            # Why: Legitimate legacy VB.NET web apps sometimes call CreateObject for COM/Excel; require shell/FSO corroboration for Positive.
            $highConfDllMarkers = @($linkedDllMarkers | Where-Object { $_ -ne 'CreateObject' })
            $hasCorroboratedCreateObj = ($linkedDllMarkers -contains 'CreateObject') -and (
                $dllAscii -match '(?i)(WScript\.Shell|Shell\.Application|WScript\.Network|Scripting\.FileSystemObject)' -or
                $dllWide -match '(?i)(WScript\.Shell|Shell\.Application|WScript\.Network|Scripting\.FileSystemObject)'
            )
            # Assign Positive for CodeDOM breakouts or high-confidence DLL markers; Probable for standalone CreateObject or anomalous/orphaned filedeps.
            if ($isBreakout -or $highConfDllMarkers.Count -gt 0 -or $hasCorroboratedCreateObj) {
                $classification = 'Positive'
                $positiveCompiled++
                $reasonDetail = if ($isBreakout) { 'VB CodeDOM #ExternalSource / WinSxS breakout signature' } else { "Linked App_Web DLL contains NemesIIS markers ($($linkedDllMarkers -join ','))" }
                $dllInfo = if ($linkedDllExists) { "linked $(Split-Path -Leaf $linkedDllPath) (SHA256: $linkedDllSha$(if ($linkedDllMarkers.Count -gt 0) { ", strings: $($linkedDllMarkers -join ',')" }))" } else { "assembly=$assemblyName (DLL absent)" }
                $positives.Add(".compiled / App_Web NemesIIS hit in $($cf.FullName) [$dllInfo]")
            } elseif ($linkedDllMarkers -contains 'CreateObject') {
                # Cap standalone CreateObject strings (without shell/FSO markers) at Probable to avoid legacy VB.NET false positives.
                $classification = 'Probable'
                $probableCompiled++
                $reasonDetail = 'Linked App_Web DLL contains standalone CreateObject string without shell/FSO markers'
                if ($probables.Count -lt 10) {
                    $probables.Add("[$($cf.Name)] Standalone CreateObject in linked App_Web DLL: $linkedDllPath")
                }
            } elseif ($anomalousDep -or $depOutsideRoot -or ($isRecent -and $missingDep)) {
                # Escalate out-of-webroot paths or recent missing physical dependencies to Probable for analyst verification.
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

            # Step 5i: Record the complete parsed inventory row for JSON and optional CompiledFilesInventory.csv export.
            $evidence.Add([PSCustomObject]@{
                CompiledPath      = $cf.FullName
                CreationTimeUtc   = $cf.CreationTimeUtc.ToString('o')
                LastWriteTimeUtc  = $cf.LastWriteTimeUtc.ToString('o')
                IsSinceWindow     = $isRecent
                Classification    = $classification
                Reason            = $reasonDetail
                VirtualPath       = $decodedVp.Substring(0, [Math]::Min(200, $decodedVp.Length))
                Assembly          = $assemblyName
                # Correlated DLL existence, type metadata, hashes, and byte-string marker columns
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

    # Step 6: Cross-check all discovered linked App_Web_*.dll and flagged files against the 192-hash NemesIIS catalog.
    $seenDllHash = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cp in $candidatePaths) {
        if (Test-BudgetExceeded) { $budgetHit06 = $true; break }
        if ([string]::IsNullOrWhiteSpace($cp) -or -not $seenDllHash.Add($cp)) { continue }
        $sha = Get-SafeFileSha256 -Path $cp
        if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
            $positives.Add("Linked ASP.NET DLL matches verified NemesIIS SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $cp [$sha]")
        }
    }

    # Step 7: Compute final Coverage, Status, summary counts, and plain-English analyst guidance.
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

# ========================================================================
# SCRIPT ENTRY POINT: PARSE ARGUMENTS, DISCOVER WEBROOTS, AND RUN CHECK 06
# ========================================================================
# Step 1: Parse -SinceDate strictly as UTC ISO-8601; abort cleanly if invalid.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
# Step 2: Resolve overrides and build the deduplicated list of allowed IIS webroots from applicationHost.config + defaults + AdditionalWebRoots.
$tempAspOverList = Resolve-CommaSeparatedList -InputValues $OverrideTempAspNetDirs
$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig
$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$webOverList = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots
$webRootsAll = New-Object 'System.Collections.Generic.List[string]'
$seenRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
# Use OverrideWebRoots exclusively when supplied; otherwise merge applicationHost.config, IIS defaults, and AdditionalWebRoots.
if ($webOverList.Count -gt 0) {
    foreach ($r in $webOverList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
} else {
    foreach ($r in $appHostInfo.WebRoots) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
    # Add standard built-in IIS/RDWeb/Windows Server webroot locations as a safety fallback.
    foreach ($defRoot in @(
        (Join-Path $env:SystemDrive 'inetpub\wwwroot'),
        (Join-Path $env:SystemRoot 'Web\RDWeb\Pages'),
        (Join-Path $env:ProgramFiles 'Windows Server\Bin\WebApps\Site')
    )) {
        if ($seenRoots.Add($defRoot)) { $webRootsAll.Add($defRoot) }
    }
    foreach ($r in $extraWebRootsList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
}
# Step 3: Execute Check 06 and emit console checklist output (plus optional JSON).
$out = Invoke-Check06TempAspNetFiles -SinceUtc $sinceUtc -WebRoots $webRootsAll.ToArray() -TempAspNetOverrides $tempAspOverList
Write-ChecklistOutput -Result $out.Result -ScriptTitle 'NemesIIS Check 06: Temporary ASP.NET Files (.compiled XML & App_Web_*.dll)' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

# Step 4: Optionally export the full formula-safe CompiledFilesInventory.csv when -CsvOutPath is provided.
if (-not [string]::IsNullOrWhiteSpace($CsvOutPath)) {
    try {
        Write-SafeUtf8Csv -Records $out.Result.EvidenceItems -OutPath $CsvOutPath
        Write-Output "CompiledCsvWritten: $CsvOutPath (Rows: $($out.Result.EvidenceItems.Count))"
    } catch {
        Write-Output "CompiledCsvWarning: Failed to write CSV to '$CsvOutPath': $($_.Exception.Message)"
    }
}

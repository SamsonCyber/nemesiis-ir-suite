<#
.SYNOPSIS
    Read-only IIS W3C and HTTPERR log analyzer for NemesIIS traversal, desync, and IIS2Bleed.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ script safe for Microsoft Defender Live Response and
    CrowdStrike Falcon RTR. Discovers active IIS site log paths from applicationHost.config
    (no WebAdministration module needed), reads locked active logs via FileShare.ReadWrite,
    and hunts for:
      - Path traversal variants (../, double-encoded, IIS %uXXXX Unicode, CP1252 mojibake)
      - Cookieless /(X(/ and http.sys-stripped NemesIIS exploit paths
      - CVE-2026-105519 path/query desync and IIS2Bleed (404 -> 206 range probe) indicators
      - HTTPERR http.sys 400 BadRequest/URL rejections that bypass W3C logs
      - Tampered <httpLogging dontLog="true"/> or disabled site logging blind spots
      - Separates known benign/internet scanner IPs from confirmed exploitation signals

.EXAMPLE
    .\Check-IISLogs.ps1 -SinceDate 2026-12-08T00:00:00Z
.EXAMPLE
    .\Check-IISLogs.ps1 -AdditionalLogDirs "D:\IISLogs\W3SVC1" -MaxLogFiles 100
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
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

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

    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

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

    if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
        try {
            $parentDir = Split-Path -Parent $JsonOutPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
            }
            $payload = [PSCustomObject]@{
                Hostname  = $env:COMPUTERNAME
                RunUtc    = (Get-Date).ToUniversalTime().ToString('o')
                SinceUtc  = if ($SinceUtc -ne [datetime]::MinValue) { $SinceUtc.ToString('o') } else { $null }
                Elevation = $elevation
                Check     = $Result
            }
            $jsonText = $payload | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Output "JsonReportWritten: $JsonOutPath"
        } catch {
            Write-Output "JsonWriteWarning: Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
        }
    }
}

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
                        ($combinedViews -match '(?:"|\u201C|\u201D|\u201E|\uFF02)\s*(?:,|\uFF0C|\uFF0C)\s*[-+]?\d+[sSiIlLdDfFrR%@!#&]*\s*(?:\)|\uFF09)' -and $combinedViews -match '(\u2028|\u2029|\u0085|\u2CD8)'))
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

# Execute Check 03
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

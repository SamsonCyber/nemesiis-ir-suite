<#
.SYNOPSIS
    Read-only patch, KB, DLL version, reboot, and mitigation check for NemesIIS (CVE-2026-142748),
    IIS Path/Query Desync (CVE-2026-105519), and IIS2Bleed (CVE-2026-145705).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ triage script built for Incident Response, Microsoft Defender
    for Endpoint Live Response, and CrowdStrike Falcon RTR. It answers one core operational
    question: "Is this IIS server still exposed to NemesIIS, IIS Path/Query Desync, or IIS2Bleed
    due to missing patches, an uncompleted reboot, stale in-memory DLLs, or broken/disabled
    mitigation switches?"

    VULNERABILITIES & ATTACK STAGES CHECKED
      - NemesIIS (CVE-2026-142748): Unauthenticated ASP.NET PathInfo / VB CodeDom RCE in
        System.Web.dll (patched in the Dec 8, 2026 .NET Framework security updates).
      - IIS Path/Query Desync (CVE-2026-105519): HTTP.sys / IIS parsing desync fixed in the
        Dec 10, 2026 Out-of-Band (OOB) Windows OS cumulative updates.
      - IIS2Bleed (CVE-2026-145705): HTTP.sys / IIS memory-disclosure bug fixed in Dec 8 and
        superseded by the Dec 10, 2026 OOB Windows OS updates.

    WHAT THIS SCRIPT DOES (STEP BY STEP)
      1. Discovers IIS presence (W3SVC service and applicationHost.config) and parses all site
         physical webroots directly from XML (without needing the WebAdministration module).
      2. Reads the OS build and UBR from the Windows registry and flags End-of-Life (EOL)
         Server 2012 / 2012 R2 builds (build < 14393, ESU ended Oct 14, 2026).
      3. Collects installed KB identifiers from both Get-HotFix (WMI) and Component Based
         Servicing (CBS) registry keys so .NET and OOB updates missed by Get-HotFix are found.
      4. Inspects the actual FileVersion of every installed System.Web.dll (x64 and x86, .NET
         v4.0 and v2.0) against the Dec 8, 2026 minimum fixed versions for each branch.
      5. Verifies the Dec 10, 2026 OOB IIS/http.sys KB (or a superseding http.sys binary written
         on/after 2026-12-10).
      6. Checks whether a full OS reboot is still pending (CBS RebootPending, Windows Update
         RebootRequired, PendingFileRenameOperations, LastBootUpTime vs. System.Web.dll write
         time, and live w3wp.exe worker StartTime vs. System.Web.dll write time).
      7. Audits .NET AppContext mitigation switches in both 64-bit (Registry64) and 32-bit
         (Registry32 / WOW64) registry hives, framework machine.config / web.config files, and
         per-application web.config files for:
           - Switch.System.IO.UseLegacyPathHandling=false
           - The ineffective Microsoft blog typo Switch.System.[IO].UseLegacyPathHandling
           - <compilation urlLinePragmas="false" /> vs. dangerous urlLinePragmas="true"
           - TrustedSec's 3 patch-disable compatibility switches that silently re-open
             CVE-2026-142748 even on patched servers.

      8. Collects read-only informational advisories (never escalating clean/patched hosts) for
         IIS2Bleed HTTP.sys protocol / NTFS 8dot3name settings (EnableHttp2Tls,
         EnableHttp2Cleartext, EnableHttp3, NtfsDisable8dot3NameCreation) and CVE-2026-105519
         web.config exposure context (mode="Forms", <location>, <deny users="?">).

    EXACT LOCATIONS & APIS READ
      - Services: W3SVC (via Get-Service)
      - Registry (read-only):
          HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion (CurrentBuildNumber, UBR)
          HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages
          HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending
          HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired
          HKLM\SYSTEM\CurrentControlSet\Control\Session Manager (PendingFileRenameOperations)
          HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext (explicit 64-bit and 32-bit views)
          HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters (EnableHttp2Tls, EnableHttp2Cleartext, EnableHttp3)
          HKLM\SYSTEM\CurrentControlSet\Control\FileSystem (NtfsDisable8dot3NameCreation)
      - WMI / CIM (read-only): Win32_QuickFixEngineering (Get-HotFix), Win32_OperatingSystem
      - Processes (read-only): Get-Process -Name w3wp (StartTime and PID only)
      - Files (read-only, FileShare.ReadWrite):
          %SystemRoot%\System32\inetsrv\Config\applicationHost.config
          %SystemRoot%\Microsoft.NET\Framework{64,}\v{4.0.30319,2.0.50727}\System.Web.dll
          %SystemRoot%\System32\drivers\http.sys
          %SystemRoot%\Microsoft.NET\Framework{64,}\v{4.0.30319,2.0.50727}\Config\{machine,web}.config
          Discovered IIS site web.config files (+ default inetpub/RDWeb/WebApps roots)

    SAFETY, READ-ONLY GUARANTEE & EDR/AV NOTES
      - Strictly read-only: makes ZERO modifications to the registry, IIS config, services,
        or system files. The ONLY optional disk write is a JSON report if -JsonOutPath is passed.
      - Zero outbound network calls and zero DNS queries.
      - Zero binary execution (never runs external tools or scanned files).
      - Zero access to HKLM\SECURITY, SAM, lsass.exe, or credential stores.
      - Opens text/XML files with FileShare.ReadWrite so active IIS configs are never locked
        and never throw sharing violations.
      - Parses applicationHost.config via native .NET [xml] instead of Import-Module
        WebAdministration so it works cleanly in headless Defender Live Response / Falcon RTR.

    RATING GUIDE (WHAT THE VERDICT MEANS)
      - Clear    : Either IIS is not installed, OR OS build >= 14393, all inspected System.Web.dll
                   copies meet Dec 8 minimum versions, the Dec 10 OOB IIS/http.sys update (or a
                   post-Dec-10 http.sys) is present, no reboot is pending, no stale w3wp.exe is
                   running, and no broken/patch-disable switches are active.
                   Next step: Still run Checks 02-08 to verify no compromise happened BEFORE
                   patching.
      - Probable : An exposure gap exists (missing .NET or Dec 10 OOB patch, EOL OS, pending full
                   OS reboot, stale w3wp.exe started before DLL update, [IO] typo, urlLinePragmas
                   enabled, unverified System.Web.dll, or a patch-disable compatibility switch).
                   NOTE: Check 01 NEVER rates Positive on its own because missing patches or a
                   pending reboot prove exposure, not active exploitation.
                   Next step: Apply Dec 8 .NET + Dec 10 OOB OS updates, remove any patch-disable
                   switches, fix any [IO] typo, perform a FULL OS reboot (iisreset is not enough),
                   and run Checks 02-08 to determine if the server was already exploited.
      - Positive : Not emitted by Check 01 (reserved for active compromise checks 02-08).
      - Coverage : Verified (all key targets inspected), Partial (e.g., zero System.Web.dll files
                   found or non-fatal read error).
      - Anti-FP  : Strips XML comments before scanning configs so commented-out examples never
                   trigger; checks CBS + FileVersion in addition to Get-HotFix; allows post-Dec-10
                   superseding http.sys updates.

.PARAMETER AdditionalWebRoots
    Optional extra webroot directories (array or comma-separated string for Live Response / RTR)
    whose web.config files should be audited in addition to those discovered in applicationHost.config.
    Default: none. Use this for custom non-standard IIS apps (e.g., SCCM/MECM SMS_BGB paths).

.PARAMETER JsonOutPath
    Optional file path where a structured JSON copy of the check result will be written (UTF-8
    without BOM). Default: none (stdout only). Set this when collecting artifacts for SIEM/SOAR
    ingestion or evidence bundles.

.PARAMETER MaxRuntimeSeconds
    Soft runtime budget in seconds (enforced minimum of 30s). Default: 120. Increase only if the
    host has an unusually large number of IIS sites or slow disk I/O.

.PARAMETER QuietBanner
    Switch to omit the header banner (Host/Elevation/RunUtc). Default: off. Useful when an
    orchestrator script invokes multiple triage scripts in sequence.

.PARAMETER OverrideSystemWebPaths
    Optional override list (array or comma-separated string) of System.Web.dll paths to inspect
    instead of the default Framework/Framework64 locations. Default: none. Intended for offline
    testing or non-standard mounted image analysis; when set, live OS KB and reboot checks are
    bypassed so offline DLL unit tests are not polluted by the analyst workstation's patch state.

.PARAMETER OverrideWebRoots
    Optional override list (array or comma-separated string) of webroot paths to scan instead of
    discovering them from applicationHost.config and default IIS folders. Default: none.

.PARAMETER OverrideApplicationHostConfig
    Optional path to an alternate applicationHost.config file instead of
    %SystemRoot%\System32\inetsrv\Config\applicationHost.config. Default: none.

.EXAMPLE
    # Local PowerShell (elevated Administrator or SYSTEM recommended):
    .\Check-PatchAndReboot.ps1

.EXAMPLE
    # Local PowerShell with custom SCCM/MECM webroot and JSON output:
    .\Check-PatchAndReboot.ps1 -AdditionalWebRoots "D:\Program Files\SMS_CCM\SMS_BGB" -JsonOutPath C:\ProgramData\patch.json

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response (after uploading script to library):
    run Check-PatchAndReboot.ps1
    run Check-PatchAndReboot.ps1 -parameters "-AdditionalWebRoots 'D:\CustomSite' -JsonOutPath C:\ProgramData\NemesIIS\check01.json"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR):
    runscript -CloudFile="Check-PatchAndReboot" -CommandLine=""
    runscript -CloudFile="Check-PatchAndReboot" -CommandLine="-AdditionalWebRoots 'D:\CustomSite' -JsonOutPath 'C:\ProgramData\NemesIIS\check01.json'"
#>
[CmdletBinding()]
param(
    [string[]]$AdditionalWebRoots,
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 120,
    [switch]$QuietBanner,
    [string[]]$OverrideSystemWebPaths,
    [string[]]$OverrideWebRoots,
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
        margin to print the verdict and optional JSON cleanly).
    #>
    # Reserve 5 seconds before MaxRuntime so output and optional JSON export complete cleanly
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Use a List to preserve order and a case-insensitive HashSet to deduplicate paths
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Split each element on commas, strip surrounding quotes/whitespace, and expand %ENV% variables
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
        # Guard against missing files or unexpectedly large files before allocating memory
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -gt $MaxBytes) { return $null }
        # Why FileShare.ReadWrite: IIS/WAS may hold an open write handle on active config files
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        # Return $null on access denied or transient I/O errors so the caller can record coverage cleanly
        return $null
    } finally {
        # Always release file handles immediately so we never block IIS config writes
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
    }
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
    # Return early if IIS is not installed (no applicationHost.config present)
    if (-not (Test-Path -LiteralPath $cfgPath -ErrorAction SilentlyContinue)) {
        return $info
    }
    $info.Exists = $true
    # Read up to 15 MB with shared access; failure on an existing file indicates AccessDenied (non-admin)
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
        # Resolve global <siteDefaults><logFile> logging enabled flag and default directory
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

        # Check <httpLogging dontLog="true" /> anywhere in applicationHost.config (attacker blind-spot indicator)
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
            # Only non-isolated identities (SpecificUser or built-in shared service accounts) share a profile/key hive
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
        # Record any identity used by more than one Application Pool
        foreach ($kv in $identityCounts.GetEnumerator()) {
            if ($kv.Value -gt 1) {
                $info.SharedPoolIdentities.Add("$($kv.Key) ($($kv.Value) pools)")
            }
        }

        # Walk every configured IIS <site> to collect log directories and virtualDirectory physical webroots
        $sites = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
        if ($null -ne $sites) {
            $info.SiteCount = $sites.Count
            foreach ($site in $sites) {
                if (Test-BudgetExceeded) { break }
                $siteName = $site.GetAttribute('name')
                $siteId = $site.GetAttribute('id')
                $siteLog = $site.SelectSingleNode('logFile')
                # Resolve per-site logging status and custom log directory (or fall back to siteDefaults)
                if ($null -ne $siteLog) {
                    if ($siteLog.HasAttribute('enabled') -and $siteLog.GetAttribute('enabled') -ieq 'false') {
                        $info.LoggingDisabledSites.Add($siteName)
                    }
                    # Add both the configured root log folder and the per-site W3SVC<id> subfolder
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

                # Collect every virtualDirectory physicalPath so nested web applications' web.config files are audited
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

    # Determine current privilege level (SYSTEM, Admin, or Limited) so analysts know if AccessDenied gaps are expected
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

    # Cap the console Why line at 450 characters to stay readable inside Live Response / RTR console windows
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
                # Format each evidence item's non-empty properties as "Key=Value | Key2=Value2"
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

    # Create parent directory if needed and assemble the top-level JSON report envelope
    if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
        try {
            $parentDir = Split-Path -Parent $JsonOutPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
            }
            # Include host, timestamp, elevation, and full check object for SIEM/SOAR ingestion
            $payload = [PSCustomObject]@{
                Hostname  = $env:COMPUTERNAME
                RunUtc    = (Get-Date).ToUniversalTime().ToString('o')
                SinceUtc  = if ($SinceUtc -ne [datetime]::MinValue) { $SinceUtc.ToString('o') } else { $null }
                Elevation = $elevation
                Check     = $Result
            }
            # Write UTF-8 without BOM for clean ingestion by Python, jq, SIEM, and SOAR tooling
            $jsonText = $payload | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Output "JsonReportWritten: $JsonOutPath"
        } catch {
            Write-Output "JsonWriteWarning: Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
        }
    }
}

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
    # Initialize evidence collector, default status/coverage, exposure findings ($notes), and info-only $advisories
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $coverage = 'Verified'
    $status = 'Clear'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $advisories = New-Object 'System.Collections.Generic.List[string]'

    try {
        # Step 1: Determine whether IIS is present on the host (or mocked via test seams)
        $w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
        $iisPresent = ($null -ne $w3svc) -or $AppHostInfo.Exists -or ($SystemWebOverrides.Count -gt 0)

        # Step 2: Read OS build and UBR from registry (Get-HotFix alone misses .NET and some OOB updates)
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        $build = 0
        $ubr = 0
        if ($null -ne $cv) {
            [int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$build) | Out-Null
            if ($null -ne $cv.UBR) { [int]::TryParse([string]$cv.UBR, [ref]$ubr) | Out-Null }
        }

        # Step 3: Collect installed KBs from BOTH Get-HotFix (WMI) and CBS Packages in the registry.
        # Why: Get-HotFix (Win32_QuickFixEngineering) frequently omits .NET Framework security updates
        # and certain out-of-band OS packages, causing false "missing KB" alarms if queried alone.
        $installedKbs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        try {
            $hotfixes = Get-HotFix -ErrorAction SilentlyContinue
            foreach ($hf in $hotfixes) {
                if (-not [string]::IsNullOrWhiteSpace($hf.HotFixID)) {
                    [void]$installedKbs.Add($hf.HotFixID.Trim())
                }
            }
        } catch {}

        # Supplement WMI hotfixes with Component Based Servicing (CBS) package names containing KBxxxxxx.
        # Why track $cbsAccessDenied: Non-admin runs cannot enumerate CBS\Packages and must report Partial
        # coverage instead of falsely claiming a Dec 10 OOB KB is missing.
        $cbsAccessDenied = $false
        try {
            $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            if (Test-Path -LiteralPath $cbsPath -ErrorAction SilentlyContinue) {
                Get-ChildItem -LiteralPath $cbsPath -ErrorAction Stop | ForEach-Object {
                    if ($_.PSChildName -match '(KB\d{6,8})') {
                        [void]$installedKbs.Add($Matches[1].ToUpperInvariant())
                    }
                }
            }
        } catch [System.UnauthorizedAccessException], [System.Security.SecurityException] {
            $cbsAccessDenied = $true
            $coverage = 'Partial'
        } catch {
            if ($_.Exception.Message -match '(?i)access.*denied|unauthorized|requested registry access is not allowed') {
                $cbsAccessDenied = $true
                $coverage = 'Partial'
            }
        }

        # Step 4: Determine which System.Web.dll paths to inspect (x64 & x86, .NET v4.0 and v2.0/3.5)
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

        # Verify each existing System.Web.dll binary against the Dec 8, 2026 minimum fixed FileVersion (CVE-2026-142748)
        $unpatchedDlls = New-Object 'System.Collections.Generic.List[string]'
        $latestDllWriteUtc = [datetime]::MinValue
        $checkedDllCount = 0

        foreach ($p in $sysWebPaths) {
            if (-not (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
            try {
                # Confirm the target is an actual System.Web.dll file (not a directory or unrelated binary)
                $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
                if ($null -eq $fi -or $fi.PSIsContainer -or $fi.Name -ine 'System.Web.dll') { continue }
                $checkedDllCount++
                # Track the newest System.Web.dll write timestamp to compare against LastBootUpTime and w3wp StartTime later
                if ($fi.LastWriteTimeUtc -gt $latestDllWriteUtc) {
                    $latestDllWriteUtc = $fi.LastWriteTimeUtc
                }
                $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
                # Why regex prefix parse: Real Windows System.Web.dll FileVersion strings include " built by: ..." suffixes
                # that throw if cast directly to [version]; fall back to numeric part properties if needed.
                if ($fvi.FileVersion -match '^(\d+\.\d+\.\d+\.\d+)') {
                    $ver = [version]$Matches[1]
                } else {
                    $ver = [version]::new($fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                }
                $minVer = $null

                # Map each .NET branch and Windows build to its Dec 8, 2026 minimum fixed System.Web.dll version
                if ($ver.Major -eq 2) {
                    # .NET 2.0/3.5 minimum fixed versions vary by Windows Server build (2016=14393, 2019=17763, 2022+/Win10=19044+)
                    if ($build -ge 19044) { $minVer = [version]'2.0.50727.9192' }
                    elseif ($build -eq 17763) { $minVer = [version]'2.0.50727.9077' }
                    elseif ($build -eq 14393) { $minVer = [version]'2.0.50727.8990' }
                    else { $minVer = [version]'2.0.50727.9192' }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8) {
                    # Distinguish Windows 26H2 (10011) vs .NET 4.8.1 (build >= 9000) vs .NET 4.8 (build ~4xxx)
                    if ($build -ge 26300 -and $build -lt 28000) {
                        $minVer = [version]'4.8.10011.0'
                    } elseif ($ver.Build -ge 9000) {
                        $minVer = [version]'4.8.9366.0'
                    } else {
                        $minVer = [version]'4.8.4813.0'
                    }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 7) {
                    # .NET 4.7.x minimum fixed version
                    $minVer = [version]'4.7.4152.0'
                }

                # A DLL is only considered patched on a supported OS build (>= 14393) meeting or exceeding $minVer
                $isPatchedDll = ($build -ge 14393) -and ($null -ne $minVer) -and ($ver -ge $minVer)
                # Record full version metadata for this System.Web.dll in the evidence list
                $evidence.Add([PSCustomObject]@{
                    ArtifactType = 'System.Web.dll'
                    Path         = $p
                    Version      = $ver.ToString()
                    RequiredMin  = if ($minVer) { $minVer.ToString() } else { 'EOL/Unsupported' }
                    Patched      = $isPatchedDll
                    LastWriteUtc = if ($fi) { $fi.LastWriteTimeUtc.ToString('o') } else { '' }
                })
                # Append unpatched DLL details to the exposure summary
                if (-not $isPatchedDll) {
                    $unpatchedDlls.Add("$p ($ver < $(if ($minVer) { $minVer } else { 'EOL' }))")
                }
            } catch {}
        }

        # Short-circuit cleanly if IIS is not installed on this machine (remote IIS exploitation does not apply)
        if (-not $iisPresent) {
            return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
                -Status 'Clear' -Coverage 'Verified' `
                -Why "IIS role (W3SVC / applicationHost.config) not present on this host (OS build $build.$ubr; checked $checkedDllCount System.Web.dll paths)." `
                -Meaning 'IIS is not installed on this machine, so remote NemesIIS/IIS2Bleed web exploitation does not apply directly.' `
                -EvidenceItems $evidence.ToArray())
        }

        # Step 5: Flag End-of-Life Windows Server 2012 / 2012 R2 (build < 14393) where no vendor fix exists
        $eolOs = ($build -gt 0 -and $build -lt 14393)
        if ($eolOs) {
            $notes.Add("OS build $build is EOL (Server 2012/R2 ESU ended Oct 14, 2026; no vendor patch exists)")
        }

        # Record any unpatched System.Web.dll findings or missing DLL coverage gaps
        if ($unpatchedDlls.Count -gt 0) {
            $notes.Add("Unpatched System.Web.dll: $($unpatchedDlls -join '; ')")
        }
        if ($checkedDllCount -eq 0) {
            # Why: Never claim Clear + Verified when zero actual System.Web.dll files were inspected
            $coverage = 'Partial'
            $notes.Add('No valid System.Web.dll file inspected (configured or override paths missing or directory-only)')
        }

        # Step 6: Check Dec 10, 2026 OOB IIS / http.sys KBs (fixes CVE-2026-105519 and supersedes Dec 8 IIS2Bleed)
        # Note: When running offline tests with OverrideSystemWebPaths, skip failing on the
        # local workstation's Dec 10 OS KB so mocked DLL tests are not skewed by host OS state.
        $dec10Kbs = @('KB5143580','KB5143588','KB5143584','KB5143578','KB5143579','KB5143587','KB5143583','KB5143582','KB5143581')
        $hasDec10Kb = $false
        foreach ($kb in $dec10Kbs) {
            if ($installedKbs.Contains($kb)) { $hasDec10Kb = $true; break }
        }
        # Inspect System32\drivers\http.sys version and LastWriteTimeUtc in case a newer CU superseded the Dec 10 KB number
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
            if ($cbsAccessDenied) {
                # Why: When CBS registry is unreadable (non-admin), avoid a false-Probable missing-KB alarm;
                # downgrade Coverage to Partial and emit an explicit advisory to re-run elevated.
                $coverage = 'Partial'
                $advisories.Add("CBS registry unreadable (non-admin); Dec 10 OOB IIS KB unverified via CBS (http.sys $httpSysVer; re-run elevated)")
            } else {
                $notes.Add("Dec 10 OOB IIS KB (CVE-2026-105519 / http.sys) not detected via HotFix/CBS and http.sys ($httpSysVer) predates 2026-12-10 (OS $build.$ubr)")
            }
        }

        # Step 6b: Read-only advisory check for IIS2Bleed context (HTTP.sys HTTP/2/3 switches and NTFS 8dot3name setting).
        # Why informational-only: Default Windows settings do not prove compromise or missing patches on patched hosts.
        $http2TlsVal = 'Default(Enabled)'
        $http2ClearVal = 'Default(Enabled)'
        $http3Val = 'Default'
        $ntfs8dot3Val = 'Unset'
        try {
            $httpAdvParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
            if ($null -ne $httpAdvParams) {
                if ($null -ne $httpAdvParams.EnableHttp2Tls) { $http2TlsVal = [string]$httpAdvParams.EnableHttp2Tls }
                if ($null -ne $httpAdvParams.EnableHttp2Cleartext) { $http2ClearVal = [string]$httpAdvParams.EnableHttp2Cleartext }
                if ($null -ne $httpAdvParams.EnableHttp3) { $http3Val = [string]$httpAdvParams.EnableHttp3 }
            }
        } catch {}
        try {
            $fsParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisable8dot3NameCreation' -ErrorAction SilentlyContinue
            if ($null -ne $fsParams -and $null -ne $fsParams.NtfsDisable8dot3NameCreation) {
                $ntfs8dot3Val = [string]$fsParams.NtfsDisable8dot3NameCreation
            }
        } catch {}
        $advisories.Add("IIS2Bleed context: EnableHttp2Tls=$http2TlsVal, EnableHttp2Cleartext=$http2ClearVal, EnableHttp3=$http3Val, NtfsDisable8dot3NameCreation=$ntfs8dot3Val")

        # Step 7: Reboot & stale-worker check.
        # Why: Kernel-mode http.sys and loaded .NET GAC/native images are NOT unloaded by iisreset alone;
        # a server that installed patches without a full OS reboot remains exploitable in memory.
        $pendingReboot = $false
        $rebootReasons = New-Object 'System.Collections.Generic.List[string]'
        # Check standard Windows CBS and Windows Update pending-reboot registry markers
        foreach ($rk in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )) {
            if (Test-Path -LiteralPath $rk -ErrorAction SilentlyContinue) {
                $pendingReboot = $true
                $rebootReasons.Add($rk.Split('\')[-1])
            }
        }
        # Check Session Manager PendingFileRenameOperations (queued locked-file replacements awaiting reboot)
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

        # Compare OS LastBootUpTime against the newest System.Web.dll modification time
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

        # Compare every running w3wp.exe worker StartTime against System.Web.dll write time to catch stale in-memory DLLs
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

        # Step 8: Audit mitigation switches across Registry (64-bit & 32-bit), .NET Framework configs, and per-app web.config.
        # Checks for UseLegacyPathHandling=false, <compilation urlLinePragmas="false" />, the Microsoft [IO] blog typo,
        # AND TrustedSec's 3 patch-disable compatibility switches that silently re-open CVE-2026-142748.
        $legacyPathDisabled = $false
        $legacyPathWow64 = $false
        $perAppMitigated = 0
        $perAppVulnerable = 0
        $urlLinePragmasFalseCount = 0
        $urlLinePragmasTrueCount = 0
        $ioTypoDetectedCount = 0
        $patchDisableSwitchesFound = New-Object 'System.Collections.Generic.List[string]'

        # Known compatibility opt-out switches that disable Microsoft's NemesIIS CodeDom/path fix if set to true/1
        $patchDisableKeys = @(
            'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName',
            'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck',
            'aspnet:UseLegacySuspiciousPhysicalPathCheck'
        )

        # Open BOTH Registry64 and Registry32 views explicitly because 32-bit IIS AppPools read the WOW6432Node hive
        foreach ($rvPair in @(
            @{ View = [Microsoft.Win32.RegistryView]::Registry64; IsWow = $false; Tag = 'Reg64' },
            @{ View = [Microsoft.Win32.RegistryView]::Registry32; IsWow = $true; Tag = 'Reg32' }
        )) {
            $baseK = $null; $appK = $null
            try {
                # Open the AppContext subkey read-only ($false) and inspect legacy-path and patch-disable switches
                $baseK = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $rvPair.View)
                $appK = $baseK.OpenSubKey('SOFTWARE\Microsoft\.NETFramework\AppContext', $false)
                if ($null -ne $appK) {
                    $uVal = [string]$appK.GetValue('Switch.System.IO.UseLegacyPathHandling', '')
                    if ($uVal -ieq 'false') {
                        if ($rvPair.IsWow) { $legacyPathWow64 = $true } else { $legacyPathDisabled = $true }
                    }
                    # Flag any patch-disable compatibility switch set to true or 1
                    foreach ($pdKey in $patchDisableKeys) {
                        $pdVal = [string]$appK.GetValue($pdKey, '')
                        if ($pdVal -ieq 'true' -or $pdVal -eq '1') {
                            $patchDisableSwitchesFound.Add("$($rvPair.Tag):$pdKey=$pdVal")
                        }
                    }
                }
            } catch {} finally {
                # Always dispose native registry handles deterministically
                if ($null -ne $appK) { try { $appK.Dispose() } catch {} }
                if ($null -ne $baseK) { try { $baseK.Dispose() } catch {} }
            }
        }

        # Step 9: Scan global .NET Framework machine.config and root web.config files (x64 & x86, v4.0 & v2.0)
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
            if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
            # Read each existing global .NET config file with FileShare.ReadWrite
            $fwCfgPath = Join-Path $env:SystemRoot $fwRel
            if (Test-Path -LiteralPath $fwCfgPath -ErrorAction SilentlyContinue) {
                $rawFw = Read-TextFileShared -Path $fwCfgPath
                if ($null -ne $rawFw) {
                    # Why: Strip XML comments before regex scanning so commented-out examples never trigger or count as active
                    $cleanFw = [regex]::Replace($rawFw, '(?s)<!--.*?-->', '')
                    # Catch the ineffective Microsoft blog typo "Switch.System.[IO].UseLegacyPathHandling"
                    if ($cleanFw -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    # Check both <AppContextSwitchOverrides> and <appSettings> AppContext.SetSwitch formats
                    $fwHasOverride = ($cleanFw -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $fwHasAppSetting = ($cleanFw -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']')
                    if ($fwHasOverride -or $fwHasAppSetting) { $frameworkCfgMitigated = $true }
                    # Check urlLinePragmas (false mitigates CodeDom #ExternalSource breakout; true exposes .NET 2.0-3.5)
                    if ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']') { $urlLinePragmasFalseCount++ }
                    elseif ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
                    # Check whether any of the 3 patch-disable compatibility switches were enabled in framework configs
                    foreach ($pdKey in $patchDisableKeys) {
                        $escPd = [regex]::Escape($pdKey)
                        if ($cleanFw -match "(?is)$escPd\s*=\s*(?:true|1)" -or $cleanFw -match "(?is)$escPd[""'][^>]*\bvalue\s*=\s*[""'](?:true|1)[""']") {
                            $patchDisableSwitchesFound.Add("$(Split-Path -Leaf $fwCfgPath):$pdKey=true")
                        }
                    }
                }
            }
        }

        # Step 10: Scan each discovered IIS site webroot's web.config for mitigations, typos, patch-disable switches,
        # and read-only CVE-2026-105519 exposure context (FormsAuth / <location> / <deny users="?">).
        $formsAuthConfigCount = 0
        $locationDenyAnonConfigCount = 0
        foreach ($wr in $WebRoots) {
            if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
            $wcPath = Join-Path $wr 'web.config'
            if (Test-Path -LiteralPath $wcPath -ErrorAction SilentlyContinue) {
                $rawWc = Read-TextFileShared -Path $wcPath
                if ($null -ne $rawWc) {
                    # Strip XML comments before scanning so commented-out blocks/examples never cause false positives
                    $cleanWc = [regex]::Replace($rawWc, '(?s)<!--.*?-->', '')
                    # Track purely informational CVE-2026-105519 exposure context (never escalates clean/patched hosts)
                    if ($cleanWc -match '(?is)<authentication[^>]*\bmode\s*=\s*["'']Forms["'']') { $formsAuthConfigCount++ }
                    if (($cleanWc -match '(?is)<location\b') -or ($cleanWc -match '(?is)<deny[^>]*\busers\s*=\s*["'']\?["'']')) { $locationDenyAnonConfigCount++ }
                    # Detect Microsoft Link #29 blog [IO] literal typo without falsely counting it as mitigated
                    if ($cleanWc -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    # Check AppContext overrides, appSettings switch, targetFramework >= 4.6.2 (disables legacy path handling by default), and urlLinePragmas=false
                    $hasOverride = ($cleanWc -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false') -or
                                   ($cleanWc -match '(?i)Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $hasAppSetSwitch = ($cleanWc -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']') -or
                                       ($cleanWc -match '(?is)<add[^>]*\bvalue\s*=\s*["'']false["''][^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["'']')
                    $hasTargetFwOk = ($cleanWc -match '(?i)<httpRuntime[^>]*\btargetFramework\s*=\s*["'']4\.(6\.[2-9]|[789]\d*)')
                    $hasUrlPragmaFalse = ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']')
                    if ($hasUrlPragmaFalse) { $urlLinePragmasFalseCount++ }
                    elseif ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
                    # Flag any active patch-disable compatibility switch inside the application's web.config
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
        # Any active patch-disable switch silently re-opens CVE-2026-142748 even if System.Web.dll is patched
        if ($patchDisableSwitchesFound.Count -gt 0) {
            $notes.Add("TrustedSec patch-disable compatibility switch active ($($patchDisableSwitchesFound -join ', ')) - silently re-opens CVE-2026-142748 on patched hosts")
        }

        # Step 11: Summarize overall mitigation posture and attach structured summary object to evidence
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

        # Add findings for ineffective [IO] typos or explicitly enabled urlLinePragmas=true
        if ($ioTypoDetectedCount -gt 0) {
            $notes.Add("Ineffective [IO] switch typo present in $ioTypoDetectedCount config(s) (Switch.System.[IO].UseLegacyPathHandling); remediation is not applied")
        }
        if ($urlLinePragmasTrueCount -gt 0) {
            $notes.Add("urlLinePragmas=true on $urlLinePragmasTrueCount config(s); set urlLinePragmas=`"false`" (especially critical for .NET 2.0-3.5)")
        }
        # Record structured mitigation summary object for console/JSON reporting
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

        if ($formsAuthConfigCount -gt 0 -or $locationDenyAnonConfigCount -gt 0) {
            $advisories.Add("CVE-2026-105519 context: web.config FormsAuth=$formsAuthConfigCount, Location/DenyAnon=$locationDenyAnonConfigCount (advisory only)")
        }
        # Record structured informational advisory object (Classification=Benign keeps it out of alert Top Evidence while preserving JSON telemetry)
        $evidence.Add([PSCustomObject]@{
            Type                        = 'HttpSysAndExposureAdvisory'
            Classification              = 'Benign'
            CbsAccessDenied             = $cbsAccessDenied
            EnableHttp2Tls              = $http2TlsVal
            EnableHttp2Cleartext        = $http2ClearVal
            EnableHttp3                 = $http3Val
            NtfsDisable8dot3NameCreation = $ntfs8dot3Val
            FormsAuthConfigs            = $formsAuthConfigCount
            LocationOrDenyAnonConfigs   = $locationDenyAnonConfigCount
        })

        # Step 12: Assign final verdict (Probable for any exposure gap; Clear if all patch, reboot, and switch checks pass)
        $advisorySuffix = if ($advisories.Count -gt 0) { " | Advisory: $($advisories -join '; ')" } else { '' }
        if ($notes.Count -gt 0) {
            $status = 'Probable'
            $why = ($notes -join ' | ') + " ($mitigationDetail)$advisorySuffix"
            $meaning = 'Exposure gap, ineffective mitigation ([IO] typo / urlLinePragmas=true), or unverified System.Web.dll binary (not proof of active compromise). Apply Dec 8 .NET + Dec 10 OOB OS updates, fix ineffective mitigation switches, and perform a full OS reboot (iisreset alone does not unload vulnerable binaries).'
        } else {
            $status = 'Clear'
            $osViaStr = if ($SystemWebOverrides.Count -gt 0) {
                'System.Web.dll mock overrides verified'
            } elseif (-not [string]::IsNullOrWhiteSpace($osPatchVia)) {
                $osPatchVia
            } elseif ($cbsAccessDenied) {
                'Dec 10 OOB KB unverified (CBS access denied; re-run elevated)'
            } else {
                'OS baseline checked'
            }
            $why = "OS $build.$ubr, $checkedDllCount System.Web.dll path(s) meet Dec 8 minimum versions, $osViaStr, and no pending reboot detected ($mitigationDetail).$advisorySuffix"
            $meaning = if ($cbsAccessDenied) {
                'System.Web.dll meets Dec 8 fixed levels, but CBS registry was unreadable (Coverage=Partial); re-run elevated to confirm Dec 10 OOB IIS KB.'
            } else {
                'Patch and reboot baseline meets NemesIIS / CVE-2026-105519 / IIS2Bleed fixed levels.'
            }
        }
    } catch {
        # Never crash headless Live Response / RTR sessions; mark Coverage=Partial so analysts verify manually
        $coverage = 'Partial'
        $status = 'Clear'
        $why = "Patch/reboot inspection encountered a non-fatal read issue: $($_.Exception.Message)"
        $meaning = 'Verify patch and reboot state manually; incomplete telemetry does not prove patch compliance.'
    }

    return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# Main execution entry point: normalize CLI parameters, discover IIS webroots, run Check 01, and emit checklist output
$sysWebOverList = Resolve-CommaSeparatedList -InputValues $OverrideSystemWebPaths
$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig
$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$webOverList = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots
# Deduplicate all webroot directories (either caller overrides OR discovered IIS sites + standard Windows web app roots + extras)
$webRootsAll = New-Object 'System.Collections.Generic.List[string]'
$seenRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($webOverList.Count -gt 0) {
    foreach ($r in $webOverList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
} else {
    # Merge discovered IIS virtual directories, built-in Windows web app roots, and caller-supplied -AdditionalWebRoots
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
# Invoke Check 01 and print human-readable (plus optional JSON) triage output
$res = Invoke-Check01PatchAndReboot -AppHostInfo $appHostInfo -SystemWebOverrides $sysWebOverList -WebRoots $webRootsAll.ToArray()
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 01: Patch, System.Web.dll, http.sys, Reboot & Mitigations' -SinceUtc ([datetime]::MinValue) -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

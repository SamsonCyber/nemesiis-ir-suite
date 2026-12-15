<#
.SYNOPSIS
    Read-only ASP.NET <machineKey> exposure audit, live w3wp.exe descendant process hunter,
    BYOVD kernel driver scanner, and NemesIIS post-exploitation persistence checker (Check 08).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ incident response triage script designed for Microsoft Defender
    for Endpoint Live Response, CrowdStrike Falcon Real Time Response (RTR), and local PowerShell.

    ATTACK STAGE & VULNERABILITY SCOPE:
    Assesses both cryptographic ViewState/MachineKey exposure (which allows attackers who steal a
    static or shared key to forge ViewState RCE even AFTER patching) and active post-exploitation
    persistence following:
      - NemesIIS (CVE-2026-142748) ASP.NET CodeDOM remote code execution
      - CVE-2026-105519 IIS/ASP.NET exploitation chain
      - IIS2Bleed (CVE-2026-145705) memory disclosure / machineKey leakage and follow-on persistence

    STEP-BY-STEP WALKTHROUGH OF WHAT THIS SCRIPT DOES:
      1. Parses applicationHost.config as plain XML (no WebAdministration module required) to gather
         all IIS site webroots and identify Application Pools sharing a common identity (which share
         HKCU\AutoGenKeyV4 keys).
      2. Audits machine.config, Framework web.config (32/64-bit v4 and v2), and every site web.config
         (including external <machineKey configSource="..."> files) for:
         - Explicit static <machineKey> entries (NEVER prints raw keys; computes a non-reversible
           12-char SHA-256 fingerprint instead)
         - Weak validation/decryption algorithms (MD5, SHA1, DES, 3DES)
         - Disabled ViewState MAC (<pages enableViewStateMac="false">) or registry override
           AspNetEnforceViewStateMac=0
         - Counts AutoGenKeys registry presence (never reads/prints key bytes)
      3. Walks the live Win32_Process tree via breadth-first search (up to depth 6) rooted at every
         running w3wp.exe worker process to detect active webshell child processes (cmd, powershell,
         certutil, curl, mshta, rundll32, msbuild, nxc, sqlps, appcmd) and deeper descendants
         harvesting machineKey/AutoGenKey/cloud metadata (169.254.169.254), plus WmiPrvSE.exe ->
         notepad++.exe lateral execution (Field Effect NemesIIS TTP).
      4. Checks Scheduled Tasks (unless -SkipScheduledTasks), HKLM/HKCU Run keys (WinHost,
         WinNetCacheSvc), Startup folder scripts (MicrosoftEdgeUpdate.cmd, <8hex>_svc.cmd), and
         backdoor local accounts (nmsadm, svc_iis*, svc32, system32).
      5. Checks %SystemRoot%\System32\drivers for known NemesIIS WinWatchdog BYOVD kernel drivers
         (HWAudioOs2Ec.sys, biontdrv.sys, BootRepair.sys, WinRing0x64.sys) and SHA-256 hashes
         System32\drivers\*.sys (<= 20 MB) against the 278-hash NemesIIS malware catalog.
      6. Inspects Windows Defender exclusions across GPO Policy registry, Local registry, and
         Get-MpPreference for attacker-added exclusions (ProgramData\WinHost/netsvc/xmllite,
         xmrig/nw2.exe, *.q7x, wildcard *) AND for Temporary ASP.NET Files / custom tempDirectory
         exclusions (distinguishing GPO-only advisory exclusions from local/active exclusions).
      7. Prints a concise Clear/Probable/Positive checklist summary including exact remediation
         ordering (Dump w3wp.exe -> Patch -> Full Reboot -> Rotate machineKey) and optional JSON.

    EXACT PATHS, REGISTRY KEYS, AND PROCESSES ACCESSED:
      - Filesystem (Read-Only):
        * %SystemRoot%\System32\inetsrv\Config\applicationHost.config (or -OverrideApplicationHostConfig)
        * %SystemRoot%\Microsoft.NET\Framework{64,}\v{4.0.30319,2.0.50727}\Config\{web.config,machine.config}
        * <WebRoot>\web.config (plus any <machineKey configSource="..."> referenced XML files)
        * %ProgramData%\Microsoft\Crypto\RSA\MachineKeys (checks 1-entry directory listing access only)
        * %SystemRoot%\System32\drivers\*.sys (<= 20 MB, SHA-256 hashed read-only)
        * %ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup and %APPDATA%\...\Startup
      - Filesystem (Optional Write): Only writes a JSON file if -JsonOutPath is explicitly supplied.
      - Registry Keys (Read-Only):
        * HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319 (AspNetEnforceViewStateMac)
        * HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys (and Wow6432Node) - subkey count only
        * HKEY_USERS\*\Software\Microsoft\ASP.NET\{4.0.30319.0,2.0.50727.0} - AutoGenKey presence only
        * HKLM:\SECURITY\Policy\Secrets\L$ASP.NETAutoGenKeysV44.0.30319.0 - Test-Path existence check
          ONLY when already running as SYSTEM (S-1-5-18); NEVER reads secret values and skipped for Admin/User
        * HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run and HKCU:\...\Run
        * HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\{Paths,Processes,Extensions}
        * HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\{Paths,Processes,Extensions}
      - Processes & OS Queries (Read-Only):
        * Get-CimInstance Win32_Process (metadata/parent PID/command lines only; NEVER reads process
          memory and NEVER opens lsass.exe)
        * Get-ScheduledTask (optional), Get-LocalUser, Get-MpPreference

    EDR / AV / LIVE RESPONSE SAFETY NOTES:
      - Strictly read-only inspection (except optional -JsonOutPath output).
      - Zero outbound network calls (100% offline).
      - Zero binary execution, zero driver loading, and zero process memory reading.
      - Zero raw <machineKey> secret printing: validationKey and decryptionKey values are hashed into
        non-reversible 12-char [REDACTED-SHA256:...] fingerprints before logging or JSON export.
      - Zero lsass.exe access and zero HKLM\SECURITY secret-value reads (only boolean Test-Path on
        L$ASP.NETAutoGenKeysV4 when running as SYSTEM).

    PLAIN-ENGLISH RATING GUIDE (CLEAR / PROBABLE / POSITIVE):
      - Clear:
        Trigger : No active w3wp.exe shell descendants, no NemesIIS persistence/BYOVD/Defender
                  tampering, ViewStateMac is enforced with strong algorithms, and either default
                  AutoGenKeys are used OR an explicit static <machineKey> exists WITHOUT prior
                  exploit evidence (-PriorExploitEvidence not set).
        Anti-FP : A clean (even unpatched) IIS server with default AutoGenKeys or a clean explicit
                  static <machineKey> rates Clear (explicit key is noted in Why/Meaning as a
                  rotation reminder). Pre-Dec-8 validly signed WinRing0x64.sys hardware/RGB drivers
                  are recorded as baseline info rather than Probable. GPO-only Temporary ASP.NET
                  Files Defender exclusions without prior exploit evidence are noted as advisories
                  rather than elevating to Probable.
        Next    : If an explicit static <machineKey> is present and the host was ever internet-exposed
                  while unpatched, plan a key rotation after patching and full reboot.
      - Probable:
        Trigger : Weak ViewState/machineKey configuration (MD5/SHA1/DES/3DES or ViewStateMac disabled),
                  an explicit static <machineKey> present WITH -PriorExploitEvidence set, a rogue
                  NemesIIS backdoor local user account, an unsigned or Dec 8+ BYOVD driver candidate,
                  or a local/non-GPO Defender exclusion covering Temporary ASP.NET Files, IIS/compiler
                  processes, or executable/ASP.NET file extensions.
        Next    : Review the specific finding immediately. If exploit evidence exists, follow exact
                  remediation order: Dump w3wp.exe memory -> Patch -> Full OS Reboot -> Rotate machineKey.
      - Positive:
        Trigger : Active w3wp.exe child shell or key-harvesting descendant process, WmiPrvSE.exe ->
                  notepad++.exe execution, known NemesIIS Scheduled Task / Run key / Startup script,
                  confirmed malicious BYOVD kernel driver SHA-256 hash in System32\drivers, or
                  attacker-specific Defender exclusions (WinHost/netsvc/xmllite/xmrig/q7x/*).
        Next    : Active compromise or persistence detected. Keep host isolated, capture w3wp.exe
                  memory dump BEFORE recycling AppPools or rebooting, then patch, reboot, and rotate
                  all machineKey secrets across every node in the web farm.

.PARAMETER SinceDate
    UTC ISO-8601 start timestamp for the incident window (used to distinguish newly dropped Dec 8+
    WinRing0x64.sys drivers from pre-existing legitimate hardware utilities).
    Default: '2026-12-08T00:00:00Z'.

.PARAMETER AdditionalWebRoots
    Optional comma-separated extra IIS physical webroot paths whose web.config files should also be
    audited for <machineKey> and custom tempDirectory settings. Default: unset.

.PARAMETER PriorExploitEvidence
    Switch indicating that an earlier triage check (e.g., Check 02/03/06/07) already found Probable
    or Positive exploit indicators on this host. When set, an explicit static <machineKey> or GPO
    Temporary ASP.NET Files Defender exclusion escalates to Probable so key rotation is prioritized.
    Default: off (set automatically by Run-AllTriageChecks.ps1 when prior checks flag).

.PARAMETER JsonOutPath
    Optional file path to write the full structured JSON triage report (keys remain redacted).
    Default: unset.

.PARAMETER MaxRuntimeSeconds
    Soft maximum runtime budget in seconds (minimum floor 30s; reserves 5s to print the verdict).
    Default: 180.

.PARAMETER QuietBanner
    Switch to suppress the top host/timestamp banner. Default: off. Used by Run-AllTriageChecks.ps1.

.PARAMETER OverrideWebRoots
    Optional comma-separated list of webroot directories to inspect INSTEAD of applicationHost.config
    and standard IIS defaults. Default: unset (used for testing or offline fixtures).

.PARAMETER OverrideApplicationHostConfig
    Optional path to an alternate applicationHost.config XML file. Default: unset (uses
    %SystemRoot%\System32\inetsrv\Config\applicationHost.config).

.PARAMETER SkipScheduledTasks
    Switch to skip Get-ScheduledTask enumeration (useful in restricted non-admin contexts or fast
    targeted unit tests). Default: off.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response
    run Check-MachineKeyAndPostEx.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR) (with -PriorExploitEvidence after a hit in Check 06)
    runscript -CloudFile="Check-MachineKeyAndPostEx.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z -PriorExploitEvidence"

.EXAMPLE
    # Local PowerShell
    .\Check-MachineKeyAndPostEx.ps1 -SinceDate 2026-12-08T00:00:00Z -PriorExploitEvidence
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string[]]$AdditionalWebRoots,
    [switch]$PriorExploitEvidence,
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 180,
    [switch]$QuietBanner,
    [string[]]$OverrideWebRoots,
    [string]$OverrideApplicationHostConfig,
    [switch]$SkipScheduledTasks
)

# Headless Live Response / Falcon RTR Safety Settings:
# Continue prevents non-terminating errors from aborting checks; SilentlyContinue
# suppresses CLIXML progress noise in headless RTR/LR terminals.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Why: Enforce a 30-second minimum floor on the wall-clock stopwatch so the script always exits cleanly within RTR/LR limits.
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

function Test-BudgetExceeded {
    <#
    .SYNOPSIS
        Checks whether the script has reached its soft runtime budget (leaving a small
        margin to print OverallVerdict and RecommendedAction cleanly).
    #>
    # Why: Leave 5 seconds at the end so final status, guidance, and optional JSON export complete cleanly.
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Step 1: Prepare ordered list and case-insensitive HashSet to deduplicate expanded paths.
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Step 2: Split comma-separated entries, trim quotes, expand %ENV% vars, and deduplicate.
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
    # Why: InvariantCulture + AssumeUniversal avoids locale-dependent date parsing issues across global Windows servers.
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
        # Step 1: Enforce size cap before loading XML config text into memory.
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -eq $fi -or $fi.Length -gt $MaxBytes) { return $null }
        # Step 2: Open with FileShare.ReadWrite and BOM auto-detection so locked IIS configs remain readable.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch {
        return $null
    } finally {
        # Step 3: Always release stream and file handles cleanly.
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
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
        # Step 1: Open read-only with FileShare.ReadWrite so loaded kernel drivers (*.sys) can be hashed safely.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        # Step 2: Compute lowercase SHA-256 hex digest without executing or loading the binary.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } catch {
        return $null
    } finally {
        # Step 3: Dispose crypto provider and file handle cleanly.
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
    # Step 1: Pass through empty/AutoGenerate placeholders directly since they contain no secret material.
    if ([string]::IsNullOrWhiteSpace($Value)) { return '[UNSET]' }
    if ($Value -match '(?i)AutoGenerate') { return $Value.Trim() }
    # Step 2: Hash any static key secret via SHA-256 and return ONLY the first 12 hex chars so live secrets never leak to console/SIEM/JSON.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value.Trim())
        $hex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
        return "[REDACTED-SHA256:$($hex.Substring(0, 12))]"
    } finally {
        $sha.Dispose()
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
    # Step 1: Resolve applicationHost.config path and initialize structured discovery object.
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($ConfigOverride)) {
        $ConfigOverride
    } else {
        Join-Path $env:SystemRoot 'System32\inetsrv\Config\applicationHost.config'
    }
    # Initialize structured return object for site webroots, log directories, and shared AppPool identities.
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
    # Step 2: Read applicationHost.config safely; record Exists/AccessDenied cleanly on failure.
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
        # Step 3: Parse XML and collect global siteDefaults log settings.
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

        # Step 4: Check for <httpLogging dontLog="true" /> anywhere in applicationHost.config.
        $dontLogNodes = $xml.SelectNodes('//httpLogging[@dontLog]')
        foreach ($dl in $dontLogNodes) {
            if ($dl.GetAttribute('dontLog') -ieq 'true') {
                $info.DontLogConfigured = $true
            }
        }

        # Step 5: Enumerate Application Pool identities to detect multiple pools sharing the same Windows account.
        # Why: Pools running under the same SpecificUser or built-in service account share HKCU\AutoGenKeyV4,
        # so simply creating a new AppPool under the same account does NOT rotate ASP.NET auto-generated keys.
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
        # Record any identity shared across more than one Application Pool.
        foreach ($kv in $identityCounts.GetEnumerator()) {
            if ($kv.Value -gt 1) {
                $info.SharedPoolIdentities.Add("$($kv.Key) ($($kv.Value) pools)")
            }
        }

        # Step 6: Extract every IIS site's log paths and physical virtualDirectory webroots.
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

                # Why: Collecting every virtualDirectory physicalPath ensures every site's web.config is audited for <machineKey>.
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
        # Why: Ignore malformed XML cleanly so caller falls back to default IIS webroot paths.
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
    # Why: Return a uniform result schema across all triage checks for console and JSON consumers.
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

    # Step 1: Detect execution privilege level (SYSTEM / Admin / Limited) for banner and JSON audit context.
    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    # Step 2: Print banner unless suppressed by -QuietBanner.
    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    # Step 3: Print verdict, coverage, bounded Why explanation, and plain-English Meaning.
    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

    # Step 4: Print bounded top non-benign evidence items when verdict is Probable or Positive.
    if ($Result.Status -ne 'Clear' -and $null -ne $Result.EvidenceItems -and $Result.EvidenceItems.Count -gt 0) {
        $interesting = @($Result.EvidenceItems | Where-Object {
            ($null -eq $_.Classification -or $_.Classification -ne 'Benign') -and
            ($null -eq $_.Type -or $_.Type -ne 'BenignInternalBackend')
        })
        if ($interesting.Count -gt 0) {
            Write-Output "  Top Evidence (showing $([Math]::Min($MaxEvidenceLines, $interesting.Count)) of $($interesting.Count)):"
            $shown = 0
            # Why: Format non-empty properties per item and cap values at 120 chars for concise LR/RTR output.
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

    # Step 5: Emit elapsed runtime seconds.
    Write-Output "ElapsedSeconds: $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"

    # Step 6: Optionally write full structured UTF-8 JSON report when -JsonOutPath is set (all keys stay redacted).
    if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
        try {
            $parentDir = Split-Path -Parent $JsonOutPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
            }
            # Build JSON envelope with host metadata and full redacted check evidence.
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
# STATIC THREAT-INTELLIGENCE SHA-256 CATALOG (278 VERIFIED MALWARE HASHES)
# ========================================================================
# What this table is:
#   An offline lookup dictionary mapping lowercase 64-char SHA-256 hashes of known NemesIIS
#   WinWatchdog BYOVD kernel drivers (HWAudioOs2Ec.sys, biontdrv.sys, BootRepair.sys,
#   WinRing0x64.sys), webshells, loaders, ransomware, RATs, and miners to source/family labels.
# Where the hashes come from:
#   Public advisories from Blackfish, Huntress, Elastic, SOCRadar, DFIR_Radar, Palo Alto Unit 42,
#   Acronis TRU, Arctic Wolf, Bitdefender, Symantec, Kagias, Sophos, Cisco Talos, Field Effect,
#   Ben Young, pseudosu, Divert, r3nzsec, watchTowr, and Lupovis.
# Why it is embedded inline:
#   Allows 100% standalone, offline System32\drivers\*.sys verification in Live Response / Falcon RTR.
$script:MaliciousSha256Catalog = @{
    '99e2740d5b3ce0b2d3b72e624530c20a48343333288eee41fa0cdd830abfefd9' = 'godpotato_loader.exe / NmsLoader [Loader] (Blackfish Security (Link 1))'
    'fb603f9e5a3031e03a857e80e410dd78eac34bc43cb0005db73d61b860a1d349' = 'yk_aio.dll / YK-Phoenix [Fileless-Rootkit-Miner] (Blackfish Security (Link 1))'
    '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a' = 'nms_stage.exe / NMS-Toolkit [Loader] (Huntress (Link 2))'
    '651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08' = 'payload.dat / Sorry-Ransomware [Ransomware] (Huntress (Link 2))'
    'f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd' = 'project.xml / Sorry-Ransomware [Ransomware] (Huntress (Link 2))'
    '79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d' = 'FileEncryptor20.dll / Sorry-Ransomware [Ransomware] (Huntress (Link 2))'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'GodPotato-NET4.exe / Potato-PrivEsc [PrivEsc] (Huntress (Link 2) / SOCRadar (Link 5) / Lupovis)'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe / FinalNimAgent [Backdoor] (Huntress (Link 2))'
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1 / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1 / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1 / ConPtyShell [ReverseShell] (Huntress (Link 2))'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'x.ps1 / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe / TdAgent-TDGate [Backdoor] (Huntress (Link 2))'
    '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9' = '1.ps1 / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'Wolf.aspx / Potato-PrivEsc [PrivEsc] (Huntress (Link 2))'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'f.bat / s.bat / NemesIIS-PostEx [Loader] (Huntress (Link 2))'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'tesst.json / XMRig-Miner [Cryptominer] (Huntress (Link 2))'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe / XMRig-Miner [Cryptominer] (Huntress (Link 2))'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe / XMRig-Miner [Cryptominer] (Huntress (Link 2))'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'agent-windows-stable / XMRig-Miner [Cryptominer] (Huntress (Link 2))'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'svchost.exe / XMRig-Miner [Cryptominer] (Huntress (Link 2))'
    'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636' = 'NemesIIS-PostEx [Payload] (Huntress CSV (Link 2))'
    'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410' = 'winhost.exe / WinHost-Campaign [Backdoor] (Elastic Security Labs (Link 11))'
    '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7' = 'dwrite.dll / WinWatchdog-BYOVD [DefenseEvasion] (Elastic (Link 11) / Kagias)'
    '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235' = 'agent.exe / WinHost-Campaign [Backdoor] (Elastic Security Labs (Link 11))'
    'b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f' = 'nxc.exe / NetExec-DualUse [PostEx-Tool] (Elastic Security Labs (Link 11))'
    'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec' = 'D1.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8' = 'C.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495' = 'D4.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1' = 'D3.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64' = 'D2.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363' = 'S2.exe / NemesIIS-PostEx [Payload] (Elastic Security Labs (Link 11))'
    'f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79' = 'sync_status.exe / SyncStatus-Loader [Fileless-Loader] (DFIR_Radar (Link 26) / SOCRadar (Link 5))'
    '162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d' = 'PrintSpoofer64.exe / PrintSpoofer [PrivEsc] (SOCRadar (Link 5) / Lupovis)'
    '86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    'b6d9d835f6ea5310e6c4d6766cead7645f87d07ea65050ac0e2ba9f5817321e7' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    'be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    'feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838' = 'NemesIIS-PostEx [Payload] (SOCRadar (Link 5))'
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx / NemesIIS-Webshell [Webshell] (Field Effect)'
    '6949b92235070c9d53afbd7fa8837592207ab4e7942687de3260f504a8817819' = 's.aspx / Potato-PrivEsc [PrivEsc] (Ben Young (benyoungnz))'
    'dba6791f415dade18738c9f5211ee8e3397ed601ddff13b65cd9270fe61200ec' = 'vnrr0x.aspx / Potato-PrivEsc [PrivEsc] (Ben Young (benyoungnz))'
    '23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432' = 'NEMESIIS_CORE.dll / NEMESIIS_CORE [IIS-Module-Backdoor] (Kagias / Broadcom Symantec)'
    '671726c4dadf7ed4630f5b68bd3b204e77d0208dc3b4a178994fba35f4c6cc8e' = 'NTS.PSRunner / NEMESIIS_CORE [IIS-Module-Backdoor] (Kagias)'
    '209bd3b57a87aa2adcfb17ad2d618c570b4a338c7b1b60176f1bd262425920c5' = 'Nx-zD / NemesIIS-Webshell [Webshell] (Kagias)'
    '1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c' = 'b.ps1 / Potato-PrivEsc [PrivEsc] (Kagias / Broadcom Symantec)'
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'Wmdrb / CobaltStrike [Loader] (Acronis TRU / Rapid7)'
    '475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db' = 'p214e94.ps1 / c2py [Backdoor] (Broadcom Symantec)'
    '6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5' = 'c2py_watch_4c8e5c05.ps1 / c2py [Backdoor] (Broadcom Symantec)'
    'ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37' = 'run_support.ps1 / c2py [Backdoor] (Broadcom Symantec)'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll / WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU / Kagias)'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp / WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU / Kagias)'
    'b07817461d31373220bec0465bd35b66c866237ad848152ae99b0f70dbb7fdef' = 'WinWatchdog-BYOVD [DefenseEvasion] (Kagias)'
    'd9907c8724c76d83253d7d4e24fbcbc6d873d3ecd19787e6747aba3d041a4b0e' = 'HWAudioOs2Ec.sys / WinWatchdog-BYOVD [DefenseEvasion] (Kagias / Acronis TRU)'
    '01dd912e28f8012c4aa11a9253285c58886547de8ffe465cea9a041bbc8cecc4' = 'biontdrv.sys / WinWatchdog-BYOVD [DefenseEvasion] (Kagias / Acronis TRU)'
    '5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946' = 'BootRepair.sys / WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU)'
    '70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64' = 'WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU)'
    'f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b' = 'WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU)'
    '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e' = 'v8agent.exe / FleetAgent-V8 [RAT] (Acronis TRU / Blackpoint / WithSecure)'
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'svchost.<5chars>.exe / Weaxor-Mallox [Ransomware] (Bitdefender Labs / Kagias)'
    '27bb1f59916d8688fa901a66a7b8ab6ed721456cdece7fb2c485db06be60bbfd' = 'Weaxor-Mallox [Ransomware] (Kagias)'
    '46c447852825f49b87f2334633d5d4473248184424a1ccb85f5eee9483182689' = 'Weaxor-Mallox [Ransomware] (Kagias)'
    '70d8275a4e3f8b3d99d3b3397d108087e96ac8902cc5eb6a75c05a0ea8ccd87d' = 'Weaxor-Mallox [Ransomware] (Kagias)'
    'c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe' = 'README.md / Sorry-Ransomware [Ransomware] (Palo Alto Unit 42)'
    'fdc48c1d1af08eda61ea3a34151c16d6d15772ea56dbea88567f6201454ec2ad' = 'r.ps1 / NMS1-Ransomware [Ransomware] (Divert Counter-Recon)'
    '6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5' = 'tdgate.exe / TdAgent-TDGate [Backdoor] (Kagias)'
    '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f' = 'nw2.exe / TdAgent-TDGate [Backdoor] (Arctic Wolf Labs / Kagias)'
    '60db43c2b735e6c9287eb11e2c2127f9873e7868754831e86388af1d76a9ea35' = 'tdgate_bootpool-v7.exe / TdAgent-TDGate [Backdoor] (Kagias)'
    '358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3' = 'stage1.txt / TdAgent-TDGate [Backdoor] (Arctic Wolf Labs)'
    'a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c' = 'x_fa37eeab7b.txt / TdAgent-TDGate [Backdoor] (Arctic Wolf Labs)'
    '405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306' = 'xt.txt / TdAgent-TDGate [Backdoor] (Arctic Wolf Labs)'
    '9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85' = '.X19841f-u / TdAgent-TDGate [Backdoor] (Arctic Wolf Labs)'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe / DSH-Implant [Backdoor] (Field Effect / Symantec / Kagias)'
    '02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7' = 'DSH-Implant [Backdoor] (Kagias)'
    '9d7e89002b02d1e235183a0c1956894301475f9094e4e9f65fb56b690d5b31b9' = 'DSH-Implant [Backdoor] (Kagias)'
    '09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe' = 'DSH-Implant [Backdoor] (Kagias)'
    '10c7282e532752ef9914d8d6d3ba4b7ad070a1a212914332c0e9c29f71df2392' = 'DSH-Implant [Backdoor] (Kagias)'
    '662d062a08f454955ae13557bd74e4dab423104757b03ba206097421e0304349' = 'DSH-Implant [Backdoor] (Kagias)'
    '7084b5fae414e06cd6f5e04d5793fd84375ae444623d5a3d83ccf2f596905200' = 'DSH-Implant [Backdoor] (Kagias)'
    '91a28e8c6ebf8ec31e49bb5ce175d81ed1e539dc37b54450f739a551c51b058b' = 'DSH-Implant [Backdoor] (Kagias)'
    'a0c7332672bf798d43c396d311b9bfc239871206ed0f42333b0abe3f91be36bf' = 'DSH-Implant [Backdoor] (Kagias)'
    'bca583bd862502c4840108c6f5e545a124972ec302e9a082ed25cbaf2cb5b6eb' = 'DSH-Implant [Backdoor] (Kagias)'
    '251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd' = 'DSH-Implant [Backdoor] (Kagias)'
    '28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9' = 'DSH-Implant [Backdoor] (Kagias)'
    '5a4deeaaf20897c1afa4404d9790db4ca57a81580db090bb0618c3b3152034a4' = 'DSH-Implant [Backdoor] (Kagias)'
    '8640260dadb3e5531dbb57033da69cf2c5af7351bfd758b34bbcdf5ffcba8fe3' = 'DSH-Implant [Backdoor] (Kagias)'
    'b54101adc58235c3b58330b9be2a54d1be3081586a3e676114142c27282be515' = 'DSH-Implant [Backdoor] (Kagias)'
    '6182af5049da253038d9fba57d4c5b9094a6d6c05726bfa34f9badc8331787ef' = 'DSH-Implant [Backdoor] (Kagias)'
    '75e2ed10afc31d1e88dae2d276aedbe667b41a9105611225c346c32bc453c3c5' = 'DSH-Implant [Backdoor] (Kagias)'
    '9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f' = 'DSH-Implant [Backdoor] (Kagias)'
    'ce1e0d82f14af85fa3a275a0391f77b60ec60aa22ca8cd60b9ab8bb57426ef22' = 'DSH-Implant [Backdoor] (Kagias)'
    '17e2311b8f60d40100fb4af4bf2593b696dbfea7239153296529c357ee11fa42' = 'PhotoFrame.scr / DSH-Implant [Backdoor] (Kagias)'
    '95e220897d59e4f5e2a2c66c5a38d5b9fff5ae3d14fd3e051f949a74193f7808' = 'PhotoFrame.scr / DSH-Implant [Backdoor] (Kagias)'
    '070c1897178bd72a8d1be97936d871cfc31168560b18df73451c226fe2afe2e3' = 'ReverseSOCKS5 [Tunneling] (Kagias)'
    '88e93161d166a8ea801c68cb9e9539faf5965e76fd0520b179f3e20ce85641f6' = 'ClickOnce-Downloader [Downloader] (Kagias)'
    '078ad2c349f6a2c86a0e9298eff890b08396848b0d525d9b9e415196d4e4b453' = 'ClickOnce-Downloader [Downloader] (Kagias)'
    'eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe' = 'potato-print.exe / Potato-PrivEsc [PrivEsc] (Kagias / Broadcom Symantec)'
    'f8fdc09c8f71936a0787f50a78dc60c5a4f20f48143ebaff94772dd62358654f' = 'potato-print-x86.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '41896ee19fcf61ba0c0d0b04e27e9bd1742567139f1536b5b460058061bd70b1' = 'potato-efs.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '77a30e91d45c03cf6e3ce19c98e0a8ceb2eb5577975a11312a2a9a15c38596ef' = 'potato-efs-x86.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '0fdf7b06ac2dc8d08268a83600f0bdf605b20e173b1a35a2f98189526ef0319d' = 'potato-orcb.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '6437ae016f4c10949e9111609c56390d04cda6adde7080732cf252e52d17f4ca' = 'potato-orcb-x86.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '6ccebd79320f20f0d1841c7b2661fc55f16be8dcc85e4d9f906fd3bc71def8dd' = 'jp64o.exe / Potato-PrivEsc [PrivEsc] (Kagias)'
    '725225fe02b687aa341f48fe3314f60e4e32b1e510c58b73da59a4ed54caf856' = 'spoolsvc.exe / NemesIIS-PostEx [Payload] (Kagias)'
    '7bec02187477fa1531efc89b73b47fb2346930687815a507d4192efa4f002884' = 'svcnet.exe / NemesIIS-PostEx [Payload] (Kagias)'
    '30d8a30a0a9606cf7b4813eed6ed7f7e031b899718f608194a0a90364caeff8f' = 'Chrome-2.exe / XMRig-Miner [Cryptominer] (pseudosu Honeypot)'
    'ecd9d40e1e5c688c10058c0ca0a08cf1e6678084813683032d29e869341c2f51' = 'Chrome-2.exe / XMRig-Miner [Cryptominer] (pseudosu Honeypot)'
    '56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666' = 'nvm.exe / NemesIIS-PostEx [Loader] (Bitdefender Labs)'
    '1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943' = 'v.exe / NemesIIS-PostEx [Loader] (Bitdefender Labs)'
    'bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d' = 'file.exe / NemesIIS-PostEx [Loader] (Bitdefender Labs)'
    'd245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08' = 'Chrome-111.exe / XMRig-Miner [Cryptominer] (Bitdefender Labs)'
    'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1' = 'wx.exe / XMRig-Miner [Cryptominer] (Acronis TRU)'
    'a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53' = 'p.ps1 / NemesIIS-Infostealer [CredentialAccess] (Acronis TRU)'
    'dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764' = 'NemesIIS-PostEx [Payload] (Broadcom Symantec)'
    '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511' = 'NemesIIS-PostEx [Payload] (SophosLabs CSV)'
    '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a' = 'NemesIIS-PostEx [Payload] (SophosLabs CSV)'
    '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903' = 'NemesIIS-PostEx [Payload] (SophosLabs CSV)'
    '8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304' = 'NemesIIS-PostEx [Payload] (SophosLabs CSV)'
    'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee' = 'NemesIIS-PostEx [Payload] (SophosLabs CSV)'
    'cbbead3b9a7ca5f38ef307b5d42a08cf5344b64f0a149d629b33a9be7fb484a1' = 'GS-Netcat [Tunneling] (SophosLabs CSV)'
    '252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541' = 'NemesIIS-PostEx [Payload] (Cisco Talos)'
    '2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef' = 'NemesIIS-PostEx [Payload] (Cisco Talos)'
    '74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09' = 'NemesIIS-PostEx [Payload] (Cisco Talos)'
    '8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4' = 'NemesIIS-PostEx [Payload] (Cisco Talos)'
    '6321a8427d5eaca75ebe1ec0ab67f7da5d547c3f06b094a09f15f6bce0d28286' = 'XMRig-Miner [Cryptominer] (Divert Counter-Recon)'
    '9a61586b5abb725285689e01c9b068ac8299510fd6cb3307f2634d89ba8cc08e' = 'mine.cmd / XMRig-Miner [Cryptominer] (Divert Counter-Recon)'
    '11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5' = 'WinRing0x64.sys / WinRing0-BYOVD [Cryptominer-Driver] (r3nzsec (Link 30) / WithSecure)'
    '62521ed82230a0ea3b995bd11719521e5bf17abb70f67a94d01fb638ab79ed45' = '1hu1.exe / Gh0st-RAT [RAT] (watchTowr Labs)'
    '581a0c3368a327af66becd559c2741d7ef92e9c52ace9526b8f2bc8867e9cb7d' = 'Online.dll / Gh0st-RAT [RAT] (watchTowr Labs)'
    '43acb92c5b662f95037a3fa7cfe5fb321c4907364e120b6e13e2ed42c024bd21' = 'inst178490.hta / XMRig-Miner [Cryptominer] (watchTowr Labs)'
    'b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe' = 'p.ps1 / NemesIIS-PostEx [Loader] (watchTowr Labs)'
    'e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea' = 'poc_nemesiis_rce.txt / NemesIIS-ExploitArtifact [Exploitation] (watchTowr Labs)'
    '0391933f6bfdb120518afdf9821b4400d7a1a8ff3062ebae004714a8c07f3c93' = 'default.aspx.d819a084.compiled / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '0e71a911e48a1ffcc9cec9360aec694ecfaab0334ce7a160087b2ddb93b0508e' = 'App_Web_default.aspx.d819a084.dll / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '88b08f341f2302607cc16f71cb6779b4094d2af693e2837e992e3238250b78c9' = 'default.aspx.26df4f68.compiled / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '189f357bbd2d63c055e3ecbf2c59a9e8037a68a703fe056de34a7e0b210b0ac6' = 'App_Web_default.aspx.26df4f68.dll / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '66c870377151dd55c26508e949663dec1841185fa13151c58b70ef6ae0bb713e' = 'default.aspx.cb5ab1b5.compiled / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '58e485b4cec9f6b78ff7956f5caf895a4be458f49f3bf616ac922f8e15d1694b' = 'App_Web_default.aspx.cb5ab1b5.dll / Potato-PrivEsc [PrivEsc] (watchTowr Labs)'
    '10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c' = 'ayalwt.dll / NppSideLoad-Backdoor [Backdoor] (Lupovis Insights)'
    'f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476' = 'kjdaajlxp.dll / NppSideLoad-Backdoor [Backdoor] (Lupovis Insights)'
    '87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429' = 'axfyti.dll / NppSideLoad-Backdoor [Backdoor] (Lupovis Insights)'
    '2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527' = 'npp.nzp / NppSideLoad-Backdoor [Backdoor] (Lupovis Insights)'
    'd9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc' = 'agent.exe / WinHost-Campaign [Backdoor] (Lupovis Insights)'
    '54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009' = 'winaie.msi / WinHost-Campaign [Backdoor] (Lupovis Insights)'
    '257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90' = 'gp2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5' = 'ps2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c' = 'ps64j.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '0f56c703e9b7ddeb90646927bac05a5c6d95308c8e13b88e5d4f4b572423e036' = 'JuicyPotato.exe / JuicyPotato [PrivEsc] (Lupovis)'
    '94795fd89366e01bd6ce6471ff27c3782e2e16377a848426cf0b2e6baee9449b' = 'mimikatz.exe (x86) / Mimikatz [CredentialAccess] (Lupovis)'
    '61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1' = 'mimikatz.exe (x64) / Mimikatz [CredentialAccess] (Lupovis)'
    'cc585d962904351ce1d92195b0fc79034dc3b13144f7c7ff24cd9f768b25e9ef' = 'mimilove.exe / Mimilove [CredentialAccess] (Lupovis)'
    'aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1' = 'Rubeus.exe / Rubeus [CredentialAccess] (Lupovis)'
    'e788f829b1a0141a488afb5f82b94f13035623609ca3b83f0c6985919cd9e83b' = 'chisel.exe / Chisel-DualUse [Tunneling] (Lupovis)'
    '9eaab1c17b7b09aea509cc59904848cf976e80bce66dcb61f650da95d585dd6e' = 'rsocks.exe / RSocks [Tunneling] (Lupovis)'
    '7c62121218dd9b40e1ff00c91ec606d04d2ac5a0e54d8b8d2480afd7027fc1a7' = 'gp2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'c07791ad98993d0422a8ac28bd61cff44181d46d13730dd73159c959126af61b' = 'SharpEfsPotato.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '78d80338245ecb35c923d473ebec0ceb87beeeec8d1d1664a5ccede37d95140a' = 'SweetPotato.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '8048bfb0dfc79292a5c5ab2176e1058de4edc64c8f1950611e3b03c008a0b405' = 'ps2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '6834da55663dc125add9749f8e25320dd639b4e4d4a21d92b5e0b7bf641036d3' = 'ps3.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'c84734bffd52a216f5f057b8d860f215d834e2bedd57385e127f30015cf0e1f2' = 'ps_small.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '32ccaf612205bcedef83c7c8ebe42d81a8b0bac1575cc7e415ee3fad2871eafe' = 'psc64.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '439fe9fdd4348a0ad70a3c796e4628d64650cac33abe83395d28f1dd7b230113' = 'psx.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'f95c4e3b5ad0582200e50de8e26dff96b73ee7cd05f81a3c356a8c98e850b6c6' = 'psx.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    '1c79f157538f790db2de6b58aa8dbc0152320bcb344a510bf94b8b2cb80f6f69' = 'psx2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'fd3e82c1f636ce852fef21534957cb618dc28184383268cc8e233639e1b42263' = 'sp64.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'aec01f4ca72e85a9d78c2e0ad5ef37f0a6f201d9c9dcef265971a890cd41653b' = 'spx.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'ddb79c165a61345d31f83f60bbd0cc427fc07fdd3f97c1f8276aeb8cacec154c' = 'spx2.exe / Potato-PrivEsc [PrivEsc] (Lupovis Insights)'
    'c48cf8d63448ec331dcc896fcb20279cc726eb953e2b3bc5b7e4d22f49202793' = 'a2.exe / NemesIIS-PostEx [Payload] (Lupovis Insights)'
    '8217f4ada53b10e34de0562bdff2f83c3828c93f877700ed98e941a44214f611' = 'hello.exe / NemesIIS-PostEx [Payload] (Lupovis Insights)'
    'ddc99bfaa1b4ab211a6994ed342cd71104caa21a263d1dd2d73fb5f90387e812' = 'hi.exe / NemesIIS-PostEx [Payload] (Lupovis Insights)'
    '5866f75eeba6aece778c04d0517264515d7cdb9c1add0dc5bfd27db1eb1aba06' = 'hx.exe / NemesIIS-PostEx [Payload] (Lupovis Insights)'
    'b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a' = 'NemesIIS-PostEx [Payload] (Cisco Talos (via orjanj))'
    'ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '1f9c4147e4f47efd381759bed6b84b9d058936a0e2d07846f3264837cc1d5b0f' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    'c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '1f017b6c26ffc10fc4dba80fd1156573d280c58bcb1f618a47a5f5c4b6eee6e2' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '66b1bb67e80b9db55f091d56f42c6e4b3c6886e928cb12a9e1f98730756c1c3a' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '3268f269371a81dbdce8c4eedffd8817c1ec2eadec9ba4ab043cb779c2f8a5d2' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    'b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    'f35d2a1468370ecc8700cca8f11d5dfd5390bed98c7cd4b0b8373f6aef3cfee2' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1' = 'NemesIIS-PostEx [Payload] (SOCRadar IOC Radar (via orjanj))'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'svchost.exe / AliyunOSS-Dropper [Payload] (Huntress CSV (Link 2))'
    'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579' = 'avkiller_2d.zip / WinWatchdog-BYOVD [DefenseEvasion] (Acronis TRU / Blackpoint / Kagias)'
    '6c8283c90b6068640eb0aa78044111533230bfcc90ba76b66df6e405cc0688e7' = 'lake / XMRig-Linux [Cryptominer] (pseudosu Honeypot)'
    '97df43a96db6a2c89d32a77cb11b7e6064bbca55fc604e33eafd613c7b4f2618' = 'node-kit-selfbuild.tar.gz / XMRig-Linux [Cryptominer] (pseudosu Honeypot)'
    '983b5df917cd8df18f1ddc42c2c3c12d19b32b03517728b124fb4fee4de981cf' = 'server / XMRig-Linux-Worm [Cryptominer] (pseudosu Honeypot)'
    '7779a06cd273603189ad65c28c200f792dda613c059d12a9741452007ef50ac1' = 'App_Web_default.aspx.*.dll / NemesIIS-ExploitArtifact [Exploitation] (HarfangLab TRR261201)'
    '85345f821a7f14fc0e1860daa2342755608a4db2a5c951f4b07d9246a90098e1' = 'App_Web_default.aspx.*.dll / NemesIIS-ExploitArtifact [Exploitation] (HarfangLab TRR261201)'
    '4d87be1ef0b2d4e54b5cb54a096c2825f1aac298b149787bb2ca8d8151354a62' = 'win_upd.aspx / NemesIIS-Webshell [Webshell] (HarfangLab TRR261201)'
    '032f0e33f988fd5040cbfeff9940f8e28c516925ebe92ae2cc2a4df966c9a823' = 'decoy PNG (win_upd.aspx) / NemesIIS-Webshell [Webshell] (HarfangLab TRR261201)'
    'a653e72320c11f5f1022c54ec9428fa8003fefbd787ed193da19cee741dc8e92' = 'install.ps1 / XMRig-Miner [Cryptominer] (HarfangLab TRR261201)'
    '0fe8837a782e4bd6aa4e54dc1e257cf24de3d1df1aea082f6f8f0a621792190a' = 'p-19.ps1 / NemesIIS-CredStealer [CredentialAccess] (HarfangLab TRR261201)'
    '7fa20980ca4f347dd9eed3c34fd2d42cca60dc609196634d2f9868349d189fef' = 'credscan6.ps1 / NemesIIS-CredStealer [CredentialAccess] (HarfangLab TRR261201)'
    '473d5386e2b6e22a2d718460dbcb33ae2b58e59864a7d2bec672be3d1f2fd2cf' = 'nc.ps1 / NemesIIS-CredStealer [CredentialAccess] (HarfangLab TRR261201 / Lupovis)'
    '52aaa217469abbaa7c3bf1e142bc96b03c54e69a1bc575b5cb80af8e0a3bb9c6' = 'nc.ps1 (variant) / NemesIIS-CredStealer [CredentialAccess] (HarfangLab TRR261201)'
    'd7a626dcd4a3ccfc0ab8ed4823d734731ed0578663b25130f65c50d9af6bdddc' = 'svchost.exe (nmdl) / nmdl-Dropper [Backdoor] (HarfangLab TRR261201)'
    '15b6d510237820ef2dc5ceb250f1889d6064c797460f2b84554fa8d62599aaeb' = 'vmware.exe / hcons-agent [Backdoor] (HarfangLab TRR261201)'
    '0b197845e99680fea65f703410a63b44dfee66341ca3ee240127f6d6ce27c2dc' = 's5b.dll / nso_s5b.dll / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    '768c0cdbdeb30c0a261eabee8286fc673a6852d18ac920bc77b0eba2c54e5075' = 's.dll / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    '9bbe13477917de0d3dcc1df205f8b0e02dc718c352535782ab0eff4e4cad5364' = 'nso_s2.dll / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    '9448ecdf33ee8eec45a7f9b77419d33fc26bede73a0e91202767f4968584e6dd' = 'nso_s4.dll / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    '8f5017d7ef7275b104eb17feb92a83b93ca3fb2288541e4489fa8e03211c12e7' = 'nso_s5.dll / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    'bc732ce1f66a627dc1f8c65e31e5bb032986694938a312171de3a1594af3246c' = 'cs26.exe / SOCRadar-Campaign [Backdoor] (SOCRadar Global Campaign)'
    'e6c868b117119c29beb7d369093f8ee9690efacba12a8f666cdc139ca757ef9c' = 'gh/x.bin / NemesIIS-PostEx [Payload] (SOCRadar Global Campaign)'
    '9e684735a1345c850383abfafd7856d76ae00b0cc115b54e0e6a712a39bc41ab' = 'vcshell.jsp / NemesIIS-Webshell [Webshell] (SOCRadar Global Campaign)'
    'e899643cefefa49c8f330231789a5372e4a0df767f4d080d00b6fdbe2df5a85f' = 'PrintSpoofer (custom build) / Potato-PrivEsc [PrivEsc] (SOCRadar US-Gov Report)'
    '00f186ee65275a66cd079f4e887f557bedee2898cc7efc5840c62f7bd077557c' = 'CoercedPotato (custom build) / Potato-PrivEsc [PrivEsc] (SOCRadar US-Gov Report)'
    'd41acb9630a515b755b0bd6d4206c918ac701d14f8ed506f253a3aa0a669bb15' = 'w01cf.exe / XMRig-Miner [Cryptominer] (Acronis TRU)'
    'df5468167984d614cec6098674b7605c0fd19d6028c932d1565e2d13392a63b5' = 'exi6jlu.exe / NemesIIS-Webshell [Webshell] (Acronis TRU)'
    '4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918' = 'svhost.exe / NemesIIS-RAT [RAT] (N-able)'
    'b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7' = 'unpacked RAT / NemesIIS-RAT [RAT] (N-able)'
    '0736c6871a9076b9efedb334fb7786aa34cb0d598667703e3fe680c21e30b925' = 'C:\Windows\Temp\svchost.exe / XMRig-Miner [Cryptominer] (HoneyLabs)'
    'ad90a97ca1a0e3dbd12fb7ef43447904982168fc577dbc08fa466fabe97cfe17' = 'WebGrease.Ext.dll / WebGrease-IISModule [IIS-Module-Backdoor] (HoneyLabs)'
    '27b17a1ebe7ce651ece0cb3a4992c8e696e0d83703613adb97f9b1446bd65768' = 'grs.exe / NemesIIS-PostEx [Payload] (Cynet)'
    '3203fba3bb9aae8e212b10dd67e6b03f1643ca4b27e6d4d16218a8f741ae0f3a' = 'w<8hex>.aspx / NemesIIS-Webshell [Webshell] (Field Effect)'
    'cbb8f8a2d15268bd0cea5221e2c11994082ea1d2af7845b4dd58c51728bd6e7b' = 'nx.aspx / NemesIIS-Webshell [Webshell] (axoncs/IIS2heal)'
    '086d7b92d671477b7709503766317e2e0b12da0b7adb4bad25d3b3c846717185' = 'qqrlcgtqn.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '182939c98c2e9935983337644258afdb7b642c9ec748133ba52b21df2b9be0e3' = 'cqpuzhnpd.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '49093502e06909a7cfe6a5a8ffabc6bf52172761746ca73d5f5ffe7512fad725' = 'eiasic.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '518b9c89cddc3f92da9006b132cb1eb19c7fb72a56550e7333376277390f5f3d' = 'adlteonk.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '5a1874d94041552a99046c62cb8407c30f1cbe4469580ea16676a267e9b144ca' = 'xwfhdw.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '7e5bed435a297f46da9ec3e8976d6766e5c6788859f866ddfe2210f759bff047' = 'bkjbagac.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '7fa88474ee960b25aa000dfebcce251dfbbdfc9d9eda7c0723a07811b27b6a6c' = 'wvqvtctn.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '8511960048cf7e2b6fafe45bcdbbeecd3a451306d2a2a85e81ceabe2d552e97e' = 'dhrqevi.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'ba1be66000748db338caefa0f4f7cc6c610bab5cf6737d2f915fbbd558669a2f' = 'bdxjvpxy.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'd1172a3da580930fd328cdf70a8b0ea9dbb2e0755b8d2487efc7a709373f8561' = 'yyyhucsco.dll / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '1867824ba78ae30169a1c6b6a63f1bfb346b29702656966bdb83f2a5d28ab290' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '3f8a774b8b71f63d3efb32197e9f72b9acc7f48df071a4cf8b567ae8df551b86' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'c678de40637148a09d029194c526736d1c55daff53c2f47efef0c738fa02b5b7' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '63e67dced45a7af0c29fbf5b06cd245889f5d340e28a38391d74aa513d4f8d87' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '1116d34b77b7e753e1ca6a7a1f16db8fcf276629a9e299ea7024d8456adc0671' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '96dd1fe62f6ccfe08fffd006feb19b094d15accbdb4c8453d717cdd901e01fb8' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'f3e38ee93a5ecf57e48b99f16e708c5384fdcf90187e2c438c6fd7f88a24d294' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '2454f1fcafca5b38e6429beb94aa51237d1177c6b356d504d92c79292ee15087' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '52a9891b5029e5b8ad3c500ccc69c75b231c544952bebe5fb243ea36acab99bc' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '3701a0e400d0965d42a1199fed6b00577be27d3bdeb9fda3c962b4a052dfff14' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'f3bfd83b6caa25c1261c261ee1577d01ab7f3e09ba09ebe655594ef4fc2d3349' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '209799e5ea9e648cca3b492e7db411bfb48a0c5fdc382b9c349f477f80971c15' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'e8d2390ee83130c84153afada493cd9592b2509a52aa7aa5ca5acd59067f8810' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    '5295a4cf515ee46e24e7ca7df994eaa86231c33381725fbcbd008f0190429437' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'cd37c178c5991c600d38a7c2594aa6fd1b627f32c745b1f9df3a12c5a00b228b' = 'portable-npp-agent.zip / NppSideLoad-Backdoor [Backdoor] (Divert Cloud)'
    'ccdd6408412dbe80af9e0303f6581b16eebd485a26ec6da03479a8f7c636805d' = 'xmrig.zip / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'e6cddeb94f691b71d8f692f9f720de9539c897c296c1a9010400cdea57c22ef2' = 'agent.ps1 / NemesIIS-RAT [RAT] (Divert Cloud)'
    'bfb6d3273f697e229b81a6accb3b8c69a314818af84975eacf5f296e8448b73a' = 'agent_template.ps1 / NemesIIS-PostEx [Loader] (Divert Cloud)'
    '89c54ed7648ebb8190d36d2df8dfb1de65a9ddab8969b0d725b28e9778b60037' = 'agent_rendered.ps1 / NemesIIS-PostEx [Loader] (Divert Cloud)'
    '00b409c0a3389e81e31a7c884aa3c7d25c4c1f1e30360202d7b812e5bc611180' = 'k.ps1 / NemesIIS-PostEx [Loader] (Divert Cloud)'
    'ad1f5b6624fe04479689bc6ce15da417bd13e041680250d70fb4fdb8e42537be' = 'deploy_v1_encoded.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'bba8d18534e4cad608e5829147b5f812b3fd5beae14b269193bf23b108a0ef80' = 'deploy_v1_layer1.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    '0fcb183f849153074e322a4a0b09541aea0750776daa2584d35a9c5b0a9b6555' = 'deploy_v1_layer2.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'd6c0946e83ac2cefb3ffaefa187a04a6e489943ce2c08c2642458a96165882df' = 'deploy_v2_encoded.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'a2b8a0d3d11362077fea08f80b980039e8e06df097e935df092960e234342f7d' = 'deploy_v2_layer1.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'd4ec8a7af93157c2a8f0384d11386f08da0dee1f4a1c0f57c4412878a4ab675f' = 'deploy_v2_layer2.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    '3d2b998cf255936a7343af54e738f4c7d092748ddc4af5f4a906c33dfa9048aa' = 'deploy_v3_encoded.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'e87186bb1e89d91c81aec244be788d3d6eae229253c8a8b74d53d6c1e2d86d98' = 'deploy_v3_layer1.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    '5eb64279ba6f6f96e7466899f46eccc01b7256baf5c6d6f9ecddeed87774914e' = 'deploy_v3_layer2.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'f67a53d7c926f1f83ef65f4944a74750c8c57279676d3eeea806e8880ca49503' = 'deploy_v4_encoded.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    '19cbb2c2f460fcf92bfcdea9c8a9c980fb6167335cbb537165858e0ce27c08f1' = 'deploy_v4_layer1.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'c158364dc702e4b93c61525cd41e0b79b2d85179e3e2d916eb65a95c364d3f0a' = 'deploy_v4_layer2.ps1 / XMRig-Miner [Cryptominer] (Divert Cloud)'
    'd9f305c22d7e20373a1b8e92a21684a31118c01935349b9922b6a6abb9158653' = 'data.js / Potato-PrivEsc [Loader] (LevelBlue Link 32 / Huntress Link 2)'
    '3ad0699cb0dfab2bc009ba51e549c9a842c4cefca570274cc91c8c43198b6b23' = 'default.aspx / NemesIIS-Webshell [Webshell] (ThruntingLabs Link 34)'
    '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' = 'zoom.exe / WinWatchdog-BYOVD [Sideloader] (InfoGuard Link 35)'
    '838cb370182a70ef4e9d118224a400481eb12374643043ff0545a20704f5a078' = 'hcs.exe / DCOMPotato [Potato-PrivEsc] (LevelBlue Link 32)'
    '0cfb895c23131d48dfa79fc7f08219785ce9d23cfcd05d7373cbfd7d5c1a6975' = 'app_web.dll / NemesIIS-ModuleBackdoor [IIS-Module-Backdoor] (LevelBlue Link 32)'
    '772d781f5ece480ff0eaf3cfd4cda53e068c852a1e1be0f401519ab5b7c0d4b4' = 'phase2.ps1 / NemesIIS-PostEx [Loader] (LevelBlue Link 32)'
    '67efd79e09dd699ffadb84627ed4441425167b6427e4aa9b31e4250ffde7812d' = 'sync.ps1 / NemesIIS-PostEx [Loader] (LevelBlue Link 32)'
    '14fde1b09e02dc2855a4f8e94ca76ee12c3be73628dff02b49209759a4508813' = 'admin.png / Potato-PrivEsc [Loader] (LevelBlue Link 32)'
    '001ba35a3184e2e7db516600abea476463b529232d1c5d8409210a0e59bc6c43' = 'gswin64c.exe / GhostScript-Exploit [Loader] (LevelBlue Link 32)'
    'ae79487397b2ef5494845ffc7565ba6e7a2808a90870a4476df502dc2b607ee7' = 'gsdll64.dll / GhostScript-Exploit [Loader] (LevelBlue Link 32)'
    'de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728' = 'EdgeComponentStaging py / NemesIIS-PythonBackdoor [Backdoor] (LevelBlue Link 32)'
    'e5eb1d4501f71542be0e3b44df69d5c71b3e605e9bcad5a19daa1a39615e749a' = 'agent.js / MinerMonitor [Cryptominer] (LevelBlue Link 32)'
    'f405a2ba7d58055eb7ee0ae8f355d90df9fae52f358392f56efe317ec6569895' = 'miner-agent.zip / MinerMonitor [Loader] (LevelBlue Link 32)'
    '9ec09a8c86c5a77e306abd1000bdfd3297e6b4efe54b7f24d21a0736da102d49' = 'nashorn-rs / Nashorn-ReverseShell [Backdoor] (LevelBlue Link 32)'
}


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
    # Step 1: Initialize evidence and verdict accumulators.
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $coverage = 'Verified'

    # Step 2: Build the list of .NET Framework and site config files eligible to contain <machineKey>.
    # Why: Per IIS/ASP.NET schema (allowDefinition="MachineToApplication"), <machineKey> lives in
    # machine.config, Framework web.config, or site web.config (NOT applicationHost.config).
    $configPaths = New-Object 'System.Collections.Generic.List[string]'
    # Queue all 32-bit and 64-bit .NET Framework v4 and v2 machine.config / web.config files.
    foreach ($fwRel in @(
        'Microsoft.NET\Framework64\v4.0.30319\Config\web.config',
        'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config',
        'Microsoft.NET\Framework\v4.0.30319\Config\web.config',
        'Microsoft.NET\Framework\v4.0.30319\Config\machine.config',
        # Also cover legacy .NET Framework 2.0/3.5 64-bit and 32-bit configs if installed.
        'Microsoft.NET\Framework64\v2.0.50727\Config\web.config',
        'Microsoft.NET\Framework64\v2.0.50727\Config\machine.config',
        'Microsoft.NET\Framework\v2.0.50727\Config\web.config',
        'Microsoft.NET\Framework\v2.0.50727\Config\machine.config'
    )) {
        $p = Join-Path $env:SystemRoot $fwRel
        if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $configPaths.Add($p) }
    }
    # Add each discovered IIS site's web.config file if present on disk.
    foreach ($wr in $WebRoots) {
        $wc = Join-Path $wr 'web.config'
        if (Test-Path -LiteralPath $wc -ErrorAction SilentlyContinue) { $configPaths.Add($wc) }
    }

    $explicitKeysFound = New-Object 'System.Collections.Generic.List[string]'
    $weakConfigFound = New-Object 'System.Collections.Generic.List[string]'
    $viewStateEncryptionAlways = $false

    # Step 2a: Parse each .NET config XML safely, follow any external configSource, and redact key secrets.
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
                # Why: Web farms often store <machineKey> in an external XML file via configSource="...".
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
                # Step 2b: Extract attributes and immediately redact validationKey/decryptionKey to 12-char SHA-256 prefixes.
                $vk = [string]$targetNode.GetAttribute('validationKey')
                $dk = [string]$targetNode.GetAttribute('decryptionKey')
                $valAlg = [string]$targetNode.GetAttribute('validation')
                $decAlg = [string]$targetNode.GetAttribute('decryption')

                $vkRedacted = Get-RedactedKeyFingerprint -Value $vk
                $dkRedacted = Get-RedactedKeyFingerprint -Value $dk

                # Flag explicit static keys (informational unless PriorExploitEvidence is set) and legacy weak crypto algorithms.
                if (-not [string]::IsNullOrWhiteSpace($vk) -and $vk -notmatch '(?i)AutoGenerate') {
                    $explicitKeysFound.Add("$sourceFile (validationKey=$vkRedacted, decryptionKey=$dkRedacted)")
                    $evidence.Add([PSCustomObject]@{ Type = 'ExplicitMachineKey'; File = $sourceFile; ValidationKey = $vkRedacted; DecryptionKey = $dkRedacted; ValidationAlg = $valAlg; DecryptionAlg = $decAlg })
                }
                if ($valAlg -match '^(?i)(MD5|SHA1)$' -or $decAlg -match '^(?i)(DES|3DES)$') {
                    $weakConfigFound.Add("$sourceFile uses weak algorithm (validation=$valAlg, decryption=$decAlg)")
                }
            }

            # Step 2c: Check <pages> settings for disabled ViewState MAC (critical ViewState forgery weakness) and encryption mode.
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

    # Step 2d: Record shared AppPool identities (if any) as evidence so analysts know HKCU\AutoGenKeyV4 is shared across pools.
    if ($AppHostInfo.SharedPoolIdentities.Count -gt 0) {
        $evidence.Add([PSCustomObject]@{ Type = 'SharedPoolIdentities'; Pools = ($AppHostInfo.SharedPoolIdentities -join '; ') })
    }

    # Step 2e: Check registry override AspNetEnforceViewStateMac=0 (which silently weakens ViewState protection host-wide).
    try {
        $enforce = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319' -Name 'AspNetEnforceViewStateMac' -ErrorAction SilentlyContinue
        if ($null -ne $enforce -and $enforce.AspNetEnforceViewStateMac -eq 0) {
            $weakConfigFound.Add('HKLM\...\v4.0.30319\AspNetEnforceViewStateMac=0')
        }
    } catch {}

    # Step 2f: Count HKLM AutoGenKeys subkeys and loaded HKEY_USERS AutoGenKeyV4 presence (metadata count only; never reads key bytes).
    $autoGenKeyCount = 0
    foreach ($agPath in @(
        'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
    )) {
        # Count per-SID AutoGenKeys subkeys under both 64-bit and 32-bit HKLM views.
        try {
            if (Test-Path -LiteralPath $agPath -ErrorAction SilentlyContinue) {
                $subs = Get-ChildItem -LiteralPath $agPath -ErrorAction SilentlyContinue
                $autoGenKeyCount += @($subs).Count
            }
        } catch {}
    }
    try {
        # Why: AppPools with LoadUserProfile=true store auto-generated keys under their loaded HKEY_USERS hive.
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

    # Step 2g: Check existence (boolean Test-Path ONLY) of the LSA AutoGenKeys key when already running as SYSTEM.
    # Why: Never reads secret data or touches lsass.exe; skipped completely for Admin/Limited users to avoid EDR noise.
    $lsaAutoGenNote = 'L$ASP.NETAutoGenKeysV4 LSA secret requires SYSTEM context (not checked)'
    try {
        $currSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($currSid -eq 'S-1-5-18') {
            $lsaPath = 'HKLM:\SECURITY\Policy\Secrets\L$ASP.NETAutoGenKeysV44.0.30319.0'
            $lsaExists = Test-Path -LiteralPath $lsaPath -ErrorAction SilentlyContinue
            $lsaAutoGenNote = "L`$ASP.NETAutoGenKeysV4 present=$lsaExists"
        }
    } catch {}

    # Step 2h: Probe RSA MachineKeys folder accessibility safely (1 entry only; catches strict ACLs without erroring).
    try {
        $rsaDir = Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys'
        if (Test-Path -LiteralPath $rsaDir -ErrorAction SilentlyContinue) {
            $null = Get-ChildItem -LiteralPath $rsaDir -ErrorAction Stop | Select-Object -First 1
        }
    } catch [System.UnauthorizedAccessException] {
        # Why: Restricted ACLs on MachineKeys are normal for non-SYSTEM contexts and never indicate an error.
    } catch {}

    # Step 3: Walk live w3wp.exe process trees via iterative BFS (up to depth 6) using read-only Win32_Process metadata.
    # Why: Multi-level BFS catches webshell -> cmd -> powershell -> certutil/key-harvester chains without opening process memory.
    # Why fallback on 0 rows (F18): Restricted CIM contexts can deny Win32_Process silently; fall back to Get-Process
    # and set Coverage='Partial' with an explicit note so missing parent/cmdline telemetry is never reported as Verified.
    $w3wpRunning = $false
    $cimProcNote = ''
    $allProcs = @()
    try {
        $allProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    } catch {
        $allProcs = @()
    }
    if ($allProcs.Count -eq 0) {
        $coverage = 'Partial'
        $cimProcNote = ' Win32_Process CIM query returned 0 rows/denied (fell back to Get-Process; w3wp descendant BFS and command-line inspection unavailable).'
        try {
            $gpList = Get-Process -ErrorAction SilentlyContinue
            foreach ($gp in $gpList) {
                if ($gp.ProcessName -ieq 'w3wp') { $w3wpRunning = $true; break }
            }
        } catch {}
    } else {
        try {
            $byParent = @{}
            $queue = New-Object 'System.Collections.Generic.Queue[object]'
            $visitedPids = New-Object 'System.Collections.Generic.HashSet[int]'

            # Step 3a: Index all running processes by ParentProcessId and seed the BFS queue with every w3wp.exe worker.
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

            # Step 3b: Traverse children/descendants up to depth 6 and flag active shell spawns or machineKey/IMDS harvesters.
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
                    # Flag direct w3wp.exe children matching common attacker shells/LOLBins (excluding benign whoami /priv health checks).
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
            # Step 3c: Detect WmiPrvSE.exe spawning notepad++.exe (documented Field Effect NemesIIS WMI/DLL-sideloading TTP).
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
    }

    # Step 4: Inspect Scheduled Tasks for known NemesIIS persistence task names, paths, or Temp/ProgramData actions.
    if (-not $SkipTasks) {
        try {
            $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue
            # Check task names, \DeviceHealth\ folder, and Temp/ProgramData/Public execution paths.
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

    # Step 5: Inspect HKLM and HKCU Run keys for known NemesIIS persistence values (WinHost, WinNetCacheSvc).
    foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
        try {
            if (Test-Path -LiteralPath $rk -ErrorAction SilentlyContinue) {
                $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
                # Escalate immediately if either known NemesIIS Run persistence value exists.
                foreach ($runName in @('WinHost', 'WinNetCacheSvc')) {
                    if ($null -ne $props.$runName) {
                        $positives.Add("Registry Run key '$runName' found in $rk -> $($props.$runName)")
                        $evidence.Add([PSCustomObject]@{ Type = 'RunKey'; Key = $rk; Name = $runName; Value = [string]$props.$runName })
                    }
                }
            }
        } catch {}
    }

    # Step 6: Check System32\drivers for known NemesIIS WinWatchdog BYOVD kernel drivers and hash all *.sys drivers (<= 20 MB).
    $drvRoot = Join-Path $env:SystemRoot 'System32\drivers'
    $knownByovdNames = @('HWAudioOs2Ec.sys', 'biontdrv.sys', 'BootRepair.sys', 'WinRing0x64.sys')
    $checkedDrvNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    # Step 6a: Check known BYOVD driver filenames first with special anti-FP handling for legitimate pre-Dec-8 WinRing0x64.sys.
    foreach ($drvName in $knownByovdNames) {
        [void]$checkedDrvNames.Add($drvName)
        $drvPath = Join-Path $drvRoot $drvName
        if (Test-Path -LiteralPath $drvPath -ErrorAction SilentlyContinue) {
            $dsha = Get-SafeFileSha256 -Path $drvPath
            if ($null -ne $dsha -and $script:MaliciousSha256Catalog.ContainsKey($dsha)) {
                $positives.Add("WinWatchdog BYOVD driver in System32\drivers: $drvPath [$dsha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriver'; Path = $drvPath; SHA256 = $dsha })
            } elseif ($drvName -ieq 'WinRing0x64.sys') {
                # Why: WinRing0x64.sys ships with legitimate hardware-monitoring/RGB tools; only escalate if dropped on/after SinceUtc or unsigned.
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
                # Any other known NemesIIS BYOVD filename without a catalog hash match still rates Probable for review.
                $probables.Add("Suspicious BYOVD driver candidate in System32\drivers: $drvPath [$dsha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriver'; Path = $drvPath; SHA256 = $dsha })
            }
        }
    }
    # Step 6b: Hash all remaining System32\drivers\*.sys files (<= 20 MB) to catch renamed BYOVD drivers by SHA-256.
    if (Test-Path -LiteralPath $drvRoot -ErrorAction SilentlyContinue) {
        try {
            $sysFiles = Get-ChildItem -LiteralPath $drvRoot -Filter '*.sys' -File -ErrorAction SilentlyContinue
            foreach ($sf in $sysFiles) {
                if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
                if ($checkedDrvNames.Contains($sf.Name) -or $sf.Length -gt 20971520) { continue }
                # Compute read-only SHA-256 and match against the 278-hash NemesIIS malware catalog.
                $dsha = Get-SafeFileSha256 -Path $sf.FullName
                if ($null -ne $dsha -and $script:MaliciousSha256Catalog.ContainsKey($dsha)) {
                    $positives.Add("Known malicious/BYOVD driver hash in System32\drivers: $($sf.FullName) [$dsha]")
                    $evidence.Add([PSCustomObject]@{ Type = 'ByovdDriverHash'; Path = $sf.FullName; SHA256 = $dsha })
                }
            }
        } catch {}
    }

    # Step 7: Check local Windows accounts (read-only) for NemesIIS backdoor usernames (nmsadm, svc_iis*, svc32, system32).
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

    # Step 8: Check All-Users and current-user Startup folders for NemesIIS persistence batch scripts.
    foreach ($startupDir in @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
    )) {
        # Match MicrosoftEdgeUpdate.cmd and <8hex>_svc.cmd startup loaders.
        if (Test-Path -LiteralPath $startupDir -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $startupDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.Name -match '(?i)^(MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$') {
                    $positives.Add("Suspicious Startup script: $($_.FullName)")
                    $evidence.Add([PSCustomObject]@{ Type = 'StartupScript'; Path = $_.FullName })
                }
            }
        }
    }

    # Step 8b: Read-only check for Wave 3 attacker-created Windows Firewall rule 'RDP-3389'.
    try {
        if (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue) {
            $rdpRules = Get-NetFirewallRule -DisplayName 'RDP-3389' -ErrorAction SilentlyContinue
            foreach ($rr in @($rdpRules)) {
                if ($null -ne $rr) {
                    $probables.Add("Suspicious Wave 3 firewall rule 'RDP-3389' present (Name=$($rr.Name), Enabled=$($rr.Enabled), Direction=$($rr.Direction), Action=$($rr.Action))")
                    $evidence.Add([PSCustomObject]@{ Type = 'SuspiciousFirewallRule'; DisplayName = $rr.DisplayName; Name = $rr.Name; Enabled = [string]$rr.Enabled; Direction = [string]$rr.Direction; Action = [string]$rr.Action })
                }
            }
        }
    } catch {}

    # Step 9: Discover any custom <compilation tempDirectory="..."> paths so Defender exclusions on custom ASP.NET caches are detected too.
    $customAspTempPaths = New-Object 'System.Collections.Generic.List[string]'
    foreach ($cfg in $configPaths) {
        $rawCfg = Read-TextFileShared -Path $cfg
        if ($null -ne $rawCfg -and $rawCfg -match '(?i)<compilation[^>]*\btempDirectory\s*=\s*"([^"]+)"') {
            $customAspTempPaths.Add([Environment]::ExpandEnvironmentVariables($Matches[1]).TrimEnd('\'))
        }
    }

    # Step 10: Collect Windows Defender exclusions separately from GPO Policy registry vs Local registry + Get-MpPreference.
    # Why: Separating GPO Policy exclusions from local exclusions prevents enterprise-wide IIS GPO baselines from
    # causing Probable alerts on clean servers while still catching local attacker tampering and emitting GPO advisories.
    $defLocalPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defLocalProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defLocalExts  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defPolicyExts  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $defAdvisories = New-Object 'System.Collections.Generic.List[string]'

    # Step 10a: Read Defender Paths, Processes, and Extensions from Policy and Local registry hives.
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
            # Enumerate registry value names under each exclusion subkey safely.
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
    # Step 10b: Supplement local exclusions with Get-MpPreference (ignoring entries already accounted for by GPO Policy).
    try {
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        if ($null -ne $mp) {
            foreach ($ep in @($mp.ExclusionPath)) { if (-not [string]::IsNullOrWhiteSpace($ep) -and -not $defPolicyPaths.Contains([string]$ep)) { [void]$defLocalPaths.Add([string]$ep) } }
            foreach ($pr in @($mp.ExclusionProcess)) { if (-not [string]::IsNullOrWhiteSpace($pr) -and -not $defPolicyProcs.Contains([string]$pr)) { [void]$defLocalProcs.Add([string]$pr) } }
            foreach ($ex in @($mp.ExclusionExtension)) { if (-not [string]::IsNullOrWhiteSpace($ex) -and -not $defPolicyExts.Contains([string]$ex)) { [void]$defLocalExts.Add([string]$ex) } }
        }
    } catch {}

    # Step 10c: Evaluate Defender Path exclusions (actor staging folders = Positive; Temporary ASP.NET Files = Probable or GPO Advisory).
    $allDefPaths = New-Object 'System.Collections.Generic.HashSet[string]' ($defLocalPaths, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pItem in $defPolicyPaths) { [void]$allDefPaths.Add($pItem) }
    foreach ($ep in $allDefPaths) {
        $epNorm = $ep.TrimEnd('\')
        $isPolicyOnly = ($defPolicyPaths.Contains($ep) -and -not $defLocalPaths.Contains($ep))
        $matchesCustomTemp = $false
        # Check whether this excluded path covers any custom <compilation tempDirectory="..."> discovered in Step 9.
        foreach ($ctp in $customAspTempPaths) {
            if ($epNorm -ieq $ctp -or $epNorm.StartsWith($ctp + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchesCustomTemp = $true
                break
            }
        }
        # Escalate actor staging paths to Positive; keep GPO-only Temporary ASP.NET Files exclusions as advisory unless PriorExploitEvidence is set.
        if ($ep -match '(?i)(\\ProgramData\\netsvc|\\ProgramData\\WinHost|\\ProgramData\\xmllite|\\System32\\comsvcs\.dll|\\SystemTemp\\nemesis_url)') {
            $positives.Add("Suspicious Defender ExclusionPath: $ep")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusion'; Path = $ep; PolicyOnly = $isPolicyOnly })
        } elseif ($ep -match '(?i)Temporary ASP\.NET Files' -or $matchesCustomTemp) {
            # Differentiate enterprise GPO baseline exclusions (advisory on clean hosts) from local or exploit-corroborated exclusions (Probable).
            if ($isPolicyOnly -and -not $PriorExploitEvidence) {
                $defAdvisories.Add("GPO Policy excludes Temporary ASP.NET Files ($ep); review/remove per Link #29 so Defender inspects App_Web_*.dll")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderGpoTempAspNetAdvisory'; Path = $ep })
            } else {
                $probables.Add("Defender AV ExclusionPath covers Temporary ASP.NET Files / tempDirectory ($ep); remove per Link #29 guidance so Defender inspects compiled App_Web_*.dll")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderTempAspNetExclusion'; Path = $ep; PolicyOnly = $isPolicyOnly })
            }
        }
    }

    # Step 10d: Evaluate Defender Process exclusions (NemesIIS malware/miners = Positive; IIS/compilers/LOLBins = Probable or GPO Advisory).
    $allDefProcs = New-Object 'System.Collections.Generic.HashSet[string]' ($defLocalProcs, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rItem in $defPolicyProcs) { [void]$allDefProcs.Add($rItem) }
    foreach ($pr in $allDefProcs) {
        $isPolicyOnly = ($defPolicyProcs.Contains($pr) -and -not $defLocalProcs.Contains($pr))
        if ($pr -match '(?i)(xmrig|winhost|netsvc|netsrv|nw2\.exe|iisexpress_worker)') {
            $positives.Add("Suspicious Defender ExclusionProcess for NemesIIS malware/miner binary: $pr")
            $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionProcess'; Process = $pr; PolicyOnly = $isPolicyOnly })
        } elseif ($pr -match '(?i)(w3wp\.exe|vbc\.exe|csc\.exe|powershell\.exe|cmd\.exe)') {
            # Keep GPO-only IIS/compiler exclusions as advisory on clean hosts; escalate local or LOLBin exclusions to Probable.
            if ($isPolicyOnly -and -not $PriorExploitEvidence -and $pr -match '(?i)(w3wp\.exe|vbc\.exe|csc\.exe)') {
                $defAdvisories.Add("GPO Policy excludes $pr from Defender; review per Link #29")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderGpoProcessAdvisory'; Process = $pr })
            } else {
                $probables.Add("Suspicious Defender ExclusionProcess covering IIS/compiler/LOLBin binary: $pr")
                $evidence.Add([PSCustomObject]@{ Type = 'DefenderExclusionProcess'; Process = $pr; PolicyOnly = $isPolicyOnly })
            }
        }
    }

    # Step 10e: Evaluate Defender Extension exclusions (wildcard * or .q7x = Positive; executable/ASP.NET extensions = Probable).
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

    # Step 11: Apply Anti-FP Contract for Check 08 and compute final verdict, remediation guidance, and summary.
    # Why: A clean IIS host with default AutoGenKeys or an explicit static <machineKey> (without exploit evidence)
    # MUST rate Clear so SOC analysts are not buried in false alarms on normal web farms.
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

    # Step 12: Format plain-English Why and Meaning strings including shared-AppPool and remediation-order guidance.
    $sharedPoolNote = if ($AppHostInfo.SharedPoolIdentities.Count -gt 0) {
        " Shared AppPool identities ($($AppHostInfo.SharedPoolIdentities -join ', ')) share HKCU\AutoGenKeyV4 (creating a new pool with the same service account does NOT rotate keys; use a new virtual account or explicit <machineKey>)."
    } else { '' }
    $rotNote = " Remediation order: Dump w3wp.exe memory BEFORE recycle/patch/reboot -> Patch -> Full OS Reboot -> Rotate machineKey across all farm nodes (note: rotation causes an expected Event 1316/4009 burst from invalidated ViewState/cookies)."

    $why = if ($positives.Count -gt 0) {
        (($positives | Select-Object -First 4) -join '; ') + $cimProcNote
    } elseif ($probables.Count -gt 0) {
        (($probables | Select-Object -First 4) -join '; ') + $cimProcNote
    } else {
        $keySummary = if ($explicitKeysFound.Count -gt 0) { "MachineKeyExposure=ExplicitKeyPresent (static <machineKey> in $($explicitKeysFound.Count) config(s), redacted; rotate if host was ever exposed/unpatched)" } else { "MachineKeyExposure=None (default AutoGenKeys: $autoGenKeyCount SID/user key(s); $lsaAutoGenNote)" }
        $advSuffix = if ($defAdvisories.Count -gt 0) { " Advisory: $($defAdvisories -join '; ')." } else { '' }
        "Inspected $($configPaths.Count) .NET config(s) ($keySummary, ViewStateMac enforced, viewStateEncryptionAlways=$viewStateEncryptionAlways); no active w3wp.exe descendants or NemesIIS persistence found.$sharedPoolNote$advSuffix$cimProcNote"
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

# ========================================================================
# SCRIPT ENTRY POINT: PARSE ARGUMENTS, DISCOVER WEBROOTS, AND RUN CHECK 08
# ========================================================================
# Step 1: Parse -SinceDate strictly as UTC ISO-8601; abort cleanly if invalid.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
# Step 2: Parse applicationHost.config and assemble the deduplicated webroot list (honoring -OverrideWebRoots if passed).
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
# Step 3: Execute Check 08 and emit checklist/JSON output.
$out = Invoke-Check08MachineKeyAndPostEx -SinceUtc $sinceUtc -AppHostInfo $appHostInfo -WebRoots $webRootsAll.ToArray() -PriorExploitEvidence:$PriorExploitEvidence -SkipTasks:$SkipScheduledTasks
Write-ChecklistOutput -Result $out.Result -ScriptTitle 'NemesIIS Check 08: MachineKey Exposure, w3wp Descendants, BYOVD & Persistence' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

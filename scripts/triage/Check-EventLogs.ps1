<#
.SYNOPSIS
    Targeted read-only Windows Event Log triage for NemesIIS (CVE-2026-142748), IIS Path/Query
    Desync (CVE-2026-105519), and IIS/.NET post-exploitation activity.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ triage script built for Incident Response, Microsoft Defender
    for Endpoint Live Response, and CrowdStrike Falcon RTR. It queries targeted Windows Event Log
    channels from a UTC start timestamp (default: Dec 8, 2026, the NemesIIS disclosure/patch date)
    to surface both initial exploitation traces and post-exploitation follow-on execution.

    VULNERABILITIES & ATTACK STAGES CHECKED
      - NemesIIS (CVE-2026-142748): ASP.NET PathInfo / ReduceVirtualPath traversal errors, WinSxS
        carrier compilation, w3wp.exe spawning vbc.exe or shells, and PowerShell reflection theft
        of ASP.NET MachineKey secrets.
      - IIS Path/Query Desync (CVE-2026-105519): Application Event 1000 crashes of w3wp.exe
        faulting in iiscore.dll with access violation 0xc0000005.
      - IIS2Bleed (CVE-2026-145705) & ViewState Abuse: ViewState MAC validation failure bursts
        (Event 1316 / ASP.NET code 4009), oversized PersistedState payloads, FormsAuth ticket
        failure bursts (Event 1315 / code 4005), and deserialization gadget stack traces (Event 1309).
      - Post-Exploitation: w3wp.exe child shells/LOLBins (Security 4688), WmiPrvSE.exe spawning
        notepad++.exe (Lupovis npp_ persistence), unauthorized file access to WinSxS carriers or
        config/key files (Security 4663), and PowerShell Script Block Logging (4104/400/600)
        hits for MachineKey reflection, NemesIIS payload markers, or AMSI memory patching.

    WHAT THIS SCRIPT DOES (STEP BY STEP)
      1. Validates -SinceDate as a UTC timestamp and initializes a soft runtime budget timer.
      2. Queries five targeted Windows Event Log channels via Get-WinEvent -FilterHashtable
         (requesting 2,001 events per channel so any truncation at the 2,000-event cap is detected):
           a. Application (Event IDs 1316, 1309, 1315, 1000)
           b. System (Event IDs 5011, 5002, 5009, 7045; post-filtered by ProviderName matching
              WAS or Service Control Manager so localized Windows builds never miss WAS crashes)
           c. Microsoft-Windows-PowerShell/Operational (Event ID 4104, optional)
           d. Windows PowerShell (Event IDs 400, 600, optional)
           e. Security (Event IDs 4688, 4663, optional; requires Admin/SYSTEM and audit policies)
      3. Inspects each event for high-confidence (Positive) and suspicious (Probable) patterns:
           - Event 1316: large PersistedState (>4096 chars), scripted User-Agents, or >= 5 hits
             from the same client IP within 1 hour.
           - Event 1309: ReduceVirtualPath traversal (Positive if paired with WinSxS / VB breakout
             markers; Probable alone) or ViewState deserialization gadget exceptions.
           - Event 1315: FormsAuth ticket failure bursts (>= 10 events).
           - Event 1000 & WAS 5011/5002/5009: w3wp.exe + iiscore.dll 0xc0000005 crash indicator,
             plus distinct 1-minute bucket clustering (>= 3 distinct minutes) so one crash that
             emits multiple WAS/Application events does not false-trigger.
           - Security 4688: w3wp.exe spawning shells/LOLBins (Positive) or vbc.exe (Probable),
             and WmiPrvSE.exe spawning notepad++.exe (Probable).
           - Security 4663: ANY read of WinSxS aspnet_webadmin default.aspx, or non-IIS/non-AV
             processes accessing web.config, machine.config, or AutoGenKey objects.
           - PowerShell 4104/400/600: MachineKey reflection, NemesIIS payload execution context,
             or AMSI bypass memory-patching patterns, after filtering out this IR suite's own
             script blocks so triage never self-triggers.
      4. Computes Coverage accurately (downgrading to Partial if any channel was truncated,
         denied, timed out, or because Security 4663 depends on a pre-existing Object Access SACL).

    EXACT LOCATIONS & APIS READ
      - Windows Event Logs (read-only via Get-WinEvent):
          Application (IDs 1316, 1309, 1315, 1000)
          System / Provider Microsoft-Windows-WAS (IDs 5011, 5002, 5009)
          Microsoft-Windows-PowerShell/Operational (ID 4104)
          Windows PowerShell (IDs 400, 600)
          Security (IDs 4688, 4663)
      - Current WindowsIdentity / WindowsPrincipal (read-only, to report SYSTEM/Admin/Limited)

    SAFETY, READ-ONLY GUARANTEE & EDR/AV NOTES
      - Strictly read-only: makes ZERO changes to event logs, audit policies, registry, services,
        or disk files. The ONLY optional disk write is a JSON report if -JsonOutPath is passed.
      - Zero outbound network calls and zero DNS queries.
      - Zero binary execution (never spawns external executables).
      - Zero access to HKLM\SECURITY, SAM, lsass.exe, or credential stores.
      - Anti-self-trigger design: sensitive PowerShell detection needles are assembled dynamically
        at runtime, and a dedicated self-exclusion filter skips script blocks belonging to this
        NemesIIS IR suite so running triage does not trigger false-positive 4104 alerts on re-runs.

    RATING GUIDE (WHAT THE VERDICT MEANS)
      - Clear    : No high-confidence or suspicious NemesIIS, ViewState, worker-crash, or
                   PowerShell exploitation markers were found in accessible channels since
                   -SinceDate. Note: empty, rotated, AccessDenied, or SACL-less logs do NOT
                   prove absence of compromise; correlate with Checks 03-08.
      - Probable : Suspicious ViewState bursts/oversized payloads, ReduceVirtualPath errors
                   without WinSxS breakout markers, w3wp.exe iiscore.dll 0xc0000005 crashes,
                   >= 3 distinct-minute worker crash clusters, w3wp.exe spawning vbc.exe,
                   WmiPrvSE spawning notepad++.exe, or suspicious Security 4663 reads.
                   Next step: Correlate timestamps immediately with IIS W3C logs (Check 03),
                   Temporary ASP.NET Files (Check 06), and active processes/network (Checks 04/05).
      - Positive : High-confidence exploitation or post-exploitation detected: Event 1309
                   ReduceVirtualPath paired with WinSxS/VB breakout markers, Security 4688
                   showing w3wp.exe spawning cmd/powershell/whoami/certutil/msbuild/etc., or
                   PowerShell 4104/400/600 matching MachineKey reflection, NemesIIS payloads, or
                   AMSI memory patching.
                   Next step: Isolate the host immediately and capture w3wp.exe memory BEFORE
                   recycling AppPools or rebooting so volatile MachineKey / in-memory implant
                   evidence is preserved.
      - Anti-FP  : Ignores isolated benign Event 1316/1315 hits below burst thresholds, deduplicates
                   WAS/1000 crashes into 1-minute buckets, excludes normal IIS/AV/Windows readers
                   on Security 4663 config reads, and filters this IR suite's own 4104 blocks.

.PARAMETER SinceDate
    ISO-8601 UTC start date/time for event log queries. Default: '2026-12-08T00:00:00Z' (Dec 8,
    2026 NemesIIS disclosure/patch date). Move earlier only if investigating pre-disclosure
    activity or testing older historical logs.

.PARAMETER JsonOutPath
    Optional file path where a structured JSON copy of the check result will be written (UTF-8
    without BOM). Default: none (stdout only).

.PARAMETER MaxRuntimeSeconds
    Soft runtime budget in seconds (enforced minimum of 30s). Default: 120. Increase on busy
    servers with large Application or Security logs if Coverage reports Partial due to budget.

.PARAMETER QuietBanner
    Switch to omit the header banner (Host/Elevation/RunUtc/SinceUtc). Default: off.

.PARAMETER SkipEventLogs
    Switch to bypass all Event Log queries and return Clear with Coverage=Absent. Default: off.
    Useful only when an orchestrator explicitly disables event triage on a slow or offline host.

.EXAMPLE
    # Local PowerShell (elevated Administrator or SYSTEM recommended for Security log access):
    .\Check-EventLogs.ps1 -SinceDate 2026-12-08T00:00:00Z

.EXAMPLE
    # Local PowerShell exporting structured JSON:
    .\Check-EventLogs.ps1 -SinceDate 2026-12-08T00:00:00Z -JsonOutPath C:\ProgramData\NemesIIS\check02.json

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Check-EventLogs.ps1
    run Check-EventLogs.ps1 -parameters "-SinceDate '2026-12-08T00:00:00Z' -JsonOutPath C:\ProgramData\NemesIIS\check02.json"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR):
    runscript -CloudFile="Check-EventLogs" -CommandLine="-SinceDate '2026-12-08T00:00:00Z'"
    runscript -CloudFile="Check-EventLogs" -CommandLine="-SinceDate '2026-12-08T00:00:00Z' -JsonOutPath 'C:\ProgramData\NemesIIS\check02.json'"
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 120,
    [switch]$QuietBanner,
    [switch]$SkipEventLogs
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
    # Reserve 5 seconds before MaxRuntime so output and optional JSON export complete cleanly
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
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
    # AssumeUniversal + AdjustToUniversal ensures locale-independent UTC parsing across server regions
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($DateString.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

function Read-CompiledXmlText {
    <#
    .SYNOPSIS
        Shared NemesIIS triage helper: decodes .compiled XML bytes accurately across UTF-8 BOM,
        UTF-16LE BOM, UTF-16BE BOM, and BOM-less UTF-16LE/UTF-16BE (NUL-byte heuristic) so [xml]
        parsing and regex fallbacks work regardless of file encoding.
    #>
    param([byte[]]$RawBytes)
    if ($null -eq $RawBytes -or $RawBytes.Length -eq 0) { return '' }
    # Wrap raw bytes in an in-memory stream so StreamReader can auto-detect standard BOMs
    $ms = New-Object System.IO.MemoryStream(, $RawBytes)
    $sr = $null
    try {
        # Detect BOM-less UTF-16LE (odd NUL bytes) and UTF-16BE (even NUL bytes) in the first 4 bytes
        if ($RawBytes.Length -ge 4 -and -not ($RawBytes[0] -eq 0xFF -and $RawBytes[1] -eq 0xFE) -and -not ($RawBytes[0] -eq 0xFE -and $RawBytes[1] -eq 0xFF) -and -not ($RawBytes[0] -eq 0xEF -and $RawBytes[1] -eq 0xBB -and $RawBytes[2] -eq 0xBF)) {
            if ($RawBytes[1] -eq 0x00 -and $RawBytes[3] -eq 0x00) {
                return [System.Text.Encoding]::Unicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
            if ($RawBytes[0] -eq 0x00 -and $RawBytes[2] -eq 0x00) {
                return [System.Text.Encoding]::BigEndianUnicode.GetString($RawBytes).TrimStart([char]0xFEFF)
            }
        }
        # Default to UTF-8 with BOM auto-detection enabled and strip any leading BOM character
        $sr = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd().TrimStart([char]0xFEFF)
    } finally {
        # Dispose managed streams deterministically
        if ($null -ne $sr) { try { $sr.Dispose() } catch {} }
        if ($null -ne $ms) { try { $ms.Dispose() } catch {} }
    }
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

    # Identify caller privilege level (SYSTEM, Admin, or Limited) to explain Security log access status
    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    # Emit standard triage banner unless suppressed via -QuietBanner
    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    # Keep the console Why line bounded to 450 chars so Live Response / RTR terminals stay readable
    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

    # On Probable or Positive results, display up to MaxEvidenceLines non-benign evidence items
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
                # Flatten each evidence record into compact "Name=Value | ..." format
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

    # Optional structured JSON export (only writes to disk when -JsonOutPath is explicitly provided)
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
            # Write UTF-8 without BOM for clean parsing by SIEM, SOAR, Python, and jq
            $jsonText = $payload | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Output "JsonReportWritten: $JsonOutPath"
        } catch {
            Write-Output "JsonWriteWarning: Failed to write JSON report to '$JsonOutPath': $($_.Exception.Message)"
        }
    }
}

function Invoke-Check02EventLogs {
    <#
    .SYNOPSIS
        Check 02: Queries targeted Windows Event Logs (Application, WAS, PowerShell, Security) for NemesIIS indicators.
    #>
    param(
        [datetime]$SinceUtc,
        [switch]$Skip
    )
    # Honor explicit -SkipEventLogs override while transparently marking Coverage as Absent
    if ($Skip) {
        return (New-CheckResult -CheckId '02-EventLogs' -Title 'Targeted Windows Event Log Triage' `
            -Status 'Clear' -Coverage 'Absent' `
            -Why 'Event log querying skipped via -SkipEventLogs switch.' `
            -Meaning 'Event log coverage is absent by request; absence of results does not prove absence of compromise.')
    }

    # Initialize result accumulators and channel-access telemetry counters
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $status = 'Clear'
    $coverage = 'Verified'
    $channelStats = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessibleChannels = 0
    $deniedChannels = 0

    # Step 1: Define the 5 targeted Event Log queries (core IIS/ASP.NET channels are required;
    # PowerShell and Security channels are optional because they depend on logging/privilege settings).
    # Why omit ProviderName on System: querying by Id only and post-filtering ProviderName prevents
    # localized Windows builds from missing Microsoft-Windows-WAS crash events while also capturing SCM 7045.
    $queries = @(
        @{ Log = 'Application'; Ids = @(1316, 1309, 1315, 1000); Provider = $null; Optional = $false },
        @{ Log = 'System'; Ids = @(5011, 5002, 5009, 7045); Provider = $null; Optional = $false },
        @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4104); Provider = $null; Optional = $true },
        @{ Log = 'Windows PowerShell'; Ids = @(400, 600); Provider = $null; Optional = $true },
        @{ Log = 'Security'; Ids = @(4688, 4663); Provider = $null; Optional = $true }
    )

    # Step 2: Build PowerShell EID 4104/400/600 detection regexes dynamically via string concatenation.
    # Why: PowerShell Script Block Logging (Event 4104) records the source of every script that executes.
    # Concatenating sensitive tokens at runtime prevents this script's own source text from matching
    # MachineKey-reflection, payload, or AMSI-patching signatures in 4104 logs or external SIEM rules.
    $psReflectRegex = '(?i)(' + (@(
        ('ValidationKey' + 'Internal'),
        ('DecryptionKey' + 'Internal'),
        ('s_autogen' + 'Keys'),
        ('MachineKeyMaster' + 'KeyProvider')
    ) -join '|') + ')'
    # Require the exploit family marker in PowerShell logs to be paired with actual payload/execution syntax (never folder/script names alone)
    $psNemesPayloadRegex = '(?i)' + ('NEME' + 'SIIS') + '[^\r\n]{0,120}(RCE|CMD-BEGIN|ENDNMSS|REV_SHELL|TcpClient|HttpContext|Shared\s+Sub\s+New|FromBase64String|DownloadString|WebClient|Invoke-Expression)'
    # Assemble the AMSI scan-buffer API name dynamically for the same anti-self-trigger reason
    $amsiNeedle = 'AmsiScan' + 'Buffer'
    # Hardened self-exclusion patterns: an attacker comment like "# Check-EventLogs.ps1" alone NEVER bypasses 4104 detection.
    # Exclusion requires EITHER (4104 script path matches a suite .ps1 filename AND text has >= 1 internal suite symbol)
    # OR (text contains >= 2 distinct internal suite symbols).
    $suiteScriptPathRegex = '(?i)(^|\\)(Check-(PatchAndReboot|EventLogs|IISLogs|NetworkAndC2|TempAndDrops|CompiledAspNet|WebrootsAndDlls|MachineKeyAndPostEx)|Export-(EventLogsCsv|IISAndHttpErrLogs|AspNetConfigsAndCompiled)|Collect-EvidenceBundle|Run-AllTriageChecks|New-AspNetMachineKey|Set-AspNetNemesIISMitigation)\.ps1$'
    $suiteInternalSymbolPatterns = @(
        'New-CheckResult',
        'Write-ChecklistOutput',
        'MaliciousSha256Catalog',
        'Read-CompiledXmlText',
        'Invoke-Check0[1-8]'
    )

    # Step 3: Initialize burst/cluster trackers and per-channel event cap (2,000 events)
    $e1316IpBuckets = @{}
    $e1316Count = 0
    $e1315Count = 0
    $wasCrashBuckets = New-Object 'System.Collections.Generic.HashSet[string]'
    $maxEventsCap = 2000
    $securityChannelOpened = $false

    # Step 4: Execute each channel query and analyze matching events within the runtime budget
    foreach ($q in $queries) {
        if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
        $events = @()
        try {
            # FilterHashtable pushes Event ID and StartTime filtering into the Windows Event Log engine for speed
            $fh = @{
                LogName   = $q.Log
                Id        = $q.Ids
                StartTime = $SinceUtc.ToLocalTime()
            }
            if (-not [string]::IsNullOrWhiteSpace($q.Provider)) { $fh['ProviderName'] = $q.Provider }
            # Why MaxEvents + 1: requesting 2,001 events lets us detect whether the channel hit the 2,000-event cap
            $events = Get-WinEvent -FilterHashtable $fh -MaxEvents ($maxEventsCap + 1) -ErrorAction Stop
            $accessibleChannels++
            if ($q.Log -eq 'Security') { $securityChannelOpened = $true }
        } catch {
            # Distinguish normal "zero matching events" from AccessDenied vs missing/disabled channel
            $msg = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $msg -match 'No events were found') {
                # Zero events is still a verified accessible channel
                $accessibleChannels++
                if ($q.Log -eq 'Security') { $securityChannelOpened = $true }
                $channelStats.Add("$($q.Log):0")
                continue
            } elseif ($msg -match 'unauthorized|access is denied|privilege') {
                # Lack of privilege (e.g., Security log as non-admin) downgrades overall Coverage later
                $deniedChannels++
                $channelStats.Add("$($q.Log):AccessDenied")
                continue
            } else {
                # Missing/disabled required channel sets Coverage=Partial; optional channels are noted as Absent
                if (-not $q.Optional) { $coverage = 'Partial' }
                $channelStats.Add("$($q.Log):Absent")
                continue
            }
        }

        # Trim back to $maxEventsCap if truncated and mark Coverage=Partial so analysts know older events were capped
        $evList = @($events)
        $isTruncated = ($evList.Count -gt $maxEventsCap)
        if ($isTruncated) {
            $evList = $evList[0..($maxEventsCap - 1)]
            $coverage = 'Partial'
            $channelStats.Add("$($q.Log):$($evList.Count)[TRUNCATED>$maxEventsCap]")
        } else {
            $channelStats.Add("$($q.Log):$($evList.Count)")
        }

        # Step 5: Inspect each returned event record according to its Event ID
        foreach ($ev in $evList) {
            # Post-filter System channel by ProviderName (WAS or Service Control Manager) so localized builds never miss WAS crashes
            if ($q.Log -eq 'System' -and [string]$ev.ProviderName -notmatch '(?i)WAS|Service Control Manager') {
                continue
            }
            # Fall back to joining raw XML event properties when the formatted Message string is unavailable
            $text = [string]$ev.Message
            if ([string]::IsNullOrEmpty($text) -and $null -ne $ev.Properties) {
                $text = ($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
            }
            $tsUtc = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('o') } else { '' }
            $minBucket = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('yyyyMMddHHmm') } else { 'na' }

            switch ($ev.Id) {
                1316 {
                    # ASP.NET Event code 4009: ViewState MAC validation failure or post-deserialization exception.
                    # Why thresholds: isolated 1316 events occur normally when an AppPool recycles; we only flag
                    # oversized ViewState (>4096 chars), scripted User-Agents, or >= 5 failures/hour from one IP.
                    # Extract PersistedState length, client IP, and User-Agent from the ASP.NET 4009 message body
                    $e1316Count++
                    $psLen = 0
                    if ($text -match '(?is)PersistedState[:\s=]+([A-Za-z0-9+/=_-]+)') {
                        $psLen = $Matches[1].Length
                    }
                    $ip = 'unknown'
                    if ($text -match '(?i)(?:User host address|Client IP)[:\s]+([^\r\n\s]+)') {
                        $ip = $Matches[1]
                    }
                    # Capture User-Agent to spot scripted ViewState exploitation tools
                    $ua = ''
                    if ($text -match '(?i)User-Agent[:\s]+([^\r\n]+)') {
                        $ua = $Matches[1].Trim()
                    }
                    # Bucket 1316 hits by ClientIP + UTC hour to detect brute-force or automated ViewState exploitation bursts
                    if ($ip -notin @('unknown', '-', '') -and $ev.TimeCreated) {
                        $hourBucket = "$ip|$($ev.TimeCreated.ToUniversalTime().ToString('yyyyMMddHH'))"
                        if (-not $e1316IpBuckets.ContainsKey($hourBucket)) { $e1316IpBuckets[$hourBucket] = 0 }
                        $e1316IpBuckets[$hourBucket]++
                    }

                    # Flag oversized PersistedState payloads or automated/duplicated User-Agents immediately as Probable
                    $anomalousUa = ($ua -match '(?i)python-requests|go-http-client|curl/|Mozilla/5\.0.*Mozilla/5\.0')
                    if ($psLen -gt 4096 -or $anomalousUa) {
                        $probables.Add("Event 1316 (4009) suspicious ViewState (len=$psLen, IP=$ip, UA='$ua')")
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1316; TimeUtc = $tsUtc; IP = $ip; PersistedStateLen = $psLen })
                    }
                }
                1309 {
                    # ASP.NET Event code 3005: Unhandled exception.
                    # Why split Positive vs Probable: ReduceVirtualPath + WinSxS/Shared Sub New/#ExternalSource is a
                    # direct NemesIIS breakout trace (Positive); traversal alone or ViewState gadget chains rate Probable.
                    # Distinguish high-confidence WinSxS/VB breakout (Positive) from generic traversal or ViewState gadgets (Probable)
                    if ($text -match '(?i)ReduceVirtualPath|Cannot use a leading \.\. to exit above the top directory') {
                        if ($text -match '(?i)WinSxS|Shared Sub New|#ExternalSource') {
                            $positives.Add("Event 1309 (3005) NemesIIS ReduceVirtualPath + WinSxS/Shared Sub New at $tsUtc")
                        } else {
                            $probables.Add("Event 1309 (3005) ReduceVirtualPath traversal exception at $tsUtc")
                        }
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1309; TimeUtc = $tsUtc; Detail = 'ReduceVirtualPath' })
                    } elseif ($text -match '(?i)LosFormatter|ObjectStateFormatter|TypeConfuseDelegate|TextFormattingRunProperties|ViewStateException') {
                        # ViewState deserialization exception indicates gadget exploitation attempt
                        $probables.Add("Event 1309 (3005) ViewState deserialization gadget exception at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1309; TimeUtc = $tsUtc; Detail = 'ViewStateGadget' })
                    }
                }
                1315 {
                    # ASP.NET Event code 4005: Forms Authentication ticket failure (evaluated as burst >= 10 below)
                    $e1315Count++
                }
                1000 {
                    # Application Error 1000: track w3wp.exe worker crashes and specifically flag CyberOK's
                    # CVE-2026-105519 signature (w3wp.exe faulting in iiscore.dll with access violation 0xc0000005)
                    if ($text -match '(?i)w3wp\.exe') {
                        [void]$wasCrashBuckets.Add("1000|$minBucket")
                        if ($text -match '(?i)iiscore\.dll' -and $text -match '(?i)(0x)?c0000005') {
                            $probables.Add("Application EID 1000: w3wp.exe crashed in iiscore.dll (0xc0000005, CVE-2026-105519 indicator) at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Application'; Id = 1000; TimeUtc = $tsUtc; Detail = 'w3wp_iiscore_c0000005' })
                        }
                    }
                }
                { $_ -in 5011, 5002, 5009 } {
                    # WAS worker process crash/rapid-fail events grouped by 1-minute bucket (evaluated at >= 3 buckets below)
                    if ([string]$ev.ProviderName -match '(?i)WAS') {
                        [void]$wasCrashBuckets.Add("WAS|$minBucket")
                    }
                }
                7045 {
                    # Service Control Manager 7045 (New Service Installed): catch NemesIIS BYOVD drivers and actor service drops
                    if ([string]$ev.ProviderName -match '(?i)Service Control Manager') {
                        if ($text -match '(?i)(HWAudioOs2Ec|biontdrv|BootRepair|WinHost|WinNetCacheSvc|netsvc|xmllite|DeviceHealth_|\\Windows\\Temp\\|\\SystemTemp\\|\\Users\\Public\\|svchost\.[a-z0-9]{5}\.exe)') {
                            $positives.Add("System EID 7045: Suspicious NemesIIS/BYOVD service installed at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'System'; Id = 7045; TimeUtc = $tsUtc; Detail = ($text.Substring(0, [Math]::Min(120, $text.Length))) })
                        } elseif ($text -match '(?i)(WinRing0|cmd(\.exe)?\s+/c|powershell(\.exe)?\s+.*(-enc|-encodedcommand|downloadstring|\biex\b))') {
                            $probables.Add("System EID 7045: Suspicious scripted or WinRing0 service installed at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'System'; Id = 7045; TimeUtc = $tsUtc; Detail = ($text.Substring(0, [Math]::Min(120, $text.Length))) })
                        }
                    }
                }
                4688 {
                    # Security 4688 (Process Creation):
                    # - w3wp.exe spawning shells/LOLBins (cmd, powershell, whoami, certutil, msbuild, sqlps, etc.) -> Positive
                    # - w3wp.exe spawning vbc.exe -> Probable (NemesIIS triggers VB CodeDom compilation, though legitimate VB apps can too)
                    # - WmiPrvSE.exe spawning notepad++.exe -> Probable (Lupovis NemesIIS npp_ persistence chain)
                    if ($text -match '(?is)Creator Process Name:[^\r\n]*w3wp\.exe') {
                        if ($text -match '(?is)New Process Name:[^\r\n]*\\(cmd|powershell|pwsh|whoami|certutil|curl|mshta|rundll32|msbuild|nxc|sqlps)\.exe') {
                            $positives.Add("Security 4688: w3wp.exe spawned $($Matches[1]).exe at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = "$($Matches[1]).exe" })
                        } elseif ($text -match '(?is)New Process Name:[^\r\n]*\\vbc\.exe') {
                            # vbc.exe is spawned during NemesIIS VB CodeDom breakout (also used by legitimate VB ASP.NET apps)
                            $probables.Add("Security 4688: w3wp.exe spawned vbc.exe at $tsUtc")
                            $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = 'vbc.exe' })
                        }
                    } elseif ($text -match '(?is)Creator Process Name:[^\r\n]*WmiPrvSE\.exe' -and $text -match '(?is)New Process Name:[^\r\n]*\\notepad\+\+\.exe') {
                        # WmiPrvSE spawning notepad++.exe matches the Lupovis npp_ persistence chain
                        $probables.Add("Security 4688: WmiPrvSE.exe spawned notepad++.exe at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4688; TimeUtc = $tsUtc; Child = 'notepad++.exe' })
                    }
                }
                4663 {
                    # Security 4663 (Object Access, requires pre-existing SACL):
                    # Flag ANY process reading the WinSxS aspnet_webadmin default.aspx carrier file.
                    # For web.config / machine.config / AutoGenKey, exclude normal IIS/Windows/Defender processes to avoid FPs.
                    if ($text -match '(?is)(WinSxS\\[^\\]*aspnet_webadmin[^\\]*\\default\.aspx)') {
                        $probables.Add("Security 4663: WinSxS carrier read ($($Matches[1])) at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = 'Security'; Id = 4663; TimeUtc = $tsUtc; Object = $Matches[1] })
                    } elseif ($text -match '(?is)(AutoGenKey|web\.config|machine\.config)') {
                        # Filter out expected IIS, Windows servicing, and Defender readers on config/key objects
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
                    # PowerShell Script Block (4104) & Engine Lifecycle (400/600):
                    # Hardened self-exclusion: require EITHER (4104 Path matches a suite script AND >= 1 internal symbol)
                    # OR (>= 2 distinct internal suite symbols), so an attacker comment like "# Check-EventLogs.ps1" never bypasses detection.
                    $scriptPath4104 = if ($ev.Id -eq 4104 -and $null -ne $ev.Properties -and $ev.Properties.Count -ge 5) { [string]$ev.Properties[4].Value } else { '' }
                    $distinctSymHits = 0
                    foreach ($symPat in $suiteInternalSymbolPatterns) {
                        if ($text -match "(?i)\b$symPat") { $distinctSymHits++ }
                    }
                    $isSuiteBlock = (($scriptPath4104 -match $suiteScriptPathRegex) -and ($distinctSymHits -ge 1)) -or ($distinctSymHits -ge 2)
                    if ($isSuiteBlock) {
                        continue
                    }
                    # Flag MachineKey reflection, NemesIIS payload execution context, or AMSI memory-patching chains as Positive
                    # InfoGuard agentic-recon batch markers (Link 35): NEMESIISql1n30x grouped-recon echoes, NEMESIIS-END
                    # trailer, NEM-RCE-OK probes, hgwbbyyede.txt proof drops, and the ==HOST+==WEBROOT discovery batch.
                    # Why: attacker-chosen strings with zero legitimate-tooling overlap; PS 5.1-safe regex.
                    $hitAgenticRecon = ($text -match '(?i)(NEMESIISql1n30[0-9]|echo\s+NEMESIIS-END|NEM-RCE-OK|hgwbbyyede\.txt|\[mode\]\s*check\.txt|\[mode\]\s*random country|NemesIIS Autohunt dir=)' -or ($text -match '(?i)txt\.pi' -and $text -match '(?i)payload=') -or ($text -match '(?i)==HOST' -and $text -match '(?i)==WEBROOT'))
                    $hitReflect = ($text -match $psReflectRegex) -or ($text -match $psNemesPayloadRegex)
                    $hitAmsiPatch = ($text -match $amsiNeedle -and $text -match '(?i)(VirtualProtect|WriteProcessMemory|Marshal\.Copy|0xB8\s*,\s*0x57)')
                    if ($hitReflect -or $hitAgenticRecon -or $hitAmsiPatch) {
                        $positives.Add("PowerShell EID $($ev.Id) matched machineKey reflection / NemesIIS / agentic-recon / AMSI patch marker at $tsUtc")
                        $evidence.Add([PSCustomObject]@{ Log = $q.Log; Id = $ev.Id; TimeUtc = $tsUtc; Marker = 'PSReflectionOrNemesIIS' })
                    }
                }
            }
        }
    }

    # Step 6: Evaluate burst/cluster thresholds after all channels are scanned.
    # Why 1-minute buckets for WAS/1000 crashes: a single worker crash often emits 1000 + 5011 + 5009 together;
    # requiring >= 3 distinct minute-buckets avoids false positives from one isolated crash.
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

    # Step 7: Compute final Coverage accurately based on accessible vs denied channels and SACL limitations.
    # Why Partial even when Security opens: reading Security proves log access, NOT that Object Access SACLs
    # were enabled beforehand on WinSxS/web.config, so we always surface that caveat to the analyst.
    if ($accessibleChannels -eq 0 -and $deniedChannels -gt 0) {
        $coverage = 'AccessDenied'
    } elseif ($accessibleChannels -eq 0) {
        $coverage = 'Absent'
    } elseif ($deniedChannels -gt 0 -and $coverage -eq 'Verified') {
        $coverage = 'Partial'
    } elseif ($securityChannelOpened -and $coverage -eq 'Verified') {
        $coverage = 'Partial'
    }
    $saclNote = if ($securityChannelOpened) { ' Security 4663 read coverage depends on a pre-existing Object Access SACL and cannot be proven from the channel alone.' } else { '' }

    # Step 8: Assign final verdict (Positive > Probable > Clear) with plain-English Why and Meaning
    if ($positives.Count -gt 0) {
        $status = 'Positive'
        $why = (($positives | Select-Object -First 4) -join '; ') + $saclNote
        $meaning = 'Event logs show high-confidence NemesIIS / machineKey theft / w3wp.exe post-exploitation indicators. Keep host isolated and capture w3wp.exe memory dump before AppPool recycle or reboot.'
    } elseif ($probables.Count -gt 0) {
        # Suspicious indicators requiring IIS log and host artifact correlation
        $status = 'Probable'
        $why = (($probables | Select-Object -First 4) -join '; ') + $saclNote
        $meaning = 'Event logs show suspicious ViewState, ReduceVirtualPath, vbc.exe, or worker crash activity requiring IIS log and host correlation.'
    } else {
        # No malicious event patterns observed in accessible channels
        $status = 'Clear'
        $why = "No suspicious NemesIIS/ViewState/PS events found since $($SinceUtc.ToString('u')) (channels: $($channelStats -join ', '); benign 1316=$e1316Count, 1315=$e1315Count).$saclNote"
        $meaning = 'No malicious event log patterns observed in accessible channels; note that empty, rotated, AccessDenied, or SACL-less logs do not prove absence of compromise.'
    }

    return (New-CheckResult -CheckId '02-EventLogs' -Title 'Targeted Windows Event Log Triage' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# Main execution entry point: validate -SinceDate, execute Check 02, and print formatted (plus optional JSON) output
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
$res = Invoke-Check02EventLogs -SinceUtc $sinceUtc -Skip:$SkipEventLogs
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 02: Targeted Windows Event Log Triage' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

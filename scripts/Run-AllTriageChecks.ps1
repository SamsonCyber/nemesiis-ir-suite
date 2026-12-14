<#
.SYNOPSIS
    Runs all 8 standalone NemesIIS / CVE-2026-105519 / IIS2Bleed triage scripts sequentially,
    aggregates per-check verdicts, and prints a combined OverallVerdict.

.DESCRIPTION
    Optional convenience orchestrator for local PowerShell or staged remote execution when all 8
    standalone triage scripts under scripts\triage\ are deployed side-by-side. In Microsoft Defender
    for Endpoint Live Response or CrowdStrike Falcon Real Time Response (RTR), analysts usually
    upload and run the individual standalone scripts under scripts\triage\ directly, or stage the
    full folder before calling this wrapper.

    ATTACK STAGE & VULNERABILITY SCOPE:
    Covers the entire end-to-end attack lifecycle across all 8 triage domains for:
      - NemesIIS (CVE-2026-142748) ASP.NET CodeDOM remote code execution
      - CVE-2026-105519 IIS/ASP.NET exploitation chain
      - IIS2Bleed (CVE-2026-145705) memory disclosure / machineKey leakage and post-exploitation

    STEP-BY-STEP WALKTHROUGH OF WHAT THIS SCRIPT DOES:
      1. Verifies that the sibling triage\ directory exists next to this script ($PSScriptRoot\triage).
      2. If -OutDir is provided, creates the output folder (if missing) so each child script can write
         its structured JSON report plus CompiledFilesInventory.csv (from Check 06).
      3. Prints a single consolidated host/timestamp banner (unless -QuietBanner is set) and passes
         -QuietBanner to every child script so output stays clean and readable.
      4. Runs the 8 standalone scripts in fixed order, each in its own clean PowerShell scope (&):
         (1) Check-PatchAndReboot.ps1    : Patch/hotfix & pending-reboot posture check
         (2) Check-EventLogs.ps1         : Windows Application/System/Security/IIS event log hunt
         (3) Check-IISLogs.ps1           : W3SVC IIS HTTP log hunt for NemesIIS/IIS2Bleed requests
         (4) Check-NetworkAndC2.ps1      : Active TCP/DNS/proxy/hosts C2 indicator check
         (5) Check-TempAndDrops.ps1      : Windows\Temp, AppPool Temp, ProgramData, Public drop hunt
         (6) Check-CompiledAspNet.ps1    : Temporary ASP.NET Files .compiled XML & App_Web_*.dll audit
         (7) Check-WebrootsAndDlls.ps1   : Timestomp-safe webroot webshell & bin\/w3wp DLL audit
         (8) Check-MachineKeyAndPostEx.ps1: Redacted <machineKey>, w3wp descendants, BYOVD, persistence
      5. Inspects each child script's [Positive|Probable|Clear] header line to tally counts and sets
         -PriorExploitEvidence for Check 08 ONLY if Checks 02..07 reported Probable or Positive
         (specifically ignoring 01-PatchAndReboot so an unpatched-but-clean server does not falsely
         escalate Check 08).
      6. Filters duplicate per-script ElapsedSeconds lines and prints a single combined OverallVerdict
         and total elapsed runtime.

    EXACT PATHS, REGISTRY KEYS, AND PROCESSES ACCESSED:
      - This wrapper itself ONLY reads $PSScriptRoot\triage\*.ps1 and (when -OutDir is set) writes
        <CheckName>.json files plus CompiledFilesInventory.csv inside -OutDir.
      - Child scripts perform read-only filesystem, event log, IIS config, registry, and process
        metadata checks documented in each child script's top-of-file help block.

    EDR / AV / LIVE RESPONSE SAFETY NOTES:
      - Strictly read-only triage across all 8 checks (except optional -OutDir JSON/CSV export).
      - Zero outbound network calls (100% offline).
      - Zero execution of untrusted/discovered target binaries or loading of App_Web_*.dll assemblies.
      - Zero raw <machineKey> secret printing (Check 08 prints 12-char SHA-256 fingerprints only).
      - Zero lsass.exe memory access and zero HKLM\SECURITY secret-value reads (Check 08 only performs
        a boolean Test-Path existence check on L$ASP.NETAutoGenKeysV4 when already running as SYSTEM).

    PLAIN-ENGLISH RATING GUIDE (CLEAR / PROBABLE / POSITIVE):
      - Clear:
        Trigger : Every executed check returned [Clear] (Positive: 0, Probable: 0).
        Anti-FP : Child scripts exclude signed Microsoft/vendor DLLs, parse .compiled XML as text,
                  catch timestomped webshells by content, and keep clean explicit <machineKey> configs
                  at Clear unless exploit evidence exists in Checks 02..07.
        Next    : Verify patch/reboot coverage and retain exported JSON/CSV evidence if required.
      - Probable:
        Trigger : Zero [Positive] checks, and at least one check returned [Probable] (for example,
                  unpatched host in Check 01, suspicious unsigned Dec 8+ drop, orphaned .compiled
                  filedep, or weak ViewState config).
        Next    : Review the exact check(s) marked [Probable] and inspect their Top Evidence lines
                  or exported JSON/CSV files offline to confirm whether activity is authorized.
      - Positive:
        Trigger : At least one check returned [Positive] (high-confidence exploitation, webshell,
                  CodeDOM breakout, C2 hit, verified malware SHA-256, BYOVD driver, or persistence).
        Next    : Keep host isolated. Follow the strict remediation order: Dump w3wp.exe memory
                  BEFORE recycling AppPools or rebooting -> Patch -> Full OS Reboot -> Rotate
                  machineKey across all web farm nodes.

.PARAMETER SinceDate
    UTC ISO-8601 start timestamp forwarded to all time-scoped checks (Checks 02, 03, 05, 06, 07, 08).
    Default: '2026-12-08T00:00:00Z'. Change if investigating an earlier or narrower incident window.

.PARAMETER AdditionalWebRoots
    Optional comma-separated extra IIS physical webroot paths (e.g., SCCM/WSUS or custom web apps)
    forwarded to Checks 01, 06, 07, and 08. Default: unset.

.PARAMETER AdditionalLogDirs
    Optional comma-separated extra IIS W3SVC log directories forwarded to Check 03 (Check-IISLogs.ps1).
    Default: unset.

.PARAMETER OutDir
    Optional local directory where each child script writes its <ScriptName>.json report and Check 06
    writes CompiledFilesInventory.csv. Created automatically if it does not exist. Default: unset.

.PARAMETER QuietBanner
    Switch to suppress this wrapper's top host/timestamp banner. Default: off.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response (recommended: run standalone scripts directly,
    # or stage scripts\triage\ alongside this runner first)
    run Check-CompiledAspNet.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR) (when full suite is staged to C:\ProgramData\NemesIIS)
    runscript -Raw='& "C:\ProgramData\NemesIIS\scripts\Run-AllTriageChecks.ps1" -SinceDate 2026-12-08T00:00:00Z -OutDir C:\ProgramData\NemesIIS_Triage'

.EXAMPLE
    # Local PowerShell (full 8-check sweep with JSON + CSV artifact export)
    .\Run-AllTriageChecks.ps1 -SinceDate 2026-12-08T00:00:00Z -OutDir C:\ProgramData\NemesIIS_Triage
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string[]]$AdditionalWebRoots,
    [string[]]$AdditionalLogDirs,
    [string]$OutDir,
    [switch]$QuietBanner
)

# Step 1: Apply Live Response / Falcon RTR safety settings and start overall runtime stopwatch.
# Why: Continue prevents non-terminating errors from aborting the remaining checks; SilentlyContinue suppresses progress noise.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$sw = [System.Diagnostics.Stopwatch]::StartNew()

# Step 2: Locate the sibling triage\ directory containing the 8 standalone check scripts; abort cleanly if missing.
$triageDir = Join-Path $PSScriptRoot 'triage'
if (-not (Test-Path -LiteralPath $triageDir -ErrorAction SilentlyContinue)) {
    Write-Output "[ERROR] Triage script directory not found: $triageDir"
    exit 1
}

# Step 3: Create -OutDir automatically when artifact export is requested so child JSON/CSV writes succeed.
if (-not [string]::IsNullOrWhiteSpace($OutDir) -and -not (Test-Path -LiteralPath $OutDir -ErrorAction SilentlyContinue)) {
    New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction SilentlyContinue | Out-Null
}

# Step 4: Define the ordered 8-check execution plan and declare which shared parameters each check accepts.
# Why: Each script runs independently via the call operator (&) in its own clean scope so variables never collide.
$plan = @(
    @{ Name = 'Check-PatchAndReboot.ps1';    UseSince = $false; UseWeb = $true;  UseLogs = $false; UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-EventLogs.ps1';         UseSince = $true;  UseWeb = $false; UseLogs = $false; UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-IISLogs.ps1';           UseSince = $true;  UseWeb = $false; UseLogs = $true;  UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-NetworkAndC2.ps1';      UseSince = $false; UseWeb = $false; UseLogs = $false; UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-TempAndDrops.ps1';      UseSince = $true;  UseWeb = $false; UseLogs = $false; UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-CompiledAspNet.ps1';    UseSince = $true;  UseWeb = $true;  UseLogs = $false; UseCsv = $true;  UsePrior = $false },
    @{ Name = 'Check-WebrootsAndDlls.ps1';   UseSince = $true;  UseWeb = $true;  UseLogs = $false; UseCsv = $false; UsePrior = $false },
    @{ Name = 'Check-MachineKeyAndPostEx.ps1'; UseSince = $true; UseWeb = $true; UseLogs = $false; UseCsv = $false; UsePrior = $true  }
)

# Step 5: Print consolidated runner banner unless suppressed by -QuietBanner.
if (-not $QuietBanner) {
    Write-Output '========================================================================'
    Write-Output "NemesIIS / CVE-2026-105519 / IIS2Bleed Full Triage Runner"
    Write-Output "Host: $env:COMPUTERNAME | RunUtc: $((Get-Date).ToUniversalTime().ToString('o')) | SinceUtc: $SinceDate"
    Write-Output '========================================================================'
}

# Step 6: Initialize verdict counters and the cross-check exploit flag passed to Check 08.
$posCount = 0
$probCount = 0
$clrCount = 0
$priorExploit = $false

# Step 7: Execute each check sequentially, forward only its supported parameters, and tally verdicts.
foreach ($step in $plan) {
    $scriptPath = Join-Path $triageDir $step.Name
    if (-not (Test-Path -LiteralPath $scriptPath -ErrorAction SilentlyContinue)) {
        Write-Output "[WARN] Missing script: $scriptPath"
        continue
    }

    # Step 7a: Build the parameter splat hashtable for this child script (always suppressing child banners).
    $params = @{ QuietBanner = $true }
    if ($step.UseSince) { $params['SinceDate'] = $SinceDate }
    if ($step.UseWeb -and $null -ne $AdditionalWebRoots -and $AdditionalWebRoots.Count -gt 0) { $params['AdditionalWebRoots'] = $AdditionalWebRoots }
    if ($step.UseLogs -and $null -ne $AdditionalLogDirs -and $AdditionalLogDirs.Count -gt 0) { $params['AdditionalLogDirs'] = $AdditionalLogDirs }
    if ($step.UsePrior -and $priorExploit) { $params['PriorExploitEvidence'] = $true }

    # Step 7b: Attach per-check JSON output path (and CompiledFilesInventory.csv for Check 06) when -OutDir is set.
    if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($step.Name)
        $params['JsonOutPath'] = Join-Path $OutDir "$baseName.json"
        if ($step.UseCsv) {
            $params['CsvOutPath'] = Join-Path $OutDir 'CompiledFilesInventory.csv'
        }
    }

    # Step 7c: Run the standalone script and parse its [Positive|Probable|Clear] header line for aggregation.
    $outputLines = & $scriptPath @params
    foreach ($line in $outputLines) {
        if ($line -match '^\[(Positive|Probable|Clear)\]\s+([^\s]+)') {
            $st = $Matches[1]
            $cid = $Matches[2]
            if ($st -eq 'Positive') { $posCount++ }
            elseif ($st -eq 'Probable') { $probCount++ }
            else { $clrCount++ }
            # Why: Exclude 01-PatchAndReboot from setting $priorExploit so a clean-but-unpatched host does not escalate Check 08.
            if ($cid -ne '01-PatchAndReboot' -and $st -ne 'Clear') { $priorExploit = $true }
        }
        # Why: Suppress individual child ElapsedSeconds lines so only one combined wall-clock total prints at the bottom.
        if ($line -notmatch '^ElapsedSeconds:') {
            Write-Output $line
        }
    }
}

# Step 8: Compute combined OverallVerdict (Positive > Probable > Clear) and print the final summary footer.
$overall = if ($posCount -gt 0) { 'Positive' } elseif ($probCount -gt 0) { 'Probable' } else { 'Clear' }
Write-Output '------------------------------------------------------------------------'
Write-Output "OverallVerdict : $overall (Positive: $posCount | Probable: $probCount | Clear: $clrCount)"
Write-Output "ElapsedSeconds : $([Math]::Round($sw.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

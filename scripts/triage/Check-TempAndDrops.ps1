<#
.SYNOPSIS
    Read-only hunter for NemesIIS staging, payload drops, and post-exploitation files in Windows Temp,
    IIS AppPool Temp, ProgramData, Users\Public, and System32 masquerade locations (Check 05).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ incident response triage script designed for Microsoft Defender
    for Endpoint Live Response, CrowdStrike Falcon Real Time Response (RTR), and local PowerShell.

    ATTACK STAGE & VULNERABILITY SCOPE:
    Checks for post-exploitation staging files, command-output redirect markers, privilege-escalation
    tools (GodPotato / PrintSpoofer / JuicyPotato), ransomware loaders (Weaxor / Mallox / .sorry),
    cryptominers, and RAT/implant binaries commonly dropped immediately after exploitation of:
      - NemesIIS (CVE-2026-142748) ASP.NET CodeDOM remote code execution
      - CVE-2026-105519 IIS/ASP.NET exploitation chain
      - IIS2Bleed (CVE-2026-145705) follow-on post-exploitation staging

    STEP-BY-STEP WALKTHROUGH OF WHAT THIS SCRIPT DOES:
      1. Parses and validates -SinceDate (UTC) and normalizes any comma-separated -OverrideTempDirs.
      2. Builds the target directory list (unless -OverrideTempDirs is supplied):
         - %SystemRoot%\Temp and %SystemRoot%\SystemTemp
         - %SystemRoot%\ServiceProfiles\*\AppData\Local\Temp (IIS AppPool worker %TEMP% paths)
         - %SystemDrive%\Users\*\AppData\Local\Temp and %SystemDrive%\Users\Public
         - Known NemesIIS subdirectories under %ProgramData%: WinHost, netsvc, xmllite, artx5v,
           MsEdge4435, MSAgent, b, Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7,
           plus any %ProgramData%\DeviceHealth_* or %ProgramData%\.k-* folders
         - %SystemDrive%\tempXLINK and %SystemDrive%\inetpub\temp
      3. Walks each directory safely up to depth 4 (skipping reparse points/junctions to prevent loops
         and catching AccessDenied per-folder so one locked directory never aborts the scan).
      4. Checks every file against known NemesIIS IoC filenames and full-path patterns regardless of
         timestamp (catching timestomped drops), skipping validly Authenticode-signed third-party
         binaries named agent.exe.
      5. Checks files created or modified on/after -SinceDate with executable/script extensions
         (.exe, .dll, .ps1, .bat, .hta, .vbs), excluding baseline Microsoft/AV/VM/PowerShell policy
         temp artifacts and any .exe/.dll/.ps1 with a valid Authenticode signature.
      6. Performs targeted non-recursive checks on %SystemRoot%\System32 for Mallox/Weaxor masquerade
         binaries (svchost.<5chars>.exe) and on the %ProgramData% root for recent unsigned scripts or
         executables (.bat, .exe, .ps1, .hta).
      7. Computes SHA-256 hashes (using read-only FileShare.ReadWrite handles so locked files do not
         error) for all discovered candidate artifacts and matches them against an embedded catalog
         of verified NemesIIS threat-intelligence SHA-256 hashes.
      8. Outputs a concise Clear/Probable/Positive checklist summary (and optional JSON report).

    EXACT PATHS, REGISTRY KEYS, AND PROCESSES ACCESSED:
      - Filesystem (Read-Only): Temp/ProgramData/Users\Public/System32 paths listed above.
      - Filesystem (Optional Write): Only writes a JSON file if -JsonOutPath is explicitly supplied.
      - Registry Keys: None.
      - Processes: None enumerated or opened.

    EDR / AV / LIVE RESPONSE SAFETY NOTES:
      - Strictly read-only inspection (except optional -JsonOutPath output).
      - Zero outbound network calls (no DNS lookups, no HTTP requests, no VirusTotal/cloud queries).
      - Zero binary execution, zero DLL/assembly loading, and zero script dot-sourcing of targets.
      - Zero raw <machineKey> secret printing, zero HKLM\SECURITY access, and zero lsass.exe access.
      - Enforces a soft runtime budget (-MaxRuntimeSeconds) so Live Response / RTR sessions never hang.

    PLAIN-ENGLISH RATING GUIDE (CLEAR / PROBABLE / POSITIVE):
      - Clear:
        Trigger : No NemesIIS IoC filenames/paths, no verified malicious SHA-256 hits, no System32
                  svchost.<5chars>.exe masquerades, and no suspicious recent unsigned drops found.
        Anti-FP : Validly Authenticode-signed .exe/.dll/.ps1 files (including signed agent.exe) and
                  known benign temp prefixes (MpCmdRun, WER, vmware, nuget, __PSScriptPolicyTest_, etc.)
                  are excluded automatically.
        Next    : Continue with the remaining triage checks; a Clear temp folder alone does not rule
                  out an in-memory implant or a cleaned-up webshell.
      - Probable:
        Trigger : A generic unsigned .exe/.dll/.ps1/.bat/.hta/.vbs created/modified on or after
                  -SinceDate in a staging directory, an unsigned ProgramData root drop, or a secondary
                  filename pattern match whose SHA-256 is not in the confirmed malware hash catalog.
        Next    : Inspect the flagged file paths, hashes, and contents offline WITHOUT executing them.
                  Confirm whether they belong to an authorized admin script or installer.
      - Positive:
        Trigger : A verified NemesIIS malware SHA-256 hash match, a high-confidence NemesIIS IoC
                  filename or actor directory path (e.g., o_<6chars>.txt, nmx_<8hex>.txt, nms_stage.exe,
                  gp.exe, WinHost, DeviceHealth_marker_), or System32\svchost.<5chars>.exe.
        Next    : Keep the host isolated. Preserve the flagged files and capture a w3wp.exe memory
                  dump BEFORE recycling AppPools, patching, or rebooting.

.PARAMETER SinceDate
    UTC ISO-8601 start timestamp for the recent unsigned drop window. Known NemesIIS IoC filenames
    and paths are still checked regardless of timestamp.
    Default: '2026-12-08T00:00:00Z'. Change if investigating an earlier or narrower incident window.

.PARAMETER JsonOutPath
    Optional local file path to write the full structured JSON triage report (including all evidence
    items). Default: unset (console output only). Specify when collecting artifacts for offline review.

.PARAMETER MaxRuntimeSeconds
    Soft maximum runtime budget in seconds (minimum enforced floor is 30 seconds). Leaves a 5-second
    margin to print the verdict cleanly if a host has huge temp directories.
    Default: 120. Increase on very busy servers with millions of temp files.

.PARAMETER QuietBanner
    Switch to suppress the top host/timestamp banner. Default: off. Used by Run-AllTriageChecks.ps1
    when aggregating multiple checks into one combined report.

.PARAMETER OverrideTempDirs
    Optional comma-separated list of directory paths to scan INSTEAD of the default Windows Temp,
    AppPool Temp, ProgramData, Users\Public, and System32 targets.
    Default: unset. Useful for unit testing or scanning a mounted forensic disk image.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response
    run Check-TempAndDrops.ps1 -parameters "-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR)
    runscript -CloudFile="Check-TempAndDrops.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"

.EXAMPLE
    # Local PowerShell (with optional JSON evidence export)
    .\Check-TempAndDrops.ps1 -SinceDate 2026-12-08T00:00:00Z -JsonOutPath C:\ProgramData\Check05.json
#>
[CmdletBinding()]
param(
    [string]$SinceDate = '2026-12-08T00:00:00Z',
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 120,
    [switch]$QuietBanner,
    [string[]]$OverrideTempDirs
)

# Headless Live Response / Falcon RTR Safety Settings:
# Continue prevents non-terminating errors from aborting checks; SilentlyContinue
# suppresses CLIXML progress noise in headless RTR/LR terminals.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Why: Start a wall-clock stopwatch and enforce a 30-second minimum floor so the script always
# has enough time to scan and cleanly print its final verdict before Live Response / RTR times out.
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

function Test-BudgetExceeded {
    <#
    .SYNOPSIS
        Checks whether the script has reached its soft runtime budget (leaving a small
        margin to print OverallVerdict and RecommendedAction cleanly).
    #>
    # Why: Reserve the final 5 seconds so loops exit gracefully and never truncate output mid-report.
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Step 1: Prepare an ordered list and case-insensitive HashSet to deduplicate expanded paths.
    $list = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputValues) { return @() }
    # Step 2: Split each argument on commas, strip surrounding quotes, expand %ENV% vars, and deduplicate.
    foreach ($item in $InputValues) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($part in ($item -split ',')) {
            $trimmed = $part.Trim().Trim('"').Trim("'")
            # Why: Expand %SystemDrive%/%ProgramData% tokens so caller paths match normalized OS paths.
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
    # Why: InvariantCulture + AssumeUniversal avoids locale-dependent MM/DD vs DD/MM parsing bugs on global servers.
    if ([string]::IsNullOrWhiteSpace($DateString)) { return $null }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($DateString.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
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
        # Step 1: Open the file read-only while allowing writers so active malware or IIS binaries stay readable.
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        # Step 2: Stream the file directly through .NET SHA256 (low memory overhead, never executes the file).
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } catch {
        # Why: Return $null on locked/deleted/unreadable files instead of crashing the triage loop.
        return $null
    } finally {
        # Step 3: Always release crypto and file handles deterministically.
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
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
        # Why: Checking Authenticode validity lets us suppress benign signed installers/agents without trusting filenames alone.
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
    # Step 1: Validate root path and seed an explicit LIFO stack (avoids deep recursion stack overflows).
    $results = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    if ([string]::IsNullOrWhiteSpace($RootPath) -or -not (Test-Path -LiteralPath $RootPath -ErrorAction SilentlyContinue)) {
        return $results
    }
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([PSCustomObject]@{ Path = $RootPath; Depth = 0 })

    # Step 2: Traverse directories iteratively until empty or runtime budget is reached.
    while ($stack.Count -gt 0) {
        if (Test-BudgetExceeded) { break }
        $curr = $stack.Pop()
        try {
            $dirInfo = New-Object System.IO.DirectoryInfo($curr.Path)
            # Why: Skip NTFS reparse points / directory junctions below depth 0 to prevent infinite loops or escaping scope.
            if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -and $curr.Depth -gt 0) {
                continue
            }
            # Step 3: Collect files in the current directory, optionally filtering by case-insensitive suffix list.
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
            # Step 4: Queue child directories if we have not exceeded MaxDepth.
            if ($curr.Depth -lt $MaxDepth) {
                foreach ($sub in $dirInfo.GetDirectories()) {
                    $stack.Push([PSCustomObject]@{ Path = $sub.FullName; Depth = ($curr.Depth + 1) })
                }
            }
        } catch [System.UnauthorizedAccessException] {
            # Why: Record partial coverage when a subfolder denies access, but keep scanning sibling folders.
            if ($null -ne $AccessDeniedFlag) { $AccessDeniedFlag.Value = $true }
        } catch {
            # Why: Ignore transient missing or locked subdirectories cleanly in live Temp folders.
        }
    }
    return $results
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
    # Why: Return a consistent schema consumed by both console output and optional JSON export.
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

    # Step 1: Detect current privilege level (SYSTEM / Admin / Limited) so analysts know if ACL gaps are expected.
    $elevation = 'Limited'
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq 'S-1-5-18') { $elevation = 'SYSTEM' }
        elseif ((New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $elevation = 'Admin' }
    } catch {}

    # Step 2: Print the run header banner unless suppressed by -QuietBanner (used by Run-AllTriageChecks.ps1).
    if (-not $QuietBanner) {
        Write-Output '========================================================================'
        Write-Output $ScriptTitle
        Write-Output "Host: $env:COMPUTERNAME | Elevation: $elevation | RunUtc: $((Get-Date).ToUniversalTime().ToString('o'))"
        if ($SinceUtc -ne [datetime]::MinValue) {
            Write-Output "SinceUtc: $($SinceUtc.ToString('o'))"
        }
        Write-Output '========================================================================'
    }

    # Step 3: Print the headline verdict, coverage, bounded Why explanation, and analyst Meaning guidance.
    $whyOut = if ($Result.Why.Length -gt 450) { $Result.Why.Substring(0, 447) + '...' } else { $Result.Why }
    Write-Output "[$($Result.Status)] $($Result.CheckId) (Coverage: $($Result.Coverage))"
    Write-Output "  Why    : $whyOut"
    Write-Output "  Meaning: $($Result.Meaning)"

    # Step 4: For Probable/Positive verdicts, print up to MaxEvidenceLines non-benign items (truncated for RTR readability).
    if ($Result.Status -ne 'Clear' -and $null -ne $Result.EvidenceItems -and $Result.EvidenceItems.Count -gt 0) {
        $interesting = @($Result.EvidenceItems | Where-Object {
            ($null -eq $_.Classification -or $_.Classification -ne 'Benign') -and
            ($null -eq $_.Type -or $_.Type -ne 'BenignInternalBackend')
        })
        if ($interesting.Count -gt 0) {
            Write-Output "  Top Evidence (showing $([Math]::Min($MaxEvidenceLines, $interesting.Count)) of $($interesting.Count)):"
            $shown = 0
            # Why: Flatten non-empty properties per evidence item and cap each value at 120 chars to keep RTR output readable.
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

    # Step 5: Report total elapsed runtime for performance visibility in Live Response / RTR sessions.
    Write-Output "ElapsedSeconds: $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"

    # Step 6: Optionally serialize the complete result object to UTF-8 JSON (without BOM) when -JsonOutPath is set.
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
#   A read-only lookup dictionary mapping lowercase 64-char SHA-256 hashes of known NemesIIS
#   webshells, privilege-escalation loaders (GodPotato/PrintSpoofer/JuicyPotato), BYOVD drivers,
#   ransomware payloads (Weaxor/Mallox/.sorry/NMS1), RATs (TdAgent/DSH/Gh0st/FleetAgent), and
#   cryptominers to a human-readable family/source label.
# Where the hashes come from:
#   Public incident-response advisories from Blackfish, Huntress, Elastic, SOCRadar, DFIR_Radar,
#   Palo Alto Unit 42, Acronis TRU, Arctic Wolf, Bitdefender, Symantec, Kagias, Sophos, Cisco Talos,
#   Field Effect, Ben Young, pseudosu, Divert, r3nzsec, watchTowr, and Lupovis.
# Why it is embedded inline:
#   Keeps this script 100% standalone and offline-safe with zero external files or network lookups.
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


function Invoke-Check05TempAndDropDirs {
    <#
    .SYNOPSIS
        Check 05: Hunts Windows\Temp, SystemTemp, IIS ServiceProfiles temp folders, ProgramData, and Users\Public for NemesIIS drop artifacts.
    #>
    param(
        [datetime]$SinceUtc,
        [string[]]$TempDirOverrides
    )
    # Step 1: Initialize result accumulators, candidate hash queue, and partial-coverage flags.
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $candidatePaths = New-Object 'System.Collections.Generic.List[string]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $accessDenied = $false
    $scannedDirs = 0

    # Step 2: Assemble the list of temp and staging directories to inspect (or honor -OverrideTempDirs).
    $dirsToScan = New-Object 'System.Collections.Generic.List[string]'
    if ($TempDirOverrides.Count -gt 0) {
        foreach ($d in $TempDirOverrides) { $dirsToScan.Add($d) }
    } else {
        # Step 2a: Add core Windows Temp and Windows 11/Server 2025 SystemTemp locations.
        $dirsToScan.Add((Join-Path $env:SystemRoot 'Temp'))
        $sysTemp = Join-Path $env:SystemRoot 'SystemTemp'
        if (Test-Path -LiteralPath $sysTemp -ErrorAction SilentlyContinue) { $dirsToScan.Add($sysTemp) }
        # Step 2b: Add IIS AppPool and service-account %TEMP% folders under ServiceProfiles.
        $spRoot = Join-Path $env:SystemRoot 'ServiceProfiles'
        if (Test-Path -LiteralPath $spRoot -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $spRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $t = Join-Path $_.FullName 'AppData\Local\Temp'
                if (Test-Path -LiteralPath $t -ErrorAction SilentlyContinue) { $dirsToScan.Add($t) }
            }
        }
        # Step 2c: Add per-user AppData\Local\Temp folders (catches interactive/service-account staging).
        $usersRoot = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $usersRoot -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $t = Join-Path $_.FullName 'AppData\Local\Temp'
                if (Test-Path -LiteralPath $t -ErrorAction SilentlyContinue) { $dirsToScan.Add($t) }
            }
        }
        # Step 2d: Add known NemesIIS threat-actor staging subdirectories inside %ProgramData%.
        foreach ($pdSub in @('WinHost', 'netsvc', 'xmllite', 'artx5v', 'MsEdge4435', 'MSAgent', 'b')) {
            $p = Join-Path $env:ProgramData $pdSub
            if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $dirsToScan.Add($p) }
        }
        # Step 2e: Add secondary NemesIIS drop roots (C:\tempXLINK and C:\inetpub\temp for lsass.dmp).
        foreach ($extraDrop in @(
            (Join-Path $env:SystemDrive 'tempXLINK'),
            (Join-Path $env:SystemDrive 'inetpub\temp')
        )) {
            if (Test-Path -LiteralPath $extraDrop -ErrorAction SilentlyContinue) { $dirsToScan.Add($extraDrop) }
        }
        # Step 2f: Add the hardcoded c2py cache GUID folder and dynamic DeviceHealth_* / .k-* actor folders.
        $c2pyCache = Join-Path $env:ProgramData 'Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7'
        if (Test-Path -LiteralPath $c2pyCache -ErrorAction SilentlyContinue) { $dirsToScan.Add($c2pyCache) }
        if (Test-Path -LiteralPath $env:ProgramData -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $env:ProgramData -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(?i)(DeviceHealth_|\.k-)' } | ForEach-Object {
                $dirsToScan.Add($_.FullName)
            }
        }
        # Step 2g: Add C:\Users\Public (frequently writable by low-privilege IIS AppPool identities).
        $pub = Join-Path $env:SystemDrive 'Users\Public'
        if (Test-Path -LiteralPath $pub -ErrorAction SilentlyContinue) { $dirsToScan.Add($pub) }
    }

    # Step 3: Define IoC filename/path regexes (checked regardless of mtime) and benign baseline exclusions.
    # Why: Matching known IoC filenames without a date filter catches timestomped actor tools and markers.
    $iocFileRegex = '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|NEMFLAG_.*|nemesis_url-main_.*\.txt|main_\d+\.txt|KB\d+\.tmp|s\.b64|gp\.exe|nms_stage\.exe|iisexpress_worker\.exe|cs_sync\.exe|cs\.out|zcj_sam\.hiv|zcj_sys\.hiv|lsass\.dmp|winhost\.exe(\.new)?|netsrv\.exe|netsvc\.exe|whsvc\.bat|agent\.exe|DeviceHealth_marker_[0-9a-f]{10}\.txt|FinalNimAgent\.exe|GodPotato-NET4\.exe|biont_status\.log|hwa_status\.log|PhotoFrame\.scr|Chrome-111\.exe|Chrome-2\.exe|AGHelper_x64\.exe|p214e94\.ps1|c2py_watch_.*\.ps1|config_oegzvp\.tmp|UD8\.dll|e4241\.dll|p4144\.bin|psp4144\.bin|nw2\.exe|4e\.exe|serverr\.exe|TiWorkerrdy9\.exe|WmiPrvSErdy9\.exe|upsupx3\.exe|conhoz\.exe|1hu1\.exe|Online\.dll|inst178490\.hta|npp\.nzp|ayalwt\.dll|kjdaajlxp\.dll|axfyti\.dll|poc_nemesiis_rce\.txt|o_yavah0\.txt|winaie\.msi|cap\.run-.*\.ps1|svchost\.[a-z0-9]{5}\.exe|\.X[0-9a-f]{6}-u)$'
    $iocPathRegex = '(?i)(\\EdgeComponentStaging\\|\\ASPNET_Cache\\iisexpress_worker\.exe|\\DeviceHealth_[0-9a-f]{10}\\|\bnemesis_url\\main_\d+\.txt$|\\xmllite\\config\.dat$|\\H_[0-9a-f]{6}\\[^\\]+\.txt$|\\Caches\\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\\|\\ProgramData\\MSAgent\\|\\tempXLINK\\|\\inetpub\\temp\\lsass\.dmp$)'
    # Why: Exclude routine signed/unsigned Microsoft, AV, virtualization, and PowerShell Constrained Language temp files.
    $baselineExcludeRegex = '(?i)^(MpCmdRun|WER|vmware|qemu|vbox|nuget|chocolatey|datadog|cab_|aria-debug|Diagnostic|__PSScriptPolicyTest_)'
    $budgetHit = $false

    # Step 4: Walk each target directory safely (depth 4 max) and evaluate every file.
    foreach ($dir in $dirsToScan) {
        if (Test-BudgetExceeded) { $budgetHit = $true; break }
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        $scannedDirs++
        $files = Get-SafeChildItems -RootPath $dir -AccessDeniedFlag ([ref]$accessDenied) -MaxDepth 4
        foreach ($f in $files) {
            if (Test-BudgetExceeded) { $budgetHit = $true; break }
            # Step 4a: Check high-signal NemesIIS IoC filenames and full paths first (timestomp-safe).
            $isIocName = ($f.Name -match $iocFileRegex) -or ($f.FullName -match $iocPathRegex)
            if ($isIocName) {
                # Why: Many commercial RMM/monitoring tools ship a legitimately signed agent.exe; skip if validly signed.
                if ($f.Name -ieq 'agent.exe' -and (Get-AnyValidSignature -Path $f.FullName)) { continue }
                $sha = Get-SafeFileSha256 -Path $f.FullName
                $candidatePaths.Add($f.FullName)
                # Why: Promote distinctive NemesIIS filenames and exact actor directory paths directly to Positive;
                # keep broader pattern-only names at Probable unless Step 7 confirms a malicious SHA-256 hash.
                if ($f.Name -match '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|NEMFLAG_|nemesis_url-main_|nms_stage\.exe|gp\.exe|cs_sync\.exe|zcj_|winhost\.exe|netsrv\.exe|FinalNimAgent\.exe|GodPotato-NET4\.exe|DeviceHealth_marker_|PhotoFrame\.scr|nw2\.exe|svchost\.[a-z0-9]{5}\.exe|p214e94\.ps1|c2py_watch_)' -or $f.FullName -match $iocPathRegex) {
                    $positives.Add("NemesIIS temp/drop IoC: $($f.FullName) (SHA256: $sha)")
                } else {
                    $probables.Add("Pattern match in drop dir: $($f.FullName) (SHA256: $sha)")
                }
                $evidence.Add([PSCustomObject]@{ Path = $f.FullName; LastWriteUtc = $f.LastWriteTimeUtc.ToString('o'); SHA256 = $sha; Reason = 'IoCFilename' })
                continue
            }

            # Step 4b: Flag generic unsigned executables/scripts dropped on or after SinceUtc as Probable.
            # Why: Exempt baseline prefixes and validly Authenticode-signed .exe/.dll/.ps1 files to prevent routine patch/installer noise.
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

    # Step 5: Check %SystemRoot%\System32 (non-recursive) for Mallox/Weaxor masquerading svchost.<5chars>.exe binaries.
    if ($TempDirOverrides.Count -eq 0 -and -not $budgetHit) {
        $sys32Dir = Join-Path $env:SystemRoot 'System32'
        if (Test-Path -LiteralPath $sys32Dir -ErrorAction SilentlyContinue) {
            try {
                # Why: Legitimate Windows svchost.exe has no 5-character suffix; svchost.<5chars>.exe is a known ransomware IoC.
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

    # Step 6: Check %ProgramData% root (non-recursive) for recent unsigned executables or scripts (.bat/.exe/.ps1/.hta).
    if ($TempDirOverrides.Count -eq 0 -and -not $budgetHit -and (Test-Path -LiteralPath $env:ProgramData -ErrorAction SilentlyContinue)) {
        try {
            # Why: Attackers frequently drop staging scripts directly into C:\ProgramData root; exclude baseline and signed files.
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

    # Step 7: Verify SHA-256 of every unique candidate drop artifact against the embedded 192-hash malware catalog.
    # Why: Promotes any renamed or pattern-only Probable drop directly to Positive if its binary hash matches known NemesIIS malware.
    $seenHash = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cp in $candidatePaths) {
        if (Test-BudgetExceeded) { $budgetHit = $true; break }
        if ([string]::IsNullOrWhiteSpace($cp) -or -not $seenHash.Add($cp)) { continue }
        $sha = Get-SafeFileSha256 -Path $cp
        if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
            $positives.Add("Drop matches verified NemesIIS malware SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $cp [$sha]")
            $evidence.Add([PSCustomObject]@{ Path = $cp; SHA256 = $sha; Family = $script:MaliciousSha256Catalog[$sha]; Reason = 'MaliciousSha256Match' })
        }
    }

    # Step 8: Compute final Coverage and Status (Positive > Probable > Clear) and build plain-English Why/Meaning text.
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

# ========================================================================
# SCRIPT ENTRY POINT: PARSE ARGUMENTS, RUN CHECK 05, AND EMIT REPORT
# ========================================================================
# Step 1: Parse -SinceDate strictly as UTC ISO-8601; abort cleanly if malformed.
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
# Step 2: Normalize any comma-separated override paths, execute Check 05, and format checklist/JSON output.
$tempOverList = Resolve-CommaSeparatedList -InputValues $OverrideTempDirs
$out = Invoke-Check05TempAndDropDirs -SinceUtc $sinceUtc -TempDirOverrides $tempOverList
Write-ChecklistOutput -Result $out.Result -ScriptTitle 'NemesIIS Check 05: Windows\Temp, AppPool Temp & Drop Directories' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

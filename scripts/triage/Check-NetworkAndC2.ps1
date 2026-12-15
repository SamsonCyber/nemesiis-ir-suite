<#
.SYNOPSIS
    Read-only outbound TCP connection, local DNS cache, C2 IoC, and SHA-256 malware hash checker
    for NemesIIS (CVE-2026-142748), CVE-2026-105519, and IIS2Bleed (CVE-2026-145705) post-exploitation.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ triage script built for Incident Response, Microsoft Defender
    for Endpoint Live Response, and CrowdStrike Falcon RTR. It checks whether an IIS server is
    actively communicating with known NemesIIS command-and-control (C2), staging, or mining
    infrastructure, exhibiting suspicious outbound connections from IIS/compiler processes, or
    executing/storing known NemesIIS post-exploitation malware binaries.

    VULNERABILITIES & ATTACK STAGES CHECKED
      - Post-Exploitation Following NemesIIS (CVE-2026-142748), IIS Path/Query Desync
        (CVE-2026-105519), or IIS2Bleed (CVE-2026-145705):
          * Active C2 beacons, reverse SOCKS5 pivots, Cobalt Strike / Gh0st / FleetAgent / TdAgent
            / DSH / ransomware staging outbound connections.
          * Unexpected outbound traffic from w3wp.exe (excluding legitimate RFC1918 SQL/AD/LDAP/
            Redis/SMTP/HTTP backend traffic), compiler processes (vbc.exe, csc.exe), MSBuild.exe
            (non-443), or any process contacting cloud IMDS (169.254.169.254).
          * Local Windows DNS client cache hits for known NemesIIS staging, C2, and mining domains.
          * Running non-Microsoft executables and user-supplied -ScanPaths artifacts matched
            against 278 verified NemesIIS SHA-256 malware hashes (webshells, Potato priv-esc
            loaders, BYOVD AV-killers, ransomware, miners, and native IIS modules).

    WHAT THIS SCRIPT DOES (STEP BY STEP)
      1. Builds a PID-to-process lookup map from local CIM/WMI (Win32_Process) unless -SkipNetwork
         is specified.
      2. Reads active local outbound TCP sockets (Established and SynSent via Get-NetTCPConnection)
         and evaluates each non-loopback remote IP:
           a. Match in 242-IP verified C2/staging/mining catalog -> Positive.
           b. Match in 13-IP threat-intel actor outbound catalog -> Probable.
           c. Outbound from vbc.exe or csc.exe, any connection to cloud IMDS (169.254.169.254),
              MSBuild.exe off port 443, or w3wp.exe connecting outside RFC1918/link-local standard
              enterprise backend ports -> Probable (benign internal backend sockets are logged as
              BenignInternalBackend and never raise an alert).
      3. Reads the local Windows DNS client cache (Get-DnsClientCache; makes ZERO live DNS queries)
         and checks entries against 78 verified C2/staging/pool patterns (74 staging/C2 domains/URLs, 1 boundary-
         checked short domain r87.me, 3 mining pool domains, plus 4 EtherHiding Ethereum RPC endpoints that require active miner/suspicious
         process corroboration before escalating from Probable to Positive).
      4. Enumerates running processes outside C:\Windows\System32 and SysWOW64, skips binaries with
         a valid Microsoft Authenticode signature, computes SHA-256 via FileShare.ReadWrite, and
         matches against the 278-entry verified NemesIIS malware hash catalog.
      5. Hashes any files or folders explicitly supplied via -ScanPaths against the same 278-hash
         catalog (this step runs even if -SkipNetwork is set).

    EXACT LOCATIONS & APIS READ
      - Local Process Metadata (read-only): Get-CimInstance Win32_Process (PID, Name, ExecutablePath)
      - Local TCP Table (read-only): Get-NetTCPConnection -State Established, SynSent
      - Local DNS Resolver Cache (read-only): Get-DnsClientCache
      - Executable Signature & Hash Checks (read-only, FileShare.ReadWrite):
          Get-AuthenticodeSignature + System.Security.Cryptography.SHA256 on running non-System32
          executables and any user-provided -ScanPaths targets.

    SAFETY, READ-ONLY GUARANTEE & EDR/AV NOTES
      - Strictly read-only: makes ZERO changes to network configuration, firewall rules, DNS cache,
        processes, registry, or disk files. The ONLY optional disk write is a JSON report if
        -JsonOutPath is explicitly passed.
      - Zero outbound network calls and zero DNS queries (strictly reads local OS socket tables
        and the existing in-memory DNS client cache).
      - Zero binary execution (never runs scanned executables or external utilities).
      - Zero access to HKLM\SECURITY, SAM, lsass.exe, or credential stores.
      - Uses FileShare.ReadWrite when hashing files so currently executing or locked binaries are
        hashed cleanly without sharing violations.
      - Fast-skips System32/SysWOW64 and Microsoft-signed running binaries to minimize CPU/disk I/O
        and stay well inside Live Response / Falcon RTR timeouts.

    RATING GUIDE (WHAT THE VERDICT MEANS)
      - Clear    : No active TCP connections to known NemesIIS C2 or actor IPs, no suspicious
                   w3wp/compiler/IMDS outbound sockets, no C2/miner DNS cache entries, and no
                   matching SHA-256 malware hashes on running processes or -ScanPaths targets.
                   Note: Live socket and DNS cache inspection is point-in-time; short-lived
                   connections that already closed before triage are not visible here (correlate
                   with Checks 02, 03, 05-08 and firewall/EDR telemetry).
      - Probable : Outbound TCP to a threat-intel actor IP, unexpected outbound TCP from w3wp.exe
                   (non-backend), vbc.exe, csc.exe, MSBuild.exe (non-443), or to cloud IMDS
                   (169.254.169.254), OR a mining pool domain in DNS cache without an active miner.
                   Next step: Inspect the owning process tree, command line, and destination IP
                   immediately; correlate with IIS logs (Check 03) and temp/webroot checks (05/07).
      - Positive : Active outbound TCP to a verified NemesIIS C2 IP, DNS cache hit for a verified
                   NemesIIS staging/C2 domain (or mining pool paired with an active miner process),
                   or an exact SHA-256 match against the 278-entry NemesIIS malware catalog on a
                   running process or -ScanPaths file.
                   Next step: Isolate the host immediately and capture w3wp.exe memory BEFORE
                   recycling AppPools or rebooting.
      - Anti-FP  : Excludes loopback sockets, excludes legitimate w3wp.exe connections to RFC1918/
                   link-local enterprise backend ports (25, 53, 80, 389, 443, 587, 636, 1433, 3268,
                   3269, 3306, 5432, 6379), applies strict host boundaries to short domains like
                   r87.me so unrelated domains (e.g., user87.me) never false-match, and requires
                   active miner corroboration before rating mining pool DNS entries Positive.

.PARAMETER ScanPaths
    Optional file or directory paths (array or comma-separated string for Live Response / RTR) to
    recursively hash and check against the 278-entry NemesIIS SHA-256 malware catalog in addition
    to running processes. Default: none. Works even when -SkipNetwork is specified.

.PARAMETER JsonOutPath
    Optional file path where a structured JSON copy of the check result will be written (UTF-8
    without BOM). Default: none (stdout only).

.PARAMETER MaxRuntimeSeconds
    Soft runtime budget in seconds (enforced minimum of 30s). Default: 120. Increase if passing a
    large directory tree via -ScanPaths.

.PARAMETER QuietBanner
    Switch to omit the header banner (Host/Elevation/RunUtc). Default: off.

.PARAMETER SkipNetwork
    Switch to skip live TCP connection, DNS cache, and running-process scans while still hashing
    any files provided via -ScanPaths (sets Coverage to Partial). Default: off. Useful for offline
    file-hash triage on collected evidence directories.

.EXAMPLE
    # Local PowerShell (live network, DNS cache, and running-process hash triage):
    .\Check-NetworkAndC2.ps1

.EXAMPLE
    # Local PowerShell hashing specific suspect files/folders and saving JSON output:
    .\Check-NetworkAndC2.ps1 -ScanPaths "C:\Windows\Temp\suspicious.dll,C:\inetpub\wwwroot\bin" -JsonOutPath C:\ProgramData\NemesIIS\check04.json

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response:
    run Check-NetworkAndC2.ps1
    run Check-NetworkAndC2.ps1 -parameters "-ScanPaths 'C:\Windows\Temp' -JsonOutPath C:\ProgramData\NemesIIS\check04.json"

.EXAMPLE
    # CrowdStrike Falcon Real Time Response (RTR):
    runscript -CloudFile="Check-NetworkAndC2" -CommandLine=""
    runscript -CloudFile="Check-NetworkAndC2" -CommandLine="-ScanPaths 'C:\Windows\Temp\suspicious.dll' -JsonOutPath 'C:\ProgramData\NemesIIS\check04.json'"
#>
[CmdletBinding()]
param(
    [string[]]$ScanPaths,
    [string]$JsonOutPath,
    [int]$MaxRuntimeSeconds = 120,
    [switch]$QuietBanner,
    [switch]$SkipNetwork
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
    # Reserve 5 seconds before MaxRuntime so output and optional JSON export finish cleanly
    return ($script:Stopwatch.Elapsed.TotalSeconds -ge ($script:MaxRuntime - 5))
}

function Resolve-CommaSeparatedList {
    <#
    .SYNOPSIS
        Normalizes [string[]] parameters so Live Response / RTR single-string arguments
        containing commas (e.g., "C:\web1,D:\web2") split cleanly into trimmed unique paths.
    #>
    param([string[]]$InputValues)
    # Preserve order while deduplicating paths case-insensitively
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
        # Why FileShare.ReadWrite: active executables/DLLs loaded in memory cannot be opened with default exclusive read
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } catch {
        # Return $null cleanly on protected/inaccessible binaries instead of throwing errors
        return $null
    } finally {
        # Dispose crypto provider and file handle deterministically
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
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
        # Verify both cryptographic validity AND Microsoft signer subject (self-signed or untrusted certs return $false)
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        if ($null -eq $sig -or $sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            return $false
        }
        # Confirm the valid signing certificate belongs to Microsoft Corporation / Microsoft Windows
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

    # Identify caller privilege level (SYSTEM, Admin, or Limited) for triage context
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

    # On non-Clear verdicts, print up to MaxEvidenceLines non-benign evidence summaries (excluding BenignInternalBackend)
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
                # Flatten each evidence item's non-empty fields into "Name=Value | ..."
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

# Static Threat-Intel Catalog (278 hashes): Verified 64-char lowercase SHA-256 malware hashes
# sourced from Blackfish, Huntress, Elastic, SOCRadar, DFIR_Radar, Unit 42, Acronis TRU,
# Arctic Wolf, Bitdefender, Symantec, Kagias, Sophos, Cisco Talos, Field Effect, r3nzsec,
# watchTowr, Lupovis, Ben Young, and pseudosu. Any exact match rates Positive.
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


# Static Threat-Intel Catalog (242 IPs): Verified NemesIIS C2, payload staging, and mining pool IPs
# aligned 1:1 with the suite's KQL hunting rule 05 (distinct from opportunistic inbound scanner IPs).
# Any active outbound TCP connection to an IP in this set rates Positive.
$script:C2IpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '141.5.106.191', '104.167.241.131', '47.84.15.227', '210.91.119.144',
    '198.211.104.54', '194.36.178.241', '193.239.166.54', '129.226.91.205',
    '38.102.85.181', '45.39.198.18', '45.86.68.64', '104.243.43.115',
    '132.243.175.158', '134.255.225.217', '149.56.17.168', '180.71.194.241',
    '38.242.137.130', '59.96.60.100', '172.105.169.125', '182.255.88.100',
    '177.231.251.14', '130.12.182.25', '186.240.199.73', '69.48.229.90',
    '144.208.127.163', '162.35.108.23', '2.57.122.129', '149.104.111.71',
    '149.104.111.81', '38.33.137.165', '38.33.137.163', '38.33.137.145',
    '38.33.129.162', '38.33.135.99', '144.31.6.10', '172.245.80.44',
    '38.76.210.37', '198.200.58.21', '141.95.72.59', '15.235.234.199',
    '179.43.140.215', '45.3.54.103', '65.111.26.133', '5.253.57.10',
    '79.133.42.141', '168.144.137.247', '112.25.169.110', '45.12.53.205',
    '149.28.144.228', '89.40.145.75', '135.148.169.50', '132.243.219.70',
    '91.121.223.40', '91.92.43.233', '89.180.86.231', '149.104.83.63',
    '107.189.10.95', '212.83.162.37', '104.223.123.137', '87.118.88.159',
    '132.243.166.7', '154.66.106.155', '130.94.109.54', '149.71.98.81',
    '177.72.161.228', '193.143.1.163', '91.215.85.158', '68.164.5.179',
    '130.94.37.220', '186.190.215.154', '106.54.13.23', '39.109.109.18',
    '47.97.197.89', '113.44.130.39', '115.231.176.128', '200.125.32.10',
    '102.220.160.82', '194.60.201.40', '43.240.222.129', '198.13.159.41',
    '154.201.91.13', '51.79.162.49', '167.104.103.8', '143.198.171.155',
    '64.225.113.131', '176.65.149.159', '176.65.148.91', '206.187.203.9',
    '77.239.124.139', '179.43.183.154', '197.255.224.29', '191.101.130.216',
    '156.246.93.111', '143.246.58.21', '34.217.81.224', '98.83.120.7',
    '170.39.193.185', '146.19.69.62', '103.85.20.214', '156.229.27.131',
    '158.247.202.78', '9.247.136.111', '92.44.163.16', '200.125.32.102',
    '203.91.76.102', '151.243.18.14', '43.165.186.129', '211.101.239.28',
    '70.34.206.199', '64.83.17.253', '64.89.161.7', '94.183.156.20',
    '103.121.91.75', '103.142.212.35', '103.163.66.187', '103.40.14.87',
    '103.88.33.101', '104.233.151.35', '105.66.133.67', '106.51.68.70',
    '107.149.188.45', '110.42.32.117', '111.124.198.113', '111.170.153.149',
    '111.93.127.58', '113.20.3.196', '114.66.36.40', '116.62.4.149',
    '117.187.184.207', '117.238.234.161', '120.199.9.131', '120.29.5.1',
    '124.222.21.29', '130.94.92.168', '132.243.175.146', '136.244.112.248',
    '140.235.39.236', '144.52.87.11', '144.52.87.41', '144.76.60.58',
    '146.19.49.222', '146.4.7.30', '146.70.147.23', '149.104.31.205',
    '149.104.78.225', '152.233.30.18', '153.126.164.182', '155.117.98.101',
    '156.234.168.2', '159.65.135.219', '167.172.148.209', '169.197.142.15',
    '171.232.252.238', '172.67.168.131', '176.52.129.69', '177.11.55.112',
    '180.188.16.105', '181.193.33.234', '183.82.123.79', '185.194.53.220',
    '185.211.100.226', '185.229.190.98', '185.23.253.98', '188.166.25.149',
    '188.190.31.57', '189.105.65.64', '189.172.26.35', '196.206.225.68',
    '196.206.225.70', '196.251.102.210', '198.104.107.142', '198.38.83.6',
    '2.57.122.12', '2.59.219.38', '201.235.66.22', '204.12.163.85',
    '206.206.125.75', '206.238.180.72', '208.123.119.125', '210.1.226.5',
    '211.167.38.218', '211.167.38.226', '217.138.201.140', '221.121.2.177',
    '222.138.96.137', '23.166.88.129', '23.166.88.228', '23.166.88.28',
    '23.94.252.94', '23.95.190.126', '31.24.80.50', '36.154.76.210',
    '38.107.226.234', '38.143.66.60', '38.55.133.238', '38.60.235.144',
    '38.75.137.171', '38.91.106.108', '38.91.107.112', '38.98.2.33',
    '38.98.2.44', '42.61.41.5', '43.163.227.71', '43.226.58.240',
    '45.136.184.135', '45.61.129.114', '45.82.101.9', '46.30.188.173',
    '46.36.35.71', '47.243.64.18', '47.79.86.207', '48.102.239.2',
    '51.146.240.30', '51.15.109.222', '51.75.116.50', '52.247.250.166',
    '58.87.96.44', '59.110.156.10', '64.120.92.37', '64.176.59.221',
    '64.204.80.111', '66.154.101.49', '67.205.0.146', '67.220.7.79',
    '67.220.73.34', '67.220.85.202', '68.164.5.119', '68.168.29.21',
    '68.168.29.23', '68.221.224.102', '72.2.1.24', '77.74.96.2',
    '8.138.87.19', '8.221.108.61', '81.22.193.248', '82.156.215.91',
    '83.96.72.1', '84.32.70.155', '89.39.66.235', '91.231.186.50',
    '94.103.168.97', '95.179.136.140'
)) { [void]$script:C2IpSet.Add($ip) }

# Static Threat-Intel Catalog (13 IPs): Actor/scanner IPs observed in Field Effect & SOCRadar intel.
# Why Probable instead of Positive: outbound TCP from an internal server to one of these IPs is
# suspicious and warrants investigation, while inbound scans from them are ignored in Check-IISLogs.
$script:ActorOutboundIpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ip in @(
    '23.166.88.6', '38.114.120.119', '45.248.9.172', '179.43.175.22',
    '103.124.107.147', '138.68.41.165', '167.104.97.64', '168.144.139.48',
    '198.211.100.122', '47.111.107.38', '47.97.105.84', '85.155.149.11',
    '89.117.1.152'
)) { [void]$script:ActorOutboundIpSet.Add($ip) }

# Static Threat-Intel Catalog (74 domains/URLs): Verified NemesIIS C2 and payload staging domains
# checked against the local Windows DNS client cache (narrowed to full hostnames/buckets to avoid FPs).
$script:C2DomainPatterns = @(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com',
    'c05.45-39-198-18.sslip.io',
    'td-pool-01.f1push-eino.workers.dev',
    'pub-9156483da38d45109355f96a7ae12cc1.r2.dev',
    'localaiphotoshop.com',
    'near-copper-alligator.myfilebase.com',
    '179.43.175.22.nip.io',
    '888317.xyz',
    'docushare.b-cdn.net',
    'filebin.net/nemesiis2026',
    'un.info.np/users/app_protected_files',
    'neme.excellentboy.xyz',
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
    'ultimatesoft.net',
    '2oc.contentkeeper.io',
    'greedycat.oss-cn-hongkong.aliyuncs.com',
    'xchat-cdn.oss-accelerate.aliyuncs.com',
    'nemesis-relay.infraestrutura-dab.workers.dev',
    'nemesis-relay.coral-86-2.workers.dev',
    'wispy-glade-2b61.leovo9304.workers.dev',
    'pub-9f713b44098e49fc88246a955a24dd58.r2.dev',
    'webcast-lou-operating-fellowship.trycloudflare.com',
    'exoticamart.oss-ap-southeast-1.aliyuncs.com',
    'twsssssssssss-1380831935.cos.ap-singapore.myqcloud.com',
    'alphaprod.s3.amazonaws.com/AWS/100__destined_for_your_love_936022961',
    '9a84bfeab8f425.app.lhr.life',
    'ab5fa5cf6b3037.app.lhr.life',
    'etyoz-23-234-91-217.run.pinggy-free.link',
    'c2.64.89.161.7.sslip.io',
    '167-114-187-145.sslip.io',
    '45-207-225-224.sslip.io',
    '94.183.156.20.sslip.io',
    'sss.9gvjj3.dnslog.cn',
    'd.yuetu.xin',
    'openclowrestui.com',
    'sync.microsoftupdateonline.com',
    'devcloud.omikai.com',
    'c2.179.43.183.154.sslip.io',
    'c05.143-246-58-21.sslip.io',
    'www.ll0c.top',
    'authshieldmax.com',
    'ai4education.me',
    'cdn.kuemeranti.store',
    'cloud.hello-guitar.com',
    'einsteineducationecosystem.com',
    'fusioneconomynow.com',
    'foxxdentalpbx.mtechli.com',
    'hsstandup.com',
    'support.globalmining-services.top',
    'tapfuse.io',
    'www.intranetntplc.com',
    'www.ipabus.com',
    'www.xuanying.dpdns.org',
    'chi.or.kr/1.exe',
    'mindgo.com.tw/patches.zip',
    'pre-unico.digital.gob.es/Monitoring/HealthCheck.aspx?k=HealthCheck2026',
    'pay.maria.org.tw',
    'stablecoin-api.bilira.co/crypto/fees',
    'd8264fad-071f-4138-86d3-432398fa91ef.webhook.site',
    'files.catbox.moe/0zkly4.ps1',
    'files.catbox.moe/nj8ao4.ps1',
    'temp.sh/loVUy/sysx.txt',
    'tmpfiles.org/dl/1796873175.f5a36d93456cb897/wOAVIM9jldrX/f2.ps1',
    'pastebin.com/raw/eEebS72f',
    'i.jiancai008.com/sys/iis.exe',
    'i.zhzy999.net/sys/iis.exe',
    'x.trustx.cc/sys/iis.exe',
    'x.trustx.cc/iispost.php',
    'i.jiancai008.com',
    'i.zhzy999.net',
    'x.trustx.cc',
    'ftp.jiancai008.com',
    'microsoftupdateonline.com',
    'proxy2.plexmex1bcd.tech',
    'kaquanhao.oss-cn-hongkong.aliyuncs.com/svchost.exe',
    'pub-9156483da38d45109355f96a7ae12cc1.r2.dev/agent-windows.exe',
    'pub-9156483da38d45109355f96a7ae12cc1.r2.dev/agent-windows-stable',
    'un.info.np/users/app_protected_files/af8edbbd-f352-4266-b02d-8c58c5c2206b/profile/20261294730111.aspx'
)
# Short domains checked with strict host boundaries ((^|\.)domain(:|/|$)) so e.g. user87.me never matches r87.me
$script:C2BoundaryDomains = @(
    'r87.me'
)
# Mining pool domains require active miner/suspicious process corroboration before rating Positive
$script:MinerDomainPatterns = @(
    'xmr-eu1.nanopool.org',
    'moneroocean.stream',
    'gulf.moneroocean.stream'
)
# Wave 3 EtherHiding Ethereum RPC endpoints (AbusedPublicRpc-ContextOnly):
# Flagged as Probable in DNS cache on IIS hosts, or Positive when corroborated by an active w3wp.exe child or suspicious process.
$script:EtherHidingRpcDomains = @(
    'eth.drpc.org',
    'eth.merkle.io',
    'rpc.flashbots.net',
    'rpc.mevblocker.io'
)

# End of static IoC catalogs (276 SHA-256 hashes, 242 C2 IPs, 13 actor outbound IPs, 88 C2/staging/pool patterns + 4 EtherHiding RPC domains).

function Invoke-Check04NetworkAndIoCs {
    <#
    .SYNOPSIS
        Check 04: Audits active outbound TCP connections, DNS client cache, and running/candidate SHA-256 hashes against NemesIIS IoCs.
    #>
    param(
        [string[]]$CandidateArtifactPaths,
        [switch]$SkipNet
    )
    # Initialize evidence collector and tiered verdict lists (Positive > Probable > Clear)
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $positives = New-Object 'System.Collections.Generic.List[string]'
    $probables = New-Object 'System.Collections.Generic.List[string]'
    $coverage = 'Verified'
    $cimFallbackNote = ''

    if ($SkipNet) {
        # Live TCP/DNS/process checks bypassed by request; mark Coverage=Partial (artifact hashing still runs below)
        $coverage = 'Partial'
    } else {
        # Step 1: Build a local PID -> Win32_Process map so active sockets can be attributed to owning process names.
        # Why fallback on 0 rows (F11): Non-admin / restricted CIM contexts can deny Win32_Process silently; fall back
        # to Get-Process for PID->Name attribution AND downgrade Coverage to Partial so CIM denial never looks Verified.
        $procMap = @{}
        $cimFailed = $false
        try {
            $cimProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop
            foreach ($cp in $cimProcs) {
                $procMap[[int]$cp.ProcessId] = $cp
            }
        } catch {
            $cimFailed = $true
        }
        if ($cimFailed -or $procMap.Count -eq 0) {
            $coverage = 'Partial'
            $cimFallbackNote = ' (Win32_Process CIM unavailable/denied; fell back to Get-Process for PID->Name, Coverage=Partial.)'
            try {
                foreach ($gp in (Get-Process -ErrorAction SilentlyContinue)) {
                    $exePath = ''
                    try { $exePath = [string]$gp.Path } catch {}
                    $procMap[[int]$gp.Id] = [PSCustomObject]@{
                        ProcessId       = [int]$gp.Id
                        ParentProcessId = 0
                        Name            = "$($gp.ProcessName).exe"
                        ExecutablePath  = $exePath
                    }
                }
            } catch {}
        }

        # Step 2: Inspect active outbound TCP connections (Established / SynSent) from the local OS TCP table
        try {
            $conns = Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue
            foreach ($c in $conns) {
                $rip = [string]$c.RemoteAddress
                # Skip loopback and unspecified/wildcard sockets (never remote C2)
                if ([string]::IsNullOrWhiteSpace($rip) -or $rip -eq '127.0.0.1' -or $rip -eq '::1' -or $rip -eq '0.0.0.0' -or $rip -eq '::') { continue }
                $proc = if ($procMap.ContainsKey([int]$c.OwningProcess)) { $procMap[[int]$c.OwningProcess] } else { $null }
                $pname = if ($proc) { [string]$proc.Name } else { 'unknown' }

                # Priority 1: Verified C2/staging/mining IP -> Positive; Priority 2: Threat-intel actor IP -> Probable
                if ($script:C2IpSet.Contains($rip)) {
                    $positives.Add("Outbound TCP to verified NemesIIS C2 IP $rip`:$($c.RemotePort) from $pname (PID $($c.OwningProcess))")
                    $evidence.Add([PSCustomObject]@{ Type = 'C2TCP'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                } elseif ($script:ActorOutboundIpSet.Contains($rip)) {
                    $probables.Add("Outbound TCP to threat-intel actor IP $rip`:$($c.RemotePort) from $pname (PID $($c.OwningProcess))")
                    $evidence.Add([PSCustomObject]@{ Type = 'ActorOutboundTCP'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                } else {
                    # Priority 3: Behavioral outbound checks for IIS/compiler processes and cloud IMDS.
                    # Why exclude RFC1918 + standard backend ports for w3wp.exe: legitimate IIS apps routinely connect
                    # internally to SQL (1433/3306/5432), AD/LDAP (389/636/3268/3269), DNS (53), SMTP (25/587), Redis (6379),
                    # and internal HTTP/HTTPS (80/443). Cloud IMDS (169.254.169.254) is explicitly NEVER excluded.
                    $isPrivateOrLinkLocal = ($rip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|fc|fd|fe80:)') -and ($rip -ne '169.254.169.254')
                    $isStdBackendPort = ([int]$c.RemotePort -in @(25, 53, 80, 389, 443, 587, 636, 1433, 3268, 3269, 3306, 5432, 6379))
                    # Compilers (vbc/csc) should never initiate outbound TCP; MSBuild off port 443 and non-backend w3wp sockets are flagged Probable
                    if ($pname -match '^(?i)(vbc|csc)\.exe$' -or $rip -eq '169.254.169.254' -or ($pname -ieq 'w3wp.exe' -and -not ($isPrivateOrLinkLocal -and $isStdBackendPort)) -or ($pname -ieq 'MSBuild.exe' -and [int]$c.RemotePort -ne 443)) {
                        $probables.Add("Suspicious outbound TCP from $pname (PID $($c.OwningProcess)) to $rip`:$($c.RemotePort)")
                        $evidence.Add([PSCustomObject]@{ Type = 'IISOutbound'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                    } elseif ($pname -ieq 'w3wp.exe') {
                        # Record normal internal backend sockets as BenignInternalBackend (hidden from Top Evidence on alerts)
                        $evidence.Add([PSCustomObject]@{ Type = 'BenignInternalBackend'; RemoteIP = $rip; RemotePort = $c.RemotePort; Process = $pname; PID = $c.OwningProcess })
                    }
                }
            }
        } catch { $coverage = 'Partial' }

        # Step 3: Read local Windows DNS client cache (best-effort, zero live DNS queries).
        # Check whether a known miner, suspicious NemesIIS binary, or active w3wp.exe child process is running.
        $hasActiveMinerOrSusp = (@($procMap.Values | Where-Object { $_.Name -match '^(?i)(xmrig|iisexpress_worker|winhost|netsrv|netsvc|nw2|cve)\.exe$' })).Count -gt 0
        $w3wpPidSet = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($pmVal in $procMap.Values) {
            if ($pmVal.Name -ieq 'w3wp.exe') { [void]$w3wpPidSet.Add([int]$pmVal.ProcessId) }
        }
        $hasActiveW3wpChild = $false
        if ($w3wpPidSet.Count -gt 0) {
            foreach ($pmVal in $procMap.Values) {
                $ppidVal = 0
                try { $ppidVal = [int]$pmVal.ParentProcessId } catch {}
                if ($ppidVal -gt 0 -and $w3wpPidSet.Contains($ppidVal) -and $pmVal.Name -notmatch '^(?i)(conhost|WerFault|wermgr)\.exe$') {
                    $hasActiveW3wpChild = $true
                    break
                }
            }
        }
        $hasEtherHidingCorrob = $hasActiveMinerOrSusp -or $hasActiveW3wpChild

        try {
            $dns = Get-DnsClientCache -ErrorAction SilentlyContinue
            foreach ($entry in $dns) {
                $qname = [string]$entry.Entry
                if ([string]::IsNullOrWhiteSpace($qname)) { continue }
                # Match against verified C2/staging domains (host-boundary match for bare domains; URLPath patterns with '/' never false-match root hosts)
                foreach ($pat in $script:C2DomainPatterns) {
                    $domHit = if ($pat.Contains('/')) {
                        $qname -like "*$pat*"
                    } else {
                        $qname -match ('(?i)(^|\.)' + [regex]::Escape($pat) + '(:|/|$)')
                    }
                    if ($domHit) {
                        $positives.Add("DNS cache hit for known NemesIIS staging/C2 domain: $qname")
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCache'; Entry = $qname; Data = [string]$entry.Data })
                        break
                    }
                }
                # Match short domains (r87.me) using strict host boundaries so unrelated domains like user87.me never false-match
                foreach ($bdom in $script:C2BoundaryDomains) {
                    $bdRegex = '(?i)(^|\.)' + [regex]::Escape($bdom) + '(:|/|$)'
                    if ($qname -match $bdRegex) {
                        $positives.Add("DNS cache hit for known NemesIIS staging/C2 domain: $qname")
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCache'; Entry = $qname; Data = [string]$entry.Data })
                        break
                    }
                }
                # Mining pool domains rate Positive ONLY when corroborated by an active miner/suspicious process (else Probable)
                foreach ($mpat in $script:MinerDomainPatterns) {
                    if ($qname -match ('(?i)(^|\.)' + [regex]::Escape($mpat) + '(:|/|$)')) {
                        if ($hasActiveMinerOrSusp) {
                            $positives.Add("DNS cache hit for mining pool ($qname) with active miner/suspicious process")
                        } else {
                            $probables.Add("DNS cache hit for mining pool domain ($qname); verify authorized use")
                        }
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCacheMiner'; Entry = $qname; Data = [string]$entry.Data })
                        break
                    }
                }
                # Wave 3 EtherHiding Ethereum RPC endpoints: Probable alone in DNS cache, Positive if w3wp.exe child/suspicious process is active
                foreach ($rpcDom in $script:EtherHidingRpcDomains) {
                    if ($qname -match ('(?i)(^|\.)' + [regex]::Escape($rpcDom) + '(:|/|$)')) {
                        if ($hasEtherHidingCorrob) {
                            $positives.Add("DNS cache hit for EtherHiding Ethereum RPC endpoint ($qname) with active w3wp.exe child or suspicious process")
                        } else {
                            $probables.Add("DNS cache hit for EtherHiding Ethereum RPC endpoint ($qname); verify whether authorized Web3 traffic")
                        }
                        $evidence.Add([PSCustomObject]@{ Type = 'DnsCacheEtherHidingRpc'; Entry = $qname; Data = [string]$entry.Data; Corroborated = $hasEtherHidingCorrob })
                        break
                    }
                }
            }
        } catch {}

        # Step 4: Hash running executables outside Windows\System32 and SysWOW64 that lack a valid Microsoft signature.
        # Why skip System32/SysWOW64 + MS-signed: dramatically reduces I/O and avoids hashing hundreds of OS binaries.
        $hashedProcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $procMap.Values) {
            if (Test-BudgetExceeded) { $coverage = 'Partial'; break }
            $exe = [string]$p.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            if ($exe -match '(?i)^[a-z]:\\Windows\\(System32|SysWOW64)\\') { continue }
            if (-not $hashedProcs.Add($exe)) { continue }
            if (Test-TrustedMicrosoftSignature -Path $exe) { continue }
            # Compute SHA-256 with FileShare.ReadWrite and look up in the 278-entry verified NemesIIS malware catalog
            $sha = Get-SafeFileSha256 -Path $exe
            if ($null -ne $sha -and $script:MaliciousSha256Catalog.ContainsKey($sha)) {
                $positives.Add("Running process matches malware SHA-256 ($($script:MaliciousSha256Catalog[$sha])): $exe [$sha]")
                $evidence.Add([PSCustomObject]@{ Type = 'ProcessHash'; Path = $exe; SHA256 = $sha; Family = $script:MaliciousSha256Catalog[$sha] })
            }
        }
    }

    # Step 5: Hash any candidate files supplied via -ScanPaths (or Checks 05-07), regardless of whether -SkipNetwork was set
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

    # Step 6: Return final verdict in strict priority order: Positive > Probable > Clear
    if ($positives.Count -gt 0) {
        return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
            -Status 'Positive' -Coverage $coverage `
            -Why (($positives | Select-Object -First 4) -join '; ') `
            -Meaning 'Confirmed C2 network/DNS or verified NemesIIS malware SHA-256 match detected. Keep host isolated and capture w3wp.exe memory dump before AppPool recycle or reboot.' `
            -EvidenceItems $evidence.ToArray())
    } elseif ($probables.Count -gt 0) {
        # Unexpected outbound TCP from IIS/compiler/IMDS or uncorroborated mining pool DNS hit
        return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
            -Status 'Probable' -Coverage $coverage `
            -Why (($probables | Select-Object -First 4) -join '; ') `
            -Meaning 'IIS worker or compiler process initiated an unexpected outbound TCP connection. Inspect destination IP and process tree immediately.' `
            -EvidenceItems $evidence.ToArray())
    }

    # No Positive or Probable indicators detected; return Clear with explicit -SkipNetwork / CIM fallback note if applicable
    $skipNote = if ($SkipNet) { ' (Live TCP/DNS checks skipped via -SkipNetwork; artifact hash catalog still verified.)' } else { '' }
    return (New-CheckResult -CheckId '04-NetworkAndIoCs' -Title 'Outbound Network, DNS Cache & Malware IoC Hashes' `
        -Status 'Clear' -Coverage $coverage `
        -Why ("No known C2 IPs/domains, suspicious IIS outbound TCP connections, or NemesIIS malware SHA-256 matches found.$skipNote$cimFallbackNote") `
        -Meaning 'No active C2 connections or known NemesIIS payload hashes observed at triage time (ephemeral connections prior to triage are not visible here).' `
        -EvidenceItems $evidence.ToArray())
}

# Main execution entry point: expand any user-supplied -ScanPaths files or directories, run Check 04, and emit checklist output
$candList = New-Object 'System.Collections.Generic.List[string]'
foreach ($sp in (Resolve-CommaSeparatedList -InputValues $ScanPaths)) {
    if (Test-Path -LiteralPath $sp -PathType Leaf -ErrorAction SilentlyContinue) {
        $candList.Add($sp)
    } elseif (Test-Path -LiteralPath $sp -PathType Container -ErrorAction SilentlyContinue) {
        Get-ChildItem -LiteralPath $sp -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            $candList.Add($_.FullName)
        }
    }
}
$res = Invoke-Check04NetworkAndIoCs -CandidateArtifactPaths $candList.ToArray() -SkipNet:$SkipNetwork
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 04: Outbound Network, DNS Cache & Malware IoC Hashes' -SinceUtc ([datetime]::MinValue) -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

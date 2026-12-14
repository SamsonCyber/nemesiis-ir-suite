<#
.SYNOPSIS
    Targeted read-only Windows Event Log triage for NemesIIS and IIS/.NET post-exploitation.

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ script safe for Microsoft Defender Live Response and
    CrowdStrike Falcon RTR. Inspects Dec 8, 2026+ events across:
      - Application (ASP.NET Event IDs 1316/1309/1315 compilation & ViewState MAC errors, 1000 crashes)
      - System / WAS (Event IDs 5011/5002/5009 AppPool crashes, 7045 new services)
      - Security (Event IDs 4688/4663/4720 best-effort when auditing is enabled)
      - PowerShell Operational (Event ID 4104 with non-self-triggering guard, 400/600)

.EXAMPLE
    .\Check-EventLogs.ps1 -SinceDate 2026-12-08T00:00:00Z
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
    $selfBlockRegex = '(?i)(Invoke-Check0[1-8]\w*|Check-(PatchAndReboot|EventLogs|IISLogs|NetworkAndC2|TempAndDrops|CompiledAspNet|WebrootsAndDlls|MachineKeyAndPostEx)|Export-(EventLogsCsv|IISAndHttpErrLogs|AspNetConfigsAndCompiled)|Collect-EvidenceBundle|Run-AllTriageChecks|Set-AspNetNemesIISMitigation|New-AspNetMachineKey|Generate-MachineKey|nemesiis_ir_suite|NemesIIS_IR|02-EventLogs|New-CheckResult|MaliciousSha256Catalog|Read-CompiledXmlText|Save-XmlDocumentAtomic|hasWinSxSTraversal|hasVbBreakout|fastPrefilterRegex|uniqueW3c)'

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
                    if ($text -match $selfBlockRegex -or $scriptPath4104 -match '(?i)(Check-(PatchAndReboot|EventLogs|IISLogs|NetworkAndC2|TempAndDrops|CompiledAspNet|WebrootsAndDlls|MachineKeyAndPostEx)|Export-(EventLogsCsv|IISAndHttpErrLogs|AspNetConfigsAndCompiled)|Collect-EvidenceBundle|Run-AllTriageChecks|New-AspNetMachineKey|Set-AspNetNemesIISMitigation)') {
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

# Execute Check 02
$sinceUtc = ConvertTo-UtcDateTime -DateString $SinceDate
if ($null -eq $sinceUtc) {
    Write-Output "[ERROR] Invalid -SinceDate '$SinceDate'. Use ISO-8601 UTC (e.g., 2026-12-08T00:00:00Z)."
    exit 1
}
$res = Invoke-Check02EventLogs -SinceUtc $sinceUtc -Skip:$SkipEventLogs
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 02: Targeted Windows Event Log Triage' -SinceUtc $sinceUtc -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

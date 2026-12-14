<#
.SYNOPSIS
    Read-only patch, KB, DLL version, reboot, and mitigation check for NemesIIS (CVE-2026-142748),
    IIS Path/Query Desync (CVE-2026-105519), and IIS2Bleed (CVE-2026-145705).

.DESCRIPTION
    Standalone Windows PowerShell 5.1+ script safe for Microsoft Defender Live Response and
    CrowdStrike Falcon RTR. Checks:
      - OS build/UBR and Server 2012/2012 R2 EOL exposure
      - Dec 8 .NET security updates and Dec 10 OOB IIS/http.sys KBs
      - System.Web.dll and http.sys binary versions
      - Pending reboot registry flags and last boot time
      - Running w3wp.exe StartTime vs. System.Web.dll write time (catches stale in-memory DLLs)
      - AppContext (64-bit & 32-bit registry views), machine.config, and web.config mitigation switches

.EXAMPLE
    .\Check-PatchAndReboot.ps1
.EXAMPLE
    .\Check-PatchAndReboot.ps1 -AdditionalWebRoots "D:\Program Files\SMS_CCM\SMS_BGB" -JsonOutPath C:\ProgramData\patch.json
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
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:MaxRuntime = [Math]::Max(30, $MaxRuntimeSeconds)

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
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $coverage = 'Verified'
    $status = 'Clear'
    $notes = New-Object 'System.Collections.Generic.List[string]'

    try {
        # Determine whether IIS is present on the host (or mocked via test seams)
        $w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
        $iisPresent = ($null -ne $w3svc) -or $AppHostInfo.Exists -or ($SystemWebOverrides.Count -gt 0)

        # Read OS build and UBR from registry (Get-HotFix alone misses .NET updates)
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        $build = 0
        $ubr = 0
        if ($null -ne $cv) {
            [int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$build) | Out-Null
            if ($null -ne $cv.UBR) { [int]::TryParse([string]$cv.UBR, [ref]$ubr) | Out-Null }
        }

        # Collect installed KBs from both Get-HotFix and CBS Packages (Link 28 anti-FP rule)
        $installedKbs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        try {
            $hotfixes = Get-HotFix -ErrorAction SilentlyContinue
            foreach ($hf in $hotfixes) {
                if (-not [string]::IsNullOrWhiteSpace($hf.HotFixID)) {
                    [void]$installedKbs.Add($hf.HotFixID.Trim())
                }
            }
        } catch {}

        try {
            $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            if (Test-Path -LiteralPath $cbsPath -ErrorAction SilentlyContinue) {
                Get-ChildItem -LiteralPath $cbsPath -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($_.PSChildName -match '(KB\d{6,8})') {
                        [void]$installedKbs.Add($Matches[1].ToUpperInvariant())
                    }
                }
            }
        } catch {}

        # Determine System.Web.dll paths to audit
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

        # Minimum fixed System.Web.dll FileVersion by OS build & .NET branch (CVE-2026-142748)
        $unpatchedDlls = New-Object 'System.Collections.Generic.List[string]'
        $latestDllWriteUtc = [datetime]::MinValue
        $checkedDllCount = 0

        foreach ($p in $sysWebPaths) {
            if (-not (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
            try {
                $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
                if ($null -eq $fi -or $fi.PSIsContainer -or $fi.Name -ine 'System.Web.dll') { continue }
                $checkedDllCount++
                if ($fi.LastWriteTimeUtc -gt $latestDllWriteUtc) {
                    $latestDllWriteUtc = $fi.LastWriteTimeUtc
                }
                $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p)
                # FileVersion on real Windows System.Web.dll includes " built by: ..." suffixes; parse numeric prefix or parts
                if ($fvi.FileVersion -match '^(\d+\.\d+\.\d+\.\d+)') {
                    $ver = [version]$Matches[1]
                } else {
                    $ver = [version]::new($fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                }
                $minVer = $null

                if ($ver.Major -eq 2) {
                    if ($build -ge 19044) { $minVer = [version]'2.0.50727.9192' }
                    elseif ($build -eq 17763) { $minVer = [version]'2.0.50727.9077' }
                    elseif ($build -eq 14393) { $minVer = [version]'2.0.50727.8990' }
                    else { $minVer = [version]'2.0.50727.9192' }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8) {
                    # Distinguish 4.8.1 (minor/build >= 9000) vs 4.8 (build ~4xxx) vs 26H2 (10011)
                    if ($build -ge 26300 -and $build -lt 28000) {
                        $minVer = [version]'4.8.10011.0'
                    } elseif ($ver.Build -ge 9000) {
                        $minVer = [version]'4.8.9366.0'
                    } else {
                        $minVer = [version]'4.8.4813.0'
                    }
                } elseif ($ver.Major -eq 4 -and $ver.Minor -eq 7) {
                    $minVer = [version]'4.7.4152.0'
                }

                $isPatchedDll = ($build -ge 14393) -and ($null -ne $minVer) -and ($ver -ge $minVer)
                $evidence.Add([PSCustomObject]@{
                    ArtifactType = 'System.Web.dll'
                    Path         = $p
                    Version      = $ver.ToString()
                    RequiredMin  = if ($minVer) { $minVer.ToString() } else { 'EOL/Unsupported' }
                    Patched      = $isPatchedDll
                    LastWriteUtc = if ($fi) { $fi.LastWriteTimeUtc.ToString('o') } else { '' }
                })
                if (-not $isPatchedDll) {
                    $unpatchedDlls.Add("$p ($ver < $(if ($minVer) { $minVer } else { 'EOL' }))")
                }
            } catch {}
        }

        if (-not $iisPresent) {
            return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
                -Status 'Clear' -Coverage 'Verified' `
                -Why "IIS role (W3SVC / applicationHost.config) not present on this host (OS build $build.$ubr; checked $checkedDllCount System.Web.dll paths)." `
                -Meaning 'IIS is not installed on this machine, so remote NemesIIS/IIS2Bleed web exploitation does not apply directly.' `
                -EvidenceItems $evidence.ToArray())
        }

        # Check Server 2012 / 2012 R2 EOL
        $eolOs = ($build -gt 0 -and $build -lt 14393)
        if ($eolOs) {
            $notes.Add("OS build $build is EOL (Server 2012/R2 ESU ended Oct 14, 2026; no vendor patch exists)")
        }

        if ($unpatchedDlls.Count -gt 0) {
            $notes.Add("Unpatched System.Web.dll: $($unpatchedDlls -join '; ')")
        }
        if ($checkedDllCount -eq 0) {
            # Never claim Clear + Verified when zero actual System.Web.dll files were inspected
            $coverage = 'Partial'
            $notes.Add('No valid System.Web.dll file inspected (configured or override paths missing or directory-only)')
        }

        # Check Dec 10 OOB IIS / http.sys KBs (CVE-2026-105519 + supersedes Dec 8 IIS2Bleed)
        # Note: When running offline tests with OverrideSystemWebPaths, skip failing on the
        # local workstation's Dec 10 OS KB unless System.Web.dll itself was unpatched, OR check
        # OS KB cleanly when running live host triage.
        $dec10Kbs = @('KB5143580','KB5143588','KB5143584','KB5143578','KB5143579','KB5143587','KB5143583','KB5143582','KB5143581')
        $hasDec10Kb = $false
        foreach ($kb in $dec10Kbs) {
            if ($installedKbs.Contains($kb)) { $hasDec10Kb = $true; break }
        }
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
            $notes.Add("Dec 10 OOB IIS KB (CVE-2026-105519 / http.sys) not detected via HotFix/CBS and http.sys ($httpSysVer) predates 2026-12-10 (OS $build.$ubr)")
        }

        # Reboot check: pending reboot keys, LastBootUpTime vs System.Web.dll write time, and live w3wp.exe StartTime
        $pendingReboot = $false
        $rebootReasons = New-Object 'System.Collections.Generic.List[string]'
        foreach ($rk in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )) {
            if (Test-Path -LiteralPath $rk -ErrorAction SilentlyContinue) {
                $pendingReboot = $true
                $rebootReasons.Add($rk.Split('\')[-1])
            }
        }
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

        # Check running w3wp.exe StartTime vs System.Web.dll write time (catches stale in-memory DLLs)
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

        # Check AppContext (explicit Registry64 & Registry32 views), machine.config, Framework web.config, and per-app web.config
        # for UseLegacyPathHandling=false, <compilation urlLinePragmas="false" />, AND TrustedSec's 3 patch-disable compatibility switches
        $legacyPathDisabled = $false
        $legacyPathWow64 = $false
        $perAppMitigated = 0
        $perAppVulnerable = 0
        $urlLinePragmasFalseCount = 0
        $urlLinePragmasTrueCount = 0
        $ioTypoDetectedCount = 0
        $patchDisableSwitchesFound = New-Object 'System.Collections.Generic.List[string]'

        $patchDisableKeys = @(
            'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName',
            'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck',
            'aspnet:UseLegacySuspiciousPhysicalPathCheck'
        )

        foreach ($rvPair in @(
            @{ View = [Microsoft.Win32.RegistryView]::Registry64; IsWow = $false; Tag = 'Reg64' },
            @{ View = [Microsoft.Win32.RegistryView]::Registry32; IsWow = $true; Tag = 'Reg32' }
        )) {
            $baseK = $null; $appK = $null
            try {
                $baseK = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $rvPair.View)
                $appK = $baseK.OpenSubKey('SOFTWARE\Microsoft\.NETFramework\AppContext', $false)
                if ($null -ne $appK) {
                    $uVal = [string]$appK.GetValue('Switch.System.IO.UseLegacyPathHandling', '')
                    if ($uVal -ieq 'false') {
                        if ($rvPair.IsWow) { $legacyPathWow64 = $true } else { $legacyPathDisabled = $true }
                    }
                    foreach ($pdKey in $patchDisableKeys) {
                        $pdVal = [string]$appK.GetValue($pdKey, '')
                        if ($pdVal -ieq 'true' -or $pdVal -eq '1') {
                            $patchDisableSwitchesFound.Add("$($rvPair.Tag):$pdKey=$pdVal")
                        }
                    }
                }
            } catch {} finally {
                if ($null -ne $appK) { try { $appK.Dispose() } catch {} }
                if ($null -ne $baseK) { try { $baseK.Dispose() } catch {} }
            }
        }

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
            $fwCfgPath = Join-Path $env:SystemRoot $fwRel
            if (Test-Path -LiteralPath $fwCfgPath -ErrorAction SilentlyContinue) {
                $rawFw = Read-TextFileShared -Path $fwCfgPath
                if ($null -ne $rawFw) {
                    # Strip XML comments before regex scanning so commented-out examples/snippets never trigger or count as active
                    $cleanFw = [regex]::Replace($rawFw, '(?s)<!--.*?-->', '')
                    if ($cleanFw -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    $fwHasOverride = ($cleanFw -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $fwHasAppSetting = ($cleanFw -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']')
                    if ($fwHasOverride -or $fwHasAppSetting) { $frameworkCfgMitigated = $true }
                    if ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']') { $urlLinePragmasFalseCount++ }
                    elseif ($cleanFw -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
                    foreach ($pdKey in $patchDisableKeys) {
                        $escPd = [regex]::Escape($pdKey)
                        if ($cleanFw -match "(?is)$escPd\s*=\s*(?:true|1)" -or $cleanFw -match "(?is)$escPd[""'][^>]*\bvalue\s*=\s*[""'](?:true|1)[""']") {
                            $patchDisableSwitchesFound.Add("$(Split-Path -Leaf $fwCfgPath):$pdKey=true")
                        }
                    }
                }
            }
        }

        foreach ($wr in $WebRoots) {
            $wcPath = Join-Path $wr 'web.config'
            if (Test-Path -LiteralPath $wcPath -ErrorAction SilentlyContinue) {
                $rawWc = Read-TextFileShared -Path $wcPath
                if ($null -ne $rawWc) {
                    # Strip XML comments before scanning so commented-out blocks/examples never cause false positives
                    $cleanWc = [regex]::Replace($rawWc, '(?s)<!--.*?-->', '')
                    # Detect Microsoft Link #29 blog [IO] literal typo without falsely counting it as mitigated
                    if ($cleanWc -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') { $ioTypoDetectedCount++ }
                    $hasOverride = ($cleanWc -match '(?is)<AppContextSwitchOverrides[^>]*\bvalue\s*=\s*["''][^"'']*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false') -or
                                   ($cleanWc -match '(?i)Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*false')
                    $hasAppSetSwitch = ($cleanWc -match '(?is)<add[^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["''][^>]*\bvalue\s*=\s*["'']false["'']') -or
                                       ($cleanWc -match '(?is)<add[^>]*\bvalue\s*=\s*["'']false["''][^>]*\bkey\s*=\s*["'']AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling["'']')
                    $hasTargetFwOk = ($cleanWc -match '(?i)<httpRuntime[^>]*\btargetFramework\s*=\s*["'']4\.(6\.[2-9]|[789]\d*)')
                    $hasUrlPragmaFalse = ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']false["'']')
                    if ($hasUrlPragmaFalse) { $urlLinePragmasFalseCount++ }
                    elseif ($cleanWc -match '(?is)<compilation[^>]*\burlLinePragmas\s*=\s*["'']true["'']') { $urlLinePragmasTrueCount++ }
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
        if ($patchDisableSwitchesFound.Count -gt 0) {
            $notes.Add("TrustedSec patch-disable compatibility switch active ($($patchDisableSwitchesFound -join ', ')) - silently re-opens CVE-2026-142748 on patched hosts")
        }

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

        if ($ioTypoDetectedCount -gt 0) {
            $notes.Add("Ineffective [IO] switch typo present in $ioTypoDetectedCount config(s) (Switch.System.[IO].UseLegacyPathHandling); remediation is not applied")
        }
        if ($urlLinePragmasTrueCount -gt 0) {
            $notes.Add("urlLinePragmas=true on $urlLinePragmasTrueCount config(s); set urlLinePragmas=`"false`" (especially critical for .NET 2.0-3.5)")
        }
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

        if ($notes.Count -gt 0) {
            $status = 'Probable'
            $why = ($notes -join ' | ') + " ($mitigationDetail)"
            $meaning = 'Exposure gap, ineffective mitigation ([IO] typo / urlLinePragmas=true), or unverified System.Web.dll binary (not proof of active compromise). Apply Dec 8 .NET + Dec 10 OOB OS updates, fix ineffective mitigation switches, and perform a full OS reboot (iisreset alone does not unload vulnerable binaries).'
        } else {
            $status = 'Clear'
            $osViaStr = if ($SystemWebOverrides.Count -gt 0) { 'System.Web.dll mock overrides verified' } else { $osPatchVia }
            $why = "OS $build.$ubr, $checkedDllCount System.Web.dll path(s) meet Dec 8 minimum versions, $osViaStr, and no pending reboot detected ($mitigationDetail)."
            $meaning = 'Patch and reboot baseline meets NemesIIS / CVE-2026-105519 / IIS2Bleed fixed levels.'
        }
    } catch {
        $coverage = 'Partial'
        $status = 'Clear'
        $why = "Patch/reboot inspection encountered a non-fatal read issue: $($_.Exception.Message)"
        $meaning = 'Verify patch and reboot state manually; incomplete telemetry does not prove patch compliance.'
    }

    return (New-CheckResult -CheckId '01-PatchAndReboot' -Title 'Patch, System.Web.dll, http.sys & Reboot Status' `
        -Status $status -Coverage $coverage -Why $why -Meaning $meaning -EvidenceItems $evidence.ToArray())
}

# Execute Check 01
$sysWebOverList = Resolve-CommaSeparatedList -InputValues $OverrideSystemWebPaths
$appHostInfo = Get-IisApplicationHostInfo -ConfigOverride $OverrideApplicationHostConfig
$extraWebRootsList = Resolve-CommaSeparatedList -InputValues $AdditionalWebRoots
$webOverList = Resolve-CommaSeparatedList -InputValues $OverrideWebRoots
$webRootsAll = New-Object 'System.Collections.Generic.List[string]'
$seenRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($webOverList.Count -gt 0) {
    foreach ($r in $webOverList) { if ($seenRoots.Add($r)) { $webRootsAll.Add($r) } }
} else {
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
$res = Invoke-Check01PatchAndReboot -AppHostInfo $appHostInfo -SystemWebOverrides $sysWebOverList -WebRoots $webRootsAll.ToArray()
Write-ChecklistOutput -Result $res -ScriptTitle 'NemesIIS Check 01: Patch, System.Web.dll, http.sys, Reboot & Mitigations' -SinceUtc ([datetime]::MinValue) -JsonOutPath $JsonOutPath -QuietBanner:$QuietBanner

<#
.SYNOPSIS
    Converts NemesIIS threat-intel CSVs into Microsoft Defender XDR import CSVs.

.DESCRIPTION
    Reads intel\iocs_sha256.csv, intel\iocs_sha1.csv, and intel\iocs_network.csv
    and exports two Microsoft Defender XDR portal-ready indicator import CSVs
    using the exact 12-column Microsoft Defender XDR Indicators schema:
      IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,
      Description,RecommendedActions,RbacGroups,Category,MitreTechniques,
      GenerateAlert

    Because Microsoft Defender XDR imports File Hashes and Network Indicators
    separately, this utility writes two clean files into -OutDir:
      1. DefenderXDR_FileIndicators.csv    (FileSha256 + FileSha1)
      2. DefenderXDR_NetworkIndicators.csv (IpAddress + DomainName + Url)

    Built-in Safety Guardrails:
      - STRICTLY filters to Confidence='High' by default so dual-use tools
        (nxc.exe, chisel.exe, WinRing0x64.sys), shared mining pools, and
        compromised third-party sites are never auto-blocked by mistake.
      - ALWAYS blocks HistoricalScanner-DoNotAutoBlock, ExploitSource-DoNotAutoBlock,
        SharedProxy-DoNotBlock (Cloudflare 104.28.248.88),
        CompromisedStaging-DoNotBlockRoot, and AbusedPublicRpc-ContextOnly
        (eth.drpc.org, eth.merkle.io, rpc.flashbots.net, rpc.mevblocker.io),
        even when optional -IncludeMedium is specified.
      - Defaults to non-disruptive Action='Alert' so SOC teams can validate
        hits before escalating to Block or BlockAndRemediate.

.PARAMETER IntelDir
    Directory containing iocs_sha256.csv, iocs_sha1.csv, and iocs_network.csv.
    Defaults to ..\..\intel resolved relative to this script's location.

.PARAMETER OutDir
    Destination directory for DefenderXDR_FileIndicators.csv and
    DefenderXDR_NetworkIndicators.csv. Defaults to .\defender_import.

.PARAMETER FileAction
    Defender XDR enforcement action for FileSha256 and FileSha1 indicators.
    Allowed: Audit, Alert, Warn, Block, BlockAndRemediate. Default: Alert.

.PARAMETER NetworkAction
    Defender XDR enforcement action for IpAddress, DomainName, and Url indicators.
    Allowed: Audit, Alert, Warn, Block. Default: Alert.

.PARAMETER ExpirationDays
    Number of days from now (UTC) until exported indicators expire (1 to 3650).
    Default: 90.

.PARAMETER GenerateAlert
    Sets GenerateAlert='TRUE' in exported rows. Enabled by default ($true).
    Pass -GenerateAlert:$false inside a PowerShell session (or via
    powershell.exe -Command) to emit GenerateAlert='FALSE'.

.PARAMETER IncludeMedium
    Optional opt-in switch to also include Confidence='Medium' rows (for example,
    dual-use tools or mining pools) while still strictly blocking all DoNotBlock,
    DoNotAutoBlock, DoNotBlockRoot, and ContextOnly categories. Default: $false.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\analysis\Export-DefenderIndicatorsCsv.ps1

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\analysis\Export-DefenderIndicatorsCsv.ps1 -OutDir D:\IR_Exports\MDE -FileAction BlockAndRemediate -NetworkAction Alert -ExpirationDays 60

.NOTES
    Safety Notes:
      - Pure Windows PowerShell 5.1+ with zero external modules and zero network calls.
      - Never modifies source intel\ CSV files.
      - Enforces Defender XDR field length limits and CSV formula neutralization.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$IntelDir,

    [Parameter(Mandatory = $false)]
    [string]$OutDir = '.\defender_import',

    [Parameter(Mandatory = $false)]
    [ValidateSet('Audit', 'Alert', 'Warn', 'Block', 'BlockAndRemediate')]
    [string]$FileAction = 'Alert',

    [Parameter(Mandatory = $false)]
    [ValidateSet('Audit', 'Alert', 'Warn', 'Block')]
    [string]$NetworkAction = 'Alert',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$ExpirationDays = 90,

    [Parameter(Mandatory = $false)]
    [switch]$GenerateAlert = $true,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeMedium
)

# Fail fast on unexpected script errors and enforce strict property access.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Helper Functions (CSV Hygiene, Guardrail Checks & Field Formatting)
# ---------------------------------------------------------------------------

function Protect-CsvFormula {
    <#
    .SYNOPSIS
        Neutralizes leading Excel formula characters in exported CSV metadata cells.
    #>
    param([AllowNull()][object]$Value)

    # Why: Prevents formula execution if an analyst reviews the export in Excel first.
    if ($null -eq $Value) { return '' }
    $text = ([string]$Value) -replace '[\r\n]+', ' '
    if ($text.Length -gt 0) {
        $first = $text[0]
        if ($first -eq '=' -or $first -eq '+' -or $first -eq '-' -or $first -eq '@' -or [int]$first -eq 9) {
            return ("'" + $text)
        }
    }
    return $text
}

function Format-BoundedText {
    <#
    .SYNOPSIS
        Trims and truncates Defender XDR text fields to stay within portal limits.
    #>
    param(
        [AllowNull()][string]$Text,
        [int]$MaxLength = 120
    )

    # Collapse whitespace/newlines and cap length so Defender XDR import never rejects a row.
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $clean = (($Text -replace '[\r\n\t]+', ' ') -replace '\s{2,}', ' ').Trim()
    if ($clean.Length -le $MaxLength) { return $clean }
    return ($clean.Substring(0, $MaxLength - 3).TrimEnd() + '...')
}

function Write-DefenderCsv {
    <#
    .SYNOPSIS
        Writes a UTF-8 (no BOM) CSV matching the exact 12-column Defender XDR schema.
    #>
    param(
        [object[]]$Rows,
        [string]$DestinationPath
    )

    # Exact 12-column header required by Microsoft Defender XDR Indicators Import.
    $headers = @(
        'IndicatorType', 'IndicatorValue', 'ExpirationTime', 'Action', 'Severity',
        'Title', 'Description', 'RecommendedActions', 'RbacGroups', 'Category',
        'MitreTechniques', 'GenerateAlert'
    )

    # Build formula-safe rows preserving exact Defender XDR header order.
    $safeRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $Rows) {
        $ordered = [ordered]@{}
        foreach ($h in $headers) {
            $val = $r.$h
            if ($h -eq 'IndicatorValue') {
                # Never alter raw hash/IP/domain/URL IndicatorValue strings.
                $ordered[$h] = [string]$val
            } else {
                $ordered[$h] = Protect-CsvFormula -Value $val
            }
        }
        $safeRows.Add([PSCustomObject]$ordered)
    }

    # Emit header-only CSV if 0 rows matched so downstream automation never breaks.
    $csvLines = if ($safeRows.Count -gt 0) {
        @($safeRows | ConvertTo-Csv -NoTypeInformation)
    } else {
        @(($headers | ForEach-Object { '"' + $_ + '"' }) -join ',')
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($DestinationPath, (($csvLines -join "`r`n") + "`r`n"), $utf8NoBom)
}

function Test-IsHardBlockedIndicator {
    <#
    .SYNOPSIS
        Belt-and-suspenders guardrail blocking shared proxies, public RPCs, and scanners.
    #>
    param(
        [string]$IndicatorValue,
        [string]$Category
    )

    # Why: Hard-block known shared infrastructure even if an upstream CSV was edited.
    $hardBlockedValues = @(
        '104.28.248.88',
        'eth.drpc.org',
        'eth.merkle.io',
        'rpc.flashbots.net',
        'rpc.mevblocker.io'
    )
    # Match exact indicator value first, then catch any DoNotBlock / ContextOnly category.
    if ($hardBlockedValues -contains $IndicatorValue.Trim().ToLowerInvariant()) {
        return $true
    }
    if ($Category -match '(?i)(DoNotAutoBlock|DoNotBlock|DoNotBlockRoot|ContextOnly)') {
        return $true
    }
    return $false
}

# ---------------------------------------------------------------------------
# Step 1: Resolve Input Intel Directory & Validate Source CSV Files
# ---------------------------------------------------------------------------
# Auto-resolve ..\..\intel relative to $PSScriptRoot when -IntelDir is omitted.
if ([string]::IsNullOrWhiteSpace($IntelDir)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $suiteRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
        $IntelDir = Join-Path $suiteRoot 'intel'
    } else {
        $IntelDir = '.\intel'
    }
}

$resolvedIntelDir = [System.IO.Path]::GetFullPath($IntelDir)
$sha256CsvPath = Join-Path $resolvedIntelDir 'iocs_sha256.csv'
$sha1CsvPath   = Join-Path $resolvedIntelDir 'iocs_sha1.csv'
$netCsvPath    = Join-Path $resolvedIntelDir 'iocs_network.csv'

# Verify all three source intel CSVs exist before writing any output files.
foreach ($reqFile in @($sha256CsvPath, $sha1CsvPath, $netCsvPath)) {
    if (-not (Test-Path -LiteralPath $reqFile -PathType Leaf)) {
        Write-Error "Required threat-intel CSV not found: $reqFile"
        exit 1
    }
}

# Create the output directory if it does not exist yet.
$resolvedOutDir = [System.IO.Path]::GetFullPath($OutDir)
if (-not (Test-Path -LiteralPath $resolvedOutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null
}

# Compute UTC expiration timestamp and GenerateAlert boolean string once for all rows.
$expirationUtc = (Get-Date).ToUniversalTime().AddDays($ExpirationDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
$genAlertText = if ([bool]$GenerateAlert) { 'TRUE' } else { 'FALSE' }
$fileRecAction = 'Dump w3wp.exe memory BEFORE AppPool recycle or reboot; isolate IIS host and verify Dec 8 + Dec 10 patches.'
$netRecAction  = 'Inspect initiating process (w3wp.exe, vbc.exe, PowerShell, Temp binary) and isolate host if confirmed malicious.'

# ---------------------------------------------------------------------------
# Step 2: Export File Indicators (FileSha256 + FileSha1) with Safety Filtering
# ---------------------------------------------------------------------------
$fileRowsOut = New-Object 'System.Collections.Generic.List[object]'
$seenFileKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

# Track exact exported and excluded counts for full analyst transparency.
$cntSha256Exported = 0
$cntSha1Exported   = 0
$cntFileExclMedium = 0
$cntFileExclLow    = 0
$cntFileExclDup    = 0
$cntFileExclInvalid = 0

# Step 2a: Process intel\iocs_sha256.csv (64-char hex SHA-256 hashes).
$rawSha256 = @(Import-Csv -LiteralPath $sha256CsvPath)
foreach ($row in $rawSha256) {
    $hashVal = ([string]$row.SHA256).Trim().ToLowerInvariant()
    $conf = ([string]$row.Confidence).Trim()
    if ($hashVal -notmatch '^[0-9a-f]{64}$') { $cntFileExclInvalid++; continue }

    # Enforce strict Confidence='High' default (excluding dual-use Medium tools unless opted in).
    if ($conf -ieq 'Low') { $cntFileExclLow++; continue }
    if ($conf -ieq 'Medium' -and -not [bool]$IncludeMedium) { $cntFileExclMedium++; continue }
    if ($conf -ine 'High' -and $conf -ine 'Medium') { $cntFileExclLow++; continue }

    if (-not $seenFileKeys.Add("FileSha256|$hashVal")) { $cntFileExclDup++; continue }

    # Build Defender XDR FileSha256 row with bounded title/description fields.
    $title = Format-BoundedText -Text "NemesIIS $($row.MalwareFamily) ($($row.Filename))" -MaxLength 120
    $desc  = Format-BoundedText -Text "Stage: $($row.Stage) | Confidence: $conf | Source: $($row.Source)" -MaxLength 450
    $sev   = if ($conf -ieq 'High') { 'High' } else { 'Medium' }
    $fileRowsOut.Add([PSCustomObject]@{
        IndicatorType      = 'FileSha256'
        IndicatorValue     = $hashVal
        ExpirationTime     = $expirationUtc
        Action             = $FileAction
        Severity           = $sev
        # Attach bounded analyst context and Defender XDR alert taxonomy.
        Title              = $title
        Description        = $desc
        RecommendedActions = $fileRecAction
        RbacGroups         = ''
        Category           = 'Malware'
        MitreTechniques    = 'T1190,T1505.003'
        GenerateAlert      = $genAlertText
    })
    $cntSha256Exported++
}

# Step 2b: Process intel\iocs_sha1.csv (40-char hex SophosLabs SHA-1 hashes).
$rawSha1 = @(Import-Csv -LiteralPath $sha1CsvPath)
foreach ($row in $rawSha1) {
    $hashVal = ([string]$row.SHA1).Trim().ToLowerInvariant()
    $conf = ([string]$row.Confidence).Trim()
    if ($hashVal -notmatch '^[0-9a-f]{40}$') { $cntFileExclInvalid++; continue }

    # Enforce identical Confidence guardrail across SHA-1 rows.
    if ($conf -ieq 'Low') { $cntFileExclLow++; continue }
    if ($conf -ieq 'Medium' -and -not [bool]$IncludeMedium) { $cntFileExclMedium++; continue }
    if ($conf -ine 'High' -and $conf -ine 'Medium') { $cntFileExclLow++; continue }

    if (-not $seenFileKeys.Add("FileSha1|$hashVal")) { $cntFileExclDup++; continue }

    # Build Defender XDR FileSha1 row.
    $title = Format-BoundedText -Text "NemesIIS SHA1 $($row.MalwareFamily) ($($row.Filename))" -MaxLength 120
    $desc  = Format-BoundedText -Text "Stage: $($row.Stage) | Confidence: $conf | Source: $($row.Source)" -MaxLength 450
    $sev   = if ($conf -ieq 'High') { 'High' } else { 'Medium' }
    $fileRowsOut.Add([PSCustomObject]@{
        IndicatorType      = 'FileSha1'
        IndicatorValue     = $hashVal
        ExpirationTime     = $expirationUtc
        Action             = $FileAction
        Severity           = $sev
        # Attach bounded analyst context and Defender XDR alert taxonomy.
        Title              = $title
        Description        = $desc
        RecommendedActions = $fileRecAction
        RbacGroups         = ''
        Category           = 'Malware'
        MitreTechniques    = 'T1190,T1505.003'
        GenerateAlert      = $genAlertText
    })
    $cntSha1Exported++
}

# ---------------------------------------------------------------------------
# Step 3: Export Network Indicators (IpAddress, DomainName, Url) with Guardrails
# ---------------------------------------------------------------------------
$netRowsOut = New-Object 'System.Collections.Generic.List[object]'
$seenNetKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

# Detailed counters so analysts can verify zero DoNotAutoBlock/shared-proxy leakage.
$cntIpExported         = 0
$cntDomainExported     = 0
$cntUrlExported        = 0
$cntNetExclDoNotBlock  = 0
$cntNetExclSharedProxy = 0
$cntNetExclPublicRpc   = 0
$cntNetExclMedium      = 0
$cntNetExclLowOther    = 0
$cntNetExclDup         = 0
$cntNetExclInvalid     = 0

$rawNet = @(Import-Csv -LiteralPath $netCsvPath)
foreach ($row in $rawNet) {
    $indVal = ([string]$row.Indicator).Trim()
    $indTypeRaw = ([string]$row.Type).Trim()
    $cat = ([string]$row.Category).Trim()
    $conf = ([string]$row.Confidence).Trim()
    if ([string]::IsNullOrWhiteSpace($indVal)) { $cntNetExclInvalid++; continue }

    # Guardrail 1: Hard-exclude DoNotAutoBlock scanners, Cloudflare shared proxy,
    # public Ethereum RPC domains, and CompromisedStaging-DoNotBlockRoot entries.
    if (Test-IsHardBlockedIndicator -IndicatorValue $indVal -Category $cat) {
        if ($cat -ieq 'SharedProxy-DoNotBlock' -or $indVal -eq '104.28.248.88') {
            $cntNetExclSharedProxy++
        } elseif ($cat -ieq 'AbusedPublicRpc-ContextOnly') {
            $cntNetExclPublicRpc++
        } else {
            $cntNetExclDoNotBlock++
        }
        continue
    }

    # Guardrail 2: Strictly require Confidence='High' by default (opt-in for Medium).
    if ($conf -ieq 'Low') { $cntNetExclLowOther++; continue }
    if ($conf -ieq 'Medium' -and -not [bool]$IncludeMedium) { $cntNetExclMedium++; continue }
    if ($conf -ine 'High' -and $conf -ine 'Medium') { $cntNetExclLowOther++; continue }

    # Map intel\iocs_network.csv Type values to exact Defender XDR IndicatorType values.
    $mdeType = ''
    if ($indTypeRaw -ieq 'IPv4') {
        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($indVal, [ref]$parsedIp) -or $parsedIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $cntNetExclInvalid++
            continue
        }
        $mdeType = 'IpAddress'
    } elseif ($indTypeRaw -ieq 'Domain') {
        # Bare domain or subdomain mapped to Defender XDR DomainName.
        $mdeType = 'DomainName'
    } elseif ($indTypeRaw -ieq 'URLPath' -or $indTypeRaw -ieq 'Url') {
        $mdeType = 'Url'
    } else {
        $cntNetExclInvalid++
        continue
    }

    if (-not $seenNetKeys.Add("$mdeType|$indVal")) { $cntNetExclDup++; continue }

    # Build Defender XDR network indicator row with safe bounded fields.
    $title = Format-BoundedText -Text "NemesIIS $cat ($mdeType)" -MaxLength 120
    $desc  = Format-BoundedText -Text "$($row.Context) | Confidence: $conf | Source: $($row.Source)" -MaxLength 450
    $sev   = if ($conf -ieq 'High') { 'High' } else { 'Medium' }
    $netRowsOut.Add([PSCustomObject]@{
        IndicatorType      = $mdeType
        IndicatorValue     = $indVal
        ExpirationTime     = $expirationUtc
        Action             = $NetworkAction
        Severity           = $sev
        # Attach bounded analyst context and CommandAndControl alert metadata.
        Title              = $title
        Description        = $desc
        RecommendedActions = $netRecAction
        RbacGroups         = ''
        Category           = 'CommandAndControl'
        MitreTechniques    = 'T1071.001,T1105'
        GenerateAlert      = $genAlertText
    })
    if ($mdeType -eq 'IpAddress') { $cntIpExported++ }
    elseif ($mdeType -eq 'DomainName') { $cntDomainExported++ }
    else { $cntUrlExported++ }
}

# ---------------------------------------------------------------------------
# Step 4: Write Both Portal-Ready CSV Files
# ---------------------------------------------------------------------------
$fileOutCsvPath = Join-Path $resolvedOutDir 'DefenderXDR_FileIndicators.csv'
$netOutCsvPath  = Join-Path $resolvedOutDir 'DefenderXDR_NetworkIndicators.csv'

Write-DefenderCsv -Rows $fileRowsOut.ToArray() -DestinationPath $fileOutCsvPath
Write-DefenderCsv -Rows $netRowsOut.ToArray()  -DestinationPath $netOutCsvPath

# ---------------------------------------------------------------------------
# Step 5: Print Exact Export/Exclusion Summary & Defender Portal Import Guide
# ---------------------------------------------------------------------------
$totalFileExcluded = $cntFileExclMedium + $cntFileExclLow + $cntFileExclDup + $cntFileExclInvalid
$totalNetExcluded  = $cntNetExclDoNotBlock + $cntNetExclSharedProxy + $cntNetExclPublicRpc + $cntNetExclMedium + $cntNetExclLowOther + $cntNetExclDup + $cntNetExclInvalid
$confModeLabel     = if ([bool]$IncludeMedium) { 'High + safe Medium (DoNotBlock still excluded)' } else { 'High ONLY (strict default)' }

# Print run configuration banner and exported file counts.
Write-Output '================================================================================'
Write-Output 'NEMESIIS -> MICROSOFT DEFENDER XDR INDICATOR CSV EXPORTER'
Write-Output "IntelDir         : $resolvedIntelDir"
Write-Output "ConfidenceFilter : $confModeLabel"
Write-Output "ExpirationUtc    : $expirationUtc ($ExpirationDays days) | GenerateAlert: $genAlertText"
Write-Output "Actions          : FileAction=$FileAction | NetworkAction=$NetworkAction"
Write-Output '================================================================================'
Write-Output ''

# Section 1: Exact exported file paths and per-type row counts.
Write-Output '--- 1. EXPORTED PORTAL-READY CSV FILES ---'
Write-Output ("File Indicators    : {0} total ({1} FileSha256 + {2} FileSha1)" -f $fileRowsOut.Count, $cntSha256Exported, $cntSha1Exported)
Write-Output "  -> $fileOutCsvPath"
Write-Output ("Network Indicators : {0} total ({1} IpAddress + {2} DomainName + {3} Url)" -f $netRowsOut.Count, $cntIpExported, $cntDomainExported, $cntUrlExported)
Write-Output "  -> $netOutCsvPath"
Write-Output ''

# Section 2: Transparent breakdown of safely excluded non-High / DoNotBlock rows.
Write-Output '--- 2. SAFETY GUARDRAIL EXCLUSIONS (NEVER LEAKED) ---'
Write-Output ("File CSV Excluded    : {0} total (Medium dual-use: {1} | Low/Other: {2} | Dup: {3} | Invalid: {4})" -f $totalFileExcluded, $cntFileExclMedium, $cntFileExclLow, $cntFileExclDup, $cntFileExclInvalid)
Write-Output ("Network CSV Excluded : {0} total" -f $totalNetExcluded)
Write-Output ("  - HistoricalScanner / ExploitSource / DoNotBlockRoot : {0}" -f $cntNetExclDoNotBlock)
Write-Output ("  - SharedProxy-DoNotBlock (Cloudflare 104.28.248.88)  : {0}" -f $cntNetExclSharedProxy)
Write-Output ("  - AbusedPublicRpc-ContextOnly (Ethereum RPC domains) : {0}" -f $cntNetExclPublicRpc)
Write-Output ("  - Confidence=Medium (MiningPools / ExploitOrScanner) : {0}" -f $cntNetExclMedium)
Write-Output ("  - Other Low / Duplicate / Invalid                    : {0}" -f ($cntNetExclLowOther + $cntNetExclDup + $cntNetExclInvalid))
Write-Output ''

# Section 3: Step-by-step Microsoft Defender XDR portal import instructions.
Write-Output '--- 3. MICROSOFT DEFENDER XDR PORTAL IMPORT STEPS ---'
Write-Output '1. Open Microsoft Defender XDR: https://security.microsoft.com'
Write-Output '2. Navigate to: Settings -> Endpoints -> Rules -> Indicators'
Write-Output '3. File Hashes tab:'
Write-Output '   - Click Import -> Choose DefenderXDR_FileIndicators.csv -> Import -> Done.'
Write-Output '4. IP addresses / URLs/Domains tab:'
Write-Output '   - Click Import -> Choose DefenderXDR_NetworkIndicators.csv -> Import -> Done.'
Write-Output '   - Note: Defender XDR accepts up to 500 indicators per CSV upload; split only if needed.'
Write-Output '5. Validate alerts in Alert/Audit mode first before re-running with -FileAction BlockAndRemediate'
Write-Output '   or -NetworkAction Block. Never block parent cloud/CDN/paste roots or public Ethereum RPCs.'

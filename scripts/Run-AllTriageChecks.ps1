<#
.SYNOPSIS
    Runs all 8 standalone NemesIIS triage scripts sequentially and prints a combined verdict.

.DESCRIPTION
    Optional convenience wrapper for local or staged execution when all 8 scripts under
    scripts\triage\ are present side-by-side. In Microsoft Defender Live Response or
    CrowdStrike Falcon RTR, upload and run individual scripts under scripts\triage\ directly.

.PARAMETER SinceDate
    UTC incident window start date passed to time-scoped checks (default: 2026-12-08T00:00:00Z).

.PARAMETER AdditionalWebRoots
    Optional comma-separated extra IIS webroot paths (e.g., SCCM/WSUS).

.PARAMETER AdditionalLogDirs
    Optional comma-separated extra IIS log directories.

.PARAMETER OutDir
    Optional directory to write per-check JSON files plus CompiledFilesInventory.csv.

.EXAMPLE
    .\Run-AllTriageChecks.ps1 -SinceDate 2026-12-08T00:00:00Z
.EXAMPLE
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

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$triageDir = Join-Path $PSScriptRoot 'triage'
if (-not (Test-Path -LiteralPath $triageDir -ErrorAction SilentlyContinue)) {
    Write-Output "[ERROR] Triage script directory not found: $triageDir"
    exit 1
}

if (-not [string]::IsNullOrWhiteSpace($OutDir) -and -not (Test-Path -LiteralPath $OutDir -ErrorAction SilentlyContinue)) {
    New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction SilentlyContinue | Out-Null
}

# Ordered execution plan (each script runs independently in its own clean scope)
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

if (-not $QuietBanner) {
    Write-Output '========================================================================'
    Write-Output "NemesIIS / CVE-2026-105519 / IIS2Bleed Full Triage Runner"
    Write-Output "Host: $env:COMPUTERNAME | RunUtc: $((Get-Date).ToUniversalTime().ToString('o')) | SinceUtc: $SinceDate"
    Write-Output '========================================================================'
}

$posCount = 0
$probCount = 0
$clrCount = 0
$priorExploit = $false

foreach ($step in $plan) {
    $scriptPath = Join-Path $triageDir $step.Name
    if (-not (Test-Path -LiteralPath $scriptPath -ErrorAction SilentlyContinue)) {
        Write-Output "[WARN] Missing script: $scriptPath"
        continue
    }

    $params = @{ QuietBanner = $true }
    if ($step.UseSince) { $params['SinceDate'] = $SinceDate }
    if ($step.UseWeb -and $null -ne $AdditionalWebRoots -and $AdditionalWebRoots.Count -gt 0) { $params['AdditionalWebRoots'] = $AdditionalWebRoots }
    if ($step.UseLogs -and $null -ne $AdditionalLogDirs -and $AdditionalLogDirs.Count -gt 0) { $params['AdditionalLogDirs'] = $AdditionalLogDirs }
    if ($step.UsePrior -and $priorExploit) { $params['PriorExploitEvidence'] = $true }

    if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($step.Name)
        $params['JsonOutPath'] = Join-Path $OutDir "$baseName.json"
        if ($step.UseCsv) {
            $params['CsvOutPath'] = Join-Path $OutDir 'CompiledFilesInventory.csv'
        }
    }

    $outputLines = & $scriptPath @params
    foreach ($line in $outputLines) {
        if ($line -match '^\[(Positive|Probable|Clear)\]\s+([^\s]+)') {
            $st = $Matches[1]
            $cid = $Matches[2]
            if ($st -eq 'Positive') { $posCount++ }
            elseif ($st -eq 'Probable') { $probCount++ }
            else { $clrCount++ }
            if ($cid -ne '01-PatchAndReboot' -and $st -ne 'Clear') { $priorExploit = $true }
        }
        if ($line -notmatch '^ElapsedSeconds:') {
            Write-Output $line
        }
    }
}

$overall = if ($posCount -gt 0) { 'Positive' } elseif ($probCount -gt 0) { 'Probable' } else { 'Clear' }
Write-Output '------------------------------------------------------------------------'
Write-Output "OverallVerdict : $overall (Positive: $posCount | Probable: $probCount | Clear: $clrCount)"
Write-Output "ElapsedSeconds : $([Math]::Round($sw.Elapsed.TotalSeconds, 2))"
Write-Output '------------------------------------------------------------------------'

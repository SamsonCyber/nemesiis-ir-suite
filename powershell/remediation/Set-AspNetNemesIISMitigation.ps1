<#
.SYNOPSIS
    Applies temporary Link #29 emergency mitigations for CVE-2026-142748 (NemesIIS)
    under -WhatIf / -Confirm protection.

.DESCRIPTION
    Mutating mitigation helper (strictly separated from read-only Triage and Acquire).
    Implements Microsoft Link #29 temporary emergency mitigations for CVE-2026-142748:
      1. Explicit 64-bit and 32-bit RegistryView AppContext switch:
         SOFTWARE\Microsoft\.NETFramework\AppContext -> Switch.System.IO.UseLegacyPathHandling = "false" (REG_SZ).
      2. Optional web.config XML hardening (atomic temp-write + validate + .bak + replace):
         - <compilation urlLinePragmas="false" /> (critical for .NET 2.0-3.5 pools).
         - <appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" /></appSettings>
           (uses corrected key without Microsoft's [IO] blog typo, and repairs [IO] typos in BOTH
            <appSettings> and <runtime><AppContextSwitchOverrides>).
         - <httpRuntime targetFramework="..." /> (for .NET 4.6.2+ apps ONLY; enforces CLR v4.0
           and installed framework checks, refusing CLR v2.0 pools unless -ForceTargetFramework).
         - configSource safety: never appends attributes/children to a section using configSource="...";
           resolves external relative/absolute configSource files safely or fails cleanly with Error.

    NON-INTERACTIVE / LIVE RESPONSE (Falcon RTR / Defender Live Response):
      This script sets ConfirmImpact='High'. Preview safely with -WhatIf first, then pass
      -Force (preferred when invoking via powershell.exe -File, avoiding PS 5.1 -Confirm:$false
      string-conversion issues) or -Confirm:$false during unattended Live Response execution.

    IMPORTANT LIMITATIONS:
      - These are TEMPORARY emergency mitigations ONLY for CVE-2026-142748; they do NOT
        protect against CVE-2026-105519 (IIS http.sys desync) or CVE-2026-145705 (IIS2Bleed).
      - Install Dec 8 .NET + Dec 10 OOB OS updates and perform a full OS reboot.
      - Test all applications after enabling UseLegacyPathHandling=false or urlLinePragmas=false.

.EXAMPLE
    .\Set-AspNetNemesIISMitigation.ps1 -ApplyRegistrySwitch -WhatIf
    Previews setting UseLegacyPathHandling=false in both Registry64 and Registry32 views.

.EXAMPLE
    .\Set-AspNetNemesIISMitigation.ps1 -ApplyRegistrySwitch -Force
    Unattended Live Response / Falcon RTR / powershell.exe -File registry switch deployment.

.EXAMPLE
    .\Set-AspNetNemesIISMitigation.ps1 -WebConfigPath 'C:\inetpub\wwwroot\web.config' -DisableUrlLinePragmas -AddAppSettingsSwitch -Force
    Unattended Live Response mitigation (backs up config, disables urlLinePragmas, repairs [IO] typos, adds switch atomically).
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$ApplyRegistrySwitch,

    [string[]]$WebConfigPath = @(),

    [switch]$DisableUrlLinePragmas,

    [switch]$AddAppSettingsSwitch,

    [switch]$SetTargetFramework48,

    [ValidateSet('4.6.2', '4.7', '4.7.1', '4.7.2', '4.8', '4.8.1')]
    [string]$TargetFrameworkVersion = '',

    [ValidateSet('', 'v2.0', 'v4.0')]
    [string]$ClrVersion = '',

    [string]$ApplicationPool = '',

    [switch]$ForceTargetFramework,

    [string]$BackupDir = '',

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
if ($Force) {
    $ConfirmPreference = 'None'
}

function Resolve-ConfigSourcePath {
    <#
    .SYNOPSIS
        Resolves relative or rooted configSource attribute paths against the parent web.config
        using Path.IsPathRooted so rooted paths are never concatenated onto parent directories.
    #>
    param(
        [string]$ParentConfigPath,
        [string]$ConfigSourceAttr
    )
    if ([System.IO.Path]::IsPathRooted($ConfigSourceAttr)) {
        return $ConfigSourceAttr
    }
    return (Join-Path (Split-Path -Parent $ParentConfigPath) $ConfigSourceAttr)
}

function Save-XmlDocumentAtomic {
    <#
    .SYNOPSIS
        Writes an XML document atomically: writes to a sibling temporary file, flushes
        and closes the writer, validates XML parseability on disk, backs up the target,
        replaces the target atomically, and restores from backup if replacement fails.
    #>
    param(
        [xml]$Document,
        [string]$TargetPath,
        [string]$BackupPath
    )

    $targetDir = Split-Path -Parent $TargetPath
    $tmpPath = Join-Path $targetDir ("$(Split-Path -Leaf $TargetPath).tmp.$([Guid]::NewGuid().ToString('N').Substring(0, 8))")

    try {
        # 1. Serialize into sibling temp file with UTF-8 (no BOM) so live target is never truncated
        $settings = New-Object System.Xml.XmlWriterSettings
        $settings.Indent = $true
        $settings.IndentChars = '  '
        $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
        $writer = [System.Xml.XmlWriter]::Create($tmpPath, $settings)
        try {
            $Document.Save($writer)
            $writer.Flush()
        } finally {
            $writer.Dispose()
        }

        # 2. Verify temp file re-parses as valid XML before touching target
        [xml]$validated = Get-Content -LiteralPath $tmpPath -Raw -Encoding UTF8 -ErrorAction Stop
        if ($null -eq $validated -or $null -eq $validated.DocumentElement) {
            throw 'Serialized temporary XML file failed validation.'
        }

        # 3. Create timestamped .bak backup prior to replacement
        Copy-Item -LiteralPath $TargetPath -Destination $BackupPath -Force -ErrorAction Stop

        # 4. Atomic replacement with brief transient-lock retry + backup restore on failure
        $replaced = $false
        foreach ($delayMs in @(50, 150, 300)) {
            try {
                [System.IO.File]::Replace($tmpPath, $TargetPath, $null, $true)
                $replaced = $true
                break
            } catch {
                Start-Sleep -Milliseconds $delayMs
            }
        }
        if (-not $replaced) {
            try {
                Move-Item -LiteralPath $tmpPath -Destination $TargetPath -Force -ErrorAction Stop
            } catch {
                if (Test-Path -LiteralPath $BackupPath -ErrorAction SilentlyContinue) {
                    Copy-Item -LiteralPath $BackupPath -Destination $TargetPath -Force -ErrorAction SilentlyContinue
                }
                throw
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmpPath -ErrorAction SilentlyContinue) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-DotNetFrameworkTargetCompatible {
    <#
    .SYNOPSIS
        Validates CLR version (refusing CLR v2.0 / .NET 2.0-3.5) and checks installed
        .NET Framework 4.x NDP Release DWORD + OS compatibility for 4.8.1 before writing targetFramework.
    #>
    param(
        [string]$RequestedVersion,
        [string]$ExplicitClr,
        [string]$PoolName,
        [xml]$ConfigDoc,
        [switch]$Force
    )

    # Reject explicit CLR v2.0 immediately
    if ($ExplicitClr -ieq 'v2.0') {
        return [PSCustomObject]@{ Ok = $false; EffectiveVersion = ''; Reason = 'CLR v2.0 (.NET 2.0-3.5) cannot use <httpRuntime targetFramework>; use -DisableUrlLinePragmas instead.' }
    }

    # Check IIS AppPool CLR runtime via appcmd.exe if -ApplicationPool is specified
    $detectedPoolClr = ''
    if (-not [string]::IsNullOrWhiteSpace($PoolName)) {
        $appCmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
        if (Test-Path -LiteralPath $appCmd -ErrorAction SilentlyContinue) {
            try {
                $out = & $appCmd list apppool "$PoolName" /text:managedRuntimeVersion 2>$null
                $detectedPoolClr = ([string]($out | Select-Object -First 1)).Trim()
                if ($detectedPoolClr -ieq 'v2.0') {
                    return [PSCustomObject]@{ Ok = $false; EffectiveVersion = ''; Reason = "AppPool '$PoolName' runs CLR v2.0 (.NET 2.0-3.5); <httpRuntime targetFramework> is unsupported." }
                }
            } catch {}
        }
    }

    # Refuse if neither CLR v4.0 context nor -ForceTargetFramework is confirmed
    if (-not $Force -and $ExplicitClr -ine 'v4.0' -and $detectedPoolClr -ine 'v4.0') {
        return [PSCustomObject]@{ Ok = $false; EffectiveVersion = ''; Reason = 'Setting <httpRuntime targetFramework> requires -ClrVersion v4.0, a verified v4.0 -ApplicationPool, or -ForceTargetFramework (prevents breaking CLR v2.0 pools).' }
    }

    # Determine target version: default to existing httpRuntime targetFramework >= 4.6.2 if not explicitly passed
    $effVer = $RequestedVersion
    if ([string]::IsNullOrWhiteSpace($effVer)) {
        $existingRt = $ConfigDoc.SelectSingleNode('/configuration/system.web/httpRuntime[@targetFramework]')
        if ($null -ne $existingRt -and $existingRt.GetAttribute('targetFramework') -match '^4\.(6\.[2-9]|[789]\d*)') {
            $effVer = $existingRt.GetAttribute('targetFramework')
        } else {
            $effVer = '4.8'
        }
    }

    # Verify installed .NET 4.x NDP Release DWORD and Server 2016/2019 4.8.1 OS limitation unless forced
    $minReleaseByVer = @{
        '4.6.2' = 394802
        '4.7'   = 460798
        '4.7.1' = 461308
        '4.7.2' = 461808
        '4.8'   = 528040
        '4.8.1' = 533320
    }
    if (-not $Force) {
        if ($effVer -eq '4.8.1' -and [System.Environment]::OSVersion.Version.Build -lt 20348) {
            return [PSCustomObject]@{ Ok = $false; EffectiveVersion = $effVer; Reason = '.NET Framework 4.8.1 is not supported on Windows Server 2016/2019 (OS build < 20348); choose 4.8 or pass -ForceTargetFramework.' }
        }
        try {
            $base64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
            try {
                $ndpKey = $base64.OpenSubKey('SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', $false)
                $relVal = if ($null -ne $ndpKey) { $ndpKey.GetValue('Release', $null) } else { $null }
                if ($null -ne $ndpKey) { $ndpKey.Dispose() }
                if ($null -eq $relVal -or ([int]$relVal -lt $minReleaseByVer[$effVer])) {
                    return [PSCustomObject]@{ Ok = $false; EffectiveVersion = $effVer; Reason = "Installed .NET Framework 4.x Release ($relVal) does not meet targetFramework='$effVer' (need $($minReleaseByVer[$effVer])). Choose an installed version or pass -ForceTargetFramework." }
                }
            } finally {
                $base64.Dispose()
            }
        } catch {
            return [PSCustomObject]@{ Ok = $false; EffectiveVersion = $effVer; Reason = "Unable to verify installed .NET Framework 4.x Release; pass -ForceTargetFramework to override." }
        }
    }

    return [PSCustomObject]@{ Ok = $true; EffectiveVersion = $effVer; Reason = 'Verified compatible CLR v4.0 target.' }
}

function Set-RegistryLegacyPathSwitch {
    <#
    .SYNOPSIS
        Sets Switch.System.IO.UseLegacyPathHandling = "false" (REG_SZ) using explicit
        Registry64 and Registry32 RegistryView handles so 32-bit PowerShell never misses 64-bit HKLM.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()

    $results = New-Object 'System.Collections.Generic.List[object]'
    $subKeyPath = 'SOFTWARE\Microsoft\.NETFramework\AppContext'
    $valName = 'Switch.System.IO.UseLegacyPathHandling'

    # Open both native 64-bit and 32-bit registry views explicitly (avoids WOW64 redirection bugs in 32-bit hosts)
    $views = @(
        @{ View = [Microsoft.Win32.RegistryView]::Registry64; Label = 'HKLM[Registry64]\SOFTWARE\Microsoft\.NETFramework\AppContext' },
        @{ View = [Microsoft.Win32.RegistryView]::Registry32; Label = 'HKLM[Registry32]\SOFTWARE\Microsoft\.NETFramework\AppContext' }
    )

    foreach ($v in $views) {
        if ($PSCmdlet.ShouldProcess($v.Label, "Set REG_SZ '$valName' = 'false'")) {
            $baseKey = $null
            $appCtxKey = $null
            try {
                # Open HKLM explicitly in the requested RegistryView
                $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $v.View)
                $appCtxKey = $baseKey.CreateSubKey($subKeyPath, $true)
                if ($null -eq $appCtxKey) {
                    throw 'CreateSubKey returned null handle.'
                }
                # Write REG_SZ string 'false' per .NET Framework AppContext registry specification
                $appCtxKey.SetValue($valName, 'false', [Microsoft.Win32.RegistryValueKind]::String)
                $results.Add([PSCustomObject]@{ Target = $v.Label; Status = 'Applied'; Detail = "$valName='false' (REG_SZ)" })
            } catch {
                $results.Add([PSCustomObject]@{ Target = $v.Label; Status = 'Error'; Detail = $_.Exception.Message })
            } finally {
                if ($null -ne $appCtxKey) { try { $appCtxKey.Dispose() } catch {} }
                if ($null -ne $baseKey) { try { $baseKey.Dispose() } catch {} }
            }
        } else {
            $results.Add([PSCustomObject]@{ Target = $v.Label; Status = 'WhatIf'; Detail = "Would set $valName='false' (REG_SZ)" })
        }
    }
    return $results.ToArray()
}

function Set-WebConfigMitigationXml {
    <#
    .SYNOPSIS
        Safely resolves configSource references, validates CLR/framework prerequisites,
        repairs [IO] typos in both <appSettings> and <runtime><AppContextSwitchOverrides>,
        and atomically applies requested CVE-2026-142748 XML mitigations with .bak backup.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string]$ConfigPath,
        [string]$BackupDirectory,
        [switch]$SetUrlLinePragmasFalse,
        [switch]$SetAppSettingsSwitch,
        [switch]$SetTargetFramework,
        [string]$FrameworkVersion,
        [string]$ExplicitClr,
        [string]$PoolName,
        [switch]$ForceTargetFw
    )

    # Ensure target web.config exists and parses cleanly before inspecting sections
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf -ErrorAction SilentlyContinue)) {
        return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Error'; Detail = 'web.config file not found'; BackupPath = '' })
    }

    try {
        [xml]$doc = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 -ErrorAction Stop
    } catch {
        return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Error'; Detail = "XML parse failed: $($_.Exception.Message)"; BackupPath = '' })
    }

    $configNode = $doc.SelectSingleNode('/configuration')
    if ($null -eq $configNode) {
        return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Error'; Detail = 'Missing root <configuration> node'; BackupPath = '' })
    }

    # Pre-validate targetFramework compatibility before queuing any XML changes
    $effectiveFw = ''
    if ($SetTargetFramework) {
        $fwCheck = Test-DotNetFrameworkTargetCompatible -RequestedVersion $FrameworkVersion -ExplicitClr $ExplicitClr -PoolName $PoolName -ConfigDoc $doc -Force:$ForceTargetFw
        if (-not $fwCheck.Ok) {
            return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Error'; Detail = $fwCheck.Reason; BackupPath = '' })
        }
        $effectiveFw = $fwCheck.EffectiveVersion
    }

    # Track per-file XML plans so external configSource files are edited safely (NEVER mutate configSource reference elements!)
    $filePlans = @{}
    $ensurePlan = {
        param([string]$PathKey, [xml]$XmlDocObj)
        if (-not $filePlans.ContainsKey($PathKey)) {
            $filePlans[$PathKey] = [PSCustomObject]@{
                Path    = $PathKey
                Doc     = $XmlDocObj
                Changes = New-Object 'System.Collections.Generic.List[string]'
            }
        }
        return $filePlans[$PathKey]
    }

    # Helper to safely load an external configSource XML file if present, or fail cleanly
    $loadExternalSection = {
        param([string]$SectionName, [string]$RelAttr)
        $extPath = Resolve-ConfigSourcePath -ParentConfigPath $ConfigPath -ConfigSourceAttr $RelAttr
        if (-not (Test-Path -LiteralPath $extPath -PathType Leaf -ErrorAction SilentlyContinue)) {
            throw "Cannot apply mitigation because <$SectionName> uses configSource='$RelAttr' and external file '$extPath' was not found; edit external file directly."
        }
        [xml]$extDoc = Get-Content -LiteralPath $extPath -Raw -Encoding UTF8 -ErrorAction Stop
        $extRoot = $extDoc.SelectSingleNode("/$SectionName")
        if ($null -eq $extRoot) {
            throw "External configSource file '$extPath' does not have root <$SectionName> element."
        }
        return [PSCustomObject]@{ Path = $extPath; Doc = $extDoc; Root = $extRoot }
    }

    try {
        if ($SetUrlLinePragmasFalse -or $SetTargetFramework) {
            $sysWeb = $configNode.SelectSingleNode('system.web')
            if ($null -eq $sysWeb) {
                $sysWeb = $doc.CreateElement('system.web')
                [void]$configNode.AppendChild($sysWeb)
            }

            if ($SetUrlLinePragmasFalse) {
                $comp = $sysWeb.SelectSingleNode('compilation')
                if ($null -ne $comp -and $comp.HasAttribute('configSource')) {
                    # Redirect edit to external compilation configSource file rather than corrupting reference node
                    $ext = & $loadExternalSection 'compilation' $comp.GetAttribute('configSource')
                    $ext.Root.SetAttribute('urlLinePragmas', 'false')
                    $plan = & $ensurePlan $ext.Path $ext.Doc
                    $plan.Changes.Add('compilation.urlLinePragmas=false (via configSource)')
                } else {
                    if ($null -eq $comp) {
                        $comp = $doc.CreateElement('compilation')
                        [void]$sysWeb.AppendChild($comp)
                    }
                    $comp.SetAttribute('urlLinePragmas', 'false')
                    $plan = & $ensurePlan $ConfigPath $doc
                    $plan.Changes.Add('compilation.urlLinePragmas=false')
                }
            }

            if ($SetTargetFramework) {
                $httpRt = $sysWeb.SelectSingleNode('httpRuntime')
                if ($null -ne $httpRt -and $httpRt.HasAttribute('configSource')) {
                    $ext = & $loadExternalSection 'httpRuntime' $httpRt.GetAttribute('configSource')
                    $ext.Root.SetAttribute('targetFramework', $effectiveFw)
                    $plan = & $ensurePlan $ext.Path $ext.Doc
                    $plan.Changes.Add("httpRuntime.targetFramework=$effectiveFw (via configSource)")
                } else {
                    if ($null -eq $httpRt) {
                        $httpRt = $doc.CreateElement('httpRuntime')
                        [void]$sysWeb.AppendChild($httpRt)
                    }
                    $httpRt.SetAttribute('targetFramework', $effectiveFw)
                    $plan = & $ensurePlan $ConfigPath $doc
                    $plan.Changes.Add("httpRuntime.targetFramework=$effectiveFw")
                }
            }
        }

        if ($SetAppSettingsSwitch) {
            $correctKey = 'AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling'
            $typoKey = 'AppContext.SetSwitch:Switch.System.[IO].UseLegacyPathHandling'

            # 1. Inspect <appSettings> (handling configSource safely if present)
            $appSettingsNode = $configNode.SelectSingleNode('appSettings')
            $targetAppDoc = $doc
            $targetAppPath = $ConfigPath
            $targetAppRoot = $appSettingsNode

            if ($null -ne $appSettingsNode -and $appSettingsNode.HasAttribute('configSource')) {
                $ext = & $loadExternalSection 'appSettings' $appSettingsNode.GetAttribute('configSource')
                $targetAppPath = $ext.Path
                $targetAppDoc = $ext.Doc
                $targetAppRoot = $ext.Root
            } elseif ($null -eq $appSettingsNode) {
                $targetAppRoot = $doc.CreateElement('appSettings')
                [void]$configNode.AppendChild($targetAppRoot)
            }

            $planApp = & $ensurePlan $targetAppPath $targetAppDoc
            $typoNodes = $targetAppRoot.SelectNodes("add[@key='$typoKey']")
            if ($null -ne $typoNodes) {
                foreach ($tn in @($typoNodes)) {
                    [void]$targetAppRoot.RemoveChild($tn)
                    $planApp.Changes.Add('RemovedBroken[IO]TypoKey')
                }
            }
            $existing = $targetAppRoot.SelectSingleNode("add[@key='$correctKey']")
            if ($null -eq $existing) {
                $existing = $targetAppDoc.CreateElement('add')
                $existing.SetAttribute('key', $correctKey)
                [void]$targetAppRoot.AppendChild($existing)
            }
            $existing.SetAttribute('value', 'false')
            $planApp.Changes.Add("$correctKey=false")

            # 2. Repair Switch.System.[IO].UseLegacyPathHandling typo in <runtime><AppContextSwitchOverrides> if present
            $runtimeNode = $configNode.SelectSingleNode('runtime')
            if ($null -ne $runtimeNode) {
                if ($runtimeNode.HasAttribute('configSource')) {
                    $extRt = & $loadExternalSection 'runtime' $runtimeNode.GetAttribute('configSource')
                    $ovrNode = $extRt.Root.SelectSingleNode('AppContextSwitchOverrides[@value]')
                    if ($null -ne $ovrNode -and $ovrNode.GetAttribute('value') -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') {
                        $fixedVal = [regex]::Replace($ovrNode.GetAttribute('value'), '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling', 'Switch.System.IO.UseLegacyPathHandling')
                        $ovrNode.SetAttribute('value', $fixedVal)
                        $planRt = & $ensurePlan $extRt.Path $extRt.Doc
                        $planRt.Changes.Add('RepairedRuntimeAppContextSwitch[IO]Typo')
                    }
                } else {
                    $ovrNode = $runtimeNode.SelectSingleNode('AppContextSwitchOverrides[@value]')
                    if ($null -ne $ovrNode -and $ovrNode.GetAttribute('value') -match '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling') {
                        $fixedVal = [regex]::Replace($ovrNode.GetAttribute('value'), '(?i)Switch\.System\.\[IO\]\.UseLegacyPathHandling', 'Switch.System.IO.UseLegacyPathHandling')
                        $ovrNode.SetAttribute('value', $fixedVal)
                        $planRt = & $ensurePlan $ConfigPath $doc
                        $planRt.Changes.Add('RepairedRuntimeAppContextSwitch[IO]Typo')
                    }
                }
            }
        }
    } catch {
        return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Error'; Detail = $_.Exception.Message; BackupPath = '' })
    }

    if ($filePlans.Count -eq 0) {
        return @([PSCustomObject]@{ Target = $ConfigPath; Status = 'Skipped'; Detail = 'No web.config switches selected'; BackupPath = '' })
    }

    # Execute atomic write + backup for each planned target file (main web.config and/or external configSource)
    $outcomes = New-Object 'System.Collections.Generic.List[object]'
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    foreach ($plan in $filePlans.Values) {
        $destBackupDir = if ([string]::IsNullOrWhiteSpace($BackupDirectory)) { Split-Path -Parent $plan.Path } else { $BackupDirectory }
        $backupPath = Join-Path $destBackupDir ("$(Split-Path -Leaf $plan.Path).bak.$stamp")
        $summary = ($plan.Changes -join ', ')

        if ($PSCmdlet.ShouldProcess($plan.Path, "Backup to '$backupPath' and atomically apply: $summary")) {
            try {
                if (-not (Test-Path -LiteralPath $destBackupDir -ErrorAction SilentlyContinue)) {
                    New-Item -ItemType Directory -Path $destBackupDir -Force -ErrorAction Stop | Out-Null
                }
                Save-XmlDocumentAtomic -Document $plan.Doc -TargetPath $plan.Path -BackupPath $backupPath
                $outcomes.Add([PSCustomObject]@{ Target = $plan.Path; Status = 'Applied'; Detail = $summary; BackupPath = $backupPath })
            } catch {
                $outcomes.Add([PSCustomObject]@{ Target = $plan.Path; Status = 'Error'; Detail = $_.Exception.Message; BackupPath = $backupPath })
            }
        } else {
            $outcomes.Add([PSCustomObject]@{ Target = $plan.Path; Status = 'WhatIf'; Detail = "Would apply: $summary"; BackupPath = $backupPath })
        }
    }

    return $outcomes.ToArray()
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------
# Normalize comma-separated -WebConfigPath entries for RTR compatibility
$normalizedConfigs = New-Object 'System.Collections.Generic.List[string]'
foreach ($item in $WebConfigPath) {
    if ([string]::IsNullOrWhiteSpace($item)) { continue }
    foreach ($part in ($item -split ',')) {
        $trimmed = $part.Trim().Trim('"').Trim("'")
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            $normalizedConfigs.Add([Environment]::ExpandEnvironmentVariables($trimmed))
        }
    }
}

$hasConfigAction = ($normalizedConfigs.Count -gt 0) -and ($DisableUrlLinePragmas -or $AddAppSettingsSwitch -or $SetTargetFramework48)
if (-not $ApplyRegistrySwitch -and -not $hasConfigAction) {
    Write-Output '[INFO] No mitigation action requested. Specify -ApplyRegistrySwitch and/or -WebConfigPath with -DisableUrlLinePragmas, -AddAppSettingsSwitch, or -SetTargetFramework48 (add -WhatIf to preview, or -Force for unattended RTR).'
    exit 0
}

# Derive boolean Confirm switch from current ConfirmPreference (handles -Force cleanly).
$useConfirm = ($ConfirmPreference -ne [System.Management.Automation.ConfirmImpact]::None)
$allOutcomes = New-Object 'System.Collections.Generic.List[object]'
if ($ApplyRegistrySwitch) {
    $regOutcomes = Set-RegistryLegacyPathSwitch -WhatIf:$WhatIfPreference -Confirm:$useConfirm
    foreach ($r in $regOutcomes) { $allOutcomes.Add($r) }
}

if ($hasConfigAction) {
    foreach ($cfg in $normalizedConfigs) {
        $cfgOutcomes = Set-WebConfigMitigationXml -ConfigPath $cfg -BackupDirectory $BackupDir `
            -SetUrlLinePragmasFalse:$DisableUrlLinePragmas -SetAppSettingsSwitch:$AddAppSettingsSwitch `
            -SetTargetFramework:$SetTargetFramework48 -FrameworkVersion $TargetFrameworkVersion `
            -ExplicitClr $ClrVersion -PoolName $ApplicationPool -ForceTargetFw:$ForceTargetFramework `
            -WhatIf:$WhatIfPreference -Confirm:$useConfirm
        foreach ($co in $cfgOutcomes) { $allOutcomes.Add($co) }
    }
}

Write-Output '=== NemesIIS Emergency Mitigation (Temporary CVE-2026-142748 Only) ==='
$hasError = $false
foreach ($o in $allOutcomes) {
    if ($o.Status -eq 'Error') { $hasError = $true }
    $bakNote = if ($o.PSObject.Properties['BackupPath'] -and -not [string]::IsNullOrWhiteSpace($o.BackupPath)) { " [Backup: $($o.BackupPath)]" } else { '' }
    Write-Output "[$($o.Status)] $($o.Target) -> $($o.Detail)$bakNote"
}
Write-Output 'Reminder: Temporary mitigation does NOT replace Dec 8 .NET + Dec 10 OOB OS updates + full OS reboot, nor does it mitigate CVE-2026-105519.'

if ($hasError) { exit 1 }

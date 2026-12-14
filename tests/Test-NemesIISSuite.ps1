<#
.SYNOPSIS
    Automated pure-PowerShell 5.1+ verification runner for the NemesIIS IR Suite.

.DESCRIPTION
    Validates PowerShell AST/static contracts, Microsoft Defender XDR KQL schema
    and anti-Sentinel rules, offline synthetic fixtures (Clean, Edge/Noise,
    Compromised Dec 8+), documentation/repository hygiene, and optional live
    target-host verification without requiring Pester or external modules.

.PARAMETER Mode
    'Offline' (default) runs static AST/KQL/hygiene checks plus isolated
    synthetic fixture tests in $env:TEMP.
    'LiveHost' runs static checks plus live execution against the current host.

.PARAMETER RepoRoot
    Root path of the NemesIIS IR Suite repository. Defaults to the parent of
    the tests directory.

.PARAMETER TargetCase
    Case filter for LiveHost mode ('All', 'Case1', 'Case2', 'Case3').

.PARAMETER KeepTemp
    Preserves temporary synthetic fixtures under $env:TEMP for debugging.

.PARAMETER ReportJsonPath
    Optional path to write structured JSON test results.

.PARAMETER RemoteTarget
    Optional external target identifier if invoked by an external runner.
#>
[CmdletBinding()]
param(
    [ValidateSet('Offline', 'LiveHost')]
    [string]$Mode = 'Offline',

    [string]$RepoRoot,

    [ValidateSet('All', 'Case1', 'Case2', 'Case3')]
    [string]$TargetCase = 'All',

    [switch]$KeepTemp,

    [string]$ReportJsonPath,

    [string]$RemoteTarget
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $RepoRoot = Split-Path -Parent $scriptDir
}

Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

$script:Results = New-Object System.Collections.ArrayList
$script:StartUtc = [DateTime]::UtcNow

function Add-TestResult {
    param(
        [string]$Section,
        [string]$Name,
        [bool]$Passed,
        [string]$Detail = ''
    )

    $entry = [PSCustomObject]@{
        Section = $Section
        Name    = $Name
        Passed  = $Passed
        Detail  = $Detail
    }
    [void]$script:Results.Add($entry)

    $tag = if ($Passed) { '[PASS]' } else { '[FAIL]' }
    if ($Detail) {
        Write-Host ("{0} [{1}] {2} -- {3}" -f $tag, $Section, $Name, $Detail)
    }
    else {
        Write-Host ("{0} [{1}] {2}" -f $tag, $Section, $Name)
    }
}

function Invoke-ScriptProcess {
    param(
        [string]$ScriptPath,
        [string[]]$Arguments,
        [string]$WorkingDirectory = $env:TEMP,
        [int]$TimeoutSeconds = 180
    )

    $psExe = Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) {
        $psExe = 'powershell.exe'
    }

    $escapedArgs = New-Object System.Collections.Generic.List[string]
    $escapedArgs.Add('-NoProfile')
    $escapedArgs.Add('-ExecutionPolicy')
    $escapedArgs.Add('Bypass')
    $escapedArgs.Add('-File')
    $escapedArgs.Add(('"{0}"' -f $ScriptPath))

    foreach ($arg in $Arguments) {
        if ($null -eq $arg) { continue }
        if ($arg -match '[\s"]') {
            $escaped = $arg -replace '"', '\"'
            $escapedArgs.Add(('"{0}"' -f $escaped))
        }
        else {
            $escapedArgs.Add($arg)
        }
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = ($escapedArgs -join ' ')
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $outBuilder = New-Object System.Text.StringBuilder
    $errBuilder = New-Object System.Text.StringBuilder

    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        return [PSCustomObject]@{
            ExitCode = -1
            Stdout   = $stdoutTask.Result
            Stderr   = ($stderrTask.Result + "`nProcess timed out after $TimeoutSeconds seconds.")
            TimedOut = $true
        }
    }

    [void]$outBuilder.Append($stdoutTask.Result)
    [void]$errBuilder.Append($stderrTask.Result)

    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Stdout   = $outBuilder.ToString()
        Stderr   = $errBuilder.ToString()
        TimedOut = $false
    }
}

function Invoke-ScriptCommand {
    param(
        [string]$CommandText,
        [string]$WorkingDirectory = $env:TEMP,
        [int]$TimeoutSeconds = 180
    )

    $psExe = Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) {
        $psExe = 'powershell.exe'
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = ('-NoProfile -ExecutionPolicy Bypass -Command "{0}"' -f ($CommandText -replace '"', '\"'))
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        return [PSCustomObject]@{
            ExitCode = -1
            Stdout   = $stdoutTask.Result
            Stderr   = ($stderrTask.Result + "`nProcess timed out after $TimeoutSeconds seconds.")
            TimedOut = $true
        }
    }

    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Stdout   = $stdoutTask.Result
        Stderr   = $stderrTask.Result
        TimedOut = $false
    }
}

function Get-ForbiddenLabPatterns {
    # Decoded dynamically to verify repo redaction without embedding restricted tokens in source.
    $encoded = @(
        'MTkyXC4xNjhcLjFcLjEx',
        'XGJwdmUxXGI=',
        'XGJ2bWJyNjZcYg==',
        'MTBcLjY2XC4wXC4=',
        'XGJWTVxzKigxNDZ8MTQ3KVxi',
        'cW1ccytcdytccysoMTQ2fDE0NylcYg==',
        'bmVtZXNpaXMtaWlzLWxhYnx3aW5zcnYyMDE5LWxhYg==',
        'bmVtZXNpaXNfc3RhZ2luZw=='
    )
    $patterns = New-Object System.Collections.Generic.List[string]
    foreach ($b64 in $encoded) {
        $bytes = [System.Convert]::FromBase64String($b64)
        $patterns.Add([System.Text.Encoding]::UTF8.GetString($bytes))
    }
    return $patterns.ToArray()
}

function Get-ChecksFromJson {
    param([object]$JsonObj)
    if ($null -eq $JsonObj) { return @() }
    if ($JsonObj.PSObject.Properties['Checks']) {
        return @($JsonObj.Checks)
    }
    if ($JsonObj -is [System.Array]) {
        return @($JsonObj)
    }
    return @()
}

function Get-CheckByPrefix {
    param(
        [object[]]$Checks,
        [string]$Prefix
    )
    return ($Checks | Where-Object { $_.CheckId -like "$Prefix*" } | Select-Object -First 1)
}

function Get-ZipEntryNames {
    param([string]$ZipPath)
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        return @($zip.Entries | ForEach-Object { $_.FullName -replace '\\', '/' })
    }
    finally {
        $zip.Dispose()
    }
}

function Get-ZipEntryText {
    param(
        [string]$ZipPath,
        [string]$NormalizedEntryName
    )
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $entry = $zip.Entries | Where-Object { ($_.FullName -replace '\\', '/') -ieq $NormalizedEntryName } | Select-Object -First 1
        if ($null -eq $entry) { return $null }
        $stream = $entry.Open()
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
        try {
            return $reader.ReadToEnd()
        }
        finally {
            $reader.Dispose()
            $stream.Dispose()
        }
    }
    finally {
        $zip.Dispose()
    }
}

function Test-ZipSecretsAndHashes {
    param(
        [string]$ZipPath,
        [string[]]$ForbiddenSecrets
    )

    $secretHits = New-Object System.Collections.Generic.List[string]
    $hashMismatches = New-Object System.Collections.Generic.List[string]
    $actualHashes = @{}

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($entry in $zip.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            $normName = $entry.FullName -replace '\\', '/'
            $stream = $entry.Open()
            try {
                $ms = New-Object System.IO.MemoryStream
                $stream.CopyTo($ms)
                $bytes = $ms.ToArray()
                $ms.Dispose()

                $hashBytes = $sha.ComputeHash($bytes)
                $hexHash = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
                $actualHashes[$normName.ToLowerInvariant()] = $hexHash

                if ($normName -match '\.(txt|json|csv|xml|config|log|compiled|aspx|ps1)$') {
                    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
                    foreach ($sec in $ForbiddenSecrets) {
                        if (-not [string]::IsNullOrEmpty($sec) -and $text.IndexOf($sec, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                            $secretHits.Add($normName)
                        }
                    }
                }
            }
            finally {
                $stream.Dispose()
            }
        }
    }
    finally {
        $sha.Dispose()
        $zip.Dispose()
    }

    $hashesCsvText = Get-ZipEntryText -ZipPath $ZipPath -NormalizedEntryName 'manifest/FileHashes.csv'
    $checkedManifestRows = 0
    if ($hashesCsvText) {
        $rows = $hashesCsvText | ConvertFrom-Csv
        foreach ($row in $rows) {
            $rel = $null
            foreach ($col in @('RelativePath', 'Path', 'ArchivePath', 'File', 'FilePath')) {
                if ($row.PSObject.Properties[$col] -and -not [string]::IsNullOrWhiteSpace($row.$col)) {
                    $rel = ($row.$col -replace '\\', '/').TrimStart('/')
                    break
                }
            }
            $expectedHash = $null
            foreach ($hCol in @('Sha256', 'SHA256', 'Hash')) {
                if ($row.PSObject.Properties[$hCol] -and -not [string]::IsNullOrWhiteSpace($row.$hCol)) {
                    $expectedHash = $row.$hCol.Trim().ToLowerInvariant()
                    break
                }
            }
            if ($rel -and $expectedHash) {
                $checkedManifestRows++
                if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
                    $hashMismatches.Add("$rel (invalid sha256 format: $expectedHash)")
                }
                elseif ($actualHashes.ContainsKey($rel.ToLowerInvariant()) -and $actualHashes[$rel.ToLowerInvariant()] -ne $expectedHash) {
                    $hashMismatches.Add("$rel (hash mismatch)")
                }
            }
        }
    }

    return [PSCustomObject]@{
        SecretHits          = $secretHits.ToArray()
        HashMismatches      = $hashMismatches.ToArray()
        CheckedManifestRows = $checkedManifestRows
        TotalZipEntries     = $actualHashes.Count
    }
}

function Set-DenyReadAcl {
    param([string]$DirectoryPath)
    $acl = Get-Acl -LiteralPath $DirectoryPath
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sid,
        [System.Security.AccessControl.FileSystemRights]::ReadData,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Deny
    )
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $DirectoryPath -AclObject $acl
}

function Clear-DenyReadAcl {
    param([string]$DirectoryPath)
    if (-not (Test-Path -LiteralPath $DirectoryPath)) { return }
    try {
        $acl = Get-Acl -LiteralPath $DirectoryPath
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::ReadData,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Deny
        )
        [void]$acl.RemoveAccessRuleAll($rule)
        Set-Acl -LiteralPath $DirectoryPath -AclObject $acl
    }
    catch {
        # Best effort cleanup
    }
}

function New-CommonFixtureTree {
    param(
        [string]$BaseDir,
        [bool]$CreateHttpErr = $true
    )

    $paths = [PSCustomObject]@{
        BaseDir       = $BaseDir
        SysWebDir     = (Join-Path $BaseDir 'SystemWeb')
        IisLogRoot    = (Join-Path $BaseDir 'IisLogs')
        IisSiteLogDir = (Join-Path (Join-Path $BaseDir 'IisLogs') 'W3SVC1')
        HttpErrDir    = (Join-Path $BaseDir 'HttpErr')
        TempAspNetDir = (Join-Path (Join-Path (Join-Path $BaseDir 'TempAspNet') 'root') 'abcd1234')
        WinTempDir    = (Join-Path $BaseDir 'WinTemp')
        WebRootDir    = (Join-Path $BaseDir 'WebRoot')
        WebBinDir     = (Join-Path (Join-Path $BaseDir 'WebRoot') 'bin')
        AppHostDir    = (Join-Path $BaseDir 'Config')
        AppHostPath   = (Join-Path (Join-Path $BaseDir 'Config') 'applicationHost.config')
        AcquireOutDir = (Join-Path $BaseDir 'AcquireOut')
    }

    $dirs = @(
        $paths.SysWebDir,
        $paths.IisSiteLogDir,
        $paths.TempAspNetDir,
        $paths.WinTempDir,
        $paths.WebBinDir,
        $paths.AppHostDir,
        $paths.AcquireOutDir
    )
    if ($CreateHttpErr) {
        $dirs += $paths.HttpErrDir
    }

    foreach ($d in $dirs) {
        [void](New-Item -ItemType Directory -Path $d -Force)
    }

    $appHostXml = @"
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1" serverAutoStart="true">
        <application path="/" applicationPool="DefaultAppPool">
          <virtualDirectory path="/" physicalPath="$($paths.WebRootDir)" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
        </bindings>
        <logFile directory="$($paths.IisLogRoot)" />
      </site>
      <siteDefaults>
        <logFile logFormat="W3C" directory="$($paths.IisLogRoot)" />
      </siteDefaults>
    </sites>
  </system.applicationHost>
</configuration>
"@
    Set-Content -LiteralPath $paths.AppHostPath -Value $appHostXml -Encoding UTF8

    return $paths
}

# ============================================================================
# SECTION 1: PowerShell AST Parse & Static Contract Checks
# ============================================================================
function Invoke-Section1AstChecks {
    $section = 'AST-Contract'
    $triagePath = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISTriage.ps1'
    $acquirePath = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISAcquire.ps1'
    $newMkPath = Join-Path (Join-Path (Join-Path $RepoRoot 'powershell') 'remediation') 'New-AspNetMachineKey.ps1'
    $setMitPath = Join-Path (Join-Path (Join-Path $RepoRoot 'powershell') 'remediation') 'Set-AspNetNemesIISMitigation.ps1'
    $snippetXmlPath = Join-Path (Join-Path $RepoRoot 'mitigations') 'web.config.mitigation-snippets.xml'
    $selfPath = Join-Path (Join-Path $RepoRoot 'tests') 'Test-NemesIISSuite.ps1'

    $psFiles = @($triagePath, $acquirePath, $newMkPath, $setMitPath, $selfPath)
    foreach ($file in $psFiles) {
        if (-not (Test-Path -LiteralPath $file)) {
            Add-TestResult -Section $section -Name ("FileExists: {0}" -f (Split-Path -Leaf $file)) -Passed $false -Detail "Missing file: $file"
            continue
        }

        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        $parseOk = ($null -ne $ast -and $errors.Count -eq 0)
        $errDetail = if ($parseOk) { '0 parse errors' } else { ($errors | ForEach-Object { $_.Message }) -join '; ' }
        Add-TestResult -Section $section -Name ("ASTParse: {0}" -f (Split-Path -Leaf $file)) -Passed $parseOk -Detail $errDetail

        if ($file -eq $selfPath) { continue }

        # Banned interactive / noisy / unsafe commands in production scripts
        $commands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
        $cmdNames = @($commands | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })

        $bannedCmds = @('Read-Host', 'Out-GridView', 'Invoke-Expression', 'iex')
        $foundBanned = @($cmdNames | Where-Object { $bannedCmds -contains $_ } | Select-Object -Unique)
        Add-TestResult -Section $section -Name ("NoBannedCommands: {0}" -f (Split-Path -Leaf $file)) -Passed ($foundBanned.Count -eq 0) -Detail ("Found: {0}" -f ($foundBanned -join ', '))

        $writeErrors = @($commands | Where-Object { $_.GetCommandName() -eq 'Write-Error' })
        Add-TestResult -Section $section -Name ("NoWriteError: {0}" -f (Split-Path -Leaf $file)) -Passed ($writeErrors.Count -eq 0) -Detail ("Write-Error occurrences: {0}" -f $writeErrors.Count)

        $rawText = Get-Content -LiteralPath $file -Raw -Encoding UTF8
        $invokeMembers = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
        $hasUnescape = (@($invokeMembers | Where-Object { $_.Member.Extent.Text -eq 'UnescapeDataString' }).Count -gt 0)
        Add-TestResult -Section $section -Name ("NoRawUnescapeDataString: {0}" -f (Split-Path -Leaf $file)) -Passed (-not $hasUnescape) -Detail 'Must use non-throwing custom %XX/%uXXXX decoder'

        $hasQuietPrefs = ($rawText -match "\`$ProgressPreference\s*=\s*'SilentlyContinue'") -and ($rawText -match "\`$ErrorActionPreference\s*=\s*'Continue'")
        Add-TestResult -Section $section -Name ("HeadlessPreferencesSet: {0}" -f (Split-Path -Leaf $file)) -Passed $hasQuietPrefs -Detail "Requires ErrorActionPreference='Continue' & ProgressPreference='SilentlyContinue'"

        # Verify thorough inline comments across functions (skip trivial <25-line DTO/helper functions)
        $commentTokens = @($tokens | Where-Object { $_.Kind -eq 'Comment' })
        $funcs = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
        $uncommentedFuncs = New-Object System.Collections.Generic.List[string]
        foreach ($fn in $funcs) {
            $lineSpan = $fn.Extent.EndLineNumber - $fn.Extent.StartLineNumber
            if ($lineSpan -lt 25) { continue }
            $fnComments = @($commentTokens | Where-Object {
                $_.Extent.StartLineNumber -ge ($fn.Extent.StartLineNumber - 3) -and
                $_.Extent.EndLineNumber -le $fn.Extent.EndLineNumber
            })
            if ($fnComments.Count -lt 1) {
                $uncommentedFuncs.Add($fn.Name)
            }
        }
        $minComments = [Math]::Min(15, [Math]::Max(5, ($funcs.Count * 3)))
        $commentsOk = ($commentTokens.Count -ge $minComments) -and ($uncommentedFuncs.Count -eq 0) -and ($funcs.Count -ge 1)
        Add-TestResult -Section $section -Name ("InlineCommentsCoverage: {0}" -f (Split-Path -Leaf $file)) -Passed $commentsOk -Detail ("Functions: {0}, Comments: {1}, Uncommented>=25L: [{2}]" -f $funcs.Count, $commentTokens.Count, ($uncommentedFuncs -join ', '))
    }

    # Validate XML mitigation snippets file
    if (Test-Path -LiteralPath $snippetXmlPath) {
        try {
            [xml]$snipDoc = Get-Content -LiteralPath $snippetXmlPath -Raw -Encoding UTF8 -ErrorAction Stop
            $compNode = $snipDoc.SelectSingleNode('/configuration/system.web/compilation[@urlLinePragmas="false"]')
            $appAddNode = $snipDoc.SelectSingleNode('/configuration/appSettings/add[@key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" and @value="false"]')
            $typoAttr = $snipDoc.SelectSingleNode('/configuration/appSettings/add[contains(@key, "[IO]")]')
            $xmlValid = ($null -ne $compNode -and $null -ne $appAddNode -and $null -eq $typoAttr)
            Add-TestResult -Section $section -Name 'MitigationSnippetsXmlValidAndNoTypo' -Passed $xmlValid -Detail ("urlLinePragmasFalse=$($null -ne $compNode), cleanAppSwitch=$($null -ne $appAddNode), hasTypoAttr=$($null -ne $typoAttr)")
        }
        catch {
            Add-TestResult -Section $section -Name 'MitigationSnippetsXmlValidAndNoTypo' -Passed $false -Detail ("XML parse error: $($_.Exception.Message)")
        }
    }
    else {
        Add-TestResult -Section $section -Name 'MitigationSnippetsXmlValidAndNoTypo' -Passed $false -Detail "Missing $snippetXmlPath"
    }
}

# ============================================================================
# SECTION 2: Defender XDR KQL Schema & Anti-Sentinel Lint
# ============================================================================
function Invoke-Section2KqlLint {
    $section = 'KQL-Lint'
    $kqlDir = Join-Path $RepoRoot 'kql'
    if (-not (Test-Path -LiteralPath $kqlDir)) {
        Add-TestResult -Section $section -Name 'KqlDirExists' -Passed $false -Detail "Missing $kqlDir"
        return
    }

    $kqlFiles = @(Get-ChildItem -LiteralPath $kqlDir -Filter '*.kql' | Sort-Object Name)
    Add-TestResult -Section $section -Name 'KqlFilesPresent' -Passed ($kqlFiles.Count -ge 5) -Detail ("Found {0} .kql files" -f $kqlFiles.Count)

    $bannedRules = @(
        @{ Name = 'W3CIISLog'; Pattern = '\bW3CIISLog\b' },
        @{ Name = 'SecurityEvent'; Pattern = '\bSecurityEvent\b' },
        @{ Name = 'CommonSecurityLog'; Pattern = '\bCommonSecurityLog\b' },
        @{ Name = 'EventTable'; Pattern = '(?m)(?:^|\|\s*|\bunion\b[^\r\n]*)\bEvent\b(?=\s*(?:\||$))' },
        @{ Name = 'Heartbeat'; Pattern = '\bHeartbeat\b' },
        @{ Name = 'Syslog'; Pattern = '\bSyslog\b' },
        @{ Name = 'AzureActivity'; Pattern = '\bAzureActivity\b' },
        @{ Name = 'TenantId'; Pattern = '\bTenantId\b' },
        @{ Name = 'TimeGenerated'; Pattern = '\bTimeGenerated\b' },
        @{ Name = 'ElasticFROM'; Pattern = '(?i)\bFROM\s+logs-' },
        @{ Name = 'ElasticRLIKE'; Pattern = '\bRLIKE\b' },
        @{ Name = 'ElasticProcessParent'; Pattern = 'process\.parent\.name' },
        @{ Name = 'BadAspNetTypo'; Pattern = 'http://ASP\.NET' },
        @{ Name = 'InvalidWAS5011'; Pattern = 'WAS\s+5011' },
        @{ Name = 'UnmappedComputer'; Pattern = '\|\s*(?:project|where|summarize|extend)\b[^\r\n]*\bComputer\b' },
        @{ Name = 'SentinelDeviceCustomScriptEvents'; Pattern = '\bDeviceCustomScriptEvents\b' }
    )

    $validMdeTables = @(
        'DeviceProcessEvents', 'DeviceNetworkEvents', 'DeviceFileEvents',
        'DeviceRegistryEvents', 'DeviceImageLoadEvents', 'DeviceEvents',
        'DeviceInfo', 'DeviceLogonEvents', 'DeviceTvmSoftwareVulnerabilities',
        'AlertInfo', 'AlertEvidence'
    )
    $tableRegex = '\b(' + ($validMdeTables -join '|') + ')\b'

    foreach ($kf in $kqlFiles) {
        $raw = Get-Content -LiteralPath $kf.FullName -Raw -Encoding UTF8
        # Strip // line comments when checking executable KQL syntax/tables
        $codeLines = ($raw -split "`r?`n") | ForEach-Object { $_ -replace '//.*$', '' }
        $codeOnly = $codeLines -join "`n"

        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($rule in $bannedRules) {
            if ($codeOnly -match $rule.Pattern) {
                $hits.Add($rule.Name)
            }
        }
        Add-TestResult -Section $section -Name ("NoBannedSyntax: {0}" -f $kf.Name) -Passed ($hits.Count -eq 0) -Detail ("Hits: [{0}]" -f ($hits -join ', '))

        $hasMdeTable = ($codeOnly -match $tableRegex)
        Add-TestResult -Section $section -Name ("ValidMdeTable: {0}" -f $kf.Name) -Passed $hasMdeTable -Detail 'Must query at least one valid MDE table'

        $hasStartTime = ($codeOnly -match '\blet\s+StartTime\s*=')
        Add-TestResult -Section $section -Name ("HasStartTimeParam: {0}" -f $kf.Name) -Passed $hasStartTime -Detail 'Requires let StartTime ='

        # Validate CustomDetection-Ready query blocks (containing an MDE table) project Timestamp, DeviceId, ReportId
        # and contain zero joins, unions, or externaldata calls
        $blocks = [regex]::Split($raw, '(?m)(?=^\s*//[^\r\n]*(?:CustomDetection-Ready|Hunting-Only))') | Where-Object { $_ -match '\S' }
        $cdBlocks = @($blocks | Where-Object {
            $bCode = (($_ -split "`r?`n") | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n"
            ($_ -match 'CustomDetection-Ready') -and ($bCode -match $tableRegex)
        })
        $huntBlocks = @($blocks | Where-Object {
            $bCode = (($_ -split "`r?`n") | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n"
            ($_ -match 'Hunting-Only') -and ($bCode -match $tableRegex)
        })

        Add-TestResult -Section $section -Name ("QueryClassificationsPresent: {0}" -f $kf.Name) -Passed (($cdBlocks.Count + $huntBlocks.Count) -ge 1) -Detail ("CustomDetection-Ready: {0}, Hunting-Only: {1}" -f $cdBlocks.Count, $huntBlocks.Count)

        $missingProj = New-Object System.Collections.Generic.List[string]
        $cdStreamingViolations = New-Object System.Collections.Generic.List[string]
        $idx = 0
        foreach ($blk in $cdBlocks) {
            $idx++
            $blkCode = (($blk -split "`r?`n") | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n"
            $hasTs = ($blkCode -match '\bTimestamp\b')
            $hasDev = ($blkCode -match '\bDeviceId\b')
            $hasRep = ($blkCode -match '\bReportId\b')
            if (-not ($hasTs -and $hasDev -and $hasRep)) {
                $missingProj.Add("Block#$idx(Ts=$hasTs,Dev=$hasDev,Rep=$hasRep)")
            }
            if ($blkCode -match '\b(join|union|externaldata)\b') {
                $cdStreamingViolations.Add("Block#$idx($($Matches[1]))")
            }
        }
        Add-TestResult -Section $section -Name ("CustomDetectionProjections: {0}" -f $kf.Name) -Passed ($cdBlocks.Count -gt 0 -and $missingProj.Count -eq 0) -Detail ("Count={0}, Issues=[{1}]" -f $cdBlocks.Count, ($missingProj -join '; '))
        Add-TestResult -Section $section -Name ("CustomDetectionNoJoinUnionExternal: {0}" -f $kf.Name) -Passed ($cdStreamingViolations.Count -eq 0) -Detail ("Violations=[{0}]" -f ($cdStreamingViolations -join '; '))

        # Enforce zero punctuation/space needles in has / has_any (KQL tokenizes on punctuation/spaces)
        $badHasNeedles = New-Object System.Collections.Generic.List[string]
        foreach ($hm in [regex]::Matches($codeOnly, '(?s)\bhas_any\s*\(([^)]*)\)')) {
            foreach ($lit in [regex]::Matches($hm.Groups[1].Value, '@?"([^"]*)"')) {
                $val = $lit.Groups[1].Value
                if ($val -match '[\s\\/:.;,*?()\[\]{}!=<>|+-]') {
                    $badHasNeedles.Add($val)
                }
            }
        }
        foreach ($hm in [regex]::Matches($codeOnly, '\bhas\s+@?"([^"]*)"')) {
            $val = $hm.Groups[1].Value
            if ($val -match '[\s\\/:.;,*?()\[\]{}!=<>|+-]') {
                $badHasNeedles.Add($val)
            }
        }
        Add-TestResult -Section $section -Name ("NoPunctuationOrSpaceHasNeedles: {0}" -f $kf.Name) -Passed ($badHasNeedles.Count -eq 0) -Detail ("BadNeedles=[{0}]" -f ($badHasNeedles -join ', '))

        # Enforce zero trailing-backslash FolderPath needles (allow WinSxS subdirectory prefix only)
        $trailingFolderHits = New-Object System.Collections.Generic.List[string]
        foreach ($fm in [regex]::Matches($codeOnly, '(?i)\bFolderPath\s+(?:contains|startswith|endswith|=~|==)\s+@?"([^"]*\\)"')) {
            $fpVal = $fm.Groups[1].Value
            if ($fpVal -notmatch '(?i)WinSxS\\$') {
                $trailingFolderHits.Add($fpVal)
            }
        }
        Add-TestResult -Section $section -Name ("NoTrailingBackslashFolderPath: {0}" -f $kf.Name) -Passed ($trailingFolderHits.Count -eq 0) -Detail ("TrailingSlashNeedles=[{0}]" -f ($trailingFolderHits -join ', '))

        # Verify ActionType-to-table pairing (native MDE uses DeviceEvents for AMSI/AV/CLR ActionTypes)
        $actionPairingErrors = New-Object System.Collections.Generic.List[string]
        $allQueryBlocks = @($cdBlocks) + @($huntBlocks)
        $qIdx = 0
        foreach ($qb in $allQueryBlocks) {
            $qIdx++
            $qCode = (($qb -split "`r?`n") | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n"
            if ($qCode -match '"(?:AmsiScriptContent|AmsiScriptDetection|ScriptContent|AntivirusDetection|ClrUnbackedModuleLoaded)"' -and ($qCode -notmatch '\bDeviceEvents\b')) {
                $actionPairingErrors.Add("Query#${qIdx}:DeviceEvents-ActionType-missing-DeviceEvents")
            }
            if ($qCode -match '"AmsiScriptContent"' -and ($qCode -notmatch '"AmsiScriptDetection"')) {
                $actionPairingErrors.Add("Query#${qIdx}:AmsiScriptContent-should-include-AmsiScriptDetection-fallback")
            }
        }
        Add-TestResult -Section $section -Name ("ActionTypeTablePairing: {0}" -f $kf.Name) -Passed ($actionPairingErrors.Count -eq 0) -Detail ("Errors=[{0}]" -f ($actionPairingErrors -join '; '))
    }
}

# ============================================================================
# SECTION 3: Offline Synthetic Fixture Tests (Cases 1, 2, 3)
# ============================================================================
function Invoke-Section3OfflineFixtures {
    $triageScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISTriage.ps1'
    $acquireScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISAcquire.ps1'

    if (-not (Test-Path -LiteralPath $triageScript) -or -not (Test-Path -LiteralPath $acquireScript)) {
        Add-TestResult -Section 'Offline-Setup' -Name 'ProductionScriptsExist' -Passed $false -Detail 'Missing Invoke-NemesIISTriage.ps1 or Invoke-NemesIISAcquire.ps1'
        return
    }

    $testRoot = Join-Path $env:TEMP ("NemesIIS_Test_{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    [void](New-Item -ItemType Directory -Path $testRoot -Force)
    $aclPathsToClean = New-Object System.Collections.Generic.List[string]

    try {
        # --------------------------------------------------------------------
        # CASE 1: Clean IIS + ASP.NET Baseline
        # --------------------------------------------------------------------
        $sec1 = 'Offline-Case1-Clean'
        $c1 = New-CommonFixtureTree -BaseDir (Join-Path $testRoot 'Case1') -CreateHttpErr $true

        $c1W3c = @"
#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-10 12:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 12:01:00 10.0.0.10 GET /Default.aspx - 443 - 198.51.100.10 Mozilla/5.0 - 200 0 0 15
2026-12-10 12:02:00 10.0.0.10 GET /WebResource.axd d=abc123&t=638000000000000000 443 - 198.51.100.10 Mozilla/5.0 - 200 0 0 8
2026-12-10 12:03:00 10.0.0.10 GET /(S(xyz12345))/Default.aspx - 443 - 198.51.100.11 Mozilla/5.0 - 200 0 0 22
2026-12-10 12:04:00 10.0.0.10 GET /favicon.ico - 443 - 198.51.100.12 Mozilla/5.0 - 404 0 2 3
"@
        $c1LogFile = Join-Path $c1.IisSiteLogDir 'u_ex261210.log'
        Set-Content -LiteralPath $c1LogFile -Value $c1W3c -Encoding UTF8
        (Get-Item -LiteralPath $c1LogFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T12:05:00Z').ToUniversalTime()

        $c1HttpErr = @"
#Software: Microsoft HTTP API 2.0
#Version: 1.0
#Date: 2026-12-10 12:00:00
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename
2026-12-10 12:05:00 198.51.100.10 54321 10.0.0.10 80 HTTP/1.1 GET / 200 1 - DefaultAppPool
"@
        $c1HttpErrFile = Join-Path $c1.HttpErrDir 'httperr1.log'
        Set-Content -LiteralPath $c1HttpErrFile -Value $c1HttpErr -Encoding UTF8
        (Get-Item -LiteralPath $c1HttpErrFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T12:05:00Z').ToUniversalTime()

        $c1DefaultAspx = Join-Path $c1.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $c1DefaultAspx -Value '<%@ Page Language="C#" %><html><body>Healthy</body></html>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $c1.WebRootDir 'web.config') -Value '<configuration><system.web><compilation debug="false" targetFramework="4.8" /><httpRuntime targetFramework="4.8" /></system.web></configuration>' -Encoding UTF8

        $c1Compiled = @"
<?xml version="1.0" encoding="utf-8"?>
<preserve resultType="3" virtualPath="/Default.aspx" hash="12345678" filehash="abcdef123456" flags="110000" assembly="App_Web_default.aspx.cdcab7d2" type="ASP.default_aspx">
  <filedeps>
    <filedep name="$c1DefaultAspx" />
  </filedeps>
</preserve>
"@
        $c1CompiledFile = Join-Path $c1.TempAspNetDir 'default.aspx.cdcab7d2.compiled'
        Set-Content -LiteralPath $c1CompiledFile -Value $c1Compiled -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $c1.TempAspNetDir 'App_Web_default.aspx.cdcab7d2.dll') -Value 'BENIGN_DLL_PLACEHOLDER' -Encoding ASCII
        (Get-Item -LiteralPath $c1CompiledFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T12:05:00Z').ToUniversalTime()

        Set-Content -LiteralPath (Join-Path $c1.WinTempDir 'MpCmdRun.log') -Value 'Defender scan completed' -Encoding UTF8

        # Verify Triage without -JsonOutPath writes zero files
        $c1NoWriteDir = Join-Path $c1.BaseDir 'NoWriteCwd'
        [void](New-Item -ItemType Directory -Path $c1NoWriteDir -Force)
        $c1ArgsBase = @(
            '-SinceDate', '2026-12-08',
            '-OverrideSystemWebPaths', $c1.SysWebDir,
            '-OverrideIisLogDirs', $c1.IisSiteLogDir,
            '-OverrideHttpErrDir', $c1.HttpErrDir,
            '-OverrideTempAspNetDirs', $c1.TempAspNetDir,
            '-OverrideTempDirs', $c1.WinTempDir,
            '-OverrideWebRoots', $c1.WebRootDir,
            '-OverrideApplicationHostConfig', $c1.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        $c1NoJsonRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments $c1ArgsBase -WorkingDirectory $c1NoWriteDir
        $leftoverFiles = @(Get-ChildItem -LiteralPath $c1NoWriteDir -Force)
        Add-TestResult -Section $sec1 -Name 'TriageNoDiskWriteWithoutJsonOut' -Passed ($c1NoJsonRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c1NoJsonRes.Stderr) -and $leftoverFiles.Count -eq 0) -Detail ("Exit={0}, StderrLen={1}, CreatedFiles={2}" -f $c1NoJsonRes.ExitCode, $c1NoJsonRes.Stderr.Length, $leftoverFiles.Count)

        $c1JsonPath = Join-Path $c1.BaseDir 'triage_case1.json'
        $c1Res = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments ($c1ArgsBase + @('-JsonOutPath', $c1JsonPath))
        Add-TestResult -Section $sec1 -Name 'TriageZeroStderrAndExit0' -Passed ($c1Res.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c1Res.Stderr)) -Detail ("Exit={0}, Stderr={1}" -f $c1Res.ExitCode, $c1Res.Stderr.Trim())

        if (Test-Path -LiteralPath $c1JsonPath) {
            $c1Json = Get-Content -LiteralPath $c1JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $c1Checks = Get-ChecksFromJson -JsonObj $c1Json
            Add-TestResult -Section $sec1 -Name 'Triage8ChecksReturned' -Passed ($c1Checks.Count -eq 8) -Detail ("Count={0}" -f $c1Checks.Count)

            foreach ($id in @('03', '05', '06', '07', '08')) {
                $chk = Get-CheckByPrefix -Checks $c1Checks -Prefix $id
                $ok = ($null -ne $chk -and $chk.Status -eq 'Clear' -and $chk.Why -and $chk.Meaning)
                Add-TestResult -Section $sec1 -Name ("Check{0}_Clear" -f $id) -Passed $ok -Detail ("Status={0}; Why={1}" -f $chk.Status, $chk.Why)
            }

            $chk06 = Get-CheckByPrefix -Checks $c1Checks -Prefix '06'
            $hasCounts = ($null -ne $chk06 -and $chk06.Why -match '\b1\b' -and $chk06.Why -match 'compiled|Dec')
            Add-TestResult -Section $sec1 -Name 'Check06_SummarizesCompiledCounts' -Passed $hasCounts -Detail $chk06.Why
        }
        else {
            Add-TestResult -Section $sec1 -Name 'TriageJsonCreated' -Passed $false -Detail 'Missing triage_case1.json'
        }

        # Case 1 Acquire
        $c1Zip = Join-Path $c1.AcquireOutDir 'case1_acquire.zip'
        $c1AcqArgs = @(
            '-SinceDate', '2026-12-08T00:00:00Z',
            '-OutputRoot', $c1.AcquireOutDir,
            '-ZipPath', $c1Zip,
            '-OverrideIisLogDirs', $c1.IisSiteLogDir,
            '-OverrideHttpErrDir', $c1.HttpErrDir,
            '-OverrideTempAspNetDirs', $c1.TempAspNetDir,
            '-OverrideTempDirs', $c1.WinTempDir,
            '-OverrideWebRoots', $c1.WebRootDir,
            '-OverrideApplicationHostConfig', $c1.AppHostPath,
            '-SkipEventLogs'
        )
        $c1AcqRes = Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments $c1AcqArgs
        $zipOk = ($c1AcqRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c1AcqRes.Stderr) -and (Test-Path -LiteralPath $c1Zip))
        Add-TestResult -Section $sec1 -Name 'AcquireProducesZipZeroStderr' -Passed $zipOk -Detail ("Exit={0}, ZipExists={1}, Stderr={2}" -f $c1AcqRes.ExitCode, (Test-Path -LiteralPath $c1Zip), $c1AcqRes.Stderr.Trim())

        if (Test-Path -LiteralPath $c1Zip) {
            $entries = Get-ZipEntryNames -ZipPath $c1Zip
            $hasTriageTxt = ($entries -contains 'triage/TriageSummary.txt')
            $hasTriageJson = ($entries -contains 'triage/TriageSummary.json')
            $hasManifest = ($entries -contains 'manifest/AcquireManifest.json')
            $hasHashes = ($entries -contains 'manifest/FileHashes.csv')
            $hasStatus = ($entries -contains 'manifest/CollectionStatus.csv')
            $hasCompiledCsv = ($entries -contains 'temp_aspnet/CompiledFilesInventory.csv')
            $hasIis = (@($entries | Where-Object { $_ -like 'iis_logs/*' }).Count -ge 1)

            Add-TestResult -Section $sec1 -Name 'AcquireContainsExpectedArtifacts' -Passed ($hasTriageTxt -and $hasTriageJson -and $hasManifest -and $hasHashes -and $hasStatus -and $hasCompiledCsv -and $hasIis) -Detail ("Txt=$hasTriageTxt Json=$hasTriageJson Manifest=$hasManifest Hashes=$hasHashes Status=$hasStatus CompiledCsv=$hasCompiledCsv IIS=$hasIis")

            $compiledCsv = Get-ZipEntryText -ZipPath $c1Zip -NormalizedEntryName 'temp_aspnet/CompiledFilesInventory.csv'
            $csvRows = @($compiledCsv | ConvertFrom-Csv)
            $hasCols = ($csvRows.Count -ge 1) -and ($null -ne $csvRows[0].PSObject.Properties['VirtualPath']) -and ($null -ne $csvRows[0].PSObject.Properties['Assembly'])
            Add-TestResult -Section $sec1 -Name 'CompiledFilesInventoryCsvPopulated' -Passed $hasCols -Detail ("Rows={0}" -f $csvRows.Count)

            $verify = Test-ZipSecretsAndHashes -ZipPath $c1Zip -ForbiddenSecrets @()
            Add-TestResult -Section $sec1 -Name 'ManifestHashesMatchZipContents' -Passed ($verify.CheckedManifestRows -ge 1 -and $verify.HashMismatches.Count -eq 0) -Detail ("CheckedRows={0}, Mismatches=[{1}]" -f $verify.CheckedManifestRows, ($verify.HashMismatches -join '; '))
        }

        # --------------------------------------------------------------------
        # CASE 2: Edge Cases, Missing Paths, AccessDenied & Benign Noise
        # --------------------------------------------------------------------
        $sec2 = 'Offline-Case2-EdgeNoise'
        $c2 = New-CommonFixtureTree -BaseDir (Join-Path $testRoot 'Case2') -CreateHttpErr $false
        $c2MissingHttpErr = Join-Path $c2.BaseDir 'MissingHttpErr'

        # 0-byte W3C log + benign noise W3C log (with malformed %ZZ to verify non-throwing decoder)
        $c2EmptyLog = Join-Path $c2.IisSiteLogDir 'u_ex261209_empty.log'
        [System.IO.File]::WriteAllBytes($c2EmptyLog, [byte[]]@())
        (Get-Item -LiteralPath $c2EmptyLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-09T10:00:00Z').ToUniversalTime()

        $c2NoiseW3c = @"
#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-10 10:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 10:01:00 10.0.0.10 GET /search next=.. 443 - 198.51.100.20 Mozilla/5.0 - 200 0 0 11
2026-12-10 10:02:00 10.0.0.10 GET /browse page=..&q=docs 443 - 198.51.100.20 Mozilla/5.0 - 200 0 0 9
2026-12-10 10:03:00 10.0.0.10 GET /api/error - 443 - 198.51.100.21 Mozilla/5.0 - 500 0 0 18
2026-12-10 10:04:00 10.0.0.10 GET /WebResource.axd d=normal_token 443 - 198.51.100.22 Mozilla/5.0 - 200 0 0 6
2026-12-10 10:05:00 10.0.0.10 GET /(S(benign99))/home.aspx - 443 - 198.51.100.22 Mozilla/5.0 - 200 0 0 14
2026-12-10 10:06:00 10.0.0.10 GET /malformed%ZZpath - 443 - 198.51.100.23 Mozilla/5.0 - 404 0 2 2
"@
        $c2NoiseLog = Join-Path $c2.IisSiteLogDir 'u_ex261210_noise.log'
        Set-Content -LiteralPath $c2NoiseLog -Value $c2NoiseW3c -Encoding UTF8
        (Get-Item -LiteralPath $c2NoiseLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T10:06:00Z').ToUniversalTime()

        # Pre-Dec-8 benign .compiled with existing filedep
        $c2AboutAspx = Join-Path $c2.WebRootDir 'About.aspx'
        Set-Content -LiteralPath $c2AboutAspx -Value '<%@ Page Language="C#" %><html><body>About</body></html>' -Encoding UTF8
        $c2PreCompiled = @"
<?xml version="1.0" encoding="utf-8"?>
<preserve resultType="3" virtualPath="/About.aspx" hash="22223333" filehash="fedcba654321" flags="110000" assembly="App_Web_about.aspx.11223344" type="ASP.about_aspx">
  <filedeps>
    <filedep name="$c2AboutAspx" />
  </filedeps>
</preserve>
"@
        $c2CompiledFile = Join-Path $c2.TempAspNetDir 'about.aspx.11223344.compiled'
        Set-Content -LiteralPath $c2CompiledFile -Value $c2PreCompiled -Encoding UTF8
        $preDate = [DateTime]::Parse('2026-11-15T12:00:00Z').ToUniversalTime()
        (Get-Item -LiteralPath $c2CompiledFile).CreationTimeUtc = $preDate
        (Get-Item -LiteralPath $c2CompiledFile).LastWriteTimeUtc = $preDate

        # Valid Microsoft-signed DLL with Dec 9 timestamp in bin\
        $msSignedSrc = Join-Path ([Environment]::GetFolderPath('System')) 'version.dll'
        if (Test-Path -LiteralPath $msSignedSrc) {
            $dstDll = Join-Path $c2.WebBinDir 'version.dll'
            Copy-Item -LiteralPath $msSignedSrc -Destination $dstDll -Force
            $dec9 = [DateTime]::Parse('2026-12-09T15:00:00Z').ToUniversalTime()
            (Get-Item -LiteralPath $dstDll).CreationTimeUtc = $dec9
            (Get-Item -LiteralPath $dstDll).LastWriteTimeUtc = $dec9
        }

        # Restricted ACL subdir under WebRoot and WinTemp
        $c2LockedWeb = Join-Path $c2.WebRootDir 'LockedSubdir'
        $c2LockedTmp = Join-Path $c2.WinTempDir 'LockedTempSubdir'
        [void](New-Item -ItemType Directory -Path $c2LockedWeb -Force)
        [void](New-Item -ItemType Directory -Path $c2LockedTmp -Force)
        Set-Content -LiteralPath (Join-Path $c2LockedWeb 'secret.txt') -Value 'locked' -Encoding UTF8
        Set-DenyReadAcl -DirectoryPath $c2LockedWeb
        Set-DenyReadAcl -DirectoryPath $c2LockedTmp
        $aclPathsToClean.Add($c2LockedWeb)
        $aclPathsToClean.Add($c2LockedTmp)

        $c2JsonPath = Join-Path $c2.BaseDir 'triage_case2.json'
        $c2Args = @(
            '-SinceDate', '2026-12-08T00:00:00Z',
            '-JsonOutPath', $c2JsonPath,
            '-OverrideSystemWebPaths', $c2.SysWebDir,
            '-OverrideIisLogDirs', $c2.IisSiteLogDir,
            '-OverrideHttpErrDir', $c2MissingHttpErr,
            '-OverrideTempAspNetDirs', $c2.TempAspNetDir,
            '-OverrideTempDirs', $c2.WinTempDir,
            '-OverrideWebRoots', $c2.WebRootDir,
            '-OverrideApplicationHostConfig', $c2.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        $c2Res = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments $c2Args
        Add-TestResult -Section $sec2 -Name 'TriageZeroStderrWithMissingAndAccessDenied' -Passed ($c2Res.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c2Res.Stderr)) -Detail ("Exit={0}, Stderr={1}" -f $c2Res.ExitCode, $c2Res.Stderr.Trim())

        if (Test-Path -LiteralPath $c2JsonPath) {
            $c2Json = Get-Content -LiteralPath $c2JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $c2Checks = Get-ChecksFromJson -JsonObj $c2Json

            $posCount = @($c2Checks | Where-Object { $_.Status -eq 'Positive' }).Count
            Add-TestResult -Section $sec2 -Name 'ZeroPositiveFalsePositives' -Passed ($posCount -eq 0) -Detail ("PositiveCount={0}" -f $posCount)

            $chk03 = Get-CheckByPrefix -Checks $c2Checks -Prefix '03'
            $c2HttpErrHandled = ($null -ne $chk03 -and $chk03.Status -eq 'Clear' -and ($chk03.Coverage -in @('Partial', 'Absent')) -and (($chk03.Why + ' ' + $chk03.Meaning) -match 'HTTPERR|Absent|not prove|does not'))
            Add-TestResult -Section $sec2 -Name 'Check03_HttpErrAbsentAndBenignNoiseClear' -Passed $c2HttpErrHandled -Detail ("Status={0}, Coverage={1}, Why={2}" -f $chk03.Status, $chk03.Coverage, $chk03.Why)

            foreach ($id in @('05', '06', '07', '08')) {
                $chk = Get-CheckByPrefix -Checks $c2Checks -Prefix $id
                $ok = ($null -ne $chk -and $chk.Status -eq 'Clear')
                Add-TestResult -Section $sec2 -Name ("Check{0}_ClearOnBenignNoise" -f $id) -Passed $ok -Detail ("Status={0}, Coverage={1}, Why={2}" -f $chk.Status, $chk.Coverage, $chk.Why)
            }
        }
        else {
            Add-TestResult -Section $sec2 -Name 'TriageJsonCreated' -Passed $false -Detail 'Missing triage_case2.json'
        }

        # --------------------------------------------------------------------
        # CASE 3: Synthetic Compromised Dec 8+ Host
        # --------------------------------------------------------------------
        $sec3 = 'Offline-Case3-Compromised'
        $c3 = New-CommonFixtureTree -BaseDir (Join-Path $testRoot 'Case3') -CreateHttpErr $true

        $dQuote = [char]0x201D
        $lSep = [char]0x2028
        $c3W3c = @"
#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-10 14:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 14:01:00 10.0.0.10 GET /(X(A))/:%E2%80%9D,1)%E2%80%A8#If+P=0/WinSxS/amd64_microsoft-windows-iis/default.aspx/?\..\..\.. - 443 - 198.51.100.55 nemesiis-cve-2026-142748 - 500 0 0 2360
2026-12-10 14:02:00 10.0.0.10 GET /(X(A))/app/..?\..\WebResource.axd d=test 443 - 198.51.100.56 Mozilla/5.0 - 200 0 0 45
2026-12-10 14:03:00 10.0.0.10 GET /WEB~1.CON - 443 - 198.51.100.57 Mozilla/5.0 - 404 0 2 5
2026-12-10 14:03:35 10.0.0.10 GET /logo.png - 443 - 198.51.100.57 Mozilla/5.0 - 206 0 998 12
"@
        $c3LogFile = Join-Path $c3.IisSiteLogDir 'u_ex261210_comp.log'
        Set-Content -LiteralPath $c3LogFile -Value $c3W3c -Encoding UTF8
        (Get-Item -LiteralPath $c3LogFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T14:04:00Z').ToUniversalTime()

        $c3HttpErr = @"
#Software: Microsoft HTTP API 2.0
#Version: 1.0
#Date: 2026-12-10 14:00:00
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename
2026-12-10 14:05:00 198.51.100.58 51111 10.0.0.10 80 HTTP/1.1 GET /%u002e%u002e/web.config 400 1 URL -
"@
        $c3HttpErrFile = Join-Path $c3.HttpErrDir 'httperr1.log'
        Set-Content -LiteralPath $c3HttpErrFile -Value $c3HttpErr -Encoding UTF8
        (Get-Item -LiteralPath $c3HttpErrFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T14:05:00Z').ToUniversalTime()

        # Benign + Malicious CodeDOM breakout + Orphaned Dec 8+ .compiled
        $c3DefaultAspx = Join-Path $c3.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $c3DefaultAspx -Value '<%@ Page Language="C#" %><html><body>Home</body></html>' -Encoding UTF8

        $c3BenignCompiled = @"
<?xml version="1.0" encoding="utf-8"?>
<preserve resultType="3" virtualPath="/Default.aspx" hash="11112222" filehash="111122223333" flags="110000" assembly="App_Web_default.aspx.cdcab7d2" type="ASP.default_aspx">
  <filedeps>
    <filedep name="$c3DefaultAspx" />
  </filedeps>
</preserve>
"@
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'default.aspx.cdcab7d2.compiled') -Value $c3BenignCompiled -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'App_Web_default.aspx.cdcab7d2.dll') -Value 'BENIGN_DLL' -Encoding ASCII

        $malVirt = "/:${dQuote},1)${lSep}#ExternalSource&#xA;Shared Sub New()&#xA;WinSxS&#xA;#EndIf"
        $c3MalCompiled = @"
<?xml version="1.0" encoding="utf-8"?>
<preserve resultType="3" virtualPath="$malVirt" hash="deadbeef" filehash="deadbeef1234" flags="110000" assembly="App_Web_default.aspx.deadbeef" type="ASP.malicious_aspx">
  <filedeps>
    <filedep name="$c3DefaultAspx" />
  </filedeps>
</preserve>
"@
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'malicious.aspx.deadbeef.compiled') -Value $c3MalCompiled -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'App_Web_default.aspx.deadbeef.dll') -Value 'NEMESIIS-RCE:synthetic_payload_marker' -Encoding ASCII

        $c3MissingSource = Join-Path (Join-Path $c3.WebRootDir 'uploads') 'deleted_shell.aspx'
        $c3OrphanCompiled = @"
<?xml version="1.0" encoding="utf-8"?>
<preserve resultType="3" virtualPath="/uploads/deleted_shell.aspx" hash="cafe1234" filehash="cafe12345678" flags="110000" assembly="App_Web_orphan.aspx.cafe1234" type="ASP.deleted_shell_aspx">
  <filedeps>
    <filedep name="$c3MissingSource" />
  </filedeps>
</preserve>
"@
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'orphan.aspx.cafe1234.compiled') -Value $c3OrphanCompiled -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $c3.TempAspNetDir 'App_Web_orphan.aspx.cafe1234.dll') -Value 'ORPHAN_DLL_PLACEHOLDER' -Encoding ASCII

        # Windows\Temp NemesIIS output artifact
        Set-Content -LiteralPath (Join-Path $c3.WinTempDir 'o_abc123.txt') -Value 'nt authority\system' -Encoding UTF8

        # Timestomped 2008 webshell with Dec 9 CreationTime and inert execution primitives
        $c3WebshellPath = Join-Path $c3.WebRootDir 'Wolf.aspx'
        $c3WebshellBody = @'
<%@ Page Language="C#" %>
<script runat="server">
void Page_Load() {
  // Inert test fixture marker (never executed)
  string k = Request.Headers["X-K"];
  if (k == "never") { System.Diagnostics.Process.Start("cmd.exe", "/c whoami"); }
}
</script>
'@
        Set-Content -LiteralPath $c3WebshellPath -Value $c3WebshellBody -Encoding UTF8
        (Get-Item -LiteralPath $c3WebshellPath).CreationTimeUtc = [DateTime]::Parse('2026-12-09T11:00:00Z').ToUniversalTime()
        (Get-Item -LiteralPath $c3WebshellPath).LastWriteTimeUtc = [DateTime]::Parse('2008-05-01T00:00:00Z').ToUniversalTime()

        # Explicit machineKey in web.config (secrets must NEVER appear unredacted)
        $testValidationKey = '9F8E7D6C5B4A392817263544536271809F8E7D6C5B4A39281726354453627180'
        $testDecryptionKey = '11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF'
        $c3WebConfig = @"
<configuration>
  <system.web>
    <machineKey validationKey="$testValidationKey" decryptionKey="$testDecryptionKey" validation="SHA1" decryption="AES" />
  </system.web>
</configuration>
"@
        Set-Content -LiteralPath (Join-Path $c3.WebRootDir 'web.config') -Value $c3WebConfig -Encoding UTF8

        $c3JsonPath = Join-Path $c3.BaseDir 'triage_case3.json'
        $c3Args = @(
            '-SinceDate', '2026-12-08',
            '-JsonOutPath', $c3JsonPath,
            '-OverrideSystemWebPaths', $c3.SysWebDir,
            '-OverrideIisLogDirs', $c3.IisSiteLogDir,
            '-OverrideHttpErrDir', $c3.HttpErrDir,
            '-OverrideTempAspNetDirs', $c3.TempAspNetDir,
            '-OverrideTempDirs', $c3.WinTempDir,
            '-OverrideWebRoots', $c3.WebRootDir,
            '-OverrideApplicationHostConfig', $c3.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        $c3Res = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments $c3Args
        Add-TestResult -Section $sec3 -Name 'TriageZeroStderrAndExit0' -Passed ($c3Res.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c3Res.Stderr)) -Detail ("Exit={0}, Stderr={1}" -f $c3Res.ExitCode, $c3Res.Stderr.Trim())

        $stdoutLeak = ($c3Res.Stdout.IndexOf($testValidationKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                      ($c3Res.Stdout.IndexOf($testDecryptionKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        Add-TestResult -Section $sec3 -Name 'NoMachineKeySecretInTriageStdout' -Passed (-not $stdoutLeak) -Detail 'validationKey/decryptionKey must be redacted'

        $hasVerdictStdout = ($c3Res.Stdout -match 'OverallVerdict' -and $c3Res.Stdout -match 'Positive' -and $c3Res.Stdout -match 'RecommendedAction')
        Add-TestResult -Section $sec3 -Name 'TriageStdoutHasVerdictAndAction' -Passed $hasVerdictStdout -Detail 'Checklist summary block present'

        if (Test-Path -LiteralPath $c3JsonPath) {
            $c3JsonRaw = Get-Content -LiteralPath $c3JsonPath -Raw -Encoding UTF8
            $jsonLeak = ($c3JsonRaw.IndexOf($testValidationKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                        ($c3JsonRaw.IndexOf($testDecryptionKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            Add-TestResult -Section $sec3 -Name 'NoMachineKeySecretInTriageJson' -Passed (-not $jsonLeak) -Detail 'validationKey/decryptionKey must be redacted in JSON'

            $c3Json = $c3JsonRaw | ConvertFrom-Json
            $c3Checks = Get-ChecksFromJson -JsonObj $c3Json

            $chk03 = Get-CheckByPrefix -Checks $c3Checks -Prefix '03'
            $c3HasIis2Bleed = ($c3JsonRaw -match 'Tier2-IIS2Bleed|IIS2Bleed')
            Add-TestResult -Section $sec3 -Name 'Check03_PositiveOnNemesIISAndIIS2Bleed' -Passed ($null -ne $chk03 -and $chk03.Status -eq 'Positive' -and $c3HasIis2Bleed) -Detail ("Status={0}, IIS2Bleed=$c3HasIis2Bleed; Why={1}" -f $chk03.Status, $chk03.Why)

            $chk05 = Get-CheckByPrefix -Checks $c3Checks -Prefix '05'
            Add-TestResult -Section $sec3 -Name 'Check05_PositiveOnTempIoc' -Passed ($null -ne $chk05 -and $chk05.Status -eq 'Positive') -Detail ("Status={0}; Why={1}" -f $chk05.Status, $chk05.Why)

            $chk06 = Get-CheckByPrefix -Checks $c3Checks -Prefix '06'
            $c3CompiledSummaryOk = ($null -ne $chk06 -and $chk06.Status -eq 'Positive' -and $chk06.Why -match 'total=3' -and $chk06.Why -match 'Dec8\+=3' -and $chk06.Why -match 'benign=1' -and $chk06.Why -match 'App_Web_default\.aspx\.deadbeef')
            Add-TestResult -Section $sec3 -Name 'Check06_PositiveSummaryAndLinksAppWebDll' -Passed $c3CompiledSummaryOk -Detail ("Status={0}; Why={1}" -f $chk06.Status, $chk06.Why)

            $c3CompiledItems = @($chk06.EvidenceItems)
            $hasXmlMeta = ($c3CompiledItems.Count -ge 3) -and
                          ($null -ne ($c3CompiledItems | Where-Object { $_.VirtualPath -and $_.Assembly -and $_.Type -and $_.FileHash -and $_.FileDeps } | Select-Object -First 1))
            Add-TestResult -Section $sec3 -Name 'Check06_ParsesCompiledXmlMetadata' -Passed $hasXmlMeta -Detail ("EvidenceItems={0}" -f $c3CompiledItems.Count)

            $orphanItem = $c3CompiledItems | Where-Object { $_.Assembly -like '*orphan*' -and ($_.MissingFileDep -eq $true -or $_.Classification -eq 'Probable') } | Select-Object -First 1
            $evText = ($c3CompiledItems | ConvertTo-Json -Depth 5 -Compress)
            $orphanDetected = ($null -ne $orphanItem) -or ($evText -match 'orphan\.aspx\.cafe1234|deleted_shell\.aspx')
            Add-TestResult -Section $sec3 -Name 'Check06_DetectsOrphanedCompiledFiledep' -Passed $orphanDetected -Detail 'Orphaned Dec 8+ .compiled with missing/uploads filedep rated Probable'

            $c3Chk06Block = [regex]::Match($c3Res.Stdout, '(?ms)^\[(?:Clear|Probable|Positive)\]\s+06-TempAspNetFiles.*?(?=^\[(?:Clear|Probable|Positive)\]\s+07-|\z)')
            $c3Chk06Lines = if ($c3Chk06Block.Success) { @($c3Chk06Block.Value.Trim() -split "`r?`n").Count } else { 99 }
            Add-TestResult -Section $sec3 -Name 'Check06_TerminalOutputConcise' -Passed ($c3Chk06Block.Success -and $c3Chk06Lines -le 6) -Detail ("StdoutLines={0}" -f $c3Chk06Lines)

            $chk07 = Get-CheckByPrefix -Checks $c3Checks -Prefix '07'
            Add-TestResult -Section $sec3 -Name 'Check07_DetectsTimestompedWebshell' -Passed ($null -ne $chk07 -and ($chk07.Status -in @('Positive', 'Probable'))) -Detail ("Status={0}; Why={1}" -f $chk07.Status, $chk07.Why)

            $chk08 = Get-CheckByPrefix -Checks $c3Checks -Prefix '08'
            Add-TestResult -Section $sec3 -Name 'Check08_DetectsExplicitMachineKeyOnCompromisedHost' -Passed ($null -ne $chk08 -and ($chk08.Status -in @('Probable', 'Positive'))) -Detail ("Status={0}; Why={1}" -f $chk08.Status, $chk08.Why)
        }
        else {
            Add-TestResult -Section $sec3 -Name 'TriageJsonCreated' -Passed $false -Detail 'Missing triage_case3.json'
        }

        # Case 3 Acquire + comma-separated -AdditionalWebRoots resilience check
        $c3Zip = Join-Path $c3.AcquireOutDir 'case3_acquire.zip'
        $c3AcqArgs = @(
            '-SinceDate', '2026-12-08',
            '-OutputRoot', $c3.AcquireOutDir,
            '-ZipPath', $c3Zip,
            '-AdditionalWebRoots', ("{0},{1}" -f $c3.WebRootDir, $c3.WinTempDir),
            '-OverrideIisLogDirs', $c3.IisSiteLogDir,
            '-OverrideHttpErrDir', $c3.HttpErrDir,
            '-OverrideTempAspNetDirs', $c3.TempAspNetDir,
            '-OverrideTempDirs', $c3.WinTempDir,
            '-OverrideWebRoots', $c3.WebRootDir,
            '-OverrideApplicationHostConfig', $c3.AppHostPath,
            '-SkipEventLogs'
        )
        $c3AcqRes = Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments $c3AcqArgs
        $c3AcqLeak = ($c3AcqRes.Stdout.IndexOf($testValidationKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                     ($c3AcqRes.Stdout.IndexOf($testDecryptionKey, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        Add-TestResult -Section $sec3 -Name 'AcquireProducesZipZeroStderrAndNoSecretStdout' -Passed ($c3AcqRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($c3AcqRes.Stderr) -and (Test-Path -LiteralPath $c3Zip) -and (-not $c3AcqLeak)) -Detail ("Exit={0}, ZipExists={1}" -f $c3AcqRes.ExitCode, (Test-Path -LiteralPath $c3Zip))

        if (Test-Path -LiteralPath $c3Zip) {
            $entries3 = Get-ZipEntryNames -ZipPath $c3Zip
            $hasSuspicious = (@($entries3 | Where-Object { $_ -like 'suspicious_artifacts/*' }).Count -ge 2)
            $hasCompiledCsv3 = ($entries3 -contains 'temp_aspnet/CompiledFilesInventory.csv')
            $hasConfig3 = (@($entries3 | Where-Object { $_ -like 'config/*' }).Count -ge 1)
            $hasHttpErr3 = (@($entries3 | Where-Object { $_ -like 'httperr/*' }).Count -ge 1)
            Add-TestResult -Section $sec3 -Name 'AcquirePackagesSuspiciousAndCompiledInventory' -Passed ($hasSuspicious -and $hasCompiledCsv3 -and $hasConfig3 -and $hasHttpErr3) -Detail ("Suspicious=$hasSuspicious CompiledCsv=$hasCompiledCsv3 Config=$hasConfig3 HttpErr=$hasHttpErr3")

            $verify3 = Test-ZipSecretsAndHashes -ZipPath $c3Zip -ForbiddenSecrets @($testValidationKey, $testDecryptionKey)
            Add-TestResult -Section $sec3 -Name 'ZeroMachineKeySecretsInsideZip' -Passed ($verify3.SecretHits.Count -eq 0) -Detail ("SecretHits=[{0}]" -f ($verify3.SecretHits -join ', '))
            Add-TestResult -Section $sec3 -Name 'ManifestHashesMatchZipContents' -Passed ($verify3.CheckedManifestRows -ge 1 -and $verify3.HashMismatches.Count -eq 0) -Detail ("CheckedRows={0}, Mismatches=[{1}]" -f $verify3.CheckedManifestRows, ($verify3.HashMismatches -join '; '))
        }
    }
    finally {
        foreach ($locked in $aclPathsToClean) {
            Clear-DenyReadAcl -DirectoryPath $locked
        }
        if (-not $KeepTemp -and (Test-Path -LiteralPath $testRoot)) {
            Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================================================================
# SECTION 3B: Expanded Regression & Edge-Case Fixtures (Audit + Phase B)
# ============================================================================
function Invoke-Section3RegressionFixtures {
    $triageScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISTriage.ps1'
    $acquireScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISAcquire.ps1'
    if (-not (Test-Path -LiteralPath $triageScript) -or -not (Test-Path -LiteralPath $acquireScript)) { return }

    $regRoot = Join-Path $env:TEMP ("NemesIIS_Reg_{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    [void](New-Item -ItemType Directory -Path $regRoot -Force)

    try {
        # --------------------------------------------------------------------
        # REG-1: Check 01 (built by: FileVersion, Stale DLL, Empty Directory)
        # --------------------------------------------------------------------
        $secR1 = 'Reg-Check01'
        $realSysWeb = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
        if (Test-Path -LiteralPath $realSysWeb) {
            $r1a = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R1a') -CreateHttpErr $true
            $r1aJson = Join-Path $r1a.BaseDir 'r1a.json'
            $r1aRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
                '-SinceDate', '2026-12-08',
                '-JsonOutPath', $r1aJson,
                '-OverrideSystemWebPaths', $realSysWeb,
                '-OverrideIisLogDirs', $r1a.IisSiteLogDir,
                '-OverrideHttpErrDir', $r1a.HttpErrDir,
                '-OverrideTempAspNetDirs', $r1a.TempAspNetDir,
                '-OverrideTempDirs', $r1a.WinTempDir,
                '-OverrideWebRoots', $r1a.WebRootDir,
                '-OverrideApplicationHostConfig', $r1a.AppHostPath,
                '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
            )
            $r1aOk = ($r1aRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($r1aRes.Stderr) -and (Test-Path -LiteralPath $r1aJson))
            if ($r1aOk) {
                $j1a = Get-Content -LiteralPath $r1aJson -Raw -Encoding UTF8 | ConvertFrom-Json
                $c01a = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj $j1a) -Prefix '01'
                $dllEv = @($c01a.EvidenceItems | Where-Object { $_.ArtifactType -eq 'System.Web.dll' })
                $parsedOk = ($dllEv.Count -ge 1) -and ($dllEv[0].Version -match '^\d+\.\d+\.\d+\.\d+$')
                Add-TestResult -Section $secR1 -Name 'RealSystemWebBuiltByFileVersionParsed' -Passed ($parsedOk -and $c01a.Coverage -eq 'Verified') -Detail ("Status=$($c01a.Status), Coverage=$($c01a.Coverage), Ver=$($dllEv[0].Version)")
            }
            else {
                Add-TestResult -Section $secR1 -Name 'RealSystemWebBuiltByFileVersionParsed' -Passed $false -Detail ("Exit=$($r1aRes.ExitCode), Stderr=$($r1aRes.Stderr)")
            }
        }

        # 1b: Stale System.Web.dll (4.8.4000.0) -> Probable
        $r1b = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R1b') -CreateHttpErr $true
        $staleDllPath = Join-Path $r1b.SysWebDir 'System.Web.dll'
        Add-Type -TypeDefinition '[assembly: System.Reflection.AssemblyFileVersion("4.8.4000.0")] public class NemesTestStaleWeb {}' -OutputAssembly $staleDllPath
        $r1bJson = Join-Path $r1b.BaseDir 'r1b.json'
        $r1bRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08',
            '-JsonOutPath', $r1bJson,
            '-OverrideSystemWebPaths', $staleDllPath,
            '-OverrideIisLogDirs', $r1b.IisSiteLogDir,
            '-OverrideHttpErrDir', $r1b.HttpErrDir,
            '-OverrideTempAspNetDirs', $r1b.TempAspNetDir,
            '-OverrideTempDirs', $r1b.WinTempDir,
            '-OverrideWebRoots', $r1b.WebRootDir,
            '-OverrideApplicationHostConfig', $r1b.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        if (Test-Path -LiteralPath $r1bJson) {
            $c01b = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r1bJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '01'
            Add-TestResult -Section $secR1 -Name 'StaleSystemWebRatesProbable' -Passed ($r1bRes.ExitCode -eq 0 -and $c01b.Status -eq 'Probable') -Detail ("Status=$($c01b.Status), Why=$($c01b.Why)")
        }
        else {
            Add-TestResult -Section $secR1 -Name 'StaleSystemWebRatesProbable' -Passed $false -Detail 'Missing r1b.json'
        }

        # 1c: Empty directory override -> must NOT report Clear + Verified
        $r1c = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R1c') -CreateHttpErr $true
        $r1cJson = Join-Path $r1c.BaseDir 'r1c.json'
        $r1cRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08',
            '-JsonOutPath', $r1cJson,
            '-OverrideSystemWebPaths', $r1c.SysWebDir,
            '-OverrideIisLogDirs', $r1c.IisSiteLogDir,
            '-OverrideHttpErrDir', $r1c.HttpErrDir,
            '-OverrideTempAspNetDirs', $r1c.TempAspNetDir,
            '-OverrideTempDirs', $r1c.WinTempDir,
            '-OverrideWebRoots', $r1c.WebRootDir,
            '-OverrideApplicationHostConfig', $r1c.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        if (Test-Path -LiteralPath $r1cJson) {
            $c01c = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r1cJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '01'
            $notFalseClearVerified = -not ($c01c.Status -eq 'Clear' -and $c01c.Coverage -eq 'Verified')
            Add-TestResult -Section $secR1 -Name 'EmptySysWebDirNotClearVerified' -Passed ($r1cRes.ExitCode -eq 0 -and $notFalseClearVerified) -Detail ("Status=$($c01c.Status), Coverage=$($c01c.Coverage), Why=$($c01c.Why)")
        }
        else {
            Add-TestResult -Section $secR1 -Name 'EmptySysWebDirNotClearVerified' -Passed $false -Detail 'Missing r1c.json'
        }

        # --------------------------------------------------------------------
        # REG-2: Check 02 & Check 04 (Self-trigger guard + Mocked Unit Harness)
        # --------------------------------------------------------------------
        $secR2 = 'Reg-Check02And04'
        $r2TriageDir = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R2LiveEvt') -CreateHttpErr $true
        $r2Json1 = Join-Path $r2TriageDir.BaseDir 'run1.json'
        $r2Json2 = Join-Path $r2TriageDir.BaseDir 'run2.json'
        $r2CommonArgs = @(
            '-SinceDate', '2026-12-08',
            '-OverrideSystemWebPaths', $r2TriageDir.SysWebDir,
            '-OverrideIisLogDirs', $r2TriageDir.IisSiteLogDir,
            '-OverrideHttpErrDir', $r2TriageDir.HttpErrDir,
            '-OverrideTempAspNetDirs', $r2TriageDir.TempAspNetDir,
            '-OverrideTempDirs', $r2TriageDir.WinTempDir,
            '-OverrideWebRoots', $r2TriageDir.WebRootDir,
            '-OverrideApplicationHostConfig', $r2TriageDir.AppHostPath,
            '-SkipNetwork', '-SkipScheduledTasks'
        )
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments ($r2CommonArgs + @('-JsonOutPath', $r2Json1)))
        $r2Run2 = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments ($r2CommonArgs + @('-JsonOutPath', $r2Json2))
        $r2NoSelfTrigger = ($r2Run2.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($r2Run2.Stderr))
        if (Test-Path -LiteralPath $r2Json2) {
            $c02Live = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r2Json2 -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '02'
            $selfHit = ($c02Live.Status -eq 'Positive' -and $c02Live.Why -match '4104')
            Add-TestResult -Section $secR2 -Name 'Check02_LiveNoSelfTriggerOn4104' -Passed ($r2NoSelfTrigger -and (-not $selfHit)) -Detail ("Status=$($c02Live.Status), Coverage=$($c02Live.Coverage)")
        }
        else {
            Add-TestResult -Section $secR2 -Name 'Check02_LiveNoSelfTriggerOn4104' -Passed $false -Detail 'Missing run2.json'
        }

        # Isolated AST harness to unit-test Invoke-Check02EventLogs & Invoke-Check04NetworkAndIoCs with mocked cmdlets
        $mockHarnessPath = Join-Path $regRoot 'MockUnitHarness.ps1'
        $mockHarnessCode = @'
param([string]$TriageScriptPath)
$ErrorActionPreference = 'Continue'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($TriageScriptPath, [ref]$tokens, [ref]$errors)
$rawLines = Get-Content -LiteralPath $TriageScriptPath -Encoding UTF8
$mainIdx = ($rawLines | Select-String -Pattern '^# Main Execution Flow').LineNumber
$preambleParts = @($ast.EndBlock.Statements | Where-Object { $_.Extent.StartLineNumber -lt $mainIdx } | ForEach-Object { $_.Extent.Text })
$MaxRuntimeSeconds = 240
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
. ([scriptblock]::Create(($preambleParts -join "`n")))

# Mock 1: Check 02 benign 1316 + self-script 4104 + empty Security 4663 -> must be Clear, Coverage=Partial (not Verified!)
$script:MockMode = 'CleanAndSelf4104'
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [int]$MaxEvents, [switch]$ErrorAction)
    $log = $FilterHashtable.LogName
    $now = [DateTime]::UtcNow
    if ($script:MockMode -eq 'CleanAndSelf4104') {
        if ($log -eq 'Application') {
            return @([PSCustomObject]@{ Id = 1316; TimeCreated = $now; Message = "Event code: 4009`nUser host address: 198.51.100.10`nPersistedState: AAAA" })
        }
        if ($log -eq 'Microsoft-Windows-PowerShell/Operational') {
            return @([PSCustomObject]@{ Id = 4104; TimeCreated = $now; Message = "Creating Scriptblock text (1 of 1):`nfunction Invoke-Check02EventLogs { ValidationKeyInternal Invoke-NemesIISTriage }"; Properties = @() })
        }
        throw [System.Exception]::new('No events were found that match the specified selection criteria.')
    }
    elseif ($script:MockMode -eq 'BurstAnd4688') {
        if ($log -eq 'Application') {
            $arr = @()
            for ($i = 0; $i -lt 6; $i++) {
                $arr += [PSCustomObject]@{ Id = 1316; TimeCreated = $now.AddMinutes(-$i); Message = "Event code: 4009`nUser host address: 198.51.100.99`nPersistedState: AAAA" }
            }
            return $arr
        }
        if ($log -eq 'Security') {
            return @([PSCustomObject]@{ Id = 4688; TimeCreated = $now; Message = "Creator Process Name: C:\Windows\System32\inetsrv\w3wp.exe`nNew Process Name: C:\Windows\System32\cmd.exe" })
        }
        throw [System.Exception]::new('No events were found that match the specified selection criteria.')
    }
}

$since = [DateTime]::Parse('2026-12-08T00:00:00Z').ToUniversalTime()
$c2Clean = Invoke-Check02EventLogs -SinceUtc $since
$script:MockMode = 'BurstAnd4688'
$c2Attack = Invoke-Check02EventLogs -SinceUtc $since

# Mock 2: Check 04 benign SQL/LDAP vs C2 IP vs C2 DNS cache
$script:NetMode = 'BenignBackend'
function Get-CimInstance {
    param([string]$ClassName)
    if ($ClassName -eq 'Win32_Process') {
        return @([PSCustomObject]@{ ProcessId = 4444; Name = 'w3wp.exe'; ExecutablePath = 'C:\Windows\System32\inetsrv\w3wp.exe'; CommandLine = 'w3wp.exe' })
    }
    return @()
}
function Get-NetTCPConnection {
    param([string[]]$State)
    if ($script:NetMode -eq 'BenignBackend') {
        return @(
            [PSCustomObject]@{ RemoteAddress = '10.10.1.5'; RemotePort = 1433; OwningProcess = 4444 },
            [PSCustomObject]@{ RemoteAddress = '10.10.1.6'; RemotePort = 389; OwningProcess = 4444 }
        )
    }
    elseif ($script:NetMode -eq 'C2Tcp') {
        return @([PSCustomObject]@{ RemoteAddress = '141.5.106.191'; RemotePort = 443; OwningProcess = 4444 })
    }
    return @()
}
function Get-DnsClientCache {
    if ($script:NetMode -eq 'C2Dns') {
        return @([PSCustomObject]@{ Entry = 'kaquanhao.oss-cn-hongkong.aliyuncs.com'; Name = 'kaquanhao.oss-cn-hongkong.aliyuncs.com'; Data = '1.2.3.4' })
    }
    return @()
}

$c4Benign = Invoke-Check04NetworkAndIoCs -CandidateArtifactPaths @()
$script:NetMode = 'C2Tcp'
$c4Tcp = Invoke-Check04NetworkAndIoCs -CandidateArtifactPaths @()
$script:NetMode = 'C2Dns'
$c4Dns = Invoke-Check04NetworkAndIoCs -CandidateArtifactPaths @()

# Mock 3: Check 08 (BootRepair.sys / WinRing0x64.sys / system32 local user / system32backup negative / ExclusionProcess)
$script:C8Mode = 'System32BenignName'
function Get-LocalUser {
    if ($script:C8Mode -eq 'System32BenignName') {
        return @([PSCustomObject]@{ Name = 'system32backup'; Enabled = $true })
    }
    elseif ($script:C8Mode -eq 'AttackAll') {
        return @([PSCustomObject]@{ Name = 'system32'; Enabled = $true })
    }
    return @()
}
function Get-MpPreference {
    if ($script:C8Mode -eq 'AttackAll') {
        return [PSCustomObject]@{ ExclusionPath = @(); ExclusionProcess = @('w3wp.exe'); ExclusionExtension = @() }
    }
    return [PSCustomObject]@{ ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @() }
}
$origGetSha = (Get-Item function:Get-SafeFileSha256).ScriptBlock
function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$Path, [string]$PathType)
    $target = if ($LiteralPath) { $LiteralPath } else { $Path }
    if ($script:C8Mode -eq 'AttackAll' -and $target -like '*\System32\drivers\BootRepair.sys') { return $true }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*\System32\drivers\WinRing0x64.sys') { return $true }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*\Policies\Microsoft\Windows Defender\Exclusions*') { return $true }
    if ($LiteralPath -and $PathType) { return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType -ErrorAction SilentlyContinue) }
    if ($LiteralPath) { return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -ErrorAction SilentlyContinue) }
    if ($PathType) { return (Microsoft.PowerShell.Management\Test-Path -Path $Path -PathType $PathType -ErrorAction SilentlyContinue) }
    return (Microsoft.PowerShell.Management\Test-Path -Path $Path -ErrorAction SilentlyContinue)
}
function Get-Item {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$Path, [switch]$Force)
    $target = if ($LiteralPath) { $LiteralPath } else { $Path }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*\System32\drivers\WinRing0x64.sys') {
        $old = [DateTime]::Parse('2025-01-01T00:00:00Z').ToUniversalTime()
        return [PSCustomObject]@{ CreationTimeUtc = $old; LastWriteTimeUtc = $old }
    }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*\Policies\Microsoft\Windows Defender\Exclusions\Processes') {
        $obj = New-Object PSObject
        $obj | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { return @('w3wp.exe') }
        return $obj
    }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*\Policies\Microsoft\Windows Defender\Exclusions\Paths') {
        $obj = New-Object PSObject
        $obj | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { return @('C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files') }
        return $obj
    }
    $params = @{ ErrorAction = 'SilentlyContinue' }
    if ($LiteralPath) { $params['LiteralPath'] = $LiteralPath } elseif ($Path) { $params['Path'] = $Path }
    if ($Force) { $params['Force'] = $true }
    return (Microsoft.PowerShell.Management\Get-Item @params)
}
function Get-AuthenticodeSignature {
    [CmdletBinding()]
    param([string]$FilePath, [string]$LiteralPath)
    $target = if ($FilePath) { $FilePath } else { $LiteralPath }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $target -like '*WinRing0x64.sys') {
        return [PSCustomObject]@{ Status = 'Valid'; SignerCertificate = [PSCustomObject]@{ Subject = 'CN=HardwareVendor' } }
    }
    return [PSCustomObject]@{ Status = 'NotSigned' }
}
function Get-ChildItem {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$Path, [string]$Filter, [switch]$File, [switch]$Directory, [switch]$Force, [switch]$Recurse)
    if ($script:C8Mode -eq 'AttackAll' -and $LiteralPath -like '*\System32\drivers' -and $Filter -eq '*.sys') {
        return @([PSCustomObject]@{ Name = 'renamed_byovd.sys'; FullName = (Join-Path $LiteralPath 'renamed_byovd.sys'); Length = 4096 })
    }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $LiteralPath -like '*\System32\drivers' -and $Filter -eq '*.sys') {
        return @()
    }
    $params = @{ ErrorAction = 'SilentlyContinue' }
    if ($LiteralPath) { $params['LiteralPath'] = $LiteralPath } elseif ($Path) { $params['Path'] = $Path }
    if ($Filter) { $params['Filter'] = $Filter }
    if ($File) { $params['File'] = $true }
    if ($Directory) { $params['Directory'] = $true }
    if ($Force) { $params['Force'] = $true }
    if ($Recurse) { $params['Recurse'] = $true }
    return (Microsoft.PowerShell.Management\Get-ChildItem @params)
}
function Get-SafeFileSha256 {
    param([string]$Path)
    if ($script:C8Mode -eq 'AttackAll' -and $Path -like '*\System32\drivers\BootRepair.sys') {
        return '5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946'
    }
    if ($script:C8Mode -eq 'AttackAll' -and $Path -like '*\System32\drivers\renamed_byovd.sys') {
        return '11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5'
    }
    if ($script:C8Mode -eq 'GpoAndPreDec8WinRing0' -and $Path -like '*\System32\drivers\WinRing0x64.sys') {
        return '0000000000000000000000000000000000000000000000000000000000000000'
    }
    return (& $origGetSha -Path $Path)
}

$dummyAppHost = [PSCustomObject]@{ Exists = $false; ConfigPath = ''; WebRoots = @(); LogDirs = @(); DontLogConfigured = $false; LoggingDisabledSites = @() }
$c8BenignUser = (Invoke-Check08MachineKeyAndPostEx -SinceUtc $since -AppHostInfo $dummyAppHost -WebRoots @() -PriorExploitEvidence $false -SkipTasks).Result
$script:C8Mode = 'GpoAndPreDec8WinRing0'
$c8GpoClean = (Invoke-Check08MachineKeyAndPostEx -SinceUtc $since -AppHostInfo $dummyAppHost -WebRoots @() -PriorExploitEvidence $false -SkipTasks).Result
$script:C8Mode = 'AttackAll'
$c8Attack = (Invoke-Check08MachineKeyAndPostEx -SinceUtc $since -AppHostInfo $dummyAppHost -WebRoots @() -PriorExploitEvidence $false -SkipTasks).Result

[PSCustomObject]@{
    C2CleanStatus   = $c2Clean.Status
    C2CleanCoverage = $c2Clean.Coverage
    C2AttackStatus  = $c2Attack.Status
    C4BenignStatus  = $c4Benign.Status
    C4TcpStatus     = $c4Tcp.Status
    C4DnsStatus     = $c4Dns.Status
    C8BenignStatus  = $c8BenignUser.Status
    C8GpoStatus     = $c8GpoClean.Status
    C8GpoWhy        = $c8GpoClean.Why
    C8GpoEv         = ($c8GpoClean.EvidenceItems | ConvertTo-Json -Depth 4 -Compress)
    C8AttackStatus  = $c8Attack.Status
    C8AttackWhy     = $c8Attack.Why
    C8AttackEv      = ($c8Attack.EvidenceItems | ConvertTo-Json -Depth 4 -Compress)
} | ConvertTo-Json -Depth 4
'@
        Set-Content -LiteralPath $mockHarnessPath -Value $mockHarnessCode -Encoding UTF8
        $mockRes = Invoke-ScriptProcess -ScriptPath $mockHarnessPath -Arguments @('-TriageScriptPath', $triageScript)
        if ($mockRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($mockRes.Stdout)) {
            $mObj = $mockRes.Stdout | ConvertFrom-Json
            Add-TestResult -Section $secR2 -Name 'MockCheck02_Self4104ClearAnd4663Partial' -Passed ($mObj.C2CleanStatus -eq 'Clear' -and $mObj.C2CleanCoverage -eq 'Partial') -Detail ("Status=$($mObj.C2CleanStatus), Coverage=$($mObj.C2CleanCoverage)")
            Add-TestResult -Section $secR2 -Name 'MockCheck02_4688W3wpCmdPositive' -Passed ($mObj.C2AttackStatus -eq 'Positive') -Detail ("Status=$($mObj.C2AttackStatus)")
            Add-TestResult -Section $secR2 -Name 'MockCheck04_BenignSqlLdapClear' -Passed ($mObj.C4BenignStatus -eq 'Clear') -Detail ("Status=$($mObj.C4BenignStatus)")
            Add-TestResult -Section $secR2 -Name 'MockCheck04_C2TcpAndDnsPositive' -Passed ($mObj.C4TcpStatus -eq 'Positive' -and $mObj.C4DnsStatus -eq 'Positive') -Detail ("Tcp=$($mObj.C4TcpStatus), Dns=$($mObj.C4DnsStatus)")
            Add-TestResult -Section $secR2 -Name 'MockCheck08_BenignSystem32BackupUserStaysClear' -Passed ($mObj.C8BenignStatus -eq 'Clear') -Detail ("Status=$($mObj.C8BenignStatus)")
            $gpoOk = ($mObj.C8GpoStatus -eq 'Clear') -and ($mObj.C8GpoEv -match 'DefenderGpoProcessAdvisory') -and ($mObj.C8GpoEv -match 'BaselineWinRing0Info')
            Add-TestResult -Section $secR2 -Name 'MockCheck08_GpoExclusionsAndPreDec8SignedWinRing0StayClear' -Passed $gpoOk -Detail ("Status=$($mObj.C8GpoStatus), Why=$($mObj.C8GpoWhy)")
            $c8HitsAll = ($mObj.C8AttackStatus -eq 'Positive') -and ($mObj.C8AttackEv -match 'BootRepair\.sys') -and ($mObj.C8AttackEv -match 'renamed_byovd\.sys') -and ($mObj.C8AttackEv -match 'system32') -and ($mObj.C8AttackEv -match 'w3wp\.exe')
            Add-TestResult -Section $secR2 -Name 'MockCheck08_BootRepairRenamedSysSystem32UserExclusionProcess' -Passed $c8HitsAll -Detail ("Status=$($mObj.C8AttackStatus), Why=$($mObj.C8AttackWhy)")
        }
        else {
            Add-TestResult -Section $secR2 -Name 'MockUnitHarnessExecution' -Passed $false -Detail ("Exit=$($mockRes.ExitCode), Stderr=$($mockRes.Stderr)")
        }

        # --------------------------------------------------------------------
        # REG-3: Check 03 (HTTPERR-only, IIS2Bleed negative, Alt carrier, H-2)
        # --------------------------------------------------------------------
        $secR3 = 'Reg-Check03'
        # 3a + 3b + 3d combined clean/noise/negative checks -> must stay Clear (and never Positive)
        $r3a = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R3a') -CreateHttpErr $true
        $r3aW3c = @"
#Fields: date time s-sitename s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 10:00:00 W3SVC1 10.0.0.10 GET /Default.aspx - 443 - 198.51.100.40 Mozilla/5.0 200 0 0 10
2026-12-10 10:01:00 W3SVC1 10.0.0.10 GET /WEB~1.CON - 443 - 198.51.100.41 Mozilla/5.0 404 0 2 4
2026-12-10 10:01:20 W3SVC1 10.0.0.10 GET /video.mp4 - 443 - 198.51.100.41 Mozilla/5.0 206 0 0 30
2026-12-10 10:02:00 W3SVC1 10.0.0.10 GET /a.aspx - 443 - 198.51.100.42 Mozilla/5.0 404 0 2 3
2026-12-10 10:05:00 W3SVC1 10.0.0.10 GET /app/? - 80 - 203.0.113.9 Mozilla/5.0 200 0 0 10
2026-12-10 10:06:00 W3SVC1 10.0.0.10 GET /RDWeb/Pages/en-US/login.aspx user=CONTOSO\jdoe 80 - 203.0.113.9 Mozilla/5.0 200 0 0 10
2026-12-10 10:07:00 W3SVC1 10.0.0.10 GET /web~1.con - 80 - 203.0.113.5 Mozilla/5.0 404 0 2 4
2026-12-10 10:07:30 W3SVC1 10.0.0.10 GET /logo.png - 80 - 203.0.113.5 Mozilla/5.0 206 0 0 12
"@
        $r3aLog = Join-Path $r3a.IisSiteLogDir 'u_ex261210.log'
        Set-Content -LiteralPath $r3aLog -Value $r3aW3c -Encoding UTF8
        (Get-Item -LiteralPath $r3aLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T10:05:00Z').ToUniversalTime()
        $r3aHttpErr = @"
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename
2026-12-10 10:03:00 198.51.100.43 55000 10.0.0.10 80 HTTP/1.1 GET /%u002e%u002e/web.config 400 1 URL -
"@
        $r3aHeFile = Join-Path $r3a.HttpErrDir 'httperr1.log'
        Set-Content -LiteralPath $r3aHeFile -Value $r3aHttpErr -Encoding UTF8
        (Get-Item -LiteralPath $r3aHeFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T10:05:00Z').ToUniversalTime()

        $r3aJson = Join-Path $r3a.BaseDir 'r3a.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r3aJson,
            '-OverrideSystemWebPaths', $r3a.SysWebDir, '-OverrideIisLogDirs', $r3a.IisSiteLogDir,
            '-OverrideHttpErrDir', $r3a.HttpErrDir, '-OverrideTempAspNetDirs', $r3a.TempAspNetDir,
            '-OverrideTempDirs', $r3a.WinTempDir, '-OverrideWebRoots', $r3a.WebRootDir,
            '-OverrideApplicationHostConfig', $r3a.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $r3aJson) {
            $c03a = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r3aJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '03'
            Add-TestResult -Section $secR3 -Name 'HttpErrOnlyAndIis2BleedDiffResourceAnd404AAspxClear' -Passed ($c03a.Status -eq 'Clear') -Detail ("Status=$($c03a.Status), Why=$($c03a.Why)")
        }
        else {
            Add-TestResult -Section $secR3 -Name 'HttpErrOnlyAndIis2BleedDiffResourceAnd404AAspxClear' -Passed $false -Detail 'Missing r3a.json'
        }

        # 3c: Alternate non-aspnet_webadmin .aspx external carrier path traversal -> Probable/Positive
        $r3c = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R3c') -CreateHttpErr $true
        $r3cW3c = @"
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 11:00:00 10.0.0.10 GET /(X(A))/app/..?\..\..\custom_external\carrier.aspx - 443 - 198.51.100.44 Mozilla/5.0 500 0 0 1200
"@
        $r3cLog = Join-Path $r3c.IisSiteLogDir 'u_ex261210.log'
        Set-Content -LiteralPath $r3cLog -Value $r3cW3c -Encoding UTF8
        (Get-Item -LiteralPath $r3cLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T11:01:00Z').ToUniversalTime()
        $r3cJson = Join-Path $r3c.BaseDir 'r3c.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r3cJson,
            '-OverrideSystemWebPaths', $r3c.SysWebDir, '-OverrideIisLogDirs', $r3c.IisSiteLogDir,
            '-OverrideHttpErrDir', $r3c.HttpErrDir, '-OverrideTempAspNetDirs', $r3c.TempAspNetDir,
            '-OverrideTempDirs', $r3c.WinTempDir, '-OverrideWebRoots', $r3c.WebRootDir,
            '-OverrideApplicationHostConfig', $r3c.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $r3cJson) {
            $c03c = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r3cJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '03'
            Add-TestResult -Section $secR3 -Name 'AlternateExternalCarrierTraversalDetected' -Passed ($c03c.Status -in @('Probable', 'Positive')) -Detail ("Status=$($c03c.Status), Why=$($c03c.Why)")
        }
        else {
            Add-TestResult -Section $secR3 -Name 'AlternateExternalCarrierTraversalDetected' -Passed $false -Detail 'Missing r3c.json'
        }

        # --------------------------------------------------------------------
        # REG-4: Check 05 (Signed non-baseline binary + __PSScriptPolicyTest_*.ps1)
        # --------------------------------------------------------------------
        $secR4 = 'Reg-Check05'
        $r5 = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R5') -CreateHttpErr $true
        Set-Content -LiteralPath (Join-Path $r5.WinTempDir '__PSScriptPolicyTest_abc12345.ps1') -Value '# PS policy test' -Encoding UTF8
        $signedExe = Join-Path ([Environment]::GetFolderPath('System')) 'whoami.exe'
        if (Test-Path -LiteralPath $signedExe) {
            Copy-Item -LiteralPath $signedExe -Destination (Join-Path $r5.WinTempDir 'vendor_updater.exe') -Force
        }
        $r5Json = Join-Path $r5.BaseDir 'r5.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r5Json,
            '-OverrideSystemWebPaths', $r5.SysWebDir, '-OverrideIisLogDirs', $r5.IisSiteLogDir,
            '-OverrideHttpErrDir', $r5.HttpErrDir, '-OverrideTempAspNetDirs', $r5.TempAspNetDir,
            '-OverrideTempDirs', $r5.WinTempDir, '-OverrideWebRoots', $r5.WebRootDir,
            '-OverrideApplicationHostConfig', $r5.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $r5Json) {
            $c05 = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r5Json -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '05'
            Add-TestResult -Section $secR4 -Name 'SignedBinaryAndPsPolicyTestStayClear' -Passed ($c05.Status -eq 'Clear') -Detail ("Status=$($c05.Status), Why=$($c05.Why)")
        }
        else {
            Add-TestResult -Section $secR4 -Name 'SignedBinaryAndPsPolicyTestStayClear' -Passed $false -Detail 'Missing r5.json'
        }

        # --------------------------------------------------------------------
        # REG-5: Check 06 (UTF-8 BOM, UTF-16LE, UTF-16BE .compiled + custom tempDirectory)
        # --------------------------------------------------------------------
        $secR5 = 'Reg-Check06-Encodings'
        $r6 = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R6') -CreateHttpErr $true
        $r6Def = Join-Path $r6.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $r6Def -Value '<%@ Page Language="C#" %>' -Encoding UTF8

        # UTF-8 BOM benign
        $bomXml = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<preserve resultType=`"3`" virtualPath=`"/Default.aspx`" hash=`"1111`" filehash=`"2222`" assembly=`"App_Web_def.1234`" type=`"ASP.def`"><filedeps><filedep name=`"$r6Def`" /></filedeps></preserve>"
        $utf8BomBytes = [byte[]](0xEF, 0xBB, 0xBF) + [System.Text.Encoding]::UTF8.GetBytes($bomXml)
        [System.IO.File]::WriteAllBytes((Join-Path $r6.TempAspNetDir 'utf8bom.compiled'), $utf8BomBytes)

        # UTF-16LE orphan /uploads/shell_le.aspx with .dll suffix in assembly
        $u16LeXml = "<?xml version=`"1.0`" encoding=`"utf-16`"?>`r`n<preserve resultType=`"3`" virtualPath=`"/uploads/shell_le.aspx`" hash=`"3333`" filehash=`"4444`" assembly=`"App_Web_shell_le.aspx.11112222.dll`" type=`"ASP.shell_le`"><filedeps><filedep name=`"$($r6.WebRootDir)\uploads\shell_le.aspx`" /></filedeps></preserve>"
        $u16LeBytes = [byte[]](0xFF, 0xFE) + [System.Text.Encoding]::Unicode.GetBytes($u16LeXml)
        [System.IO.File]::WriteAllBytes((Join-Path $r6.TempAspNetDir 'utf16le.compiled'), $u16LeBytes)
        Set-Content -LiteralPath (Join-Path $r6.TempAspNetDir 'App_Web_shell_le.aspx.11112222.dll') -Value 'LE_DLL' -Encoding ASCII

        # UTF-16BE orphan /uploads/shell_be.aspx
        $u16BeXml = "<?xml version=`"1.0`" encoding=`"utf-16BE`"?>`r`n<preserve resultType=`"3`" virtualPath=`"/uploads/shell_be.aspx`" hash=`"5555`" filehash=`"6666`" assembly=`"App_Web_shell_be.aspx.33334444`" type=`"ASP.shell_be`"><filedeps><filedep name=`"$($r6.WebRootDir)\uploads\shell_be.aspx`" /></filedeps></preserve>"
        $u16BeBytes = [byte[]](0xFE, 0xFF) + [System.Text.Encoding]::BigEndianUnicode.GetBytes($u16BeXml)
        [System.IO.File]::WriteAllBytes((Join-Path $r6.TempAspNetDir 'utf16be.compiled'), $u16BeBytes)

        $r6Json = Join-Path $r6.BaseDir 'r6.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r6Json,
            '-OverrideSystemWebPaths', $r6.SysWebDir, '-OverrideIisLogDirs', $r6.IisSiteLogDir,
            '-OverrideHttpErrDir', $r6.HttpErrDir, '-OverrideTempAspNetDirs', $r6.TempAspNetDir,
            '-OverrideTempDirs', $r6.WinTempDir, '-OverrideWebRoots', $r6.WebRootDir,
            '-OverrideApplicationHostConfig', $r6.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $r6Json) {
            $c06r = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r6Json -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '06'
            $ev6 = @($c06r.EvidenceItems)
            $bomItem = $ev6 | Where-Object { $_.CompiledPath -like '*utf8bom.compiled' } | Select-Object -First 1
            $leItem = $ev6 | Where-Object { $_.CompiledPath -like '*utf16le.compiled' } | Select-Object -First 1
            $beItem = $ev6 | Where-Object { $_.CompiledPath -like '*utf16be.compiled' } | Select-Object -First 1

            Add-TestResult -Section $secR5 -Name 'Utf8BomCompiledParsedCleanly' -Passed ($null -ne $bomItem -and $bomItem.VirtualPath -eq '/Default.aspx' -and $bomItem.Classification -eq 'Benign') -Detail ("VP=$($bomItem.VirtualPath), Class=$($bomItem.Classification)")
            Add-TestResult -Section $secR5 -Name 'Utf16LeCompiledParsedAndFlagged' -Passed ($null -ne $leItem -and $leItem.VirtualPath -eq '/uploads/shell_le.aspx' -and -not [string]::IsNullOrWhiteSpace($leItem.FileDeps) -and $leItem.Classification -in @('Probable', 'Positive')) -Detail ("VP=$($leItem.VirtualPath), Class=$($leItem.Classification), Deps=$($leItem.FileDeps)")
            Add-TestResult -Section $secR5 -Name 'Utf16BeCompiledParsedAndFlagged' -Passed ($null -ne $beItem -and $beItem.VirtualPath -eq '/uploads/shell_be.aspx' -and -not [string]::IsNullOrWhiteSpace($beItem.FileDeps) -and $beItem.Classification -in @('Probable', 'Positive')) -Detail ("VP=$($beItem.VirtualPath), Class=$($beItem.Classification), Deps=$($beItem.FileDeps)")
        }
        else {
            Add-TestResult -Section $secR5 -Name 'UtfCompiledFixtures' -Passed $false -Detail 'Missing r6.json'
        }

        # Custom tempDirectory discovered from web.config (without -OverrideTempAspNetDirs)
        $r6c = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R6CustomTemp') -CreateHttpErr $true
        $customAspDir = Join-Path $r6c.BaseDir 'CustomAspTemp'
        [void](New-Item -ItemType Directory -Path $customAspDir -Force)
        Set-Content -LiteralPath (Join-Path $r6c.WebRootDir 'web.config') -Value "<configuration><system.web><compilation tempDirectory=`"$customAspDir`" /></system.web></configuration>" -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $customAspDir 'custom_breakout.compiled') -Value '<preserve resultType="3" virtualPath="/#ExternalSource&#xA;Shared Sub New()&#xA;WinSxS" assembly="App_Web_custom" type="ASP.x"><filedeps><filedep name="C:\inetpub\wwwroot\Default.aspx" /></filedeps></preserve>' -Encoding UTF8
        $r6cJson = Join-Path $r6c.BaseDir 'r6c.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r6cJson,
            '-OverrideSystemWebPaths', $r6c.SysWebDir, '-OverrideIisLogDirs', $r6c.IisSiteLogDir,
            '-OverrideHttpErrDir', $r6c.HttpErrDir, '-OverrideTempDirs', $r6c.WinTempDir,
            '-OverrideWebRoots', $r6c.WebRootDir, '-OverrideApplicationHostConfig', $r6c.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $r6cJson) {
            $c06c = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r6cJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '06'
            Add-TestResult -Section $secR5 -Name 'CustomWebConfigTempDirectoryDiscovered' -Passed ($c06c.Status -eq 'Positive') -Detail ("Status=$($c06c.Status), Why=$($c06c.Why)")
        }
        else {
            Add-TestResult -Section $secR5 -Name 'CustomWebConfigTempDirectoryDiscovered' -Passed $false -Detail 'Missing r6c.json'
        }

        # --------------------------------------------------------------------
        # REG-6: Check 08 & Acquire Secret Canaries (Single-quoted, connStr, appSettings, configSource, Source Timestamps)
        # --------------------------------------------------------------------
        $secR6 = 'Reg-Check08AndRedaction'
        $r8 = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R8') -CreateHttpErr $true
        $canaryVal = 'CANARY_SQ_VALKEY_7766554433221100AABBCCDDEEFF'
        $canaryDec = 'CANARY_SQ_DECKEY_00112233445566778899AABBCCDDEEFF'
        $canaryConn = 'CANARY_CONNSTR_PASS99'
        $canaryApp = 'CANARY_APPSET_SECRET88'

        $extCfgPath = Join-Path $r8.WebRootDir 'machineKey.config'
        Set-Content -LiteralPath $extCfgPath -Value "<machineKey validationKey='$canaryVal' decryptionKey='$canaryDec' validation='HMACSHA256' decryption='AES' />" -Encoding UTF8
        $agedUtc = [DateTime]::Parse('2026-12-09T03:04:05Z').ToUniversalTime()
        (Get-Item -LiteralPath $extCfgPath).LastWriteTimeUtc = $agedUtc

        $r8WebCfg = @"
<configuration>
  <connectionStrings>
    <add name="AppDb" connectionString="Server=db01;Database=app;User Id=sa;Password=$canaryConn;" />
  </connectionStrings>
  <appSettings>
    <add key="ClientSecret" value="$canaryApp" />
  </appSettings>
  <system.web>
    <machineKey configSource="machineKey.config" />
  </system.web>
</configuration>
"@
        Set-Content -LiteralPath (Join-Path $r8.WebRootDir 'web.config') -Value $r8WebCfg -Encoding UTF8

        $r8Json = Join-Path $r8.BaseDir 'r8.json'
        $r8TriRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r8Json,
            '-OverrideSystemWebPaths', $r8.SysWebDir, '-OverrideIisLogDirs', $r8.IisSiteLogDir,
            '-OverrideHttpErrDir', $r8.HttpErrDir, '-OverrideTempAspNetDirs', $r8.TempAspNetDir,
            '-OverrideTempDirs', $r8.WinTempDir, '-OverrideWebRoots', $r8.WebRootDir,
            '-OverrideApplicationHostConfig', $r8.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        if (Test-Path -LiteralPath $r8Json) {
            $c08r = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r8Json -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '08'
            $notesExposure = ($c08r.Status -eq 'Clear' -and ($c08r.Why -match 'explicit|machineKey|MachineKeyExposure'))
            Add-TestResult -Section $secR6 -Name 'CleanHostStrongExplicitKeyClearWithExposureNote' -Passed $notesExposure -Detail ("Status=$($c08r.Status), Why=$($c08r.Why)")
        }

        $r8Zip = Join-Path $r8.AcquireOutDir 'r8_secrets.zip'
        $r8AcqRes = Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments @(
            '-SinceDate', '2026-12-08', '-OutputRoot', $r8.AcquireOutDir, '-ZipPath', $r8Zip,
            '-OverrideIisLogDirs', $r8.IisSiteLogDir, '-OverrideHttpErrDir', $r8.HttpErrDir,
            '-OverrideTempAspNetDirs', $r8.TempAspNetDir, '-OverrideTempDirs', $r8.WinTempDir,
            '-OverrideWebRoots', $r8.WebRootDir, '-OverrideApplicationHostConfig', $r8.AppHostPath,
            '-SkipEventLogs'
        )
        $r8StdoutLeak = $false
        foreach ($can in @($canaryVal, $canaryDec, $canaryConn, $canaryApp)) {
            if ($r8AcqRes.Stdout.IndexOf($can, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $r8TriRes.Stdout.IndexOf($can, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $r8StdoutLeak = $true
            }
        }
        Add-TestResult -Section $secR6 -Name 'NoCanarySecretsInStdout' -Passed (-not $r8StdoutLeak) -Detail 'Single-quoted keys, connectionString, appSettings must not leak to stdout'

        if (Test-Path -LiteralPath $r8Zip) {
            $v8 = Test-ZipSecretsAndHashes -ZipPath $r8Zip -ForbiddenSecrets @($canaryVal, $canaryDec, $canaryConn, $canaryApp)
            Add-TestResult -Section $secR6 -Name 'ZeroCanarySecretsInsideAcquireZip' -Passed ($v8.SecretHits.Count -eq 0) -Detail ("SecretHits=[{0}]" -f ($v8.SecretHits -join ', '))

            $entries8 = Get-ZipEntryNames -ZipPath $r8Zip
            $hasExtCfg = (@($entries8 | Where-Object { $_ -like 'config/*machineKey.config' }).Count -ge 1)
            Add-TestResult -Section $secR6 -Name 'ConfigSourceFileStagedAndRedacted' -Passed $hasExtCfg -Detail ("ConfigEntries=[{0}]" -f ((@($entries8 | Where-Object { $_ -like 'config/*' })) -join ', '))

            $fhCsv = Get-ZipEntryText -ZipPath $r8Zip -NormalizedEntryName 'manifest/FileHashes.csv'
            $fhRows = @($fhCsv | ConvertFrom-Csv)
            $hasSrcTsCol = ($fhRows.Count -ge 1) -and ($null -ne $fhRows[0].PSObject.Properties['SourceLastWriteTimeUtc'])
            $extRow = $fhRows | Where-Object { $_.RelativePath -like '*machineKey.config' } | Select-Object -First 1
            $tsPreserved = ($hasSrcTsCol -and $null -ne $extRow -and $extRow.SourceLastWriteTimeUtc -like '2026-12-09*')
            Add-TestResult -Section $secR6 -Name 'FileHashesIncludesSourceTimestamps' -Passed $tsPreserved -Detail ("HasCol=$hasSrcTsCol, SourceLastWrite=$($extRow.SourceLastWriteTimeUtc)")
        }
        else {
            Add-TestResult -Section $secR6 -Name 'AcquireZipCreatedForRedactionCanary' -Passed $false -Detail 'Missing r8_secrets.zip'
        }

        # --------------------------------------------------------------------
        # REG-7: Quoting with Spaces (-AdditionalWebRoots) (B-25)
        # --------------------------------------------------------------------
        $secR7 = 'Reg-QuotingSpaces'
        $r9 = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'R9') -CreateHttpErr $true
        $spacedDir = Join-Path (Join-Path (Join-Path $regRoot 'Program Files') 'SMS_CCM') 'SMS_BGB'
        [void](New-Item -ItemType Directory -Path $spacedDir -Force)
        $spacedShell = Join-Path $spacedDir 'sccm_shell.aspx'
        Set-Content -LiteralPath $spacedShell -Value '<%@ Page Language="C#" %><% System.Diagnostics.Process.Start("cmd.exe","/c whoami"); %>' -Encoding UTF8

        $r9Json = Join-Path $r9.BaseDir 'r9.json'
        $r9Res = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $r9Json,
            '-AdditionalWebRoots', $spacedDir,
            '-OverrideSystemWebPaths', $r9.SysWebDir, '-OverrideIisLogDirs', $r9.IisSiteLogDir,
            '-OverrideHttpErrDir', $r9.HttpErrDir, '-OverrideTempAspNetDirs', $r9.TempAspNetDir,
            '-OverrideTempDirs', $r9.WinTempDir, '-OverrideApplicationHostConfig', $r9.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        )
        if (Test-Path -LiteralPath $r9Json) {
            $c07r9 = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $r9Json -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '07'
            $foundSpaced = ($c07r9.Status -in @('Probable', 'Positive')) -and ($c07r9.Why -match 'sccm_shell\.aspx')
            Add-TestResult -Section $secR7 -Name 'AdditionalWebRootsWithSpacesScanned' -Passed ($r9Res.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($r9Res.Stderr) -and $foundSpaced) -Detail ("Status=$($c07r9.Status), Why=$($c07r9.Why)")
        }
        else {
            Add-TestResult -Section $secR7 -Name 'AdditionalWebRootsWithSpacesScanned' -Passed $false -Detail 'Missing r9.json'
        }

        # --------------------------------------------------------------------
        # REG-8: Remediation Helpers (-WhatIf safety, Rotation, Mitigation & [IO] Fix)
        # --------------------------------------------------------------------
        $secR8 = 'Reg-Remediation'
        $newMkScript = Join-Path (Join-Path (Join-Path $RepoRoot 'powershell') 'remediation') 'New-AspNetMachineKey.ps1'
        $setMitScript = Join-Path (Join-Path (Join-Path $RepoRoot 'powershell') 'remediation') 'Set-AspNetNemesIISMitigation.ps1'

        if ((Test-Path -LiteralPath $newMkScript) -and (Test-Path -LiteralPath $setMitScript)) {
            # 8a: Default New-AspNetMachineKey.ps1 redacts output; -EmitXml prints valid 64-byte HMACSHA256 + AES keys
            $mkRedRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @()
            $mkRedOk = ($mkRedRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($mkRedRes.Stderr) -and ($mkRedRes.Stdout -match '\[REDACTED-SHA256:[0-9a-f]{12}\]') -and ($mkRedRes.Stdout -notmatch '<machineKey\s+decryption='))
            Add-TestResult -Section $secR8 -Name 'NewMachineKeyRedactsDefaultStdout' -Passed $mkRedOk -Detail ("Exit=$($mkRedRes.ExitCode)")

            $mkEmitRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @('-EmitXml')
            $emitXmlLine = ($mkEmitRes.Stdout -split "`r?`n" | Where-Object { $_ -match '<machineKey\b' } | Select-Object -First 1)
            $emitValid = $false
            if ($emitXmlLine) {
                try {
                    [xml]$mx = $emitXmlLine.Trim()
                    $vk = $mx.machineKey.validationKey
                    $dk = $mx.machineKey.decryptionKey
                    $emitValid = ($mx.machineKey.validation -eq 'HMACSHA256') -and ($mx.machineKey.decryption -eq 'AES') -and ($vk -match '^[0-9A-F]{128}$') -and ($dk -match '^[0-9A-F]{64}$')
                } catch {}
            }
            Add-TestResult -Section $secR8 -Name 'NewMachineKeyEmitXmlValid64ByteHmacAndAes' -Passed ($mkEmitRes.ExitCode -eq 0 -and $emitValid) -Detail ("Line=$($emitXmlLine)")

            # 8b: -WhatIf safety on both remediation scripts (zero mutations, zero .bak files)
            $remDir = Join-Path $regRoot 'RemTest'
            $remBakDir = Join-Path $remDir 'BackupsMk'
            $remBakDirMit = Join-Path $remDir 'BackupsMit'
            [void](New-Item -ItemType Directory -Path $remDir -Force)
            $remCfg = Join-Path $remDir 'web.config'
            $seedCfg = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="AppContext.SetSwitch:Switch.System.[IO].UseLegacyPathHandling" value="false" />
  </appSettings>
  <system.web>
    <compilation debug="false" />
  </system.web>
</configuration>
"@
            Set-Content -LiteralPath $remCfg -Value $seedCfg -Encoding UTF8
            $preHash = (Get-FileHash -LiteralPath $remCfg -Algorithm SHA256).Hash

            $mkWiRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @('-WebConfigPath', $remCfg, '-BackupDir', $remBakDir, '-WhatIf')
            $mitWiRes = Invoke-ScriptProcess -ScriptPath $setMitScript -Arguments @('-WebConfigPath', $remCfg, '-DisableUrlLinePragmas', '-AddAppSettingsSwitch', '-BackupDir', $remBakDirMit, '-WhatIf')
            $postWiHash = (Get-FileHash -LiteralPath $remCfg -Algorithm SHA256).Hash
            $bakCountWi = @(Get-ChildItem -LiteralPath $remDir -Recurse -Filter '*.bak*' -ErrorAction SilentlyContinue).Count
            Add-TestResult -Section $secR8 -Name 'RemediationWhatIfLeavesConfigUnmodifiedAndZeroBackups' -Passed ($mkWiRes.ExitCode -eq 0 -and $mitWiRes.ExitCode -eq 0 -and $preHash -eq $postWiHash -and $bakCountWi -eq 0) -Detail ("HashUnchanged=$($preHash -eq $postWiHash), BakCount=$bakCountWi")

            # 8c: Live temp-dir rotation + mitigation (creates .bak, rotates keys cleanly, sets urlLinePragmas=false, fixes [IO] typo)
            $mkLiveCmd = "& '$newMkScript' -WebConfigPath '$remCfg' -BackupDir '$remBakDir' -Confirm:`$false"
            $mkLiveRes = Invoke-ScriptCommand -CommandText $mkLiveCmd
            $bakFiles1 = @(Get-ChildItem -LiteralPath $remBakDir -Filter 'web.config.bak.*' -ErrorAction SilentlyContinue)
            [xml]$rotDoc = Get-Content -LiteralPath $remCfg -Raw -Encoding UTF8
            $rotMk = $rotDoc.SelectSingleNode('/configuration/system.web/machineKey')
            $rotNoStdoutSecret = ($null -ne $rotMk) -and ($mkLiveRes.Stdout.IndexOf($rotMk.GetAttribute('validationKey'), [System.StringComparison]::OrdinalIgnoreCase) -lt 0) -and ($mkLiveRes.Stdout -match '\[REDACTED-SHA256:')
            $rotOk = ($mkLiveRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($mkLiveRes.Stderr) -and $bakFiles1.Count -ge 1 -and $null -ne $rotMk -and $rotMk.GetAttribute('validationKey') -match '^[0-9A-F]{128}$' -and $rotMk.GetAttribute('decryptionKey') -match '^[0-9A-F]{64}$' -and $rotNoStdoutSecret)
            Add-TestResult -Section $secR8 -Name 'NewMachineKeyLiveRotationCreatesBakAndRedactsStdout' -Passed $rotOk -Detail ("Exit=$($mkLiveRes.ExitCode), Baks=$($bakFiles1.Count), RedactedStdout=$rotNoStdoutSecret")

            $mitLiveCmd = "& '$setMitScript' -WebConfigPath '$remCfg' -DisableUrlLinePragmas -AddAppSettingsSwitch -BackupDir '$remBakDirMit' -Confirm:`$false"
            $mitLiveRes = Invoke-ScriptCommand -CommandText $mitLiveCmd
            [xml]$mitDoc = Get-Content -LiteralPath $remCfg -Raw -Encoding UTF8
            $mitComp = $mitDoc.SelectSingleNode('/configuration/system.web/compilation[@urlLinePragmas="false"]')
            $mitTypo = $mitDoc.SelectSingleNode('/configuration/appSettings/add[contains(@key, "[IO]")]')
            $mitClean = $mitDoc.SelectSingleNode('/configuration/appSettings/add[@key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" and @value="false"]')
            $bakFiles2 = @(Get-ChildItem -LiteralPath $remBakDirMit -Filter 'web.config.bak.*' -ErrorAction SilentlyContinue)
            $mitOk = ($mitLiveRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($mitLiveRes.Stderr) -and $bakFiles2.Count -ge 1 -and $null -ne $mitComp -and $null -eq $mitTypo -and $null -ne $mitClean)
            Add-TestResult -Section $secR8 -Name 'SetMitigationSetsUrlLinePragmasAndRepairsIoTypo' -Passed $mitOk -Detail ("Exit=$($mitLiveRes.ExitCode), Baks=$($bakFiles2.Count), UrlPragmaFalse=$($null -ne $mitComp), TypoRemoved=$($null -eq $mitTypo), CleanKey=$($null -ne $mitClean)")

            # 8d (D-18): Weak algorithm guard (-AllowWeakAlgorithms) & -EmitXml + -WebConfigPath guard (-AllowSecretOutput)
            $weakBlockRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @('-ValidationAlgorithm', 'SHA1')
            $weakOptRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @('-ValidationAlgorithm', 'SHA1', '-AllowWeakAlgorithms')
            Add-TestResult -Section $secR8 -Name 'WeakAlgorithmRequiresOptInSwitch' -Passed ($weakBlockRes.ExitCode -ne 0 -and $weakOptRes.ExitCode -eq 0 -and $weakOptRes.Stdout -match '\[WARNING\]') -Detail ("BlockedExit=$($weakBlockRes.ExitCode), OptInExit=$($weakOptRes.ExitCode)")

            $emitSuppressedRes = Invoke-ScriptCommand -CommandText "& '$newMkScript' -WebConfigPath '$remCfg' -BackupDir '$remBakDir' -EmitXml -Confirm:`$false"
            $emitAllowedRes = Invoke-ScriptCommand -CommandText "& '$newMkScript' -WebConfigPath '$remCfg' -BackupDir '$remBakDir' -EmitXml -AllowSecretOutput -Confirm:`$false"
            $suppressedOk = ($emitSuppressedRes.ExitCode -eq 0 -and $emitSuppressedRes.Stdout -notmatch 'validationKey="[0-9A-F]{16,}"' -and $emitSuppressedRes.Stdout -notmatch 'decryptionKey="[0-9A-F]{16,}"' -and $emitSuppressedRes.Stdout -match 'suppressed')
            $allowedOk = ($emitAllowedRes.ExitCode -eq 0 -and $emitAllowedRes.Stdout -match 'validationKey="[0-9A-F]{128}"' -and $emitAllowedRes.Stdout -match 'decryptionKey="[0-9A-F]{64}"')
            Add-TestResult -Section $secR8 -Name 'EmitXmlWithWebConfigPathRequiresAllowSecretOutput' -Passed ($suppressedOk -and $allowedOk) -Detail ("Suppressed=$suppressedOk, Allowed=$allowedOk")

            # 8e (D-18): Absolute configSource rotation in New-AspNetMachineKey.ps1
            $absDir = Join-Path $regRoot 'AbsConfigSrc'
            $absExtDir = Join-Path $regRoot 'AbsExternal'
            [void](New-Item -ItemType Directory -Path $absDir -Force)
            [void](New-Item -ItemType Directory -Path $absExtDir -Force)
            $absMkFile = Join-Path $absExtDir 'abs_machineKey.config'
            Set-Content -LiteralPath $absMkFile -Value '<machineKey validationKey="OLD" decryptionKey="OLD" validation="SHA1" decryption="AES" />' -Encoding UTF8
            $absWebCfg = Join-Path $absDir 'web.config'
            Set-Content -LiteralPath $absWebCfg -Value "<configuration><system.web><machineKey configSource=`"$absMkFile`" /></system.web></configuration>" -Encoding UTF8
            $absRotRes = Invoke-ScriptCommand -CommandText "& '$newMkScript' -WebConfigPath '$absWebCfg' -Confirm:`$false"
            [xml]$absExtXml = Get-Content -LiteralPath $absMkFile -Raw -Encoding UTF8
            $absRotOk = ($absRotRes.ExitCode -eq 0 -and $absExtXml.machineKey.validation -eq 'HMACSHA256' -and $absExtXml.machineKey.validationKey -match '^[0-9A-F]{128}$')
            Add-TestResult -Section $secR8 -Name 'NewMachineKeyRotatesAbsoluteConfigSource' -Passed $absRotOk -Detail ("Exit=$($absRotRes.ExitCode), ValAlg=$($absExtXml.machineKey.validation)")

            # 8f (D-18): Set-AspNetNemesIISMitigation.ps1 configSource external-edit + missing-configSource refusal + <runtime> [IO] repair + CLR check
            $csDir = Join-Path $regRoot 'MitConfigSrc'
            [void](New-Item -ItemType Directory -Path $csDir -Force)
            $csCompFile = Join-Path $csDir 'compilation.config'
            Set-Content -LiteralPath $csCompFile -Value '<compilation debug="false" />' -Encoding UTF8
            $csWebCfg = Join-Path $csDir 'web.config'
            Set-Content -LiteralPath $csWebCfg -Value '<configuration><runtime><AppContextSwitchOverrides value="Switch.System.[IO].UseLegacyPathHandling=false" /></runtime><system.web><compilation configSource="compilation.config" /></system.web></configuration>' -Encoding UTF8
            $csRes = Invoke-ScriptCommand -CommandText "& '$setMitScript' -WebConfigPath '$csWebCfg' -DisableUrlLinePragmas -AddAppSettingsSwitch -Confirm:`$false"
            [xml]$csWebDoc = Get-Content -LiteralPath $csWebCfg -Raw -Encoding UTF8
            [xml]$csCompDoc = Get-Content -LiteralPath $csCompFile -Raw -Encoding UTF8
            $refClean = ($null -eq $csWebDoc.SelectSingleNode('/configuration/system.web/compilation[@urlLinePragmas]')) -and ($null -ne $csWebDoc.SelectSingleNode('/configuration/system.web/compilation[@configSource="compilation.config"]'))
            $extCompSet = ($null -ne $csCompDoc.SelectSingleNode('/compilation[@urlLinePragmas="false"]'))
            $rtNode = $csWebDoc.SelectSingleNode('/configuration/runtime/AppContextSwitchOverrides')
            $rtRepaired = ($null -ne $rtNode -and $rtNode.GetAttribute('value') -eq 'Switch.System.IO.UseLegacyPathHandling=false')
            Add-TestResult -Section $secR8 -Name 'SetMitigationHandlesConfigSourceAndRepairsRuntimeIoTypo' -Passed ($csRes.ExitCode -eq 0 -and $refClean -and $extCompSet -and $rtRepaired) -Detail ("RefClean=$refClean, ExtCompSet=$extCompSet, RuntimeRepaired=$rtRepaired")

            $badCsCfg = Join-Path $csDir 'bad_web.config'
            Set-Content -LiteralPath $badCsCfg -Value '<configuration><system.web><compilation configSource="missing_comp.config" /></system.web></configuration>' -Encoding UTF8
            $badPreHash = (Get-FileHash -LiteralPath $badCsCfg -Algorithm SHA256).Hash
            $badCsRes = Invoke-ScriptCommand -CommandText "& '$setMitScript' -WebConfigPath '$badCsCfg' -DisableUrlLinePragmas -Confirm:`$false"
            $badPostHash = (Get-FileHash -LiteralPath $badCsCfg -Algorithm SHA256).Hash
            Add-TestResult -Section $secR8 -Name 'SetMitigationRefusesMissingConfigSourceWithoutMutating' -Passed ($badCsRes.ExitCode -ne 0 -and $badPreHash -eq $badPostHash) -Detail ("Exit=$($badCsRes.ExitCode), Unchanged=$($badPreHash -eq $badPostHash)")

            $clrV2Res = Invoke-ScriptCommand -CommandText "& '$setMitScript' -WebConfigPath '$csWebCfg' -SetTargetFramework48 -ClrVersion v2.0 -Confirm:`$false"
            $clrV4Res = Invoke-ScriptCommand -CommandText "& '$setMitScript' -WebConfigPath '$csWebCfg' -SetTargetFramework48 -ClrVersion v4.0 -Confirm:`$false"
            [xml]$clrV4Doc = Get-Content -LiteralPath $csWebCfg -Raw -Encoding UTF8
            $v4Node = $clrV4Doc.SelectSingleNode('/configuration/system.web/httpRuntime[@targetFramework]')
            Add-TestResult -Section $secR8 -Name 'SetTargetFramework48EnforcesClrVersion' -Passed ($clrV2Res.ExitCode -ne 0 -and $clrV4Res.ExitCode -eq 0 -and $null -ne $v4Node) -Detail ("V2Exit=$($clrV2Res.ExitCode), V4Exit=$($clrV4Res.ExitCode), Target=$($v4Node.GetAttribute('targetFramework'))")

            # 8g (R2-H1): Unattended powershell.exe -File ... -Force execution for both remediation scripts
            $forceDir = Join-Path $regRoot 'ForceFileCli'
            $forceBakMk = Join-Path $forceDir 'BakMk'
            $forceBakMit = Join-Path $forceDir 'BakMit'
            [void](New-Item -ItemType Directory -Path $forceDir -Force)
            $forceCfg = Join-Path $forceDir 'web.config'
            Set-Content -LiteralPath $forceCfg -Value '<configuration><system.web><compilation debug="false" /></system.web></configuration>' -Encoding UTF8
            $fMkRes = Invoke-ScriptProcess -ScriptPath $newMkScript -Arguments @('-WebConfigPath', $forceCfg, '-BackupDir', $forceBakMk, '-Force')
            $fMitRes = Invoke-ScriptProcess -ScriptPath $setMitScript -Arguments @('-WebConfigPath', $forceCfg, '-DisableUrlLinePragmas', '-AddAppSettingsSwitch', '-BackupDir', $forceBakMit, '-Force')
            [xml]$fDoc = Get-Content -LiteralPath $forceCfg -Raw -Encoding UTF8
            $fMkNode = $fDoc.SelectSingleNode('/configuration/system.web/machineKey[@validation="HMACSHA256"]')
            $fCompNode = $fDoc.SelectSingleNode('/configuration/system.web/compilation[@urlLinePragmas="false"]')
            $fBak1 = @(Get-ChildItem -LiteralPath $forceBakMk -Filter 'web.config.bak.*' -ErrorAction SilentlyContinue).Count
            $fBak2 = @(Get-ChildItem -LiteralPath $forceBakMit -Filter 'web.config.bak.*' -ErrorAction SilentlyContinue).Count
            $forceOk = ($fMkRes.ExitCode -eq 0 -and $fMitRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($fMkRes.Stderr) -and [string]::IsNullOrWhiteSpace($fMitRes.Stderr) -and $null -ne $fMkNode -and $null -ne $fCompNode -and $fBak1 -ge 1 -and $fBak2 -ge 1)
            Add-TestResult -Section $secR8 -Name 'RemediationFileForceUnattendedCliWorks' -Passed $forceOk -Detail ("MkExit=$($fMkRes.ExitCode), MitExit=$($fMitRes.ExitCode), Baks=$fBak1/$fBak2")
        }
        else {
            Add-TestResult -Section $secR8 -Name 'RemediationScriptsExist' -Passed $false -Detail 'Missing remediation scripts'
        }

        # --------------------------------------------------------------------
        # REG-9: Wave 1, Wave 2, D-19 & Link #29/#30 Triage Checks
        # --------------------------------------------------------------------
        $secR9 = 'Reg-Wave1AndLink29'
        # 9a: Clean lowercase default.aspx, pre-Dec-8 s.aspx, XML-commented [IO]/PageBuildProvider, and benign preStartInitList.web (System.Web.Optimization + App_Web_default + App_Web_uploads) stay Clear; bare GET /? stays Clear
        $w1Clean = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'W1CleanDef') -CreateHttpErr $true
        Set-Content -LiteralPath (Join-Path $w1Clean.WebRootDir 'default.aspx') -Value '<%@ Page Language="C#" %><html>clean</html>' -Encoding UTF8
        $sAspx = Join-Path $w1Clean.WebRootDir 's.aspx'
        Set-Content -LiteralPath $sAspx -Value '<%@ Page Language="C#" %><html>static</html>' -Encoding UTF8
        $preDec8 = [DateTime]::Parse('2025-01-01T00:00:00Z').ToUniversalTime()
        (Get-Item -LiteralPath $sAspx).CreationTimeUtc = $preDec8
        (Get-Item -LiteralPath $sAspx).LastWriteTimeUtc = $preDec8
        $w1CleanCfg = @"
<configuration>
  <!-- <appSettings><add key="AppContext.SetSwitch:Switch.System.[IO].UseLegacyPathHandling" value="false" /></appSettings> -->
  <system.web>
    <compilation debug="false">
      <!-- <buildProviders><add extension=".q7x" type="System.Web.Compilation.PageBuildProvider" /></buildProviders> -->
    </compilation>
    <httpRuntime targetFramework="4.8" />
  </system.web>
</configuration>
"@
        Set-Content -LiteralPath (Join-Path $w1Clean.WebRootDir 'web.config') -Value $w1CleanCfg -Encoding UTF8
        $benignPreStart = Join-Path $w1Clean.TempAspNetDir 'preStartInitList.web'
        Set-Content -LiteralPath $benignPreStart -Value "System.Web.Optimization`r`nApp_Web_default.aspx.abc123.dll`r`nApp_Web_uploads.aspx.cdcab7d2" -Encoding UTF8
        (Get-Item -LiteralPath $benignPreStart).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T12:00:00Z').ToUniversalTime()
        $bareQLog = Join-Path $w1Clean.IisSiteLogDir 'u_ex261210_bareq.log'
        Set-Content -LiteralPath $bareQLog -Value "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken`r`n2026-12-10 12:00:00 10.0.0.10 GET /? - 443 - 198.51.100.88 Mozilla/5.0 200 0 0 10" -Encoding UTF8
        (Get-Item -LiteralPath $bareQLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T12:01:00Z').ToUniversalTime()
        $w1SysWebArg = if (Test-Path -LiteralPath $realSysWeb) { $realSysWeb } else { $w1Clean.SysWebDir }
        $w1CleanJson = Join-Path $w1Clean.BaseDir 'w1clean.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $w1CleanJson,
            '-OverrideSystemWebPaths', $w1SysWebArg, '-OverrideIisLogDirs', $w1Clean.IisSiteLogDir,
            '-OverrideHttpErrDir', $w1Clean.HttpErrDir, '-OverrideTempAspNetDirs', $w1Clean.TempAspNetDir,
            '-OverrideTempDirs', $w1Clean.WinTempDir, '-OverrideWebRoots', $w1Clean.WebRootDir,
            '-OverrideApplicationHostConfig', $w1Clean.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $w1CleanJson) {
            $w1cChecks = Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $w1CleanJson -Raw -Encoding UTF8 | ConvertFrom-Json)
            $c01Clean = Get-CheckByPrefix -Checks $w1cChecks -Prefix '01'
            $c03Clean = Get-CheckByPrefix -Checks $w1cChecks -Prefix '03'
            $c06Clean = Get-CheckByPrefix -Checks $w1cChecks -Prefix '06'
            $c07Clean = Get-CheckByPrefix -Checks $w1cChecks -Prefix '07'
            Add-TestResult -Section $secR9 -Name 'XmlCommentedIoTypoIgnoredByCheck01' -Passed ($c01Clean.Why -notmatch 'Ineffective \[IO\]') -Detail ("Status=$($c01Clean.Status), Why=$($c01Clean.Why)")
            Add-TestResult -Section $secR9 -Name 'BareSlashQuestion200StaysClear' -Passed ($c03Clean.Status -eq 'Clear') -Detail ("Status=$($c03Clean.Status), Why=$($c03Clean.Why)")
            Add-TestResult -Section $secR9 -Name 'BenignPreStartInitListWebWithAppWebUploadsStaysClear' -Passed ($c06Clean.Status -eq 'Clear') -Detail ("Status=$($c06Clean.Status), Why=$($c06Clean.Why)")
            Add-TestResult -Section $secR9 -Name 'LowercaseDefaultPreDec8SAspxAndCommentedProviderStayClear' -Passed ($c07Clean.Status -eq 'Clear') -Detail ("Status=$($c07Clean.Status), Why=$($c07Clean.Why)")
        }

        # Standalone CreateObject in App_Web_*.dll without high-risk progid rates Probable (not Positive) (R2-L1)
        $rCreateObj = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'RCreateObj') -CreateHttpErr $true
        $coAspx = Join-Path $rCreateObj.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $coAspx -Value '<%@ Page Language="C#" %><html>co</html>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $rCreateObj.TempAspNetDir 'co.compiled') -Value "<preserve resultType=`"3`" virtualPath=`"/Default.aspx`" hash=`"1212`" filehash=`"3434`" assembly=`"App_Web_co.11223344`" type=`"ASP.co`"><filedeps><filedep name=`"$coAspx`" /></filedeps></preserve>" -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $rCreateObj.TempAspNetDir 'App_Web_co.11223344.dll') -Value 'MZ_DUMMY_CreateObject_Scripting_Dictionary' -Encoding ASCII
        $rCoJson = Join-Path $rCreateObj.BaseDir 'rco.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $rCoJson,
            '-OverrideSystemWebPaths', $rCreateObj.SysWebDir, '-OverrideIisLogDirs', $rCreateObj.IisSiteLogDir,
            '-OverrideHttpErrDir', $rCreateObj.HttpErrDir, '-OverrideTempAspNetDirs', $rCreateObj.TempAspNetDir,
            '-OverrideTempDirs', $rCreateObj.WinTempDir, '-OverrideWebRoots', $rCreateObj.WebRootDir,
            '-OverrideApplicationHostConfig', $rCreateObj.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $rCoJson) {
            $c06Co = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $rCoJson -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '06'
            Add-TestResult -Section $secR9 -Name 'StandaloneCreateObjectInAppWebDllRatesProbableNotPositive' -Passed ($c06Co.Status -eq 'Probable') -Detail ("Status=$($c06Co.Status), Why=$($c06Co.Why)")
        }

        # 9a-2 (D-05 + Wave 2): Check 01 rates Probable on urlLinePragmas="true", [IO] typo, and DoNotSanitizeCodeDomPragmaFileName=true even with patched System.Web.dll
        if (Test-Path -LiteralPath $realSysWeb) {
            foreach ($c01Case in @(
                @{ Name = 'UrlLinePragmasTrueRatesProbable'; Xml = '<configuration><system.web><compilation urlLinePragmas="true" /></system.web></configuration>'; MatchPat = 'urlLinePragmas' },
                @{ Name = 'IoBracketTypoRatesProbable'; Xml = '<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.[IO].UseLegacyPathHandling" value="false" /></appSettings></configuration>'; MatchPat = '\[IO\]' },
                @{ Name = 'DoNotSanitizePragmaRatesProbable'; Xml = '<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName" value="true" /></appSettings></configuration>'; MatchPat = 'DoNotSanitizeCodeDomPragmaFileName' }
            )) {
                $d05Dir = New-CommonFixtureTree -BaseDir (Join-Path $regRoot ("D05_" + $c01Case.Name)) -CreateHttpErr $true
                Set-Content -LiteralPath (Join-Path $d05Dir.WebRootDir 'web.config') -Value $c01Case.Xml -Encoding UTF8
                $d05Json = Join-Path $d05Dir.BaseDir 'd05.json'
                [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
                    '-SinceDate', '2026-12-08', '-JsonOutPath', $d05Json,
                    '-OverrideSystemWebPaths', $realSysWeb, '-OverrideIisLogDirs', $d05Dir.IisSiteLogDir,
                    '-OverrideHttpErrDir', $d05Dir.HttpErrDir, '-OverrideTempAspNetDirs', $d05Dir.TempAspNetDir,
                    '-OverrideTempDirs', $d05Dir.WinTempDir, '-OverrideWebRoots', $d05Dir.WebRootDir,
                    '-OverrideApplicationHostConfig', $d05Dir.AppHostPath,
                    '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
                ))
                if (Test-Path -LiteralPath $d05Json) {
                    $c01d05 = Get-CheckByPrefix -Checks (Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $d05Json -Raw -Encoding UTF8 | ConvertFrom-Json)) -Prefix '01'
                    Add-TestResult -Section $secR9 -Name ("Check01_" + $c01Case.Name) -Passed ($c01d05.Status -eq 'Probable' -and $c01d05.Why -match $c01Case.MatchPat) -Detail ("Status=$($c01d05.Status), Why=$($c01d05.Why)")
                }
            }
        }

        # 9b: Wave 1 & Wave 2 positives/probables (defauIt.aspx, .q7x + PageBuildProvider, preStartInitList.web, watchTowr DLL markers, SystemTemp + ProgramData\MSAgent, Services.wssecurity/x509cert, SharePoint CSharpCodeProvider, NemesIIS-Scan/1.0, X-Yk, U+201E/U+0085)
        $w1Hit = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'W1Hits') -CreateHttpErr $true
        $sysTempDir = Join-Path $regRoot 'SystemTemp'
        $msAgentDir = Join-Path (Join-Path $regRoot 'ProgramData') 'MSAgent'
        [void](New-Item -ItemType Directory -Path (Join-Path $sysTempDir 'nemesis_url') -Force)
        [void](New-Item -ItemType Directory -Path $msAgentDir -Force)
        Set-Content -LiteralPath (Join-Path (Join-Path $sysTempDir 'nemesis_url') 'main_12345.txt') -Value 'recon' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $msAgentDir 'msagent_stage.dat') -Value 'stage' -Encoding UTF8

        Set-Content -LiteralPath (Join-Path $w1Hit.TempAspNetDir 'preStartInitList.web') -Value "C:\Windows\Temp\yk_aio.dll`r`nApp_Web_malicious.dll" -Encoding UTF8
        $w1DefAspx = Join-Path $w1Hit.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $w1DefAspx -Value '<%@ Page Language="C#" %><html>home</html>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $w1Hit.TempAspNetDir 'watchtowr.compiled') -Value "<preserve resultType=`"3`" virtualPath=`"/Default.aspx`" hash=`"aaaa`" filehash=`"bbbb`" assembly=`"App_Web_watchtowr.dead1234`" type=`"ASP.wt`"><filedeps><filedep name=`"$w1DefAspx`" /></filedeps></preserve>" -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $w1Hit.TempAspNetDir 'App_Web_watchtowr.dead1234.dll') -Value 'MZ_DUMMY_PE_shared_sub_new__end_externalsource_' -Encoding ASCII

        Set-Content -LiteralPath (Join-Path $w1Hit.WebRootDir 'defauIt.aspx') -Value '<%@ Page Language="C#" %><html>homoglyph</html>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $w1Hit.WebRootDir 'handler.q7x') -Value '<%@ WebHandler Language="C#" %>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $w1Hit.WebRootDir 'web.config') -Value '<configuration><system.web><compilation><buildProviders><add extension=".q7x" type="System.Web.Compilation.PageBuildProvider" /></buildProviders></compilation></system.web></configuration>' -Encoding UTF8

        $w1W3c = @"
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
2026-12-10 15:00:00 10.0.0.10 POST /EWS/(X(A))/Services.wssecurity/x509cert - 443 - 198.51.100.70 Mozilla/5.0 200 0 0 20
2026-12-10 15:01:00 10.0.0.10 GET /app/page.aspx X-Trace-Id=Math.Pow(123,2) 443 - 198.51.100.71 Mozilla/5.0 200 0 0 15
2026-12-10 15:02:00 10.0.0.10 GET /static/app.js/../web.config - 443 - 198.51.100.72 Mozilla/5.0 200 0 0 12
2026-12-10 15:03:00 10.0.0.10 GET /_layouts/15/start.aspx CSharpCodeProvider 443 - 198.51.100.73 NemesIIS-Scan/1.0 200 0 0 11
2026-12-10 15:04:00 10.0.0.10 GET /app/page2.aspx X-Yk=AddHeader%E2%80%9E%u0085 443 - 198.51.100.74 Mozilla/5.0 200 0 0 14
2026-12-10 15:04:10 10.0.0.10 GET /Core_v1.aspx - 443 - 198.51.100.75 Mozilla/5.0 200 0 0 9
2026-12-10 15:04:20 10.0.0.10 GET /default_kohb.ashx - 443 - 198.51.100.76 Mozilla/5.0 200 0 0 9
"@
        $w1LogFile = Join-Path $w1Hit.IisSiteLogDir 'u_ex261210_w1.log'
        Set-Content -LiteralPath $w1LogFile -Value $w1W3c -Encoding UTF8
        (Get-Item -LiteralPath $w1LogFile).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T15:05:00Z').ToUniversalTime()

        $w1HitJson = Join-Path $w1Hit.BaseDir 'w1hits.json'
        [void](Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @(
            '-SinceDate', '2026-12-08', '-JsonOutPath', $w1HitJson,
            '-OverrideSystemWebPaths', $w1Hit.SysWebDir, '-OverrideIisLogDirs', $w1Hit.IisSiteLogDir,
            '-OverrideHttpErrDir', $w1Hit.HttpErrDir, '-OverrideTempAspNetDirs', $w1Hit.TempAspNetDir,
            '-OverrideTempDirs', ("{0},{1}" -f $sysTempDir, $msAgentDir), '-OverrideWebRoots', $w1Hit.WebRootDir,
            '-OverrideApplicationHostConfig', $w1Hit.AppHostPath,
            '-SkipEventLogs', '-SkipNetwork', '-SkipScheduledTasks'
        ))
        if (Test-Path -LiteralPath $w1HitJson) {
            $w1hChecks = Get-ChecksFromJson -JsonObj (Get-Content -LiteralPath $w1HitJson -Raw -Encoding UTF8 | ConvertFrom-Json)
            $c03w1 = Get-CheckByPrefix -Checks $w1hChecks -Prefix '03'
            $c05w1 = Get-CheckByPrefix -Checks $w1hChecks -Prefix '05'
            $c06w1 = Get-CheckByPrefix -Checks $w1hChecks -Prefix '06'
            $c07w1 = Get-CheckByPrefix -Checks $w1hChecks -Prefix '07'

            Add-TestResult -Section $secR9 -Name 'Check05FlagsSystemTempAndProgramDataMSAgent' -Passed ($c05w1.Status -eq 'Positive' -and ($c05w1.EvidenceItems | ConvertTo-Json -Depth 3 -Compress) -match 'nemesis_url|MSAgent') -Detail ("Status=$($c05w1.Status), Why=$($c05w1.Why)")
            Add-TestResult -Section $secR9 -Name 'Check06FlagsPreStartInitListWebAndWatchTowrDll' -Passed ($c06w1.Status -eq 'Positive' -and ($c06w1.EvidenceItems | ConvertTo-Json -Depth 4 -Compress) -match 'preStartInitList\.web' -and ($c06w1.EvidenceItems | ConvertTo-Json -Depth 4 -Compress) -match '_shared_sub_new_|_end_externalsource_') -Detail ("Status=$($c06w1.Status), Why=$($c06w1.Why)")
            Add-TestResult -Section $secR9 -Name 'Check07FlagsDefauItHomoglyphAndQ7xBuildProvider' -Passed ($c07w1.Status -eq 'Positive' -and $c07w1.Why -cmatch 'defauIt\.aspx|\.q7x') -Detail ("Status=$($c07w1.Status), Why=$($c07w1.Why)")

            $ev03Json = ($c03w1.EvidenceItems | ConvertTo-Json -Depth 4 -Compress)
            $hitWsSec = ($ev03Json -match 'Services\.wssecurity/x509cert')
            $hitXTrace = ($ev03Json -match 'X-Trace-Id')
            $hitStrippedJs = ($ev03Json -match '\.js/\.\.')
            $hitSharePoint = ($ev03Json -match '_layouts/15/')
            $hitXYk = ($ev03Json -match 'X-Yk')
            Add-TestResult -Section $secR9 -Name 'Check03FlagsWave1AndWave2Patterns' -Passed ($c03w1.Status -eq 'Positive' -and $hitWsSec -and $hitXTrace -and $hitStrippedJs -and $hitSharePoint -and $hitXYk) -Detail ("Status=$($c03w1.Status), WsSec=$hitWsSec, XTrace=$hitXTrace, JsDot=$hitStrippedJs, SP=$hitSharePoint, XYk=$hitXYk")

            $r3l1Hits = @($c03w1.EvidenceItems | Where-Object { $_.Tier -eq 'Tier1-NemesIIS' -and $_.Status -eq '200' -and $_.UriSnippet -match '(Core_v1\.aspx|default_kohb\.ashx)' })
            Add-TestResult -Section $secR9 -Name 'Check03FlagsR3L1CoreV1AndDefaultKohb' -Passed ($c03w1.Status -eq 'Positive' -and $r3l1Hits.Count -eq 2) -Detail ("R3L1Tier1Count=$($r3l1Hits.Count)")
        }

        # --------------------------------------------------------------------
        # REG-10 (G-T3..G-T8): Acquire Edge, Lock, CSV Formula, Malformed XML & Sidecar Hash
        # --------------------------------------------------------------------
        $secR10 = 'Reg-AcquireEdgeAndSafety'
        $acqEdge = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'AcqEdge') -CreateHttpErr $true

        # G-T4: Open-file locks (FileShare.ReadWrite succeeds; FileShare.None logs CollectionErrors with zero partial file)
        # Timestamp 16:05Z > big11mb.log 16:01Z so locked logs are evaluated before big11mb hits the 10 MB size cap
        $rwLockedLog = Join-Path $acqEdge.IisSiteLogDir 'u_ex261210_rwlocked.log'
        Set-Content -LiteralPath $rwLockedLog -Value "#Fields: date time s-ip cs-method cs-uri-stem sc-status`r`n2026-12-10 16:00:00 10.0.0.10 GET /ok 200" -Encoding UTF8
        (Get-Item -LiteralPath $rwLockedLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T16:05:00Z').ToUniversalTime()

        $noneLockedLog = Join-Path $acqEdge.IisSiteLogDir 'u_ex261210_nonelocked.log'
        Set-Content -LiteralPath $noneLockedLog -Value "#Fields: date time cs-method cs-uri-stem sc-status`r`n2026-12-10 16:00:00 GET /locked 200" -Encoding UTF8
        (Get-Item -LiteralPath $noneLockedLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T16:05:00Z').ToUniversalTime()

        # G-T3: 11 MB sparse log triggers SkippedMaxZipSizeMB when -MaxZipSizeMB 5 (clamped to 10 MB)
        $bigLog = Join-Path $acqEdge.IisSiteLogDir 'u_ex261210_big11mb.log'
        $fsBig = [System.IO.File]::Open($bigLog, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $fsBig.SetLength(11MB) } finally { $fsBig.Dispose() }
        (Get-Item -LiteralPath $bigLog).LastWriteTimeUtc = [DateTime]::Parse('2026-12-10T16:01:00Z').ToUniversalTime()

        # G-T5: CSV formula neutralization + embedded comma/quote round-trip
        $formulaShell = Join-Path $acqEdge.WebRootDir '=1+1_shell.aspx'
        Set-Content -LiteralPath $formulaShell -Value '<%@ Page Language="C#" %><% System.Diagnostics.Process.Start("cmd.exe","/c calc"); %>' -Encoding UTF8
        $edgeDefAspx = Join-Path $acqEdge.WebRootDir 'Default.aspx'
        Set-Content -LiteralPath $edgeDefAspx -Value '<%@ Page Language="C#" %><html>ok</html>' -Encoding UTF8
        $gt5Compiled = "<preserve resultType=`"3`" virtualPath=`"=HYPERLINK(&quot;http://example.invalid&quot;,&quot;click&quot;),&quot;&quot;test`" hash=`"abcd`" filehash=`"efgh`" assembly=`"App_Web_gt5`" type=`"ASP.gt5`"><filedeps><filedep name=`"$edgeDefAspx`" /></filedeps></preserve>"
        Set-Content -LiteralPath (Join-Path $acqEdge.TempAspNetDir 'gt5.compiled') -Value $gt5Compiled -Encoding UTF8

        # G-T6: Malformed unclosed XML with value-before-key appSettings secret canary
        $badXmlSecret = 'CANARY_BADXML_SECRET'
        $badXmlCfg = @"
<configuration>
  <appSettings>
    <add value="$badXmlSecret" key="Password" />
  </appSettings>
"@
        Set-Content -LiteralPath (Join-Path $acqEdge.WebRootDir 'web.config') -Value $badXmlCfg -Encoding UTF8

        $acqEdgeZip = Join-Path $acqEdge.AcquireOutDir 'edge_main.zip'
        $rwStream = [System.IO.File]::Open($rwLockedLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
        $noneStream = [System.IO.File]::Open($noneLockedLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try {
            $edgeAcqRes = Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments @(
                '-SinceDate', '2026-12-08', '-OutputRoot', $acqEdge.AcquireOutDir, '-ZipPath', $acqEdgeZip,
                '-MaxZipSizeMB', '5',
                '-OverrideIisLogDirs', $acqEdge.IisSiteLogDir, '-OverrideHttpErrDir', $acqEdge.HttpErrDir,
                '-OverrideTempAspNetDirs', $acqEdge.TempAspNetDir, '-OverrideTempDirs', $acqEdge.WinTempDir,
                '-OverrideWebRoots', $acqEdge.WebRootDir, '-OverrideApplicationHostConfig', $acqEdge.AppHostPath,
                '-SkipEventLogs'
            )
        }
        finally {
            $noneStream.Dispose()
            $rwStream.Dispose()
        }

        Add-TestResult -Section $secR10 -Name 'AcquireEdgeZeroStderrExit0' -Passed ($edgeAcqRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($edgeAcqRes.Stderr) -and (Test-Path -LiteralPath $acqEdgeZip)) -Detail ("Exit=$($edgeAcqRes.ExitCode)")

        if (Test-Path -LiteralPath $acqEdgeZip) {
            $edgeEntries = Get-ZipEntryNames -ZipPath $acqEdgeZip
            $statusCsvText = Get-ZipEntryText -ZipPath $acqEdgeZip -NormalizedEntryName 'manifest/CollectionStatus.csv'
            $errorsCsvText = Get-ZipEntryText -ZipPath $acqEdgeZip -NormalizedEntryName 'manifest/CollectionErrors.csv'
            $compCsvText = Get-ZipEntryText -ZipPath $acqEdgeZip -NormalizedEntryName 'temp_aspnet/CompiledFilesInventory.csv'
            $hashCsvText = Get-ZipEntryText -ZipPath $acqEdgeZip -NormalizedEntryName 'manifest/FileHashes.csv'

            $statusRows = @($statusCsvText | ConvertFrom-Csv)
            $errRows = @($errorsCsvText | ConvertFrom-Csv)
            $compRows = @($compCsvText | ConvertFrom-Csv)
            $hashRows = @($hashCsvText | ConvertFrom-Csv)

            # G-T3: SkippedMaxZipSizeMB
            $hasSizeSkip = (@($statusRows | Where-Object { $_.Status -eq 'SkippedMaxZipSizeMB' }).Count -ge 1)
            Add-TestResult -Section $secR10 -Name 'AcquireMaxZipSizeMBClampsAndRecordsSkipped' -Passed $hasSizeSkip -Detail ("SkippedMaxZipSizeMB=$hasSizeSkip")

            # G-T4: FileShare.ReadWrite copied & FileShare.None logged cleanly without partial file
            $rwCopied = (@($edgeEntries | Where-Object { $_ -like 'iis_logs/*u_ex261210_rwlocked.log' }).Count -eq 1)
            $noneAbsent = (@($edgeEntries | Where-Object { $_ -like '*u_ex261210_nonelocked.log' }).Count -eq 0) -and (@($hashRows | Where-Object { $_.RelativePath -like '*u_ex261210_nonelocked.log' }).Count -eq 0)
            $noneErrLogged = (@($errRows | Where-Object { $_.Target -like '*u_ex261210_nonelocked.log' }).Count -ge 1)
            Add-TestResult -Section $secR10 -Name 'AcquireFileShareReadWriteAndNoneLockHandling' -Passed ($rwCopied -and $noneAbsent -and $noneErrLogged) -Detail ("RwCopied=$rwCopied, NoneAbsent=$noneAbsent, NoneErrLogged=$noneErrLogged")

            # G-T5: CSV formula neutralization & quote/comma round-trip
            $gt5Row = $compRows | Where-Object { $_.Assembly -eq 'App_Web_gt5' } | Select-Object -First 1
            $vpNeutralized = ($null -ne $gt5Row -and $gt5Row.VirtualPath.StartsWith("'=HYPERLINK") -and $gt5Row.VirtualPath -match '""test')
            $statusCleanParse = ($statusRows.Count -ge 1) -and ($null -ne ($statusRows | Where-Object { $_.Category }))
            Add-TestResult -Section $secR10 -Name 'AcquireCsvFormulaNeutralizationAndRoundTrip' -Passed ($vpNeutralized -and $statusCleanParse) -Detail ("VP=$($gt5Row.VirtualPath)")

            # G-T6: Malformed XML withheld & zero canary secret inside zip
            $vBadXml = Test-ZipSecretsAndHashes -ZipPath $acqEdgeZip -ForbiddenSecrets @($badXmlSecret)
            $withheldRow = (@($statusRows | Where-Object { $_.Status -eq 'WithheldMalformedXmlSecret' }).Count -ge 1)
            Add-TestResult -Section $secR10 -Name 'AcquireMalformedXmlSecretWithheldAndZeroCanary' -Passed ($withheldRow -and $vBadXml.SecretHits.Count -eq 0) -Detail ("Withheld=$withheldRow, SecretHits=[$($vBadXml.SecretHits -join ',')]")

            # G-T7: .sha256 sidecar & stdout ZipSha256 match Get-FileHash
            $sidecarPath = "$acqEdgeZip.sha256"
            $actualZipSha = (Get-FileHash -LiteralPath $acqEdgeZip -Algorithm SHA256).Hash.ToLowerInvariant()
            $sidecarOk = $false
            if (Test-Path -LiteralPath $sidecarPath) {
                $scText = (Get-Content -LiteralPath $sidecarPath -Raw -Encoding UTF8).Trim()
                $sidecarOk = ($scText -match "^$actualZipSha\s+edge_main\.zip$")
            }
            $stdoutShaOk = ($edgeAcqRes.Stdout -match "ZipSha256\s*:\s*$actualZipSha")
            Add-TestResult -Section $secR10 -Name 'AcquireZipSha256SidecarAndStdoutMatch' -Passed ($sidecarOk -and $stdoutShaOk) -Detail ("SidecarOk=$sidecarOk, StdoutOk=$stdoutShaOk")
        }

        # G-T3b: Collision suffix (_1.zip), -Force overwrite, and -KeepStagingDir
        $collDir = New-CommonFixtureTree -BaseDir (Join-Path $regRoot 'AcqColl') -CreateHttpErr $true
        $collZip = Join-Path $collDir.AcquireOutDir 'target.zip'
        $collCommon = @(
            '-SinceDate', '2026-12-08', '-OutputRoot', $collDir.AcquireOutDir, '-ZipPath', $collZip,
            '-OverrideIisLogDirs', $collDir.IisSiteLogDir, '-OverrideHttpErrDir', $collDir.HttpErrDir,
            '-OverrideTempAspNetDirs', $collDir.TempAspNetDir, '-OverrideTempDirs', $collDir.WinTempDir,
            '-OverrideWebRoots', $collDir.WebRootDir, '-OverrideApplicationHostConfig', $collDir.AppHostPath,
            '-SkipEventLogs'
        )
        [void](Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments $collCommon)
        [void](Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments $collCommon)
        $collZip1 = Join-Path $collDir.AcquireOutDir 'target_1.zip'
        $collSuffixOk = (Test-Path -LiteralPath $collZip) -and (Test-Path -LiteralPath $collZip1)

        $preForceHash = (Get-FileHash -LiteralPath $collZip -Algorithm SHA256).Hash
        Set-Content -LiteralPath (Join-Path $collDir.WinTempDir 'force_marker.txt') -Value 'changed' -Encoding UTF8
        [void](Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments ($collCommon + @('-Force', '-KeepStagingDir')))
        $postForceHash = (Get-FileHash -LiteralPath $collZip -Algorithm SHA256).Hash
        $stagingDirsKept = @(Get-ChildItem -LiteralPath $collDir.AcquireOutDir -Directory -Filter 'NemesIIS_Acquire_*' -ErrorAction SilentlyContinue)
        Add-TestResult -Section $secR10 -Name 'AcquireCollisionSuffixForceAndKeepStagingDir' -Passed ($collSuffixOk -and ($preForceHash -ne $postForceHash) -and ($stagingDirsKept.Count -ge 1)) -Detail ("Collision=$collSuffixOk, ForceChanged=$($preForceHash -ne $postForceHash), KeptDirs=$($stagingDirsKept.Count)")

        # G-T3c & G-T8: Isolated Acquire harness for ZipPath-inside-staging rejection + Protect-EventMessageSecrets 4104 redaction/truncation
        $acqMockPath = Join-Path $regRoot 'MockAcquireHarness.ps1'
        $acqMockCode = @'
param([string]$AcquireScriptPath, [string]$OutRoot)
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AcquireScriptPath, [ref]$tokens, [ref]$errors)
$rawLines = Get-Content -LiteralPath $AcquireScriptPath -Encoding UTF8
$mainIdx = ($rawLines | Select-String -Pattern '^# Validate Inputs').LineNumber
$preambleParts = @($ast.EndBlock.Statements | Where-Object { $_.Extent.StartLineNumber -lt $mainIdx } | ForEach-Object { $_.Extent.Text })
. ([scriptblock]::Create(($preambleParts -join "`n")))

# G-T8: Protect-EventMessageSecrets with validationKey/Password + >512 char Event 4104
$scrubbed = $false
$msg4688 = 'cmd.exe /c echo validationKey=SUPERSECRETVALUE0123456789ABCDEF0123456789ABCDEF Password=EventPass99!'
$masked4688 = Protect-EventMessageSecrets -MessageText $msg4688 -EventId 4688 -ScrubbedFlag ([ref]$scrubbed)
$longScript = 'validationKey=SUPERSECRETVALUE0123456789ABCDEF0123456789ABCDEF; ' + ('A' * 540)
$masked4104 = Protect-EventMessageSecrets -MessageText $longScript -EventId 4104 -ScrubbedFlag ([ref]$scrubbed)
$gt8Ok = $scrubbed -and ($masked4688 -notmatch 'SUPERSECRETVALUE') -and ($masked4688 -notmatch 'EventPass99!') -and ($masked4688 -match '\[REDACTED-EVENT-SECRET\]') -and ($masked4688 -match '\[REDACTED\]') -and ($masked4104 -notmatch 'SUPERSECRETVALUE') -and ($masked4104 -match '\[REDACTED-EVENT-SECRET\]') -and ($masked4104 -match '\[TRUNCATED_4104_SHA256:[0-9a-f]{16}\]')

# G-T3c: Deterministic ZipPath-inside-staging rejection test (define Get-FixedAcquireDate in caller scope so param() remains first in wrapped script)
function Get-FixedAcquireDate { return [DateTime]::Parse('2026-12-13T12:00:00Z').ToUniversalTime() }
$fixedUtc = Get-FixedAcquireDate
$expectedStaging = Join-Path $OutRoot ("NemesIIS_Acquire_$($env:COMPUTERNAME)_" + $fixedUtc.ToString('yyyyMMdd_HHmmssZ'))
$insideZip = Join-Path $expectedStaging 'nested.zip'
$wrappedPath = Join-Path $OutRoot 'RunFixedGetDate.ps1'
$acqRaw = Get-Content -LiteralPath $AcquireScriptPath -Raw -Encoding UTF8
$acqRaw = $acqRaw -replace 'Get-Date', 'Get-FixedAcquireDate'
Set-Content -LiteralPath $wrappedPath -Value $acqRaw -Encoding UTF8
$outInside = & $wrappedPath -OutputRoot $OutRoot -ZipPath $insideZip -SkipEventLogs 2>&1 | Out-String
$insideExit = $LASTEXITCODE

[PSCustomObject]@{
    Gt8Ok      = $gt8Ok
    Masked4104 = $masked4104
    InsideExit = $insideExit
    InsideOut  = $outInside.Trim()
} | ConvertTo-Json -Depth 3
'@
        Set-Content -LiteralPath $acqMockPath -Value $acqMockCode -Encoding UTF8
        $acqMockOutDir = Join-Path $regRoot 'AcqMockOut'
        [void](New-Item -ItemType Directory -Path $acqMockOutDir -Force)
        $acqMockRes = Invoke-ScriptProcess -ScriptPath $acqMockPath -Arguments @('-AcquireScriptPath', $acquireScript, '-OutRoot', $acqMockOutDir)
        if ($acqMockRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($acqMockRes.Stdout)) {
            $amObj = $acqMockRes.Stdout | ConvertFrom-Json
            Add-TestResult -Section $secR10 -Name 'ProtectEventMessageSecretsRedactsAndTruncates4104' -Passed ([bool]$amObj.Gt8Ok) -Detail ("Masked=$($amObj.Masked4104)")
            Add-TestResult -Section $secR10 -Name 'AcquireRejectsZipPathInsideStagingDir' -Passed ($amObj.InsideExit -ne 0 -and $amObj.InsideOut -match 'must NOT be inside staging') -Detail ("Exit=$($amObj.InsideExit), Out=$($amObj.InsideOut)")
        }
        else {
            Add-TestResult -Section $secR10 -Name 'AcquireMockHarnessExecution' -Passed $false -Detail ("Exit=$($acqMockRes.ExitCode), Stderr=$($acqMockRes.Stderr)")
        }
    }
    finally {
        if (-not $KeepTemp -and (Test-Path -LiteralPath $regRoot)) {
            Remove-Item -LiteralPath $regRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================================================================
# SECTION 4: Docs & Repo Hygiene Checks
# ============================================================================
function Invoke-Section4RepoHygiene {
    $section = 'Repo-Hygiene'
    $auditLogPath = Join-Path (Join-Path $RepoRoot 'docs') 'RESEARCH_AUDIT_LOG.md'

    if (Test-Path -LiteralPath $auditLogPath) {
        $auditText = Get-Content -LiteralPath $auditLogPath -Raw -Encoding UTF8
        $expectedTokens = @(
            'Darkfibr3', 'huntress.com', 'ellishlomo', '0x534c', 'LandscapeThreat',
            'ridvanyagli', 'msftsecresponse', 'XBToshi', 'pwndefend.com', 'elastic.co',
            '0gtweet', 'ShanHolo', '_JohnHammond', '4ndr3w6', 'benpturner',
            'Kostastsale', 'slcyber.io', 'soroush.me', 'inversecos', 'MalwareBibleJP',
            'nemesiis.org', 'DFIR_Radar', 'pcmag.com', 'ncbrady', 'microsoft.com',
            'r3nzsec', 'TrustedSec', 'watchTowr', 'Lupovis'
        )
        $missingRefs = @($expectedTokens | Where-Object { $auditText.IndexOf($_, [System.StringComparison]::OrdinalIgnoreCase) -lt 0 })
        $rowMatches = [regex]::Matches($auditText, '(?m)^\|\s*\*{0,2}([1-9]|[12][0-9]|30)\*{0,2}\s*\|')
        $uniqueNums = @($rowMatches | ForEach-Object { [int]$_.Groups[1].Value } | Select-Object -Unique)
        $numberedRows = $uniqueNums.Count
        $hasStatuses = ($auditText -match '\b(Applied|Partially Applied|Discarded)\b')
        $auditOk = ($missingRefs.Count -eq 0 -and $numberedRows -ge 30 -and $hasStatuses)
        Add-TestResult -Section $section -Name 'ResearchAuditLog30Links' -Passed $auditOk -Detail ("NumberedRows=$numberedRows/30, MissingTokens=[$($missingRefs -join ', ')]")
    }
    else {
        Add-TestResult -Section $section -Name 'ResearchAuditLog30Links' -Passed $false -Detail "Missing $auditLogPath"
    }

    # Check zero em dashes (U+2014), en dashes (U+2013), or hype words across deliverable files
    $emDash = [string][char]0x2014
    $enDash = [string][char]0x2013
    $hypePattern = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('XGIoYnJlYWt0aHJvdWdoIGNydXNoZWR8amF3LWRyb3BwaW5nfHNtb2tpbmdccytndW58Z2FtZS1jaGFuZ2VyfGhlYWRsaW5lLXRpZXJ8cmV2b2x1dGlvbmFyeSlcYg=='))
    # Ensure exact pipe separator in decoded regex
    $hypePattern = $hypePattern -replace ' ', '|'
    $deliverableFiles = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.FullName -notmatch '[\\/]\.git[\\/]' -and
        $_.FullName -notmatch '[\\/]tests[\\/]'
    })
    $proseViolations = New-Object System.Collections.Generic.List[string]
    foreach ($df in $deliverableFiles) {
        $dTxt = Get-Content -LiteralPath $df.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ([string]::IsNullOrEmpty($dTxt)) { continue }
        if ($dTxt.Contains($emDash) -or $dTxt.Contains($enDash)) {
            $proseViolations.Add("$($df.Name):em/en-dash")
        }
        if ($dTxt -match $hypePattern) {
            $proseViolations.Add("$($df.Name):hype($($Matches[1]))")
        }
    }
    Add-TestResult -Section $section -Name 'ZeroDashesAndHypeWordsInDeliverables' -Passed ($proseViolations.Count -eq 0) -Detail ("Violations: [{0}]" -f ($proseViolations -join '; '))

    # Check zero staging artifacts (images, raw html, json) inside RepoRoot
    $disallowedFiles = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.FullName -notmatch '[\\/]\.git[\\/]' -and
        $_.Extension -in @('.png', '.jpg', '.jpeg', '.gif', '.webp', '.html', '.htm', '.json')
    })
    Add-TestResult -Section $section -Name 'NoStagingImagesHtmlOrJsonInRepo' -Passed ($disallowedFiles.Count -eq 0) -Detail ("Found: [{0}]" -f (($disallowedFiles | ForEach-Object { $_.Name }) -join ', '))

    $stagingDirs = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -Directory -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -like '*staging*'
    })
    Add-TestResult -Section $section -Name 'NoStagingDirsInRepo' -Passed ($stagingDirs.Count -eq 0) -Detail ("Found: [{0}]" -f (($stagingDirs | ForEach-Object { $_.FullName }) -join ', '))

    # Check zero hardcoded internal lab infra strings across all non-.git repo files
    $labPatterns = Get-ForbiddenLabPatterns
    $repoFiles = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.FullName -notmatch '[\\/]\.git[\\/]'
    })
    $infraLeaks = New-Object System.Collections.Generic.List[string]
    foreach ($rf in $repoFiles) {
        $txt = Get-Content -LiteralPath $rf.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ([string]::IsNullOrEmpty($txt)) { continue }
        foreach ($pat in $labPatterns) {
            if ($txt -match $pat) {
                $infraLeaks.Add(("{0} ({1})" -f $rf.Name, $pat))
            }
        }
    }
    Add-TestResult -Section $section -Name 'NoHardcodedLabInfrastructureStrings' -Passed ($infraLeaks.Count -eq 0) -Detail ("Leaks: [{0}]" -f ($infraLeaks -join '; '))
}

# ============================================================================
# LIVEHOST MODE: Execute Triage & Acquire Directly on Target Lab Host
# ============================================================================
function Invoke-LiveHostVerification {
    $section = "LiveHost-$TargetCase"
    $triageScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISTriage.ps1'
    $acquireScript = Join-Path (Join-Path $RepoRoot 'powershell') 'Invoke-NemesIISAcquire.ps1'

    if (-not (Test-Path -LiteralPath $triageScript) -or -not (Test-Path -LiteralPath $acquireScript)) {
        Add-TestResult -Section $section -Name 'ProductionScriptsExist' -Passed $false -Detail 'Missing PowerShell scripts'
        return
    }

    $liveRoot = Join-Path $env:TEMP ("NemesIIS_LiveVerify_{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    [void](New-Item -ItemType Directory -Path $liveRoot -Force)

    try {
        $jsonOut = Join-Path $liveRoot 'live_triage.json'
        $triageRes = Invoke-ScriptProcess -ScriptPath $triageScript -Arguments @('-SinceDate', '2026-12-08T00:00:00Z', '-JsonOutPath', $jsonOut) -TimeoutSeconds 240
        Add-TestResult -Section $section -Name 'LiveTriageZeroStderrAndExit0' -Passed ($triageRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($triageRes.Stderr)) -Detail ("Exit={0}, Stderr={1}" -f $triageRes.ExitCode, $triageRes.Stderr.Trim())

        if (Test-Path -LiteralPath $jsonOut) {
            $jsonObj = Get-Content -LiteralPath $jsonOut -Raw -Encoding UTF8 | ConvertFrom-Json
            $checks = Get-ChecksFromJson -JsonObj $jsonObj
            Add-TestResult -Section $section -Name 'LiveTriage8ChecksValidSchema' -Passed ($checks.Count -eq 8) -Detail ("Count={0}" -f $checks.Count)

            if ($TargetCase -eq 'Case1') {
                $bad = @($checks | Where-Object { $_.CheckId -notlike '01*' -and $_.Status -ne 'Clear' })
                Add-TestResult -Section $section -Name 'LiveCase1_Checks02to08Clear' -Passed ($bad.Count -eq 0) -Detail ("NonClear=[{0}]" -f (($bad | ForEach-Object { "$($_.CheckId):$($_.Status)" }) -join ', '))
            }
            elseif ($TargetCase -eq 'Case2') {
                $pos = @($checks | Where-Object { $_.Status -eq 'Positive' })
                $chk03 = Get-CheckByPrefix -Checks $checks -Prefix '03'
                Add-TestResult -Section $section -Name 'LiveCase2_ZeroPositiveFPAndHttpErrCoverage' -Passed ($pos.Count -eq 0 -and $null -ne $chk03 -and $chk03.Status -eq 'Clear') -Detail ("PosCount=$($pos.Count), Check03=$($chk03.Status)/$($chk03.Coverage)")
            }
            elseif ($TargetCase -eq 'Case3') {
                $chk03 = Get-CheckByPrefix -Checks $checks -Prefix '03'
                $chk06 = Get-CheckByPrefix -Checks $checks -Prefix '06'
                $chk05 = Get-CheckByPrefix -Checks $checks -Prefix '05'
                $chk07 = Get-CheckByPrefix -Checks $checks -Prefix '07'
                $chk08 = Get-CheckByPrefix -Checks $checks -Prefix '08'
                $ok = ($chk03.Status -eq 'Positive' -and $chk06.Status -eq 'Positive' -and
                       ($chk05.Status -in @('Probable', 'Positive')) -and
                       ($chk07.Status -in @('Probable', 'Positive')) -and
                       ($chk08.Status -in @('Probable', 'Positive')))
                Add-TestResult -Section $section -Name 'LiveCase3_ExpectedDetections' -Passed $ok -Detail ("03=$($chk03.Status) 05=$($chk05.Status) 06=$($chk06.Status) 07=$($chk07.Status) 08=$($chk08.Status)")
            }
        }
        else {
            Add-TestResult -Section $section -Name 'LiveTriageJsonCreated' -Passed $false -Detail 'Missing live_triage.json'
        }

        $acqOut = Join-Path $liveRoot 'AcquireOut'
        [void](New-Item -ItemType Directory -Path $acqOut -Force)
        $zipOut = Join-Path $acqOut 'live_acquire.zip'
        $acqRes = Invoke-ScriptProcess -ScriptPath $acquireScript -Arguments @('-SinceDate', '2026-12-08T00:00:00Z', '-OutputRoot', $acqOut, '-ZipPath', $zipOut) -TimeoutSeconds 240
        Add-TestResult -Section $section -Name 'LiveAcquireZeroStderrAndZipExists' -Passed ($acqRes.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($acqRes.Stderr) -and (Test-Path -LiteralPath $zipOut)) -Detail ("Exit={0}, Stderr={1}" -f $acqRes.ExitCode, $acqRes.Stderr.Trim())

        if (Test-Path -LiteralPath $zipOut) {
            $entries = Get-ZipEntryNames -ZipPath $zipOut
            $hasEvtx = (@($entries | Where-Object { $_ -like 'eventlogs/*.csv' }).Count -ge 1)
            $hasCompiled = ($entries -contains 'temp_aspnet/CompiledFilesInventory.csv')
            $hasHashes = ($entries -contains 'manifest/FileHashes.csv')
            $hasStatus = ($entries -contains 'manifest/CollectionStatus.csv')
            Add-TestResult -Section $section -Name 'LiveAcquireContainsRequiredBundles' -Passed ($hasEvtx -and $hasCompiled -and $hasHashes -and $hasStatus) -Detail ("EventLogs=$hasEvtx CompiledCsv=$hasCompiled Hashes=$hasHashes Status=$hasStatus")
        }
    }
    finally {
        if (-not $KeepTemp -and (Test-Path -LiteralPath $liveRoot)) {
            Remove-Item -LiteralPath $liveRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================
Write-Host ("=== NemesIIS IR Suite Verification (Mode: {0}, Repo: {1}) ===" -f $Mode, $RepoRoot)

Invoke-Section1AstChecks
Invoke-Section2KqlLint

if ($Mode -eq 'Offline') {
    Invoke-Section3OfflineFixtures
    Invoke-Section3RegressionFixtures
    Invoke-Section4RepoHygiene
}
else {
    Invoke-LiveHostVerification
}

$passedCount = @($script:Results | Where-Object { $_.Passed }).Count
$failedCount = @($script:Results | Where-Object { -not $_.Passed }).Count
$totalCount = $script:Results.Count

Write-Host ""
Write-Host ("=== Summary: {0}/{1} Passed, {2} Failed ===" -f $passedCount, $totalCount, $failedCount)

if ($ReportJsonPath) {
    $reportObj = [PSCustomObject]@{
        Mode        = $Mode
        TargetCase  = $TargetCase
        Timestamp   = ([DateTime]::UtcNow.ToString('o'))
        Passed      = $passedCount
        Failed      = $failedCount
        Total       = $totalCount
        Results     = @($script:Results)
    }
    $reportDir = Split-Path -Parent $ReportJsonPath
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        [void](New-Item -ItemType Directory -Path $reportDir -Force)
    }
    $reportObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportJsonPath -Encoding UTF8
}

if ($failedCount -gt 0) {
    exit 1
}
exit 0

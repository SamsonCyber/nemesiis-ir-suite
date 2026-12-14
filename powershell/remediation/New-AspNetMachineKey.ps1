<#
.SYNOPSIS
    Generates and optionally rotates ASP.NET <machineKey> elements following
    Microsoft CVE-2026-142748 (NemesIIS) post-compromise remediation guidance.

.DESCRIPTION
    Mutating remediation helper (strictly separated from read-only Triage and Acquire).
    Embeds Microsoft's Link #29 Generate-MachineKey cryptography helper (AES/HMACSHA256
    defaults with 64-byte CSPRNG validation key, InvariantCulture formatting, and explicit
    Dispose() cleanup), and optionally rotates <machineKey> inside a target web.config
    (or external configSource file, relative or absolute) via atomic write-validate-replace
    after creating a timestamped .bak backup under -WhatIf / -Confirm protection.

    IMPORTANT REMEDIATION ORDER:
      1. Dump w3wp.exe memory BEFORE AppPool recycle, patch, or reboot (if compromised).
      2. Install Dec 8 .NET + Dec 10 OOB OS updates and perform a full OS reboot.
      3. Rotate <machineKey> across all web farm nodes simultaneously.
      4. Test sign-in / ViewState postback and expect a transient Event 1316/4009 burst
         as old client cookies/ViewState payloads are invalidated.

    NON-INTERACTIVE / LIVE RESPONSE (Falcon RTR / Defender Live Response):
      This script sets ConfirmImpact='High'. Always test first with -WhatIf, then pass
      -Force (preferred when invoking via powershell.exe -File, avoiding PS 5.1 -Confirm:$false
      string-conversion issues) or -Confirm:$false during unattended Live Response execution.
      NEVER pass -EmitXml and -AllowSecretOutput in logged RTR sessions unless
      required for manual web-farm distribution, as raw keys would enter console logs.

.EXAMPLE
    .\New-AspNetMachineKey.ps1 -EmitXml
    Generates a new AES + HMACSHA256 <machineKey> element for manual deployment.
    (Do NOT run -EmitXml inside logged RTR transcripts unless manual paste is required.)

.EXAMPLE
    .\New-AspNetMachineKey.ps1 -WebConfigPath 'C:\inetpub\wwwroot\web.config' -WhatIf
    Previews timestamped backup and atomic XML rotation without modifying disk.

.EXAMPLE
    .\New-AspNetMachineKey.ps1 -WebConfigPath 'C:\inetpub\wwwroot\web.config' -Force
    Unattended Live Response / Falcon RTR / powershell.exe -File rotation (creates .bak, replaces atomically, prints redacted fingerprints only).
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('AES', 'DES', '3DES')]
    [string]$DecryptionAlgorithm = 'AES',

    [ValidateSet('MD5', 'SHA1', 'HMACSHA256', 'HMACSHA384', 'HMACSHA512')]
    [string]$ValidationAlgorithm = 'HMACSHA256',

    [string]$WebConfigPath = '',

    [string]$BackupDir = '',

    [switch]$EmitXml,

    [switch]$AllowSecretOutput,

    [switch]$RedactOutput,

    [switch]$AllowWeakAlgorithms,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
if ($Force) {
    $ConfirmPreference = 'None'
}

function Get-RedactedKeyFingerprint {
    <#
    .SYNOPSIS
        Computes a non-reversible 12-hex-char SHA-256 fingerprint so rotated key
        material is never printed accidentally into RTR, EDR, or terminal logs.
    #>
    param([string]$SecretValue)
    if ([string]::IsNullOrWhiteSpace($SecretValue)) { return '[UNSET]' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($SecretValue.Trim())
        $hex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
        return "[REDACTED-SHA256:$($hex.Substring(0, 12))]"
    } finally {
        $sha.Dispose()
    }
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
        # 1. Write new XML to a sibling temp file with UTF-8 (no BOM) so live target is never truncated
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

        # 2. Re-load and validate the serialized temp file as XML before touching the live config
        [xml]$validated = Get-Content -LiteralPath $tmpPath -Raw -Encoding UTF8 -ErrorAction Stop
        if ($null -eq $validated -or $null -eq $validated.DocumentElement) {
            throw 'Serialized temporary XML file failed validation.'
        }

        # 3. Create timestamped backup before replacing the live target
        Copy-Item -LiteralPath $TargetPath -Destination $BackupPath -Force -ErrorAction Stop

        # 4. Atomically replace live target with brief transient-lock retry (handles AV/indexer handles) + backup restore on failure
        $replaced = $false
        $lastReplaceErr = $null
        foreach ($delayMs in @(50, 150, 300)) {
            try {
                [System.IO.File]::Replace($tmpPath, $TargetPath, $null, $true)
                $replaced = $true
                break
            } catch {
                $lastReplaceErr = $_
                Start-Sleep -Milliseconds $delayMs
            }
        }
        if (-not $replaced) {
            try {
                Move-Item -LiteralPath $tmpPath -Destination $TargetPath -Force -ErrorAction Stop
            } catch {
                # Restore from backup immediately if replacement failed partway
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

function Generate-MachineKey {
    <#
    .SYNOPSIS
        Microsoft Link #29 Generate-MachineKey helper (CVE-2026-142748_GenerateKeys.ps1).
        Uses CSPRNG 64-byte validation keys, CultureInfo.InvariantCulture formatting,
        and deterministic Dispose() cleanup. Does not modify IIS on its own.
    #>
    [CmdletBinding()]
    param (
        [ValidateSet('AES', 'DES', '3DES')]
        [string]$decryptionAlgorithm = 'AES',
        [ValidateSet('MD5', 'SHA1', 'HMACSHA256', 'HMACSHA384', 'HMACSHA512')]
        [string]$validationAlgorithm = 'HMACSHA256'
    )
    process {
        $ErrorActionPreference = 'Stop'
        # Convert raw random key bytes to uppercase invariant hex per ASP.NET web.config expectations
        function BinaryToHex {
            param([byte[]]$bytes)
            $builder = New-Object System.Text.StringBuilder
            foreach ($b in $bytes) {
                [void]$builder.AppendFormat(
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    '{0:X2}', $b)
            }
            $builder.ToString()
        }

        # Select symmetric decryption provider and generate key bytes
        switch ($decryptionAlgorithm) {
            'AES'  { $decryptionObject = New-Object System.Security.Cryptography.AesCryptoServiceProvider }
            'DES'  { $decryptionObject = New-Object System.Security.Cryptography.DESCryptoServiceProvider }
            '3DES' { $decryptionObject = New-Object System.Security.Cryptography.TripleDESCryptoServiceProvider }
        }
        try {
            $decryptionObject.GenerateKey()
            $decryptionKey = BinaryToHex $decryptionObject.Key
        } finally {
            $decryptionObject.Dispose()
        }

        # Select HMAC validation provider; generate 64 random bytes via CSPRNG
        switch ($validationAlgorithm) {
            'MD5'        { $validationObject = New-Object System.Security.Cryptography.HMACMD5 }
            'SHA1'       { $validationObject = New-Object System.Security.Cryptography.HMACSHA1 }
            'HMACSHA256' { $validationObject = New-Object System.Security.Cryptography.HMACSHA256 }
            'HMACSHA384' { $validationObject = New-Object System.Security.Cryptography.HMACSHA384 }
            'HMACSHA512' { $validationObject = New-Object System.Security.Cryptography.HMACSHA512 }
        }
        $random = $null
        try {
            # Use 64 bytes: some HMAC constructors default to longer or mismatched sizes
            $validationBytes = New-Object byte[] 64
            $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            $random.GetBytes($validationBytes)
            $validationObject.Key = $validationBytes
            $validationKey = BinaryToHex $validationObject.Key
        } finally {
            if ($null -ne $random) { $random.Dispose() }
            $validationObject.Dispose()
        }

        $template = '<machineKey decryption="{0}" decryptionKey="{1}" ' +
                    'validation="{2}" validationKey="{3}" />'
        [string]::Format(
            [System.Globalization.CultureInfo]::InvariantCulture,
            $template, $decryptionAlgorithm.ToUpperInvariant(), $decryptionKey,
            $validationAlgorithm.ToUpperInvariant(), $validationKey)
    }
}

function Invoke-RotateWebConfigMachineKey {
    <#
    .SYNOPSIS
        Resolves inline <machineKey> or external configSource (relative or absolute),
        backs up the target file, and atomically updates <machineKey> under -WhatIf protection.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string]$ConfigPath,
        [string]$BackupDirectory,
        [string]$DecryptionAlg,
        [string]$ValidationAlg,
        [string]$DecryptionKey,
        [string]$ValidationKey
    )

    # Validate target config path exists and is a readable XML file before mutating anything
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Success = $false; Message = "Target config file not found: $ConfigPath"; BackupPath = '' }
    }

    try {
        [xml]$doc = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ Success = $false; Message = "Failed to parse XML at '$ConfigPath': $($_.Exception.Message)"; BackupPath = '' }
    }

    $configNode = $doc.SelectSingleNode('/configuration')
    if ($null -eq $configNode) {
        return [PSCustomObject]@{ Success = $false; Message = "XML missing root <configuration> node: $ConfigPath"; BackupPath = '' }
    }

    # Ensure <system.web> exists
    $sysWeb = $configNode.SelectSingleNode('system.web')
    if ($null -eq $sysWeb) {
        $sysWeb = $doc.CreateElement('system.web')
        [void]$configNode.AppendChild($sysWeb)
    }

    # Check if <machineKey configSource="..."/> redirects to an external XML file (supports both relative & rooted paths)
    $mkNode = $sysWeb.SelectSingleNode('machineKey')
    $targetFile = $ConfigPath
    $targetDoc = $doc
    $targetMkNode = $mkNode

    if ($null -ne $mkNode -and $mkNode.HasAttribute('configSource')) {
        $relSrc = $mkNode.GetAttribute('configSource')
        $resolvedSrc = if ([System.IO.Path]::IsPathRooted($relSrc)) {
            $relSrc
        } else {
            Join-Path (Split-Path -Parent $ConfigPath) $relSrc
        }
        if (-not (Test-Path -LiteralPath $resolvedSrc -PathType Leaf -ErrorAction SilentlyContinue)) {
            return [PSCustomObject]@{ Success = $false; Message = "External <machineKey configSource='$relSrc'/> not found at $resolvedSrc"; BackupPath = '' }
        }
        try {
            [xml]$extDoc = Get-Content -LiteralPath $resolvedSrc -Raw -Encoding UTF8 -ErrorAction Stop
            $extMk = $extDoc.SelectSingleNode('/machineKey')
            if ($null -eq $extMk) {
                return [PSCustomObject]@{ Success = $false; Message = "External configSource file missing root <machineKey> node: $resolvedSrc"; BackupPath = '' }
            }
            $targetFile = $resolvedSrc
            $targetDoc = $extDoc
            $targetMkNode = $extMk
        } catch {
            return [PSCustomObject]@{ Success = $false; Message = "Failed to parse external configSource XML '$resolvedSrc': $($_.Exception.Message)"; BackupPath = '' }
        }
    } elseif ($null -eq $mkNode) {
        $targetMkNode = $doc.CreateElement('machineKey')
        [void]$sysWeb.AppendChild($targetMkNode)
    }

    # Replace attributes atomically with explicit algorithm/key values (no AutoGenerate)
    $targetMkNode.SetAttribute('decryption', $DecryptionAlg.ToUpperInvariant())
    $targetMkNode.SetAttribute('decryptionKey', $DecryptionKey)
    $targetMkNode.SetAttribute('validation', $ValidationAlg.ToUpperInvariant())
    $targetMkNode.SetAttribute('validationKey', $ValidationKey)

    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $destBackupDir = if ([string]::IsNullOrWhiteSpace($BackupDirectory)) { Split-Path -Parent $targetFile } else { $BackupDirectory }
    $backupPath = Join-Path $destBackupDir ("$(Split-Path -Leaf $targetFile).bak.$stamp")

    if ($PSCmdlet.ShouldProcess($targetFile, "Backup to '$backupPath' and atomically rotate <machineKey> ($DecryptionAlg / $ValidationAlg)")) {
        try {
            if (-not (Test-Path -LiteralPath $destBackupDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $destBackupDir -Force -ErrorAction Stop | Out-Null
            }
            Save-XmlDocumentAtomic -Document $targetDoc -TargetPath $targetFile -BackupPath $backupPath
            return [PSCustomObject]@{ Success = $true; Message = "Rotated <machineKey> atomically in '$targetFile'."; BackupPath = $backupPath; TargetFile = $targetFile }
        } catch {
            return [PSCustomObject]@{ Success = $false; Message = "Failed atomic rotation for '$targetFile': $($_.Exception.Message)"; BackupPath = $backupPath; TargetFile = $targetFile }
        }
    }

    return [PSCustomObject]@{ Success = $true; Message = "WhatIf: would backup '$targetFile' to '$backupPath' and atomically rotate <machineKey>."; BackupPath = $backupPath; TargetFile = $targetFile }
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------
# Enforce explicit opt-in before permitting legacy weak decryption/validation algorithms
$weakDec = ($DecryptionAlgorithm -in @('DES', '3DES'))
$weakVal = ($ValidationAlgorithm -in @('MD5', 'SHA1'))
if ($weakDec -or $weakVal) {
    if (-not $AllowWeakAlgorithms) {
        Write-Output "[ERROR] Weak algorithm requested (decryption=$DecryptionAlgorithm, validation=$ValidationAlgorithm). Microsoft guidance recommends AES + HMACSHA256 for post-compromise rotation. Pass -AllowWeakAlgorithms only if a legacy application explicitly requires DES/3DES/MD5/SHA1."
        exit 1
    }
    Write-Output "[WARNING] Weak algorithm explicitly enabled via -AllowWeakAlgorithms (decryption=$DecryptionAlgorithm, validation=$ValidationAlgorithm). Prefer AES + HMACSHA256."
}

$generatedXml = ''
try {
    $generatedXml = Generate-MachineKey -decryptionAlgorithm $DecryptionAlgorithm -validationAlgorithm $ValidationAlgorithm
} catch {
    Write-Output "[ERROR] Failed generating machineKey: $($_.Exception.Message)"
    exit 1
}

# Parse generated key values cleanly for redacted fingerprint reporting or XML deployment
$decKey = ''
$valKey = ''
if ($generatedXml -match 'decryptionKey="([^"]+)"') { $decKey = $Matches[1] }
if ($generatedXml -match 'validationKey="([^"]+)"') { $valKey = $Matches[1] }

$decFp = Get-RedactedKeyFingerprint -SecretValue $decKey
$valFp = Get-RedactedKeyFingerprint -SecretValue $valKey

if (-not [string]::IsNullOrWhiteSpace($WebConfigPath)) {
    # Derive boolean Confirm switch from current ConfirmPreference (handles -Force cleanly).
    $useConfirm = ($ConfirmPreference -ne [System.Management.Automation.ConfirmImpact]::None)
    $rotRes = Invoke-RotateWebConfigMachineKey -ConfigPath $WebConfigPath -BackupDirectory $BackupDir `
        -DecryptionAlg $DecryptionAlgorithm -ValidationAlg $ValidationAlgorithm `
        -DecryptionKey $decKey -ValidationKey $valKey -WhatIf:$WhatIfPreference -Confirm:$useConfirm

    if (-not $rotRes.Success) {
        Write-Output "[ERROR] $($rotRes.Message)"
        exit 1
    }

    Write-Output "=== NemesIIS <machineKey> Rotation ==="
    Write-Output "Result       : $($rotRes.Message)"
    Write-Output "Backup       : $($rotRes.BackupPath)"
    Write-Output "Algorithms   : decryption=$DecryptionAlgorithm validation=$ValidationAlgorithm"
    Write-Output "Fingerprints : decryptionKey=$decFp validationKey=$valFp"
    Write-Output "NextSteps    : Deploy the SAME keys to any peer web-farm nodes, recycle AppPools/IIS, test sign-in/postback, and expect a transient Event 1316/4009 burst from invalidated ViewState/cookies."
    if ($EmitXml -and -not $RedactOutput) {
        if ($AllowSecretOutput) {
            Write-Output "[WARNING] Raw XML emitted via -EmitXml -AllowSecretOutput (purge console transcript if collected via RTR):"
            Write-Output "XML          : $generatedXml"
        } else {
            Write-Output "[WARNING] Raw XML suppressed during -WebConfigPath rotation; pass -EmitXml -AllowSecretOutput explicitly if raw XML stdout output is required."
        }
    }
} else {
    if ($RedactOutput -or -not $EmitXml) {
        Write-Output "=== NemesIIS <machineKey> Generated (Redacted) ==="
        Write-Output "Algorithms   : decryption=$DecryptionAlgorithm validation=$ValidationAlgorithm"
        Write-Output "Fingerprints : decryptionKey=$decFp validationKey=$valFp"
        Write-Output "Note         : Pass -EmitXml to print raw XML for manual farm paste (avoid in RTR logs), or -WebConfigPath <path> -Force to rotate in-place (with .bak backup)."
    } else {
        Write-Output $generatedXml
    }
}

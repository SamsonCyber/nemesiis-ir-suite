<#
.SYNOPSIS
    Generates cryptographically random ASP.NET <machineKey> values and optionally rotates them
    atomically inside web.config (or external configSource XML) after CVE-2026-142748 patching.

.DESCRIPTION
    OPT-IN MUTATING REMEDIATION SCRIPT (strictly separated from read-only Triage and Acquire).
    Follows Microsoft CVE-2026-142748 (NemesIIS) post-compromise remediation guidance using
    Microsoft's Link #29 Generate-MachineKey cryptography pattern (AES + HMACSHA256 defaults,
    64-byte CSPRNG validation key, InvariantCulture hex formatting, deterministic Dispose()).

    WHY THIS SCRIPT MUST ONLY RUN AFTER MEMORY DUMP, PATCHING, AND FULL OS REBOOT:
      1. If a server shows compromise indicators, capture w3wp.exe memory FIRST before touching
         web.config (editing web.config triggers an AppDomain restart that destroys in-memory
         NemesIIS / YK_AIO / memshell artifacts).
      2. Rotating <machineKey> BEFORE installing the Dec 8 .NET + Dec 10 OOB OS patches and
         performing a full OS reboot lets an unpatched attacker simply re-exploit the host and
         steal the brand-new keys immediately.
      3. On multi-node IIS web farms, deploy the SAME rotated keys across every node together,
         recycle AppPools, test sign-in/ViewState postbacks, and expect a brief burst of Event
         1316 / 4009 entries as old browser cookies and ViewState payloads expire.

    Step-by-step walkthrough of what this script reads and writes:
      1. Checks whether weak legacy algorithms (DES, 3DES, MD5, SHA1) were requested and refuses
         unless -AllowWeakAlgorithms is explicitly passed.
      2. Generates cryptographically random decryptionKey and 64-byte validationKey bytes with
         built-in .NET CSPRNG providers and computes non-reversible 12-char SHA-256 fingerprints
         so raw keys are never leaked to console/RTR transcripts by accident.
      3. When -WebConfigPath is omitted: writes NOTHING to disk; prints redacted SHA-256
         fingerprints (or raw XML only when -EmitXml is passed without -RedactOutput).
      4. When -WebConfigPath is supplied: reads and parses web.config as XML, follows any
         <machineKey configSource="..."/> redirect (relative or absolute), writes the updated
         XML to a sibling .tmp file, re-parses the .tmp file on disk to prove valid XML, saves
         a UTC-timestamped .bak backup (<file>.bak.<UTC>) before touching the live file, and
         atomically replaces the target via [System.IO.File]::Replace (with retry + automatic
         rollback from .bak if replacement fails).

    -WhatIf Preview vs -Force Unattended Live Response / PS 5.1 -File Mode:
      - This script sets ConfirmImpact='High'. Always preview changes first with -WhatIf.
      - For unattended Defender Live Response, CrowdStrike Falcon RTR, or `powershell.exe -File`
        invocations, pass -Force (sets $ConfirmPreference='None' cleanly, avoiding Windows
        PowerShell 5.1's string-conversion pitfall with `-Confirm:$false` over `-File`).

    Security & EDR/AV Safety:
      - Secret protection: during -WebConfigPath rotation, raw keys are NEVER printed to stdout
        unless BOTH -EmitXml AND -AllowSecretOutput are explicitly passed (avoid in logged RTR).
      - Atomic write-validate-replace safety: never truncates live web.config directly; always
        validates XML on disk and creates a timestamped .bak backup before replacement.
      - Transient AV/indexer lock retry: retries [System.IO.File]::Replace three times (50/150/300 ms)
        and restores from .bak if replacement fails.
      - Zero outbound network calls, zero external PowerShell modules, and zero IIS service restarts
        initiated by the script itself (Note: IIS automatically recycles the AppDomain when web.config changes).

.PARAMETER DecryptionAlgorithm
    Symmetric encryption algorithm for <machineKey decryption="...">. Allowed: AES (recommended),
    DES, 3DES. Legacy DES/3DES are blocked unless -AllowWeakAlgorithms is also passed. Default: 'AES'.

.PARAMETER ValidationAlgorithm
    HMAC validation algorithm for <machineKey validation="...">. Allowed: HMACSHA256 (recommended),
    HMACSHA384, HMACSHA512, MD5, SHA1. Legacy MD5/SHA1 require -AllowWeakAlgorithms. Default: 'HMACSHA256'.

.PARAMETER WebConfigPath
    Optional path to a target ASP.NET web.config file to rotate in place. If <machineKey> uses
    configSource="...", the external XML file is backed up and rotated automatically instead of
    corrupting the reference element. When omitted, no files on disk are modified.

.PARAMETER BackupDir
    Optional directory where the timestamped .bak backup file is saved before replacing the target
    config. When omitted, the .bak file is written alongside the target config file.

.PARAMETER EmitXml
    Outputs the full <machineKey ... /> XML element. In standalone mode (no -WebConfigPath), prints
    raw XML for manual web-farm deployment. With -WebConfigPath, raw XML is still suppressed unless
    -AllowSecretOutput is also passed. Never use inside logged RTR sessions unless necessary.

.PARAMETER AllowSecretOutput
    Explicit second opt-in required alongside -EmitXml when -WebConfigPath is used, acknowledging
    that raw cryptographic key material will be printed to stdout/console transcripts.

.PARAMETER RedactOutput
    Forces redacted SHA-256 fingerprint output even if -EmitXml was passed.

.PARAMETER AllowWeakAlgorithms
    Explicit opt-in required to generate legacy DES, 3DES, MD5, or SHA1 keys for older apps that
    cannot run AES + HMACSHA256.

.PARAMETER Force
    Suppresses High-impact interactive confirmation prompts by setting $ConfirmPreference = 'None'.
    Preferred over -Confirm:$false for unattended Live Response, Falcon RTR, and powershell.exe -File.

.EXAMPLE
    # Microsoft Defender for Endpoint Live Response (preview first with -WhatIf, then apply with -Force):
    run New-AspNetMachineKey.ps1 -parameters "-WebConfigPath C:\inetpub\wwwroot\web.config -WhatIf"
    run New-AspNetMachineKey.ps1 -parameters "-WebConfigPath C:\inetpub\wwwroot\web.config -Force"

.EXAMPLE
    # CrowdStrike Falcon RTR (unattended atomic rotation, prints redacted SHA-256 fingerprints only):
    runscript -CloudFile="New-AspNetMachineKey.ps1" -CommandLine="-WebConfigPath C:\inetpub\wwwroot\web.config -Force"

.EXAMPLE
    # Local elevated PowerShell (generate raw XML for manual multi-node web-farm deployment):
    .\New-AspNetMachineKey.ps1 -EmitXml

.EXAMPLE
    # Local elevated PowerShell (preview in-place rotation without touching disk):
    .\New-AspNetMachineKey.ps1 -WebConfigPath 'C:\inetpub\wwwroot\web.config' -WhatIf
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

# Enforce strict variable/property checking and clean non-interactive console output.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Why: Setting ConfirmPreference='None' under -Force avoids hanging unattended RTR/Live Response runs
# and sidesteps PS 5.1 powershell.exe -File parameter-binding bugs with -Confirm:$false.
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
    # Return a clear marker instead of hashing empty/missing key values.
    if ([string]::IsNullOrWhiteSpace($SecretValue)) { return '[UNSET]' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        # Hash the UTF-8 secret and keep only the first 12 hex chars for safe cross-node verification.
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($SecretValue.Trim())
        $hex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
        return "[REDACTED-SHA256:$($hex.Substring(0, 12))]"
    } finally {
        # Release the SHA256 provider deterministically in PowerShell 5.1.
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

    # Place the temporary file in the same directory/volume as TargetPath so File.Replace stays atomic.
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
        # Fallback if File.Replace fails (e.g., unusual filesystem filter): move over target or roll back to .bak.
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
        # Always clean up the sibling temp file if anything aborted before atomic replacement.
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

        # Format the final ASP.NET <machineKey /> XML element using InvariantCulture (no locale issues).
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

    # Parse web.config as XML; abort cleanly if the existing file is unreadable or malformed.
    try {
        [xml]$doc = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ Success = $false; Message = "Failed to parse XML at '$ConfigPath': $($_.Exception.Message)"; BackupPath = '' }
    }

    # Verify the root <configuration> node exists so we never corrupt a non-ASP.NET XML file.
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
    # Why: ASP.NET forbids adding attributes to a node that specifies configSource; we must edit the external file instead.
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
        # Load and validate the external configSource XML document (must have root <machineKey>).
        try {
            [xml]$extDoc = Get-Content -LiteralPath $resolvedSrc -Raw -Encoding UTF8 -ErrorAction Stop
            $extMk = $extDoc.SelectSingleNode('/machineKey')
            if ($null -eq $extMk) {
                return [PSCustomObject]@{ Success = $false; Message = "External configSource file missing root <machineKey> node: $resolvedSrc"; BackupPath = '' }
            }
            # Switch atomic write target to the external configSource file rather than web.config.
            $targetFile = $resolvedSrc
            $targetDoc = $extDoc
            $targetMkNode = $extMk
        } catch {
            return [PSCustomObject]@{ Success = $false; Message = "Failed to parse external configSource XML '$resolvedSrc': $($_.Exception.Message)"; BackupPath = '' }
        }
    } elseif ($null -eq $mkNode) {
        # Create a new <machineKey /> node under <system.web> when none is configured yet.
        $targetMkNode = $doc.CreateElement('machineKey')
        [void]$sysWeb.AppendChild($targetMkNode)
    }

    # Replace attributes atomically with explicit algorithm/key values (no AutoGenerate)
    $targetMkNode.SetAttribute('decryption', $DecryptionAlg.ToUpperInvariant())
    $targetMkNode.SetAttribute('decryptionKey', $DecryptionKey)
    $targetMkNode.SetAttribute('validation', $ValidationAlg.ToUpperInvariant())
    $targetMkNode.SetAttribute('validationKey', $ValidationKey)

    # Build the UTC-timestamped .bak path (in -BackupDir if specified, else next to the target file).
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $destBackupDir = if ([string]::IsNullOrWhiteSpace($BackupDirectory)) { Split-Path -Parent $targetFile } else { $BackupDirectory }
    $baseBackupPath = Join-Path $destBackupDir ("$(Split-Path -Leaf $targetFile).bak.$stamp")
    $backupPath = $baseBackupPath
    # Guard against same-second rotations overwriting an earlier pre-rotation backup containing original keys.
    $bakIdx = 1
    while (Test-Path -LiteralPath $backupPath -ErrorAction SilentlyContinue) {
        $backupPath = "$baseBackupPath.$bakIdx"
        $bakIdx++
    }

    # Guard the actual disk write with PowerShell's native ShouldProcess (-WhatIf / -Confirm / -Force).
    if ($PSCmdlet.ShouldProcess($targetFile, "Backup to '$backupPath' and atomically rotate <machineKey> ($DecryptionAlg / $ValidationAlg)")) {
        try {
            if (-not (Test-Path -LiteralPath $destBackupDir -ErrorAction SilentlyContinue)) {
                New-Item -ItemType Directory -Path $destBackupDir -Force -ErrorAction Stop | Out-Null
            }
            # Perform atomic temp-write + XML validation + .bak backup + replacement.
            Save-XmlDocumentAtomic -Document $targetDoc -TargetPath $targetFile -BackupPath $backupPath
            return [PSCustomObject]@{ Success = $true; Message = "Rotated <machineKey> atomically in '$targetFile'."; BackupPath = $backupPath; TargetFile = $targetFile }
        } catch {
            return [PSCustomObject]@{ Success = $false; Message = "Failed atomic rotation for '$targetFile': $($_.Exception.Message)"; BackupPath = $backupPath; TargetFile = $targetFile }
        }
    }

    # When -WhatIf is active (or user declines confirmation), report the planned action without modifying disk.
    return [PSCustomObject]@{ Success = $true; Message = "WhatIf: would backup '$targetFile' to '$backupPath' and atomically rotate <machineKey>."; BackupPath = $backupPath; TargetFile = $targetFile }
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------
# Step 1: Enforce explicit opt-in before permitting legacy weak decryption/validation algorithms
$weakDec = ($DecryptionAlgorithm -in @('DES', '3DES'))
$weakVal = ($ValidationAlgorithm -in @('MD5', 'SHA1'))
if ($weakDec -or $weakVal) {
    if (-not $AllowWeakAlgorithms) {
        Write-Output "[ERROR] Weak algorithm requested (decryption=$DecryptionAlgorithm, validation=$ValidationAlgorithm). Microsoft guidance recommends AES + HMACSHA256 for post-compromise rotation. Pass -AllowWeakAlgorithms only if a legacy application explicitly requires DES/3DES/MD5/SHA1."
        exit 1
    }
    Write-Output "[WARNING] Weak algorithm explicitly enabled via -AllowWeakAlgorithms (decryption=$DecryptionAlgorithm, validation=$ValidationAlgorithm). Prefer AES + HMACSHA256."
}

# Step 2: Generate a fresh CSPRNG <machineKey /> element using the requested algorithms.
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

# Compute non-reversible 12-char SHA-256 fingerprints so console logs stay secret-free by default.
$decFp = Get-RedactedKeyFingerprint -SecretValue $decKey
$valFp = Get-RedactedKeyFingerprint -SecretValue $valKey

# Step 3: Either rotate -WebConfigPath in place (mutating) or emit standalone output (no disk writes).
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

    # Print rotation summary with backup path, redacted fingerprints, and web-farm follow-up checklist.
    Write-Output "=== NemesIIS <machineKey> Rotation ==="
    Write-Output "Result       : $($rotRes.Message)"
    Write-Output "Backup       : $($rotRes.BackupPath)"
    Write-Output "Algorithms   : decryption=$DecryptionAlgorithm validation=$ValidationAlgorithm"
    Write-Output "Fingerprints : decryptionKey=$decFp validationKey=$valFp"
    Write-Output "NextSteps    : Deploy the SAME keys to any peer web-farm nodes, recycle AppPools/IIS, test sign-in/postback, and expect a transient Event 1316/4009 burst from invalidated ViewState/cookies."
    # Require explicit double opt-in (-EmitXml + -AllowSecretOutput) before printing raw keys during rotation.
    if ($EmitXml -and -not $RedactOutput) {
        if ($AllowSecretOutput) {
            Write-Output "[WARNING] Raw XML emitted via -EmitXml -AllowSecretOutput (purge console transcript if collected via RTR):"
            Write-Output "XML          : $generatedXml"
        } else {
            Write-Output "[WARNING] Raw XML suppressed during -WebConfigPath rotation; pass -EmitXml -AllowSecretOutput explicitly if raw XML stdout output is required."
        }
    }
} else {
    # Standalone generation mode (no target config modified): redact unless -EmitXml is requested.
    if ($RedactOutput -or -not $EmitXml) {
        Write-Output "=== NemesIIS <machineKey> Generated (Redacted) ==="
        Write-Output "Algorithms   : decryption=$DecryptionAlgorithm validation=$ValidationAlgorithm"
        Write-Output "Fingerprints : decryptionKey=$decFp validationKey=$valFp"
        Write-Output "Note         : Pass -EmitXml to print raw XML for manual farm paste (avoid in RTR logs), or -WebConfigPath <path> -Force to rotate in-place (with .bak backup)."
    } else {
        Write-Output $generatedXml
    }
}

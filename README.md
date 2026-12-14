# NemesIIS IR Suite

Incident response triage, evidence acquisition, Microsoft Defender XDR KQL hunting library, and technical runbook for the December 2026 IIS and ASP.NET (.NET Framework) exploitation campaigns.

## Supported Vulnerabilities

| CVE | Name | Component | Patch / Release | Key Detection Focus |
|---|---|---|---|---|
| **CVE-2026-142748** | NemesIIS | .NET Framework 3.5 / 4.x (`System.Web.dll`, `VBCodeGenerator`, `aspnet_filter.dll`) | Dec 8, 2026 (.NET Framework updates; Server 2012/R2 EOL Oct 14, 2026) | `w3wp.exe -> vbc.exe`, `.compiled` VB CodeDOM breakouts, WinSxS `default.aspx` traversal, `App_Web_*.dll`, fileless loaders (`m15.dll`, `NmsLoader`, `yk_aio.dll`, `sync_status.exe`) |
| **CVE-2026-105519** | IIS Path/Query Desync | IIS + ASP.NET Forms auth / URL authorization | Dec 10, 2026 (OOB Windows CU; does not include Dec 8 .NET patch) | `/(X(` + `/..?` / `\..\..` / `%2e%2e` targeting `WebResource.axd` or `.ashx`, WAS `5011` crashes, diskless `machineKey` extraction |
| **CVE-2026-145705** | IIS2Bleed | `http.sys` HTTP/2 & HTTP/3 range handling | Dec 8, 2026 Windows CU (superseded by Dec 10 OOB Windows CU) | `404` on 8.3 shortname (`/WEB~1.CON`) followed within 5 min by `206` Partial Content from same client IP, `web.config` `machineKey` leak |

ASP.NET Core is **not** affected by `CVE-2026-142748`. Per MSRC's `2026-Dec` CVRF, the only other exploited Dec 2026 sibling in this stack is `CVE-2026-145693` (Exchange Server Spoofing/XSS, CVSS 9.3; distinct from IIS/NemesIIS), while the remaining 9 IIS and 5 `http.sys` Dec 2026 CVEs show zero observed exploitation. On patched hosts, verify that none of TrustedSec's three patch-disable compatibility switches (`DoNotSanitizeCodeDomPragmaFileName`, `UseLegacySuspiciousPhysicalPathCheck`, `aspnet:UseLegacySuspiciousPhysicalPathCheck`) are enabled.

## Repository Layout

```text
nemesiis_ir_suite/
├── README.md
├── docs/
│   ├── NEMESIIS_IR_RUNBOOK.md       # Technical IR runbook (mechanics, logs, machineKey, LR/RTR usage)
│   └── RESEARCH_AUDIT_LOG.md        # 30-link + Wave 1/2 scrutiny audit, secondary sources, cross-model log
├── powershell/
│   ├── Invoke-NemesIISTriage.ps1    # Single-file read-only host triage (Live Response / Falcon RTR)
│   ├── Invoke-NemesIISAcquire.ps1   # Read-only evidence acquisition & zip packager
│   └── remediation/
│       ├── New-AspNetMachineKey.ps1         # Microsoft Generate-MachineKey + -WhatIf rotation helper
│       └── Set-AspNetNemesIISMitigation.ps1 # -WhatIf-safe UseLegacyPathHandling/urlLinePragmas hardening
├── mitigations/
│   └── web.config.mitigation-snippets.xml   # Interim ASP.NET XML hardening snippets (post-triage)
├── kql/
│   ├── README.md                    # MDE Advanced Hunting library index & schema notes
│   ├── 01_iis_exploitation_and_w3wp_spawns.kql
│   ├── 02_aspnet_temp_and_drop_directories.kql
│   ├── 03_machine_key_access_and_abuse.kql
│   ├── 04_post_exploitation_and_persistence.kql
│   └── 05_ioc_hunting_hashes_ips_filenames.kql
└── tests/
    └── Test-NemesIISSuite.ps1       # PowerShell 5.1+ AST, KQL schema lint & synthetic fixture suite
```

## Critical IR Rules Before Taking Action

1. **Dump `w3wp.exe` memory BEFORE recycling AppPools or rebooting** if compromise is `Probable` or `Positive` (fileless implants such as `m15.dll`, `NmsLoader`, `yk_aio.dll`, and `sync_status.exe` reside strictly in worker memory).
2. **`iisreset` is NOT sufficient:** A full OS reboot is required after applying **both** the Dec 8 `.NET Framework` update and the Dec 10 OOB Windows update.
3. **Rotate ASP.NET Machine Keys AFTER patching and rebooting:** Simply deleting `<machineKey>` from `web.config` does not rotate registry-backed `AutoGenKeys`. Create a new IIS Application Pool or deploy a new explicit `<machineKey>` after the host is patched and rebooted.
4. **Strict Read-Only vs Mutating Separation:** `Invoke-NemesIISTriage.ps1` and `Invoke-NemesIISAcquire.ps1` are strictly read-only forensic/acquisition tools. Mutating key-rotation and interim hardening scripts live separately under `powershell/remediation/` (`-WhatIf`-guarded; pass **`-Force`** in unattended `powershell.exe -File` / Live Response / Falcon RTR runs instead of `-Confirm:$false`, which PowerShell 5.1 `-File` rejects with a `String` to `SwitchParameter` error) and `mitigations/`, and must only run after memory/evidence acquisition and patching/rebooting.

## Quick Start

### 1. Microsoft Defender Live Response

Upload both self-contained scripts to the Live Response library, then run triage before lifting host isolation:

```text
putfile Invoke-NemesIISTriage.ps1
run Invoke-NemesIISTriage.ps1
```

With an extended lookback (Dec 4, 2026+) or additional custom web roots (such as SCCM/WSUS):

```text
run Invoke-NemesIISTriage.ps1 -Parameters "-SinceDate 2026-12-04T00:00:00Z -AdditionalWebRoots 'D:\Program Files\SMS_CCM\SMS_BGB'"
```

To package event logs (CSV), IIS W3C + `HTTPERR` logs, redacted config audit, `CompiledFilesInventory.csv`, and flagged artifacts into a single zip (plus `<ZipPath>.sha256` sidecar) for `getfile`:

```text
putfile Invoke-NemesIISAcquire.ps1
run Invoke-NemesIISAcquire.ps1 -Parameters "-SinceDate 2026-12-04T00:00:00Z -IncludeSecurityLog"
getfile "C:\ProgramData\NemesIIS_IR\NemesIIS_Acquire_<HOST>_<TIMESTAMP>.zip"
```

After Steps 1-6 (memory dump, acquisition, patching, and full OS reboot), preview and apply post-patch `<machineKey>` rotation safely:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\powershell\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\powershell\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -Force
```

### 2. CrowdStrike Falcon RTR

```text
put Invoke-NemesIISTriage.ps1
runscript -CloudFile="Invoke-NemesIISTriage.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"
```

Evidence acquisition:

```text
put Invoke-NemesIISAcquire.ps1
runscript -CloudFile="Invoke-NemesIISAcquire.ps1" -CommandLine="-SinceDate 2026-12-04T00:00:00Z -IncludeSecurityLog"
get "C:\ProgramData\NemesIIS_IR\NemesIIS_Acquire_<HOST>_<TIMESTAMP>.zip"
```

### 3. Microsoft Defender XDR Advanced Hunting (`kql/`)

Run the `31` queries (`24` `CustomDetection-Ready` projecting `Timestamp`, `DeviceId`, and `ReportId`; `7` `Hunting-Only` multi-table/heuristic hunts) directly in **Microsoft Defender XDR > Hunting > Advanced hunting**. `kql/05` and `Invoke-NemesIISTriage.ps1` are parity-synced across **`192` SHA-256 hashes**, **`166` unique IPs** (`110` C2/staging, `4` Field Effect, `9` SOCRadar, `43` historical/shared-proxy), and **`52` boundary-anchored domain patterns**. See `kql/README.md` for details.

### 4. Offline Verification

Validate PowerShell AST syntax, Defender XDR KQL schema compliance, and synthetic clean/edge-case/compromise fixtures locally without modifying OS or IIS state:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-NemesIISSuite.ps1 -Mode Offline
```

## Documentation

- **`docs/NEMESIIS_IR_RUNBOOK.md`**: Full technical writeup covering vulnerability mechanics, W3C vs `HTTPERR` log forensics, `.compiled` XML and drop-directory analysis, Dec 8+ post-exploitation behaviors (including ARTEX & BYOVD), `.NET` machineKey internals, remediation helpers (`powershell/remediation/` & `mitigations/`), and step-by-step triage interpretation.
- **`docs/RESEARCH_AUDIT_LOG.md`**: Complete scrutiny audit accounting for reference links 1-30, Wave 1 and Wave 2 live threat-intel sources, image-to-KQL traceability, secondary authoritative sources, schema translations, false-positive exclusions, and cross-model review tracking.

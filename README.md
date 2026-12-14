# NemesIIS IR Suite

Modular, standalone PowerShell triage and evidence-acquisition scripts, Microsoft Defender XDR KQL library, remediation helpers, and internal IR runbook for the December 2026 IIS / ASP.NET (.NET Framework) exploitation campaigns.

## Covered Vulnerabilities

| CVE | Name | Component | Patch | Key Detection Focus |
|---|---|---|---|---|
| **CVE-2026-142748** | NemesIIS | .NET Framework 3.5 / 4.x (`System.Web.dll`, `VBCodeGenerator`, `aspnet_filter.dll`) | Dec 8, 2026 (.NET updates; Server 2012/R2 EOL) | `w3wp.exe -> vbc.exe`, `.compiled` VB CodeDOM breakouts, WinSxS `default.aspx` traversal, `App_Web_*.dll`, fileless loaders (`m15.dll`, `NmsLoader`, `yk_aio.dll`, `sync_status.exe`) |
| **CVE-2026-105519** | IIS Path/Query Desync | IIS + ASP.NET Forms auth / URL authorization | Dec 10, 2026 OOB Windows CU (separate from Dec 8 .NET patch) | `/(X(` + `/..?` / `\..\..` / `%2e%2e` targeting `WebResource.axd` or `.ashx`, WAS `5011` crashes, diskless `machineKey` extraction |
| **CVE-2026-145705** | IIS2Bleed | `http.sys` HTTP/2 & HTTP/3 range handling | Dec 8, 2026 Windows CU (superseded by Dec 10 OOB CU) | `404` on 8.3 shortname (`/WEB~1.CON`) followed within 5 min by `206` Partial Content from same client IP, `web.config` `machineKey` leak |

ASP.NET Core is **not** affected by `CVE-2026-142748`.

---

## Standalone Scripts (Upload Only What You Need)

Every script under `scripts/triage/`, `scripts/acquire/`, and `scripts/remediation/` is **100% self-contained** (Windows PowerShell 5.1+, zero external modules, zero dot-sourcing, zero interactive prompts, clean error handling for **Defender Live Response** and **CrowdStrike Falcon RTR**).

### 1. Read-Only Triage (`scripts/triage/`)

Each script runs one focused check and prints a concise checklist (`Clear` / `Probable` / `Positive`, brief `Why`, plain-language `Meaning`, and top evidence).

| Need to check... | Standalone script |
|---|---|
| Hotfixes/KBs, `System.Web.dll`, `http.sys`, EOL, last reboot, stale `w3wp.exe`, mitigation switches | `scripts/triage/Check-PatchAndReboot.ps1` |
| Targeted Dec 8+ Event Logs (ASP.NET `1316/1309/1315`, WAS `5011/5002/5009`, `7045`, `4688/4663`, safe `4104`) | `scripts/triage/Check-EventLogs.ps1` |
| IIS W3C & `HTTPERR` logs (traversal, `%uXXXX`, CP1252 mojibake, `(X(`, desync, IIS2Bleed, disabled logging) | `scripts/triage/Check-IISLogs.ps1` |
| Live outbound TCP connections, DNS cache, `166` categorized C2/actor/scanner IPs, `52` C2/miner domains, running exe hashes | `scripts/triage/Check-NetworkAndC2.ps1` |
| `Windows\Temp`, `SystemTemp`, AppPool `%TEMP%`, `ProgramData`, `Users\Public` drops + `192` SHA-256 hashes | `scripts/triage/Check-TempAndDrops.ps1` |
| `Temporary ASP.NET Files` `.compiled` XML parsing (`virtualPath`, `assembly`, `type`, `<filedep>`, orphans, Dec 8+ counts) + optional CSV export | `scripts/triage/Check-CompiledAspNet.ps1` |
| Timestomp-safe webroot webshell scan + Authenticode-corroborated Dec 8+ DLLs + live `w3wp.exe` modules + `192` SHA-256 hashes | `scripts/triage/Check-WebrootsAndDlls.ps1` |
| Redacted `<machineKey>` / `AutoGenKeys` audit, `w3wp.exe` child tree, WinWatchdog BYOVD drivers, rogue local accounts, persistence, Defender exclusions | `scripts/triage/Check-MachineKeyAndPostEx.ps1` |
| Run all 8 triage checks together locally (requires `scripts/triage/` alongside it) | `scripts/Run-AllTriageChecks.ps1` |

### 2. Read-Only Evidence Acquisition (`scripts/acquire/`)

Small, targeted zip collectors (+ `.sha256` sidecar) sized cleanly for Live Response `getfile` and Falcon RTR `get`.

| Need to collect... | Standalone script |
|---|---|
| Dec 8+ Event Logs exported to secret-scrubbed, formula-safe UTF-8 CSVs + `.zip` | `scripts/acquire/Export-EventLogsCsv.ps1` |
| Active IIS W3C logs + `HTTPERR` logs (locked-file safe via `FileShare.ReadWrite`) + `.zip` | `scripts/acquire/Export-IISAndHttpErrLogs.ps1` |
| Secret-redacted IIS/ASP.NET configs (`applicationHost.config`, `web.config`, `machine.config`, `configSource`) + full `.compiled` XML inventory CSV + `.zip` | `scripts/acquire/Export-AspNetConfigsAndCompiled.ps1` |
| Full combined evidence bundle (all of the above + flagged drop artifacts + `FileHashes.csv`) in one `.zip` | `scripts/acquire/Collect-EvidenceBundle.ps1` |

### 3. Opt-In Remediation & Mitigations (`scripts/remediation/`, `mitigations/`)

Strictly separated from read-only triage/acquisition. Always preview with `-WhatIf`; pass `-Force` for unattended PS 5.1 `-File` / Live Response / RTR runs (never `-Confirm:$false`, which PS 5.1 `-File` rejects).

| Action | File |
|---|---|
| Generate / rotate explicit `<machineKey>` (Microsoft `Generate-MachineKey`, `.bak` backup, redacted stdout) | `scripts/remediation/New-AspNetMachineKey.ps1` |
| Apply interim ASP.NET mitigation switches (`UseLegacyPathHandling`, `urlLinePragmas="false"`, atomic XML write + `.bak`) | `scripts/remediation/Set-AspNetNemesIISMitigation.ps1` |
| Reference XML mitigation snippets for manual change review | `mitigations/web.config.mitigation-snippets.xml` |

---

## Quick Usage Examples

### Defender Live Response (Run One Check at a Time)

```text
putfile Check-PatchAndReboot.ps1
run Check-PatchAndReboot.ps1

putfile Check-CompiledAspNet.ps1
run Check-CompiledAspNet.ps1 -Parameters "-SinceDate 2026-12-08T00:00:00Z -CsvOutPath C:\ProgramData\CompiledInventory.csv"

putfile Check-IISLogs.ps1
run Check-IISLogs.ps1 -Parameters "-SinceDate 2026-12-08T00:00:00Z"

putfile Export-EventLogsCsv.ps1
run Export-EventLogsCsv.ps1 -Parameters "-SinceDate 2026-12-08T00:00:00Z -IncludeSecurityLog"
getfile "C:\ProgramData\NemesIIS_IR\NemesIIS_EventLogs_<HOST>_<TIMESTAMP>.zip"
```

### CrowdStrike Falcon RTR

```text
put Check-IISLogs.ps1
runscript -CloudFile="Check-IISLogs.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"

put Export-IISAndHttpErrLogs.ps1
runscript -CloudFile="Export-IISAndHttpErrLogs.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"
get "C:\ProgramData\NemesIIS_IR\NemesIIS_IISLogs_<HOST>_<TIMESTAMP>.zip"
```

### Post-Patch MachineKey Rotation (Only AFTER Memory Dump, Patching, and Full OS Reboot)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -Force
```

---

## Microsoft Defender XDR KQL Library (`kql/`)

`47` pure Defender XDR Advanced Hunting queries (`37` Custom Detection-ready, `10` Hunting-only, `0` Sentinel-only tables), arranged from dead-simple copy-paste triage to deep correlated hunts and full IoC sweeps (`192` SHA-256 hashes, `166` unique IPs, `52` boundary-anchored domains):

- `kql/00_quick_simple_hunts.kql` - **Start here:** 16 simplified, broad Level 1-3 queries with **zero `let` statements and zero joins** (`w3wp.exe` spawns, `vbc.exe`, shells/LOLBins, `.compiled`/temp drops, outbound connections, MachineKey CLI, known drop filenames, AV detections).
- `kql/01_iis_exploitation_and_w3wp_spawns.kql`
- `kql/02_aspnet_temp_and_drop_directories.kql`
- `kql/03_machine_key_access_and_abuse.kql`
- `kql/04_post_exploitation_and_persistence.kql`
- `kql/05_ioc_hunting_hashes_ips_filenames.kql`
- `kql/README.md` (index & Defender XDR schema notes)

## Critical IR Rules

1. **Dump `w3wp.exe` memory BEFORE recycling AppPools or rebooting** on any `Probable` or `Positive` host (fileless implants like `m15.dll`, `NmsLoader`, `yk_aio.dll`, and `sync_status.exe` live strictly in memory).
2. **`iisreset` is NOT enough:** Apply **both** the Dec 8 `.NET Framework` update and the Dec 10 OOB Windows update, followed by a full OS reboot.
3. **Rotate ASP.NET Machine Keys AFTER patching and rebooting:** Deleting `<machineKey>` from `web.config` does not rotate registry-backed `AutoGenKeys`. Deploy a new explicit `<machineKey>` or create a new IIS Application Pool identity.

## Documentation

- `docs/NEMESIIS_IR_RUNBOOK.md`: Full technical writeup (vulnerability mechanics, W3C vs. `HTTPERR` log analysis, `.compiled` XML & drop dirs, Dec 8+ post-exploitation TTPs, MachineKey internals, and response workflow).
- `docs/SOURCES.md`: Primary advisories, threat-intel posts, detection repos, and IoC provenance.

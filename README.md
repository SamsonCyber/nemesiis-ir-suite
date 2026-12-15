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
| Live outbound TCP connections, DNS cache, `257` categorized High/Medium C2/actor IPs + 2 CIDR ranges, `88` C2/miner/staging domains + `4` EtherHiding RPCs, running exe hashes (`278` SHA-256) | `scripts/triage/Check-NetworkAndC2.ps1` |
| `Windows\Temp`, `SystemTemp`, AppPool `%TEMP%`, `ProgramData`, `Users\Public` drops + `278` SHA-256 hashes (excludes `NemesIIS_IR` staging dir) | `scripts/triage/Check-TempAndDrops.ps1` |
| `Temporary ASP.NET Files` `.compiled` XML parsing (`virtualPath`, `assembly`, `type`, virtual `<filedep>` orphans, Dec 8+ counts) + `278` SHA-256 + optional CSV export | `scripts/triage/Check-CompiledAspNet.ps1` |
| Timestomp-safe webroot webshell scan + Authenticode-corroborated Dec 8+ DLLs + live `w3wp.exe` modules + `278` SHA-256 hashes | `scripts/triage/Check-WebrootsAndDlls.ps1` |
| Redacted `<machineKey>` / `AutoGenKeys` audit, `w3wp.exe` child tree, WinWatchdog BYOVD drivers, rogue local accounts, persistence, Defender exclusions | `scripts/triage/Check-MachineKeyAndPostEx.ps1` |
| Run all 8 triage checks together locally (requires `scripts/triage/` alongside it) | `scripts/Run-AllTriageChecks.ps1` |

### 2. Read-Only Evidence Acquisition (`scripts/acquire/`)

Small, targeted zip collectors (+ `.sha256` sidecar) defaulting to `C:\Windows\Temp\NemesIIS_IR` with copy-paste `LiveResponsePull` (`getfile`) and `FalconRtrPull` (`get`) lines.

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

### 4. Offline Analyst Utilities (`scripts/analysis/`)

Run locally on an analyst workstation (read-only, pure Windows PowerShell 5.1+, zero external modules):

- `scripts/analysis/Analyze-EvidenceZip.ps1` - Inspects single or multi-host `.zip` evidence bundles in memory (verifies `.sha256` sidecars, summarizes manifests, `.compiled` orphans, key Event IDs, and flags **Cross-Host Shared `<machineKey>` Farms** using redacted fingerprints only; optional formula-safe `-OutCsvPath`).
- `scripts/analysis/Export-DefenderIndicatorsCsv.ps1` - Converts `intel/` CSVs into two portal-ready Microsoft Defender XDR import CSVs (`DefenderXDR_FileIndicators.csv` + `DefenderXDR_NetworkIndicators.csv`), strictly filtering to `Confidence=High` by default and automatically excluding scanners, Cloudflare `104.28.248.88`, and public Ethereum RPCs.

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
getfile "C:\Windows\Temp\NemesIIS_IR\NemesIIS_EventLogs_<HOST>_<TIMESTAMP>.zip"
```

### CrowdStrike Falcon RTR

```text
put Check-IISLogs.ps1
runscript -CloudFile="Check-IISLogs.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"

put Export-IISAndHttpErrLogs.ps1
runscript -CloudFile="Export-IISAndHttpErrLogs.ps1" -CommandLine="-SinceDate 2026-12-08T00:00:00Z"
get "C:\Windows\Temp\NemesIIS_IR\NemesIIS_IISLogs_<HOST>_<TIMESTAMP>.zip"
```

### Post-Patch MachineKey Rotation (Only AFTER Memory Dump, Patching, and Full OS Reboot)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -Force
```

---

## Microsoft Defender XDR KQL Library (`kql/`)

`67` pure Defender XDR Advanced Hunting queries (`57` Custom Detection-ready, `10` Hunting-only, `0` Sentinel-only tables), arranged from ultra-simple 3-line broad sweeps up to deep correlated hunts and full IoC sweeps (`278` SHA-256 hashes, `65` SHA-1 hashes, `515` unique categorized IPv4s + 2 CIDR ranges, `92` boundary-anchored domain/URL branches + `4` process-scoped EtherHiding Ethereum RPC endpoints):

- `kql/00_quick_simple_hunts.kql` - **Start here:** 28 graduated Tier 1-4 queries with **zero `let` statements, zero joins, and zero unions**, moving from ultra-broad 3-line sweeps (`w3wp.exe` spawns, IIS AppPool grandchild recon, new `.aspx` drops, `web.config` edits) to behavioral/staging hunts, MachineKey/cred-dumping/toolset checks, and high-confidence NemesIIS/EtherHiding sweeps.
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

## Unified Threat Intelligence Library (`intel/`)

Deduplicated, pure-ASCII CSV data library and complete source directory maintained in 1:1 parity with `kql/` (Waves 1-3 + SophosLabs SHA-1s):

- `intel/README.md` - Operator guide (Defender XDR Custom Indicator CSV bulk-import snippets for SHA-256, SHA-1, and High-confidence C2 IPs, SIEM watchlists, offline PowerShell matching, and do-not-auto-block hygiene).
- `intel/SOURCES.md` - All 30 primary links plus verified Wave 1-3 vendor advisories, GitHub IoC/KQL/Sigma/YARA/Nuclei/Velociraptor repos, Gists, and `#NemIIS` X threads in one clickable page.
- `intel/iocs_sha256.csv` - `278` verified endpoint SHA-256 hashes.
- `intel/iocs_sha1.csv` - `63` verified SophosLabs SHA-1 payload hashes (`m15.dll`, `nc.ps1`, `nx.aspx`, `nmx.aspx`, `nemesiis.exe`, `stage2_etherhiding.py`, `rs_32efff721d97.exe`).
- `intel/iocs_network.csv` - `595` network indicators (`513` categorized IPv4s + `82` domains/URL paths, strictly separating High-confidence C2 from scanners, Cloudflare shared proxy `104.28.248.88`, and public Ethereum RPC endpoints).
- `intel/iocs_artifacts.csv` - `208` host/wire artifacts (`WebGrease.Ext.dll`, `X-S: k7d2x`, `Travel.dll`, `/Swagger/Display/ver2/`, `grs.exe`, `Range: bytes=7886-,4096-`, Ethereum C2 contract `0xe2204a08...`, Monero wallet, drop paths, webshells, HTTP headers, User-Agents, registry/AppContext switches, tasks, rogue accounts, verified TdAgent JA3s, `yk_aio.dll` TLS cert pin, and all 15 MDE + 16 Defender for Cloud + 17 Defender AV threat names including `Exploit:Script/SuspVbBreakOut.A`).

## Documentation

- `docs/NEMESIIS_IR_RUNBOOK.md`: Full technical writeup (vulnerability mechanics, W3C vs. `HTTPERR` log analysis, `.compiled` XML & drop dirs, Dec 8+ post-exploitation TTPs, MachineKey internals, and response workflow).
- `docs/SOURCES.md`: Pointer to `intel/SOURCES.md` and the unified IoC CSV library.

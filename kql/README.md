# Microsoft Defender XDR KQL Hunting & Detection Library (`kql/`)

Production KQL library for hunting and detecting exploitation, `.NET` machine key theft, post-exploitation, and IoCs associated with:
- **CVE-2026-142748 ("NemesIIS"):** `.NET Framework` ASP.NET VB CodeDOM `#ExternalSource` runtime code injection (`System.Web.dll`, `vbc.exe`, `App_Web_*.dll`).
- **CVE-2026-105519:** IIS cookieless path/query desynchronization (`/(X(`, `WebResource.axd`, worker faults, classic ASP.NET `machineKey` disclosure).
- **CVE-2026-145705 ("IIS2Bleed"):** `http.sys` HTTP/2 & HTTP/3 range over-read leaking `web.config` (`machineKey` / secrets).

---

## 1. Library Index & Rule Classification

| File | Queries | `CustomDetection-Ready` | `Hunting-Only` | Primary MDE Tables |
|---|---:|---:|---:|---|
| `00_quick_simple_hunts.kql` | 32 | 29 (0.1, 0.3 - 0.8, 0.11 - 0.32) | 3 (0.2, 0.9, 0.10) | **Start Here (4-Tier Graduated, Zero `let`, Zero Joins):** `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceImageLoadEvents`, `DeviceRegistryEvents`, `DeviceEvents`, `AlertInfo`, `DeviceTvmSoftwareVulnerabilities` |
| `01_iis_exploitation_and_w3wp_spawns.kql` | 7 | 2 (1.2, 1.4) | 5 (1.1, 1.3, 1.5 - 1.7) | `DeviceTvmSoftwareVulnerabilities`, `DeviceInfo`, `AlertInfo`, `AlertEvidence`, `DeviceEvents`, `DeviceImageLoadEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents` |
| `02_aspnet_temp_and_drop_directories.kql` | 5 | 5 (2.1 - 2.5) | 0 | `DeviceFileEvents` |
| `03_machine_key_access_and_abuse.kql` | 7 | 6 (3.2 - 3.7) | 1 (3.1) | `DeviceProcessEvents`, `DeviceRegistryEvents`, `DeviceFileEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceInfo`, `DeviceTvmSoftwareVulnerabilities` |
| `04_post_exploitation_and_persistence.kql` | 12 | 12 (4.1 - 4.12) | 0 | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents`, `DeviceNetworkEvents`, `DeviceImageLoadEvents` |
| `05_ioc_hunting_hashes_ips_filenames.kql` | 6 | 5 (5.2 - 5.6) | 1 (5.1) | `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents`, `DeviceNetworkEvents` |
| **Total** | **69** | **59** | **10** | **Strictly MDE XDR Advanced Hunting Schema** |

> **Recommended progression:** Start with **`00_quick_simple_hunts.kql`** (31 queries across 4 graduated tiers from 3-line ultra-broad sweeps to high-confidence indicator hunts, with zero `let` variables and zero joins), then move to `01` through `05` for multi-table correlation, 3-level process lineage, EtherHiding/Notepad++ backdoor hunts, the dedicated OUTBOUND-only C2 beacon hunt (Q5.6), and full 278 SHA-256 / 65 SHA-1 / 515 IPv4 / 84 domain+path IoC sweeps (parity-synced with `intel/*.csv`).

---

## 2. Schema & Deployment Rules

### Pure Defender XDR Advanced Hunting Schema
Every query in this directory uses **only** verified Microsoft Defender XDR Advanced Hunting tables (`DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceInfo`, `DeviceTvmSoftwareVulnerabilities`, `AlertInfo`, `AlertEvidence`), verified directly against Microsoft Learn's `advanced-hunting-schema-tables` reference. Zero Sentinel/Log Analytics-only tables, columns, or Elastic ES|QL/Lucene syntax are used.

*(Note on `DeviceCustomScriptEvents` & `TenantDependent` ActionTypes: `DeviceCustomScriptEvents` is an Azure Monitor/Sentinel custom-collection table (not in Defender XDR Advanced Hunting schema) and requires a connected Sentinel workspace, where `ScriptContent` is projected instead of `AdditionalFields`. Consequently, Queries `3.7` and `4.8` query `DeviceEvents` across `ActionType in~ ("AmsiScriptContent", "AmsiScriptDetection", "ScriptContent")` to preserve 100% native Defender XDR compatibility. Because Microsoft Learn does not enumerate `DeviceEvents` `ActionType` values publicly, `AmsiScriptContent`, `AmsiScriptDetection`, `ScriptContent`, and `ClrUnbackedModuleLoaded` are `TenantDependent` (run this 30-day tenant schema probe before relying on those branches in Custom Detections):)*

```kql
DeviceEvents
| where Timestamp >= ago(30d)
| where ActionType in~ ("AmsiScriptContent", "AmsiScriptDetection", "ScriptContent", "ClrUnbackedModuleLoaded")
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by ActionType
| order by Events desc
```

### `CustomDetection-Ready` vs `Hunting-Only`
- **`CustomDetection-Ready` (52 queries):** Single-table queries with zero joins, unions, or `externaldata`, projecting `Timestamp`, `DeviceId`, and `ReportId`.
  - **Converting to Continuous (NRT) Custom Detections:** In the Microsoft Defender portal (`Create detection rule`), remove comment lines (`// ...`), remove `| order by Timestamp desc` (unsupported in Continuous NRT single-row evaluation), replace or remove the `let StartTime = ...; | where Timestamp >= StartTime` filter (Microsoft Defender Custom Detections manage lookback windows automatically based on rule frequency), and for Query `5.3` inline `DomainPattern` as a string literal rather than a `let` variable inside `matches regex`.
  - **Tuning note:** Query `2.1` (`Temporary ASP.NET Files`), Query `5.3` (`HistoricalScannerIP` branch / HTTP-only path-bearing URLs where HTTPS SNI `RemoteUrl` omits paths), and Query `4.9` (Exchange admin tools) should be scoped before enabling automated device isolation.
- **`Hunting-Only` (10 queries):** Fleet summaries/inventory/alerts (`0.2`, `0.9`, `0.10`), multi-table joins (`1.1`, `1.3`, `3.1`), `union` hunts (`1.7`, `5.1`), or heuristic per-device aggregations (`1.5`, `1.6`) intended for interactive Advanced Hunting and incident scoping.

### Time Window Parameterization (`StartTime`) & Operator Hygiene
Every query defines:
```kql
let StartTime = datetime(2026-12-08T00:00:00Z); // Or ago(14d) for rolling hunts
```
- Use `datetime(2026-12-08T00:00:00Z)` for the primary Dec 8 patch/exploitation window, `datetime(2026-12-04T00:00:00Z)` to include early probing reported in threat intel (Link 26), or `ago(14d)` / `ago(30d)` for rolling hunts (note: standard MDE Advanced Hunting retention is 30 days).
- **KQL Operator Hygiene (`has` vs `contains`/`in~`/`matches regex`):** `has`/`has_any` are tokenized term operators reserved exclusively for clean single alphanumeric tokens (`machineKey`, `validationKey`, `w3wp`, `vbc`, `IISNemes`). Paths, IP addresses, domains, CLI switches, full ThreatNames with punctuation, and multi-word phrases use `contains`, `in~`, `==`, or `matches regex` to prevent KQL tokenization false negatives. Tabular membership uses `in (...)` rather than `has_any`. Query `3.1` (`Hunting-Only`) traces 3-level `w3wp.exe` process lineage (`ProcessUniqueId` -> `InitiatingProcessUniqueId`) to catch great-grandchild execution chains.

---

## 3. Defender XDR vs. Sentinel / PowerShell Telemetry Boundary

Certain high-value IIS and `.NET` forensic signals from the 30 reference links plus Wave 1/2 live hunt sources do **not** exist natively in Microsoft Defender XDR `Device*` tables and are intentionally handled by the standalone scripts in `scripts/triage/` and `scripts/acquire/` instead:

1. **IIS W3C Logs & `HTTPERR` Logs (Links 11, 12, 20, 23, 24, 25, 29):**
   - Defender XDR does not ingest Sentinel IIS W3C log tables or `C:\Windows\System32\LogFiles\HTTPERR\*.log`.
   - URI traversal (`/WinSxS/.../default.aspx`, `/.../`, `/(X(`, `/..?\..\`, `%2e%2e`, `%E2%80%9D,1)%E2%80%A8`, IIS2Bleed `404` `WEB~1.CON` -> `206`, and `HTTPERR` `400` `%u` probes) are parsed locally by `scripts/triage/Check-IISLogs.ps1` and exported by `scripts/acquire/Export-IISAndHttpErrLogs.ps1`.
2. **SACL Read Auditing (Windows Security EID `4663`) (Links 2, 15, SigmaHQ PR #6750):**
   - `DeviceRegistryEvents` and `DeviceFileEvents` in Defender XDR record **modifications, creations, deletions, and renames only** (never file or registry read-only opens).
   - Consequently, `03_machine_key_access_and_abuse.kql` detects machine-key **theft** via `DeviceProcessEvents` CLI harvesting (`findstr`/`reg`/`appcmd`/`aspnet_regiis`/`powershell`), `DeviceEvents` (`AmsiScriptContent`/`AmsiScriptDetection`/`ScriptContent` reflection), and `DeviceImageLoadEvents` (`m15.dll`), and detects config/registry **tampering** via `DeviceRegistryEvents`/`DeviceFileEvents`. Local EID `4663` SACL checks (if enabled) are handled in `scripts/triage/Check-EventLogs.ps1`.
3. **ASP.NET ViewState EID `1316`/`4009`, `1309`/`3005`, and WAS `5011` (Links 11, 29):**
   - Windows `Application` and `System` EventLog channels are not natively in Defender XDR `Device*` tables (those live in Sentinel/Log Analytics schemas). Query `1.5` checks MDE `DeviceEvents` crash/fault telemetry heuristically, while `scripts/triage/Check-EventLogs.ps1` parses Windows `Application` (`1316`, `1309`, `1315`) and `System` (`5011`, `5002`, `5009`) logs directly.
4. **`.compiled` XML Payload Inspection (Links 11, 16):**
   - `02_aspnet_temp_and_drop_directories.kql` (Query `2.1`) surfaces `Temporary ASP.NET Files` creation/modification telemetry; inspecting the actual `.compiled` XML `virtualPath` for VB CodeDOM breakout strings is performed locally by `scripts/triage/Check-CompiledAspNet.ps1` and exported by `scripts/acquire/Export-AspNetConfigsAndCompiled.ps1`.

---

## 4. Source Link Attribution (30 Reference Links + Wave 1/2)

| Link # | Source Summary | Where Applied in `kql/` |
|---|---|---|
| **Link 1** | Blackfish Stage-2 (`NmsLoader`, `yk_aio.dll`, TLS XMRig pools) | `02` (Q2.2), `03` (Q3.6), `04` (Q4.8), `05` (Q5.1-5.4) |
| **Link 2** | Huntress Blog, IoC CSV & SigmaHQ PR #6750 | `01` (Q1.3-1.4), `02` (Q2.1-2.5), `03` (Q3.1-3.2, Q3.4, Q3.6), `04` (Q4.2-4.5, Q4.7), `05` (Q5.1-5.4) |
| **Link 3** | `@ellishlomo` Mallox (`.rox`, `RECOVERY INFORMATION.txt`); fixed X URL corruption (`Temporary ASP.NET Files`) | `02` (Q2.1), `04` (Q4.4) |
| **Link 4** | `@0x534c` / `KQLWizard` (`ValidationKeyInternal`, `s_autogenKeys`, IMDS, `o_`/`nmx_`/`nem_`) | `01` (Q1.4), `02` (Q2.2), `03` (Q3.1, Q3.7), `04` (Q4.1), `05` (Q5.4) |
| **Link 5** | `@LandscapeThreat` / SOCRadar (11 SHA-256 hashes, 9 IPs) | `05` (Q5.1-5.3) |
| **Link 6** | `@0x534c` / `KQLWizard` TVM + `AntivirusDetection` ThreatNames | `01` (Q1.1, Q1.2) |
| **Link 10** | PwnDefend 48h Honeypot (scanner IPs, `nms_scheme_*.aspx`) | `01` (Q1.4), `02` (Q2.3), `05` (Q5.3-5.4) |
| **Link 11** | Elastic Security Labs (ES\|QL/Lucene translated to MDE XDR; `WinHost`, `nxc.exe`, 10 hashes, 18 C2 IPs/URLs) | `02` (Q2.1-2.4), `03` (Q3.1, Q3.4, Q3.6), `04` (Q4.1-4.3, Q4.5-4.6), `05` (Q5.1-5.4) |
| **Link 12** | `@0gtweet` (`winsxs` 20 scanner source IPs) | `05` (Q5.3, tagged `Low_HistoricalScannerIP`) |
| **Link 13** | `ShanHolo` `CVE-2026-105519-IIS-hunt.kql` (TVM + exposure + omitted CLI secrets) | `01` (Q1.1, Q1.2), `03` (Q3.1, Q3.2) |
| **Link 14** | `@_JohnHammond` (10s correlation, math canary) | `01` (Q1.3, Q1.4) |
| **Link 15** | `4ndr3w6` Gist `f145c029...` (EID 4663 codegen writes translated to `DeviceFileEvents`) | `02` (Q2.1); EID 4663 SACL read documented in Section 3 |
| **Link 17** | `@benpturner` / `IISniperBOF` (zero-child-process blind spot) | `03` (Q3.6), `04` (Q4.8) |
| **Link 18** | `@ShanHolo` `AutoGenKeys` / `machineKey` child+grandchild XDR query | `03` (Q3.1, Q3.2) |
| **Link 19** | `@Kostastsale` (`w3wp -> vbc` + recon checklist) | `01` (Q1.3, Q1.4), `02` (Q2.1) |
| **Link 20** | PwnDefend Dec 9 Lab (`NEMFLAG_`, `DUMP8e0831`, recon KQL) | `01` (Q1.4), `02` (Q2.2) |
| **Link 22** | Soroush Dalili (`AutoGenKeyV4`, `MachineKeyMasterKeyProvider`, ViewState post-patch RCE) | `03` (Q3.3-3.5, Q3.7) |
| **Link 26** | `@DFIR_Radar` (`sync_status.exe`, `/a.aspx`, `cs_sync.exe`, `SysSh2`, `zcj_*.hiv`) | `02` (Q2.2, Q2.4), `04` (Q4.3, Q4.5, Q4.8), `05` (Q5.1-5.4) |
| **Link 29** | Microsoft Dec 11 Security Blog (`ARTEX`, 31 alert titles: 15 MDE + 16 Defender for Cloud, 10 AV ThreatNames, `splwow64.exe` Print Bridge exclusion, 10s compile-child join, per-device recon+`http` correlation, crash query, Servers A-D Vault/shares/DB/Exchange) | `01` (Q1.1-1.6), `02` (Q2.1, Q2.3), `03` (Q3.1, Q3.3-3.5), `04` (Q4.1-4.3, Q4.5, Q4.9), `05` (Q5.4) |
| **#NemIIS Waves 1-3** | Community live hunts (`Link 30 r3nzsec`, `SophosLabs CSV`, `HarfangLab TRR261201`, `Divert Cloud`, `Bitdefender CSV`, `SOCRadar`, `HoneyLabs`, `Darktrace`, `N-able`, `Cynet`, `Equixly`, `Kagias`, `PrevidianCyber`, `watchTowr`, `Lupovis`, `WithSecure`, `TrustedSec`, `Cisco Talos`, `SigmaHQ #6744/#6747/#6748`, `orjanj`, `0x534c`: `Exploit:Script/SuspVbBreakOut.A`, EtherHiding Ethereum RPC C2 `0xe2204a0869ace9db931fb79730ae9fa867a67de8`, `WebGrease.Ext.dll`, `Travel.dll`, portable `notepad++.exe` plugin backdoors, `grs.exe`, `win_upd.aspx`, `echo HG[0-9a-f]{8} && whoami`, `278` unique endpoint SHA-256 hashes [`264` Waves 1-3 + `12` LevelBlue + `2` ThruntingLabs/InfoGuard], `65` SHA-1 hashes [`63` SophosLabs + `2` ESET Autohunt], `515` unique IPv4s + `2` CIDR ranges [`244` High C2/staging/exfil + `13` Field Effect/SOCRadar Medium + `258` Low scanner/honeypot/Tor/Cloudflare `104.28.248.88`], `92` boundary-anchored domain/URL regex branches + `4` process-scoped Ethereum RPCs in Q4.10, `5` verified Arctic Wolf `TdAgent` JA3 reference hashes) | `00` (Q0.20-0.31), `01` (Q1.1-1.2, Q1.4, Q1.7), `02` (Q2.1-2.4), `03` (Q3.1-3.3, Q3.7), `04` (Q4.2-4.3, Q4.5-4.6, Q4.8, Q4.10-4.12), `05` (Q5.1-5.6) |

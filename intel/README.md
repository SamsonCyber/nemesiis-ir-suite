# NemesIIS Unified Threat Intelligence Library (`intel/`)

Structured, deduplicated, operator-ready threat intelligence CSVs and unified source provenance for the December 2026 IIS / ASP.NET exploitation campaigns (`CVE-2026-142748` NemesIIS, `CVE-2026-105519` IIS Path/Query Desync, and `CVE-2026-145705` IIS2Bleed).

Every file in this directory is pure ASCII UTF-8, strictly deduplicated, and maintained in 1:1 parity with `kql/05_ioc_hunting_hashes_ips_filenames.kql`, `kql/04_post_exploitation_and_persistence.kql`, and `kql/01_iis_exploitation_and_w3wp_spawns.kql`.

---

## Files in This Directory

| File | Rows | Columns | Contents & Parity |
|---|---:|---|---|
| `iocs_sha256.csv` | 278 | `SHA256,MalwareFamily,Filename,Stage,Confidence,Source` | All 278 verified endpoint malware, webshell, loader, BYOVD, Notepad++ plugin-agent, ransomware, and cryptominer SHA-256 hashes (264 Waves 1-3 + 12 LevelBlue OTX + 2 ThruntingLabs/InfoGuard; 100% parity with `kql/05` Q5.1/Q5.2). Excludes researcher outer ZIP containers, Linux ELFs, and operator-workspace correlation hashes; `zoom.exe` (legitimate signed binary abused for WINMM.dll sideload, InfoGuard Link 35) is INCLUDED with Medium confidence and explicit context. |
| `iocs_sha1.csv` | 65 | `SHA1,MalwareFamily,Filename,Stage,Confidence,Source` | All 65 verified SHA-1 payload hashes (62 SophosLabs `sha1`-tagged + 1 `url`-mistyped SHA-1 for `rs_32efff721d97.exe` + 2 ESET NemesIIS Autohunt worm hashes: `sihosts.exe` dropper, `iis.exe` C2 payload; includes `m15.dll`, `nc.ps1`, `nx.aspx`, `nmx.aspx`, `nemesiis.exe`, `stage2_etherhiding.py`; 100% parity with `kql/05` Q5.5). |
| `iocs_network.csv` | 625 | `Indicator,Type,Category,Context,Confidence,Source` | All 515 unique routable IPv4s (244 High-confidence C2/payload/exfil/pool, 13 Medium Field Effect/SOCRadar, 258 Low historical scanners/honeypot/Tor-exit incl. Cloudflare shared WARP proxy) + 76 domains + 32 URL paths (ESET Autohunt C2 fetches, Huntress payload/webshell paths, MinerMonitor/GhostScript/OneDriveSyncCore staging) + 2 IPv4-CIDR exploitation ranges (ThruntingLabs 45.130.83.0/24, 173.239.211.0/24); 100% parity with `kql/05` Q5.3 & Q5.6 and `kql/04` Q4.10). |
| `iocs_artifacts.csv` | 229 | `Indicator,ArtifactType,Category,Context,Source` | Drop paths/filenames (`WebGrease.Ext.dll`, `Travel.dll`, `grs.exe -cmd`, `win_upd.aspx`), webshell names/extensions, HTTP headers (`X-Yk`, `X-C`, `X-S: k7d2x`, `X-K`, `X-Op`, `X-Marker`, `X-Trace-Id`, `X-ATOUXL`, `Range: bytes=7886-,4096-`, `/Swagger/Display/ver2/`), User-Agents, CLI canaries (`echo HG[0-9a-f]{8} && whoami`), registry keys, AppContext bypass switches, scheduled tasks, mutexes, named pipes, firewall rule, rogue accounts, Ethereum C2 contract/wallet, Monero wallet, TdAgent JA3s, `yk_aio.dll` TLS cert pin, `Online.dll` imphash, and all 15 MDE + 16 Defender for Cloud + 17 Defender AV alert/threat names (`Exploit:Script/SuspVbBreakOut.A` included). |
| `SOURCES.md` | - | Reference page | Complete clickable directory of all 30 original reference links plus all verified Wave 1-3 vendor advisories, GitHub IoC/KQL/Sigma/YARA/Nuclei/Velociraptor repositories, Gists, and `#NemIIS` X threads. |

---

## Blocking Hygiene (Read Before Importing)

1. **NEVER blindly block `HistoricalScanner-DoNotAutoBlock`, `ExploitSource-DoNotAutoBlock`, `SharedProxy-DoNotBlock`, or `AbusedPublicRpc-ContextOnly` indicators.**
   - `104.28.248.88` is a shared Cloudflare WARP/CDN egress IP (AS13335) abused by the YK toolkit. Blocking it breaks legitimate Cloudflare traffic.
   - `eth.drpc.org`, `eth.merkle.io`, `rpc.flashbots.net`, and `rpc.mevblocker.io` are legitimate public Ethereum RPC providers abused by EtherHiding Python C2 (`contract 0xe2204a0869ace9db931fb79730ae9fa867a67de8`). Hunt them strictly in `w3wp.exe`/Python/PowerShell context (`kql/04` Q4.10); NEVER globally block them if your organization uses Web3/blockchain tooling.
   - Scanner/honeypot/Tor-exit IPs (`Confidence=Low`) rotate across compromised hosts and VPS ranges. Use them as retrospective hunting leads paired with exploit URI or host artifacts, never as automated blocks.
2. **NEVER block parent cloud/CDN/tunnel/paste domains or compromised third-party roots.**
   - Match indicators on `aliyuncs.com`, `workers.dev`, `r2.dev`, `trycloudflare.com`, `b-cdn.net`, `myfilebase.com`, `s3.amazonaws.com`, `myqcloud.com`, `filebin.net`, `lhr.life`, `pinggy-free.link`, `catbox.moe`, `pastebin.com`, `temp.sh`, `tmpfiles.org`, `webhook.site`, and `CompromisedStaging-DoNotBlockRoot` hosts strictly on the exact subdomain or URL path listed in `iocs_network.csv`.
3. **Verify dual-use tools before auto-remediating.**
   - `nxc.exe` (NetExec), `chisel.exe`, and `WinRing0x64.sys` carry `Confidence=Medium` because authorized red-team or hardware-monitoring tools may use them. Confirm process ancestry (`w3wp.exe` / Temp / ProgramData) before isolating.
4. **Correlate public mining pools with process identity.**
   - `xmr-eu1.nanopool.org`, `moneroocean.stream`, and `gulf.moneroocean.stream` carry `Category=MiningPool`, `Confidence=Medium`. Alert/block on IIS servers and verify initiating process.

---

## Operator Import Recipes

### 1. Microsoft Defender XDR Custom Indicators (CSV Bulk Import)

Microsoft Defender XDR (`Settings -> Endpoints -> Rules -> Indicators -> Import`) expects the schema:
`IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,Description,RecommendedActions,RbacGroups,Category,MitreTechniques,GenerateAlert`

Use this PowerShell snippet to generate clean, import-ready Defender XDR CSVs filtered strictly to `Confidence=High` indicators:

```powershell
# Export High-Confidence SHA-256 File Indicators (278 rows)
Import-Csv .\intel\iocs_sha256.csv |
    Where-Object { $_.Confidence -eq 'High' } |
    ForEach-Object {
        [PSCustomObject]@{
            IndicatorType      = 'FileSha256'
            IndicatorValue     = $_.SHA256
            ExpirationTime     = (Get-Date).AddDays(90).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            Action             = 'Audit'   # Change to 'BlockAndRemediate' after review
            Severity           = 'High'
            Title              = "NemesIIS $($_.MalwareFamily) ($($_.Filename))"
            Description        = "Stage: $($_.Stage) | Source: $($_.Source)"
            RecommendedActions = 'Dump w3wp.exe memory before AppPool recycle or reboot; isolate host.'
            RbacGroups         = ''
            Category           = 'Malware'
            MitreTechniques    = 'T1190,T1505.003'
            GenerateAlert      = 'TRUE'
        }
    } | Export-Csv .\mde_import_sha256.csv -NoTypeInformation -Encoding UTF8

# Export Verified SophosLabs SHA-1 File Indicators (63 rows)
Import-Csv .\intel\iocs_sha1.csv |
    Where-Object { $_.Confidence -eq 'High' } |
    ForEach-Object {
        [PSCustomObject]@{
            IndicatorType      = 'FileSha1'
            IndicatorValue     = $_.SHA1
            ExpirationTime     = (Get-Date).AddDays(90).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            Action             = 'Audit'
            Severity           = 'High'
            Title              = "NemesIIS SHA1 $($_.MalwareFamily) ($($_.Filename))"
            Description        = "Stage: $($_.Stage) | Source: $($_.Source)"
            RecommendedActions = 'Dump w3wp.exe memory before AppPool recycle or reboot; isolate host.'
            RbacGroups         = ''
            Category           = 'Malware'
            MitreTechniques    = 'T1190,T1505.003'
            GenerateAlert      = 'TRUE'
        }
    } | Export-Csv .\mde_import_sha1.csv -NoTypeInformation -Encoding UTF8

# Export High-Confidence C2/Staging IPs ONLY (242 rows; excludes all scanners & Cloudflare 104.28.248.88)
Import-Csv .\intel\iocs_network.csv |
    Where-Object { $_.Type -eq 'IPv4' -and $_.Confidence -eq 'High' } |
    ForEach-Object {
        [PSCustomObject]@{
            IndicatorType      = 'IpAddress'
            IndicatorValue     = $_.Indicator
            ExpirationTime     = (Get-Date).AddDays(60).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            Action             = 'Audit'   # Change to 'Block' after verifying no business overlap
            Severity           = 'High'
            Title              = "NemesIIS $($_.Category)"
            Description        = "$($_.Context) | Source: $($_.Source)"
            RecommendedActions = 'Check initiating process (w3wp.exe/vbc.exe/Temp binary) and isolate host.'
            RbacGroups         = ''
            Category           = 'CommandAndControl'
            MitreTechniques    = 'T1071.001,T1105'
            GenerateAlert      = 'TRUE'
        }
    } | Export-Csv .\mde_import_c2_ips.csv -NoTypeInformation -Encoding UTF8
```

*(Note: For `iocs_network.csv` rows where `Type` is `Domain` or `URLPath`, filter to `Confidence -eq 'High'` and import bare `Domain` rows as `IndicatorType = 'DomainName'` and `URLPath` rows as `IndicatorType = 'Url'`.)*

### 2. SIEM Watchlists (Microsoft Sentinel, Splunk, Elastic)

- **Microsoft Sentinel:** Upload `iocs_sha256.csv` (`SHA256`), `iocs_sha1.csv` (`SHA1`), and `iocs_network.csv` (`Indicator`) directly as Watchlists (`NemesIIS_SHA256`, `NemesIIS_SHA1`, `NemesIIS_Network`), then reference via `_GetWatchlist('NemesIIS_Network') | where Confidence == "High"`.
- **Splunk:** Upload all four CSVs as Lookup Table Files and join on `SHA256`, `SHA1`, or `Indicator`.
- **Elastic / Kibana:** Import via Threat Intelligence / Enrich Policy on `SHA256`, `SHA1`, or `Indicator`.

### 3. Offline Local Triage & CSV Cross-Checking (PowerShell)

Check a folder of acquired or suspicious files directly against both `iocs_sha256.csv` and `iocs_sha1.csv` on an analyst workstation:

```powershell
$sha256 = @{}; Import-Csv .\intel\iocs_sha256.csv | ForEach-Object { $sha256[$_.SHA256.ToLower()] = $_ }
$sha1   = @{}; Import-Csv .\intel\iocs_sha1.csv   | ForEach-Object { $sha1[$_.SHA1.ToLower()]     = $_ }

Get-ChildItem -Path 'D:\CaseEvidence\suspicious_artifacts' -Recurse -File | ForEach-Object {
    $h256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower()
    $h1   = (Get-FileHash -Algorithm SHA1   -LiteralPath $_.FullName).Hash.ToLower()
    if ($sha256.ContainsKey($h256)) {
        [PSCustomObject]@{ File = $_.FullName; Algo = 'SHA256'; Hash = $h256; Family = $sha256[$h256].MalwareFamily; KnownName = $sha256[$h256].Filename; Source = $sha256[$h256].Source }
    } elseif ($sha1.ContainsKey($h1)) {
        [PSCustomObject]@{ File = $_.FullName; Algo = 'SHA1';   Hash = $h1;   Family = $sha1[$h1].MalwareFamily;     KnownName = $sha1[$h1].Filename;     Source = $sha1[$h1].Source }
    }
} | Format-Table -AutoSize
```

For Defender XDR Advanced Hunting directly without Watchlists, use `kql/05_ioc_hunting_hashes_ips_filenames.kql`, which embeds the exact same 278 SHA-256 hashes, 65 SHA-1 hashes, 515 categorized IPv4s (+2 CIDR ranges via ipv4_is_in_range in Q5.6), and 92 C2/staging/pool domain branches (plus the 4 EtherHiding Ethereum RPC endpoints in `kql/04` Query 4.10).

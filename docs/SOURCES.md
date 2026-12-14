# Threat Intelligence & Detection Sources

Primary advisories, technical writeups, X threads, and detection repositories incorporated into this suite.

## Vendor Advisories & Technical Writeups

| Source | Focus |
|---|---|
| [Microsoft Security Blog (Dec 11, 2026)](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) | Authoritative guidance for `CVE-2026-142748` / `CVE-2026-105519`, ARTEX 21-min post-ex timeline, Exchange Auth Cert export, Defender AV/EDR/Cloud alert catalog, `Generate-MachineKey`, and ASP.NET hardening switches |
| [SLCyber / WatchTowr Research (NemesIIS)](https://www.slcyber.io/research/nemesiis) & [Full Writeup](https://www.slcyber.io/research/nemesiis-writeup) | Root-cause breakdown of the 3 chained NemesIIS gadgets (`LegacyNormalizePath`, `iisutil.dll` `savedQuery`, `VBCodeGenerator` `#ExternalSource` breakout) |
| [Huntress Blog (NemesIIS Exploitation)](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) & [Huntress IoC CSV](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) | `w3wp.exe -> vbc.exe` twin-spawns, `o_<6alnum>.txt`, `GodPotato-NET4.exe`, `m15.dll`, `FileEncryptor20.dll`, `_vti_<6hex>.aspx`, timestomped `Wolf.aspx`, SHA-256 & C2 IoCs |
| [Elastic Security Labs (Post-Exploitation Hunting)](https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis) | `.compiled` `virtualPath` inspection, `App_Web_*.dll` `imphash` non-uniqueness warning, timestomped webroot hunting, `WinHost`/`nxc.exe` IoCs |
| [PwnDefend (CVE-2026-142748 Analysis)](https://www.pwndefend.com/2026/12/09/cve-2026-142748-nemesiis/) & [48h Honeypot Report](https://www.pwndefend.com/2026/12/11/what-attackers-do-to-an-internet-exposed-windows-iis-host-in-48-hours/) | Raw W3C IIS log payloads, `500`-status RCE execution proof, live attacker IPs, scanner User-Agents, `targetFramework="4.8"` behavior |
| [Soroush Dalili (.NET Auto-Generated Machine Keys)](https://soroush.me/blog/danger-of-stealing-auto-generated-net-machine-keys) | `AutoGenKeyV4` registry storage (`HKCU`/`HKLM`/`L$ASP.NETAutoGenKeysV4`), `IsolateApps` vs `IsolateByAppId`, reflection harvesting APIs, AppPool rotation requirement |
| [Blackfish Security (Fileless Stage-2 Turf War)](https://blackfish-defended.com/research/nemesiis-fileless-stage2-turf-war/) | `NmsLoader`, `yk_aio.dll` (`RegisterVirtualPathProviderInternal`, `x-yk-key`), `iisexpress_worker.exe`, memory-dump-before-recycle rule |
| [NemesIIS.org](https://nemesiis.org/) & [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) | Dec 8 KB & `System.Web.dll` fixed-version matrix, `HTTPERR` `400` visibility split, CP1252/UTF-8 log decoding |
| [PCMag (CVE-2026-105519 Coverage)](https://www.pcmag.com/news/not-just-nemesiis-microsoft-discloses-similar-flaw-also-being-exploited) | `CVE-2026-105519` disclosure timeline & metadata cross-check |

## Detection Rules & Community Repos

| Source | Focus |
|---|---|
| [ShanHolo CVE-2026-105519 KQL](https://github.com/ShanHolo/Detection-Rules/blob/main/CVE-2026-105519/CVE-2026-105519-IIS-hunt.kql) | MDE Advanced Hunting `Exploit:Win32/IISMemLeak.BT` + `w3wp.exe` child/grandchild `machineKey` hunt |
| [Andrew Schwartz (`@4ndr3w6`) Sigma Gist](https://gist.github.com/4ndr3w6/f145c029cba3dadc64c6caeb9c4357f1) & [YARA Gist](https://gist.github.com/4ndr3w6/d9fbb54f63a38c32ba7817ac47c531b8) | `Temporary ASP.NET Files` Sigma rules (translated to MDE XDR) & UTF-8/UTF-16LE VB CodeDOM YARA patterns (ported to PowerShell) |
| [SigmaHQ PR #6750](https://github.com/SigmaHQ/sigma/pull/6750) | `proc_creation_win_iis_machine_key_discovery.yml` (ported to MDE KQL) |
| [benpturner/IISniperBOF](https://github.com/benpturner/IISniperBOF) | Zero-child-process blind spots, `X-S`/`X-C` headers, `numRecompilesBeforeAppRestart` |
| [Yamato Security Juntei v1.3.0](https://github.com/Yamato-Security/juntei/releases/tag/v1.3.0) | IIS2Bleed (`CVE-2026-145705`) `404` on `/WEB~1.CON` -> `206` within 5 min correlation |

## Threat-Intel X Threads & Live `#NemIIS` Campaign Sources

- `@Darkfibr3` (`2132195419501334957`) - Fileless Stage-2 implants (`NmsLoader`, `yk_aio.dll`)
- `@ellishlomo` (`2132039833287643562`) - Mallox ransomware IoCs & compile-to-encrypt KQL
- `@0x534c` (`2131407935737659606`, `2131751918934397161`, `2131271551760974262`) - MDE XDR KQL for `ValidationKeyInternal`/`DecryptionKeyInternal`/`s_autogenKeys`, IMDS, and TVM/AV alert correlation
- `@LandscapeThreat` (`2131629015769231664`) - SOCRadar hashes & actor IPs
- `@msftsecresponse` (`2131515659377136039`) - Full OS reboot & machineKey rotation guidance
- `@XBToshi` (`2131188360006054268`) - `KB5137282` and `NEMESIIS_REV_SHELL` PoC markers
- `@0gtweet` (`2131390956997943715`) - `cs-uri-stem` `winsxs` hunting & scanner IP leads
- `@_JohnHammond` (`2130777616441573738` + parent thread) - Payload walkthrough & Huntress triage slides
- `@benpturner` (`2131123713244549175`), `@ShanHolo` (`2130927493016080624`), `@inversecos` (`2130575776747782378`), `@MalwareBibleJP` (`2131936661739339789`), `@DFIR_Radar` (`2131872523281166543`), `@ncbrady` (`2132215809351266642`)
- `@r3nzsec` (`2131655180169195906` + full thread) - GX bot (`4e.exe`), `Sorry` MSBuild `project.xml` / `FileEncryptor20`, `Chrome-2.exe` / WinRing0, `nms` toolkit (`defauIt.aspx`), and YK toolkit (`iisexpress_worker.exe`)
- Additional `#NemIIS` campaign intel corroborated across Unit 42, Acronis TRU, Arctic Wolf, Bitdefender, Symantec, Sophos, Cisco Talos, TrustedSec (compatibility-switch bypass audit), and Field Effect.

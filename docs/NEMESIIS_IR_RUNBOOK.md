# NemesIIS, CVE-2026-105519 & IIS2Bleed Incident Response Runbook

**Audience:** Incident Response (IR) and SOC analysts triaging Windows / IIS / ASP.NET servers prior to lifting host isolation.  
**Primary Incident Window:** December 8, 2026 onward (use `-SinceDate 2026-12-04T00:00:00Z` when hunting early pre-disclosure probing).  
**Suite Entrypoints:** `scripts/triage/Check-*.ps1` (8 standalone checks), `scripts/acquire/Export-*.ps1` & `Collect-EvidenceBundle.ps1`, `scripts/remediation/*.ps1`, and `kql/*.kql`.

---

## 1. Executive Summary & Non-Negotiable IR Rules

Between December 8 and December 11, 2026, three vulnerabilities across the Windows HTTP/IIS/.NET Framework stack were disclosed and actively exploited:
1. **`CVE-2026-142748` ("NemesIIS"):** Unauthenticated RCE in ASP.NET (.NET Framework 3.5 / 4.x) dynamic compilation. Works against a stock IIS + ASP.NET installation with zero custom application code.
2. **`CVE-2026-105519` (IIS Path/Query Desync):** Out-of-band IIS vulnerability enabling authentication/authorization bypass, source/memory disclosure (including classic ASP.NET `machineKey` extraction), worker crashes (DoS), and configuration-dependent RCE, often leaving **no disk artifacts**.
3. **`CVE-2026-145705` ("IIS2Bleed"):** Kernel `http.sys` HTTP/2 and HTTP/3 range-request over-read leaking adjacent cached files (such as `web.config` `<machineKey>` and `connectionStrings`) over the wire.

**Five operational rules for every IR analyst:**
1. **Keep isolated and dump `w3wp.exe` memory + volatile state BEFORE recycling, patching, or rebooting** whenever triage indicates `Probable` or `Positive` compromise. Active actors deploy fileless .NET assemblies (`m15.dll`, `NmsLoader`, `yk_aio.dll`, `sync_status.exe`) strictly inside `w3wp.exe` memory.
2. **Apply BOTH update tracks:** The December 10 out-of-band Windows update (`CVE-2026-105519`, which supersedes the Dec 8 Windows CU including `CVE-2026-145705`) does **not** include the December 8 `.NET Framework` update (`CVE-2026-142748`).
3. **`iisreset` and AppPool recycles do NOT remediate:** A full OS reboot is required to unload vulnerable CLR/native binaries from memory.
4. **Verify patches via `System.Web.dll` + CBS/WUA, not `Get-HotFix` alone:** `Get-HotFix` frequently omits `.NET Framework` updates.
5. **Rotate ASP.NET Machine Keys AFTER patching and rebooting:** Deleting an explicit `<machineKey>` element does not regenerate registry-backed `AutoGenKeys`. Create a new Application Pool (or deploy a new unique `<machineKey>`) after patching so stolen keys cannot be used for post-patch ViewState RCE.

---

## 2. Vulnerability Mechanics & Patch Matrix

### 2.1 Cross-CVE Comparison

| Attribute | `CVE-2026-142748` (NemesIIS) | `CVE-2026-105519` (IIS Desync) | `CVE-2026-145705` (IIS2Bleed) |
|---|---|---|---|
| **Component** | .NET Framework 3.5 / 4.x (`System.Web.dll`, `VBCodeGenerator`, `aspnet_filter.dll`/`iisutil.dll`). ASP.NET Core is **not** affected. | IIS on Windows & Windows Server (plus Visual Studio `iisexpress.exe` and Azure App Service for Windows). | Windows `http.sys` kernel driver (HTTP/2 & HTTP/3 multi-range responses). |
| **CVSS 3.1** | 9.8 (Critical) (`AV:N/AC:L/PR:N/UI:N`) | 8.1 (Critical/High; AC:High; bypass requires Forms auth or URL auth rules; DoS applies regardless) | 7.5 (High) memory disclosure; chains to RCE if `web.config` `machineKey` is leaked. |
| **Patch Release** | Dec 8, 2026 (.NET Framework updates) | Dec 10, 2026 (OOB Windows CU; cumulative over Dec 8 Windows CU, excludes Dec 8 .NET) | Dec 8, 2026 (Windows CU; superseded by Dec 10 OOB Windows CU) |
| **Defender AV Names** | `Exploit:Script/IISNemes.A!gen`, `!exchg`, `!sp`, `IISNemes.BB/BC/BD`, `Exploit:Script/SuspVbBreakOut.A`, `SuspSharePointInstance.G`, `SharePointLoadShell.G`, `Behavior:Win32/NemesIISBlobArtifacts.AA!nri`, `Behavior:Win32/NemesIISUriArtifacts.C!nri`, `Exploit:Python/CVE-2026-142748.{A,B,C}!dha` | `Exploit:Win32/IISMemLeak.BT`, `Exploit:Script/IISLeak.A` (note: community posts sometimes call `CVE-2026-105519` "IISMemLeak" after this signature) | Patched via `http.sys` OS update (`Exploit:Python/CVE-2026-145705.FA!MTB` / ThreatID `2147984083` for Python probes; `IISMemLeak.BT` belongs to `CVE-2026-105519`). |
| **Primary Evidence** | `w3wp.exe -> vbc.exe`, `.compiled` XML + `App_Web_*.dll`, `Windows\Temp`, W3C & `HTTPERR` logs | IIS W3C logs, WAF logs, `HTTPERR`, WAS Event `5011` crashes (often zero disk trace) | IIS W3C logs (`404` on `/WEB~1.CON` followed by `206` Partial Content from same client IP) |
| **CISA KEV / BOD 26-04** | Added `2026-12-09`, Due `2026-12-12`, Ransomware: `Known`, `forensicTriage: Yes` (BOD 26-04) | Added `2026-12-10`, Due `2026-12-13`, Ransomware: `Unknown`, `forensicTriage: Yes` (BOD 26-04) | Not in CISA KEV (as of `2026-12-14`) |

**Enterprise Role & Exposure Notes (Exchange, SharePoint, WSUS, SCCM, AD FS):**
- **High-priority IIS-hosted enterprise apps:** Exchange Server / SE, SharePoint Server / SE, WSUS, Office Online Server, ConfigMgr/SCCM IIS site system roles (`SMS_BGB` / Management Point / Distribution Point), Citrix StoreFront, Passwordstate, ConnectWise Automate, Delinea Secret Server, MOVEit Transfer, and Veeam Enterprise Manager (pass custom webroots via `-AdditionalWebRoots` to `Check-PatchAndReboot.ps1`, `Check-CompiledAspNet.ps1`, and `Check-WebrootsAndDlls.ps1`).
- **AD FS 3.0+ nuance (Server 2012 R2-2025):** Standalone modern AD FS (`Microsoft.IdentityServer.ServiceHost.exe`) binds directly to `http.sys` rather than IIS (`w3wp.exe`), so it is **not** exposed to `CVE-2026-142748` or `CVE-2026-105519` unless IIS + ASP.NET is co-hosted on the same box; however, it still requires the Dec 8/10 Windows CU to patch kernel `http.sys` (`CVE-2026-145705`).

**Sibling Dec 2026 IIS / `http.sys` / Exchange CVEs (Tracked Separately, Do Not Mix Into NemesIIS RCE Score):**
- **`CVE-2026-145693`** (Microsoft Exchange Server Spoofing/XSS, CVSS 9.3, `Exploited: Yes` per MSRC `2026-Dec` CVRF): Actively exploited Exchange vulnerability with a distinct mechanism from IIS/NemesIIS; track via Exchange advisories separately.
- **`CVE-2026-128183`** (Windows IIS Tampering, CVSS 7.5, CWE-706): Name/reference resolution tampering; not part of the observed NemesIIS RCE chain (`Exploited: No`).
- **`CVE-2026-124162`** (Windows HTTP Protocol Stack Tampering, CVSS 7.5, CWE-444): HTTP request/response smuggling in `http.sys`; relevant to path/query desync testing with zero observed exploitation in the Dec 2026 CVRF.
- Other Dec 2026 `http.sys`/IIS/WinHTTP CVEs (9 unexploited IIS CVEs `CVE-2026-127973`, `128002`, `128008`, `128142`, `128170`, `128174`, `128254`, `128288`, `145297`; 5 unexploited `http.sys` DoS/local disclosure CVEs `CVE-2026-122507`, `122658`, `122904`, `124161`, `125537`; plus `142716`, `122825`, `122834`, `145321`, and ASP.NET Core `CVE-2026-133288`..`136581`) all show `Exploited: No` in MSRC's `2026-Dec` CVRF and must not inflate NemesIIS compromise scoring.

### 2.2 NemesIIS (`CVE-2026-142748`) Three-Gadget Chain

NemesIIS requires zero authentication and chains three logic flaws in a single HTTP request:

1. **Gadget A (`LegacyNormalizePath` + `IsSuspiciousPhysicalPath` Fallback):**
   When `Switch.System.IO.UseLegacyPathHandling` is active (the default whenever `<httpRuntime targetFramework>` is omitted or `<= 4.6.1`, even on .NET 4.8 servers), `System.IO.Path.LegacyNormalizePath` collapses multi-dot segments (`...`, `....`) into `..`, whereas `http.sys` and IIS treat `...` as a normal directory name. `System.Web.Util.FileUtil.IsSuspiciousPhysicalPath` normally catches normalization mismatches, but if `path.Length > 259` or `path.IndexOf(':', 2) > 0`, it sets `pathTooLong = true` and falls back to checking only exact `\..\` strings. Attackers smuggle a colon (`:`) or >259 characters to traverse out of `wwwroot` via `/.../.../.../.../Windows/WinSxS/...`.
2. **Gadget B (`iisutil.dll` `savedQuery` Stale Pointer on Cookieless Rewrite):**
   Even when an app does not use cookieless sessions, `aspnet_filter.dll` is enabled by default for ASP.NET 4 and rewrites cookieless modifiers such as `/(X(A))/`. During native URL cleaning, `iisutil.dll` saves `savedQuery = dst` at `?` and executes `ACTION_BACKUP` on `/..` without updating `savedQuery`. A path like `/(X(A))/p/ssssss/..?\..\..?x` rewinds `dst` while leaving `savedQuery` behind, splitting the request into `Path = /p/?\..\..` and `Query = x`. This smuggles `\..\..` past `http.sys` and lets attackers smuggle `:` into `Request.FilePath` while keeping normalized `Request.Path` short (bypassing `maxUrlLength`).
3. **Gadget C (`VBCodeGenerator` `#ExternalSource` Breakout + `Shared Sub New`):**
   Every Windows install includes plain-text `default.aspx` carriers both in the WinSxS component store (`C:\Windows\WinSxS\*aspnet_webadmin*\default.aspx`) and directly in the .NET Framework tree (**non-WinSxS built-in carriers:** `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ASP.NETWebAdminFiles\default.aspx` and `C:\Windows\Microsoft.NET\Framework\v4.0.30319\ASP.NETWebAdminFiles\default.aspx`). Both start with `<%@ Page MasterPageFile=...` and **no `Language=` attribute** on the `@ Page` directive (verified locally on Windows 11 build 26100; do not require `DCS\x01` compression headers). Even if a `<script runat="server" language="cs">` block exists inside the page, page-level compilation falls back to the machine default (`defaultLanguage="vb"` in `.NET` `web.config`), invoking `vbc.exe`. During CodeDOM generation, `VBCodeGenerator.GenerateLinePragmaStart` writes the unnormalized filename directly into `#ExternalSource("<FileName>",<LineNumber>)`. Windows blocks ASCII `"` and `\n` in paths, but VB.NET accepts Unicode curly/fullwidth quotes (`U+201C`, `U+201D`, `U+201E`, `U+FF02`) as string delimiters and Unicode separators (`U+2028`, `U+2029`, `U+0085`) as line breaks. Although `UrlPath.ReduceVirtualPath` later throws `HttpException: Cannot use a leading .. to exit above the top directory` on `PathInfo`, `BuildManager` compiles and instantiates `New ASP.<page>()` **before** that exception fires. Injecting `Shared Sub New` (the class constructor) executes attacker VB.NET code during type initialization. Note that any readable `.aspx`/`.ashx`/`.asmx`/`.ascx` page outside the app root can serve as an alternate carrier (including C# `#line` pragma variants compiled via `csc.exe` when `urlLinePragmas="true"` / `LinePragmas="true"`).
   - **SharePoint No-`/(X(` Body-C# Variant (Lupovis / TrustedSec):** Attackers targeting SharePoint (`/_layouts/15/`) or existing VB `.aspx` pages can **omit `/(X(` entirely**, pad past 259 mapped physical path characters (`web root + URI`), traverse with `/.../`, and call `Microsoft.CSharp.CSharpCodeProvider().CompileAssemblyFromSource(..., HttpContext.Current.Request(0))`, spawning `w3wp.exe -> csc.exe` / `cvtres.exe` without `vbc.exe` or `WinSxS`.

### 2.3 `CVE-2026-105519` (IIS Path/Query Desync) & `CVE-2026-145705` (IIS2Bleed)

- **`CVE-2026-105519`:** Crafted cookieless `(X(` sequences combined with `/..?\..\` and `WebResource.axd` (or `.ashx`/`.aspx` or `.js` split-brain `/(X(A))/<file>.js/..?\..`) exploit a stale query offset in `UlpCleanAndCopyUrlByType` (`iisutil.dll` / `iisrtl.dll`, confirmed by Equixly's Dec 11 patch diff), causing IIS and ASP.NET to disagree on `Request.Path` vs `Request.FilePath` (for example, `Request.Path = /app/WebResource.axd` while `Request.FilePath = /app/secret/h.ashx`). Authorization evaluates one path while handler routing executes the other, allowing Forms authentication / `<location>` bypass (**returning HTTP `200` anonymously instead of a `302` login redirect**, per Microsoft Figure 5), source/memory disclosure, `machineKey` theft on classic ASP.NET, `w3wp.exe` crashes (WAS `5011` or `Application Error` Event `1000` faulting `iiscore.dll` with `0xc0000005` on Exchange OWA/ECP + `HTTPERR` `Connection_Abandoned_By_ReqQueue`), or RCE. Also applies to Visual Studio IIS Express (`iisexpress.exe`) and Azure App Service for Windows. Microsoft warns exploitation may leave **no artifacts on disk**.
- **`CVE-2026-145705` (IIS2Bleed):** Exploits a stale range count in `http.sys` HTTP/2 and HTTP/3 multi-range handling. An attacker primes the IIS file cache with a static asset (`GET /assets/logo.png` -> `200`), loads `web.config` into an adjacent cache slot via its 8.3 shortname (`GET /WEB~1.CON` -> `404`), and sends a multi-range request (`206`) whose second open-ended range (`bytes=N-`) reads past the buffer into `web.config`, leaking `validationKey`, `decryptionKey`, and `connectionStrings`.

### 2.4 Affected Versions, Fixed Builds, KBs & Mitigations

- **EOL Alert:** **Windows Server 2012 / 2012 R2** (ESU ended October 14, 2026) and **Exchange 2016 / 2019** are affected and have **no patch**. Isolate, migrate, or enforce strict perimeter WAF blocking plus `.NET` AppContext mitigations where supported (note CLR v2.0 pools on .NET 2.0/3.5 cannot disable `UseLegacyPathHandling`).
- **Why `Get-HotFix` fails:** `Get-HotFix` frequently omits `.NET Framework` updates. Always verify CBS packages (`HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`) and actual `System.Web.dll` / `http.sys` `FileVersionInfo` plus OS `UBR` (to account for newer superseding CUs).

#### Dec 8, 2026 `.NET Framework` KBs & Minimum Fixed `System.Web.dll` (`CVE-2026-142748`)

| OS / Version | Build | .NET Framework | KB | Min Fixed `System.Web.dll` |
|---|---|---|---|---|
| Windows Server 2025 | 26100 | 3.5 & 4.8.1 | `KB5137282` | `2.0.50727.9192` / `4.8.9366.0` |
| Windows Server 2022 | 20348 | 3.5 & 4.8.1 | `KB5137284` | `2.0.50727.9192` / `4.8.9366.0` |
| Windows Server 2022 | 20348 | 3.5 & 4.8 | `KB5137287` | `2.0.50727.9192` / `4.8.4813.0` |
| Windows Server 2019 / Win10 1809 | 17763 | 3.5 & 4.8 | `KB5137289` | `2.0.50727.9077` / `4.8.4813.0` |
| Windows Server 2019 / Win10 1809 | 17763 | 3.5 & 4.6.2-4.7.2 | `KB5137290` | `2.0.50727.9077` / `4.7.4152.0` |
| Windows Server 2016 / Win10 1607 | 14393 | 4.8 | `KB5137295` | `4.8.4813.0` |
| Windows Server 2016 / Win10 1607 | 14393 | 3.5 & 4.6.2-4.7.2 | `KB5134786` (OS CU) | `2.0.50727.8990` / `4.7.4152.0` |
| Windows 11 26H2 | 26300 | 3.5 & 4.8.1 | `KB5137299` | `2.0.50727.9192` / `4.8.10011.0` |
| Windows 11 26H1 | 28000 | 4.8.1 / 3.5 | `KB5137297` / `KB5138063` | `4.8.9366.0` / `2.0.50727.9192` |
| Windows 11 24H2 / 25H2 | 26100 / 26200 | 3.5 & 4.8.1 | `KB5137282` | `2.0.50727.9192` / `4.8.9366.0` |
| Windows 11 23H2 | 22631 | 3.5 & 4.8.1 | `KB5137286` (check `System.Web.dll`) | `2.0.50727.9192` / `4.8.9366.0` |
| Windows 10 21H2 / 22H2 | 19044 / 19045 | 3.5 & 4.8.1 / 4.8 | `KB5137285` (4.8.1) / `KB5137288` (4.8) | `2.0.50727.9192` / `4.8.9366.0` / `4.8.4813.0` |
| Windows Server 2012 / 2012 R2 | <14393 | Any | **None (EOL Oct 14, 2026)** | Vulnerable |

*(Note: SharePoint Subscription Edition Dec 8 fix is `KB5002953`. On Server 2016 with both .NET 4.8 and 3.5 enabled, both `KB5137295` and `KB5134786` are needed.)*

#### Dec 10, 2026 OOB Windows KBs (`CVE-2026-105519` & supersedes Dec 8 `CVE-2026-145705`)

- **Windows Server 2025:** `KB5143580` (Hotpatch: `KB5143588`)
- **Windows Server 2022:** `KB5143584` (including Hotpatch)
- **Windows Server 2019 / Win10 1809:** `KB5143582`
- **Windows Server 2016 / Win10 1607:** `KB5143581`
- **Windows 11 26H1:** `KB5143578`
- **Windows 11 24H2 / 25H2 / 26H2:** `KB5143579` (Hotpatch: `KB5143587`)
- **Windows 10 21H2 / 22H2:** `KB5143583`

#### Interim Mitigations & Microsoft Defender Hardening (Supplement Only, Not a Patch Replacement)
- **Disable legacy path handling (.NET 4.x):** Set `Switch.System.IO.UseLegacyPathHandling=false` in `HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext` (plus `WOW6432Node` for 32-bit pools), `machine.config`, or `web.config` (`<runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />` or `<appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" />`), OR set `<httpRuntime targetFramework="4.6.2" />` (or higher; `<compilation targetFramework>` alone does **not** disable it).
  - **Blog typo & lab warning:** Microsoft's Dec 11 blog `<pre>` snippet contained a literal bracket typo (`Switch.System.[IO].UseLegacyPathHandling`); production configs **must** use `Switch.System.IO.UseLegacyPathHandling` without brackets. Also note Bitdefender lab testing showed `UseLegacyPathHandling=false` alone can fail to block traversal when `targetFramework` is omitted in some `web.config` contexts, so pair it with `<httpRuntime targetFramework="4.6.2"+>` where supported.
- **Turn off URL line pragmas (all ASP.NET apps including .NET 2.0-3.5):** Confirm `<compilation urlLinePragmas="false" />` (the default) and verify `LinePragmas="true"` is absent from `.aspx`/`.ascx`/`.master` directives.
- **Patch-Disable Compatibility Switches (TrustedSec Patch Diff):** Even on a patched server, enabling any of these three Microsoft compatibility switches silently disables the `CVE-2026-142748` fix and re-opens the vulnerability; audit `web.config`, `machine.config`, and `AppContext` registry overrides to confirm none are enabled:
  - `Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName`
  - `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck`
  - `aspnet:UseLegacySuspiciousPhysicalPathCheck`
- **Defender Antivirus, EDR & Server AMSI:** Keep Microsoft Defender Antivirus **cloud-delivered protection ON** and **EDR in block mode**. Identify and remove Defender AV exclusions covering `Temporary ASP.NET Files` and custom `<compilation tempDirectory>` paths. On **Exchange Server**, install the latest cumulative updates and keep `HttpRequestFilteringModule` active; on **SharePoint Server**, install the latest updates and run the **SharePoint Products Configuration Wizard** (AMSI became enabled by default in September 2023 / 23H2 and mandatory/non-deactivatable in the September 2025 Public Update).
- **Perimeter WAF & IP Restrictions:** Restrict internet-facing and `.NET 2.0-3.5` apps (`ipsecurity`), and deploy separate Azure WAF rules for `CVE-2026-142748` (`4580359`) and `CVE-2026-105519` (`4581166`), Akamai (`3000993`), Check Point (`CPAI-2026-19574`), or Corelight Suricata (`7709904`-`7709908`). WAFs do not protect internal/east-west IIS access.
- **Microsoft Defender for Cloud & Threat Analytics References:**
  - **Threat Analytics GUIDs:** `CVE-2026-142748` (`97472340-c448-478b-b397-e191f0bce374`), `CVE-2026-105519` (`ad680b5e-9970-4521-8d5a-853841e771e9`).
  - **Defender for Cloud Alert Titles (16):** `Potential ASP.NET path-handling abuse detected` (key ASP.NET-specific alert), `Attempt to run high privilege command detected`, `Detected decoding of an executable using built-in certutil.exe tool`, `Detected encoded executable in command line data`, `Detected file download from a known malicious source`, `Detected obfuscated command line`, `Executable found running from a suspicious location`, `Possible credential dumping detected`, `Raw data download detected`, `Suspicious Activity Detected`, `Suspicious download using Certutil detected`, `Suspicious PowerShell Activity Detected`, `Suspicious PowerShell cmdlets executed`, `Suspicious PowerShell execution detected`, `Suspicious process executed`, `Unusual process execution detected`.

---

## 3. IIS W3C vs `HTTPERR` Log Forensics

### 3.1 Visibility Split (`W3C` vs `HTTPERR` vs WAF)

- **`C:\Windows\System32\LogFiles\HTTPERR\httperr*.log` (`http.sys`):** Uses a **fixed, headerless format** (`date time cs-version cs-method cs-uri sc-status s-reason`) with **no `cs-uri-query` field**, a **1 MB default truncate size** (controlled by `EnableErrorLogging`, `ErrorLoggingDir`, and `ErrorLogFileTruncateSize` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`), and admin/SYSTEM-only permissions. `http.sys` rejects requests containing `%uXXXX` encodings (on builds that block them), raw/encoded `CR`/`LF`/`NUL` (`%0d`, `%0a`, `%00`), or `FieldLength` violations with HTTP `400` before IIS sees them. **Scope limit:** Because `HTTPERR` has no `cs-uri-query` column, `?`-smuggled traversal (`/(X(A))/.../..?\..\..` in NemesIIS Gadget B or `CVE-2026-105519`) is structurally invisible after `?` in `HTTPERR`. Treat `HTTPERR` `400` hits as pre-IIS scanner/probe telemetry, not proof of local ASP.NET execution or full exploit coverage.
- **`C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log` (plus custom paths / `dontLog` settings in `applicationHost.config`):** Logs requests that pass `http.sys` and reach IIS, including UTF-8 or CP1252 characters (`%E2%80%9C`/`%E2%80%9D`/`%EF%BC%82`, `%E2%80%A8`, `/.../`, and `/..?\..\..`). W3C does **not** log POST request bodies or response headers (`X-Marker: hackedhacked`, `X-K`, `X-Op`, `x-yk-key`, `POST` EWS payloads) by default, and `cs(User-Agent)` is only logged if enabled in the site's field selection.
- **WAF / Load Balancer Logs:** Required for raw unnormalized URIs, custom headers, POST bodies, and true client IPs behind reverse proxies.

### 3.2 Critical Parsing & Interpretation Rules

1. **`cs-uri-stem` + `cs-uri-query` Split:** `aspnet_filter.dll` often strips `/(X(A))` before W3C logging (whereas WAF logs or `CVE-2026-105519` requests retain `/(X(`). Meanwhile, the `?` inside `/..?\..\..` splits the payload across `cs-uri-stem` and `cs-uri-query`:
   - `cs-uri-stem`: `/:”,1)Ⳙ#If+P=0.../.../Windows/WinSxS/.../default.aspx/`
   - `cs-uri-query`: `\..\..\..\..\..\..\..\..\..\..\..\..\..\..`
   Always inspect the raw `cs-uri-stem`, raw `cs-uri-query`, and the combined `cs-uri-stem + "?" + cs-uri-query` alongside percent-decoded/Unicode-normalized views (matching case-insensitively and without anchoring to `^/`, so proxy absolute-form URIs `GET http://host/...` still match).
2. **UTF-8 / CP1252 Mojibake, `+` Ambiguity & UTC Alignment:** IIS logs spaces as `+` in `cs-uri-stem` (so literal `+` is ambiguous; do **not** globally replace `+` with spaces before matching VB operators or `set /a`). When `logInUTF8=false` or raw high bytes are sent, IIS can write CP1252 mojibake (for example `Ⳙ` representing `U+2028`). Scanners must decode `%XX`/`%uXXXX` safely without throwing `UriFormatException` and evaluate both raw and decoded views. Note that **W3C and `HTTPERR` timestamps are UTC**, whereas Windows Event Viewer displays local time; always normalize all timestamps to UTC before correlating logs.
3. **Client IP Attribution Behind Proxies:** W3C `c-ip` records the immediate TCP peer (the load balancer, ARR proxy, or Exchange front end). When correlating attackers behind a proxy, inspect WAF/LB logs or trust only the rightmost hop inserted by a trusted proxy in `X-Forwarded-For` / `X-FE-ClientIP` (never a client-spoofable leftmost header value).
4. **`sc-status = 500` Does NOT Mean Failed Exploitation:** In verified NemesIIS lab logs, successful `whoami` RCE logged `500 0 0` (`time-taken = 2360` ms). `Shared Sub New` executes during type initialization **before** `UrlPath.ReduceVirtualPath` throws the `500` `HttpException` (unless the payload calls `Response.End()`, yielding `200`). Treat `200` and `500` on matching NemesIIS URIs as high-priority suspected execution requiring host corroboration.
5. **`CVE-2026-105519`, Post-Patch NemesIIS & `CVE-2026-145705` Log Signatures:**
   - **`CVE-2026-105519` (including `http.sys`-stripped W3C logs):** On unpatched IIS hosts, `http.sys` / `aspnet_filter.dll` can strip `/(X(` before writing W3C logs. In addition to explicit `/(X(` + `/..?` / `\..\..` / `%2e%2e` / `%5c%2e%2e` targeting `WebResource.axd`, `.ashx`, or `/EWS/(X(A))/` (`Services.wssecurity/x509cert`), inspect W3C logs for surviving desync indicators: `cs-uri-stem` containing `/?` (non-root) paired with `/(X(`, `..`, `500`, or protected ASP.NET/config targets (excluding benign `GET /app/?` `200` requests), `.(config|cs|vb|asax|ashx|asmx|aspx|master|licx|resx|cshtml).js` or `.js/` + `..`, `cs-uri-query` containing traversal/desync sequences (`\..\`, `/..`, `/(X(`, `winsxs`) rather than benign `DOMAIN\user` or UNC share parameters, and unexpected anonymous `200` responses replacing normal `302`/`401`/`403` auth redirects ("`200` instead of `302`").
   - **Post-Patch NemesIIS Shift (`X-Trace-Id`, `Math.Pow`, & Rotating `X-*` Headers):** Dec 12-13 telemetry showed 61%-71% of live NemesIIS payloads shifting away from `X-Marker` to `X-Trace-Id` paired with `Math.Pow(999,2)` (`998001` via `AddHeader`/`Response.Write`) and random-case `DownloadData`/`DownloadString`/`Assembly.Load` loaders, alongside rotating 6-letter Sorry payload headers (`^X-[A-Za-z]{6}$`: `X-ATOUXL`, `X-XPRKPD`, `X-Jbwhir`, etc.), `X-Yk: 97531` (`X-C`/`X-F`), and SharePoint no-`/(X(` `/_layouts/15/` requests (`CSharpCodeProvider`, `/.../`). Hunting only `X-Marker` misses the majority of Dec 12+ attempts.
   - **`CVE-2026-145705` (IIS2Bleed):** A `404` probe on an 8.3 shortname (`web~[1-4].con` or `*~[1-4].con`, case-insensitive) followed within 5 minutes (0 to 5 minutes on the same site and client `c-ip`) by a non-media/non-archive `206` Partial Content response carrying at least one explicit IIS2Bleed signal: `sc-win32-status == 998` (`ERROR_NOACCESS`), a `bytes=` `cs(Range)` header (open-ended ranges such as `bytes=N-,M-`), or a shortname/config-adjacent URI (`~[0-9]+\.`, `web.config`, `.asax`, `.ashx`, `.aspx`), plus standalone `iis2bleed-audit` (`iis2bleed-audit/2.0`) User-Agent or `206` with `sc-win32-status == 998`. Benign image/font/JS `206` responses (such as `/logo.png`) without `cs(Range)` (`bytes=`), `sc-win32-status == 998`, or shortname/config targets remain `Clear`, and closed-range scanner noise (`bytes=0-64,1000000000-1000000064`) is excluded.
6. **False-Positive Avoidance:**
   - Never alert on `/WebResource.axd` alone (normal WebForms traffic).
   - Never alert on `/(S(...))/` alone without path traversal (normal cookieless WebForms sessions).
   - Never alert on `..` inside normal query parameters (`?next=..`, `?page=..`, `?q=..`) without `(X(`, `\..\..`, `/.../`, or `%2e%2e` path-segment traversal.
   - Never raw-grep `500`, `401`, or `403` across full log lines (those digits match timestamps, byte counts, or query values). Parse `#Fields:` dynamically in W3C logs (and positional columns in headerless `HTTPERR`), and inspect `sc-status` strictly.
   - Matches on historical scanner IPs *without* exploit URI markers or host evidence are hunting leads (`Clear` in host triage), not standalone proof of compromise.

---

## 4. Common Drop Directories & Artifact Analysis

### 4.1 `C:\Windows\Temp\`, `C:\Windows\SystemTemp\`, and Service Profile `%TEMP%`

IIS worker AppPools (`IIS AppPool\*`, `NETWORK SERVICE`, `LOCAL SERVICE`) frequently write to `C:\Windows\Temp\`, `C:\Windows\SystemTemp\` (used by `SYSTEM`-context services and installers), and `C:\Windows\ServiceProfiles\*\AppData\Local\Temp\`. High-signal Dec 8+ artifacts include:
- **Command output captures:** `o_<6alnum>.txt` (e.g., `o_kok44t.txt`), `o`, `e`, `KB<digits>.tmp` (text `whoami` output disguised as KB temp file), `nemesis_url-main_<PID>.txt` and `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt`, `cs.out`.
- **Stagers & tools:** `s.b64` (prior to `certutil -decode`), `gp.exe` (`GodPotato-NET4.exe`), `nms_stage.exe`, `svchost.exe` (Rust Stratum relay), `zz.exe` (`m25.exe`), `main.exe`, `cs_sync.exe`, `p.ps1`, `i.bat`, `Chrome-111.exe`, `v.exe`.
- **Subdirectories:** `%TEMP%\EdgeComponentStaging\` (embedded Python 3.11.7 + EtherHiding `.py` backdoor), `%TEMP%\ASPNET_Cache\iisexpress_worker.exe` (`config.json` with `"user":"__YK_W__"`, `yk_aio.dll` miner), `C:\Windows\Temp\H_<6hex>\*.txt`, and random `MSBuild.exe` / `csc.exe` inline compilation directories.
- **Anti-FP rule:** Exclude valid Microsoft/AV-signed baseline files (`MpCmdRun*`, `WER*`, signed VMware tools) unless matched by an explicit IoC name or hash.

### 4.2 `Temporary ASP.NET Files` & `.compiled` XML Forensics

ASP.NET stores dynamically compiled assemblies and descriptors under:
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files\`
- `Framework64\v2.0.50727\Temporary ASP.NET Files\` and `Framework\v2.0.50727\Temporary ASP.NET Files\`
- Any custom `<compilation tempDirectory="...">` configured in `web.config`.

**Why `.compiled` files are high-value static evidence:**
Unlike compiled `App_Web_*.dll` binaries, `.compiled` files are **plain XML** descriptors (typically 1-5 KB) that **survive server reboots** until the ASP.NET cache is purged. Each `.compiled` file contains a `<preserve>` root element and a `<filedeps>` list:
```xml
<preserve resultType="3" virtualPath="/Default.aspx" hash="..." filehash="..." flags="110000" assembly="App_Web_abc123" type="ASP.default_aspx">
  <filedeps>
    <filedep name="/Default.aspx" />
  </filedeps>
</preserve>
```

**How `scripts/triage/Check-CompiledAspNet.ps1` and `scripts/acquire/Export-AspNetConfigsAndCompiled.ps1` inspect `.compiled` files:**
1. **Summary Counts:** Summarizes total `.compiled` files found across all Temporary ASP.NET roots, how many were created/modified on or after `-SinceDate` (Dec 8, 2026+), and the breakdown of benign vs `Probable` vs `Positive`.
2. **XML & Breakout Parsing:** Parses `virtualPath`, `assembly`, `type`, `hash`, `filehash`, and every `<filedep name="..."/>` entry. Checks raw bytes and XML values (UTF-8, UTF-16LE, and HTML-encoded entities like `&quot;` / `&#xA;`) for VB CodeDOM breakouts (`#ExternalSource`, `Shared Sub New`, `HttpContext.Current`, `#If P=0`, `#Const P=1`, `#EndIf`, `WinSxS`, `aspnet_webadmin`, `WScript.Shell`, `Process.Start`, curly/fullwidth quotes + `,1)` + `U+2028`/`U+2029`/`U+0085`), plus anomalous `virtualPath` or `<filedep>` targets pointing to traversal sequences, `WinSxS`, uploads, `App_Data`, or `Temp` outside expected webroots.
3. **Assembly & Source File Correlation:** For every Dec 8+ (or flagged) `.compiled` file, resolves the referenced `assembly` (`App_Web_*.dll`) in the same folder (computing its SHA-256 and checking for PoC/shell strings), checks whether each `<filedep>` source file still exists on disk, and records the `.compiled` XML `hash` and `filehash` attributes in `CompiledFilesInventory.csv` for offline analyst correlation (automated source-file hash re-computation is not performed by the triage script). Missing `<filedep>` files expose deleted webshells or transient NemesIIS WinSxS compilation artifacts even after cleanup. Note that `numRecompilesBeforeAppRestart` (default 15) can trigger an AppDomain restart after repeated compiles, while `.compiled` and `App_Web_*.dll` persist across restarts; also verify Defender exclusions (`Get-MpPreference`), as exclusions on `Temporary ASP.NET Files` create scanning blind spots.
4. **Full CSV Export:** Keeps Live Response / RTR console output concise (counts + flagged findings only) while `Check-CompiledAspNet.ps1 -CsvOutPath ...` and `Export-AspNetConfigsAndCompiled.ps1` / `Collect-EvidenceBundle.ps1` export the parsed `.compiled` XML inventory (paths, timestamps, `virtualPath`, `assembly`, `type`, `hash`, `filehash`, `<filedep>` targets, disk existence status, linked DLL SHA-256, and finding classification) to **`CompiledFilesInventory.csv`** inside the evidence zip. (Note: inspect both UTF-8 and UTF-16 `.compiled` encodings when analyzing offline archives if any legacy `.compiled` descriptor uses UTF-16.)

**Critical `App_Web_*.dll` `imphash` & Metadata Markers:**
Do **not** classify or hunt `App_Web_*.dll` using `imphash`. Elastic proved in lab testing that benign and malicious `App_Web_*.dll` files share the exact same `imphash`. Always pivot from `.compiled` XML inspection, `<filedep>` disk checks, `App_Web_*.dll` strings/PE-CLR metadata (`FastObjectFactory_app_web_`, `_shared_sub_new_`, `_end_externalsource_` per watchTowr, plus UTF-16 `winsxs`/`aspnet_webadmin` user strings), or `w3wp.exe -> vbc.exe` correlation.

### 4.3 Webroots, `C:\ProgramData\`, and `C:\Users\Public\`

- **Also inspect `preStartInitList.web` in `Temporary ASP.NET Files`:** Observed in Unit 42 `YK PHOENIX` intrusions as a type-registration persistence artifact inside `Temporary ASP.NET Files`.
- **Webroots** (discovered from `applicationHost.config`, plus `C:\inetpub\wwwroot`, `C:\Windows\Web\RDWeb\Pages`, `C:\Program Files\Windows Server\Bin\WebApps\Site`, Office Web Apps webroots, and `-AdditionalWebRoots` for SCCM/WSUS such as `D:\Program Files\SMS_CCM\SMS_BGB`):
  - **Timestomp, Tunneling & ADS Rule:** Do **not** filter `.aspx`/`.ashx`/`.asmx`/`.ascx` webshell scans solely by `LastWriteTime >= 2026-12-08`. Attackers dropped `Wolf.aspx` with a 2008 `mtime`, and `SetFileTime`/PowerShell timestamp edits alter NTFS `$STANDARD_INFORMATION` without altering `$FILE_NAME` in the MFT (while Windows 15-second file-system tunneling can also preserve old creation times on recreate). `Check-WebrootsAndDlls.ps1` performs content-first scanning regardless of `mtime` (matching webshell hashes, filenames, homoglyphs such as `defauIt.aspx` with capital `I`, stealth `404`-masquerading handlers like `default_jsbg.ashx`, ECB-encrypted loaders like `vnrr0x.aspx`, `s.aspx`, `sh.aspx`, and `.q7x` `<handlers>`/`PageBuildProvider` entries corroborated with `CreationTime`, suspicious path/name, or missing vendor signature). For suspected timestomping where content is benign or heavily obfuscated, perform **offline DFIR / SIEM follow-up corroboration** using raw MFT `$FILE_NAME` timestamps, NTFS USN journal records, Alternate Data Streams (`Get-Item -Stream *`), Sysmon Event 11, and Security Event `4663` write events.
- **`C:\ProgramData\`, `System32\drivers\` & `C:\Users\Public\`:** Look for `ProgramData\WinHost\` (`winhost.exe`, `agent.exe`, `whsvc.bat`, `winaie.msi`), `ProgramData\netsvc\` (`netsrv.exe`, `config.json`, `tesst.json`), `ProgramData\DeviceHealth_<10hex>\` (`payload.dat`, `project.xml`, `task.xml`, `DeviceHealth_marker_<10hex>.txt`), `ProgramData\xmllite\` (`NEMESIIS_CORE` native IIS module + `config.dat`), `ProgramData\MSAgent\` (`npp.nzp`, `pl\npp_*\notepad++.exe`, side-loaded `plugins\<rand>\<rand>.dll` such as `ayalwt.dll`/`kjdaajlxp.dll`/`axfyti.dll`, `last.id`, `C:\tempXLINK\`), `ProgramData\artx5v\`, `ProgramData\b\wx.exe`, `ProgramData\MsEdge4435\UD8.dll`, `ProgramData\Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\` (`c2py`), `System32\svchost.<5chars>.exe` (Mallox), `Users\Public\` (`rns.exe`, `sspicli.dll`, `mswsock.dll`, `ms-render.exe`, `nvm.exe`, `main.exe`, `abc.zip`), and Startup `.cmd` files (`MicrosoftEdgeUpdate.cmd`, `<8hex>_svc.cmd`). Note also `@r3nzsec` documented `nms` actors renaming `WinSxS\...\default.aspx` -> `defauIt.aspx` (capital `I`) after compromise to lock out rival crews.
- **DLL Baseline Exclusions:** Never flag valid Microsoft or trusted-vendor Authenticode-signed DLLs outside `Temp`/`Public` solely because their timestamp is on/after Dec 8 (those are Dec 8/10 patches).

---

## 5. Post-Exploitation Behaviors (December 8, 2026 Onward)

- **Tempo & ARTEX 21-Minute Progression:** Mass scanning surged Dec 9 (~09:40-10:30 UTC). Microsoft confirmed active use of the **ARTEX** agentic offensive framework (automated scanning, exploitation, and adaptive post-breach execution). On a documented Server A case study (Microsoft Figure 2), ARTEX progressed from `vbc.exe` compilation to:
  - **`~1s`:** `cmd /c echo artex-7421` native execution probe (plus `artex-\d{2,6}` / `art18-` markers)
  - **`~2m`:** Configuration searches targeting `machineKey`
  - **`~3m`:** Database queries targeting SQL account names and password hashes
  - **`~19m`:** Local Azure Arc identity endpoint (`127.0.0.1:40342`) probing
  - **`~21m`:** Privilege escalation / identity checks (`whoami`, privilege tools)
  Across Servers B-D, ARTEX also searched binaries/configs for **HashiCorp Vault** references and tokens, enumerated **`IPC$`, `NETLOGON`, and `SYSVOL`** shares with stolen credentials, used `srv.exe` to write `sh.aspx` under Office Web Apps, and ran repeated **Redis** credential probes (`redis-cli` / TCP `6379`) alongside `PrintSpoofer` and `GodPotato`. Unpatched hosts released early from quarantine were re-compromised in 5 to 15 minutes.
- **Exchange-Specific Post-Exploitation (`T1552.004`, `T1505.002`):**
  - **Exchange Server Auth Certificate Export (`T1552.004`):** Microsoft documented `POST /EWS/(X(A))/.../default.aspx/Services.wssecurity/x509cert` payloads executing inside Exchange `w3wp.exe` to locate and export the Exchange Server Auth Certificate and private key (`Export-ExchangeCertificate` / `AuthConfig`).
  - **Exchange Transport Agent Persistence (`T1505.002`):** Persistent backdoors registered via Exchange transport agents (`Install-TransportAgent`, `agents.config`).
- **Process-Spawning Chains (`w3wp.exe`):**
  - `w3wp.exe -> vbc.exe` (often twin-spawning twice per exploit request; any `vbc.exe` on a C#-only site is immediately suspicious).
  - Direct or `cmd.exe /c` recon (`whoami`, `hostname`, `ipconfig`, `systeminfo`, `tasklist`, `netstat -ano`, `net user`, `route print`, `nltest /domain_trusts`) often redirected to `Windows\Temp\o_*.txt` or paired with `set /a` arithmetic canaries (`12345678-1`).
  - SQL, Notepad++ & WMI pivots: `w3wp.exe -> SQLPS.exe` (`-Encod` / `xp_cmdshell` / `Validate cluster`), `WmiPrvSE.exe -> notepad++.exe` (`npp_<num>` task) and `ProgramData\MSAgent\pl\npp_*\notepad++.exe` plugin DLL side-loading (`ayalwt.dll`, `kjdaajlxp.dll`, `axfyti.dll`), `DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`, `GX` bot (`w3wp.exe -> 4e.exe -> TiWorkerrdy9.exe -> WmiPrvSErdy9.exe`), and `nms` toolkit (`gps.enc` decrypted with `nms-2026` -> `nms_potato` -> `dllhost.exe` APC injection).
  - Cloud metadata queries (`curl.exe` to `169.254.169.254/latest/api/token`, `metadata/identity/oauth2/token`, `computeMetadata`, Azure Arc `127.0.0.1:40342`).
  - Downloaders & LOLBins (`certutil -urlcache/-decode`, `curl`, `bitsadmin`, `ftp`, `mshta`, `rundll32`, `wmic process call create`).
  - Privilege escalation & lateral movement (`GodPotato-NET4.exe`, `PrintSpoofer`, `EfsRuntime.cs.gz`, `nxc.exe` NetExec using NTLM hash + `atexec` with Defender exclusion on `comsvcs.dll`, `zcj_sam.hiv`/`zcj_sys.hiv`).
- **BYOVD AV-Killer Chain (`WinWatchdog`):** Acronis TRU, Kagias, and Field Effect documented `zoom.exe` (legitimate signed Zoom binary) sideloading malicious `WINMM.dll` + `dwrite.dll` to drop and load vulnerable WHQL/Paragon/Lenovo signed drivers (`HWAudioOs2Ec.sys` device `\\.\HWAudioX64`, `biontdrv.sys` CVE-2025-0289 `\\.\BootRepair`, `BootRepair.sys`) to terminate Defender/EDR before deploying `v8agent.exe` / `winsvc.exe` or ransomware.
- **Zero-Child-Process / Fileless Implants (Why Memory Dump Comes First):**
  - **`m15.dll`:** ~8 KB in-memory .NET assembly hooking IIS request handling to dump `machineKey` / `AutoGenKeys` with zero disk artifacts and zero child processes.
  - **`godpotato_loader.exe` / `NmsLoader`:** Cached in `HttpContext.Current.Cache("nmsldr")`, patches `AmsiScanBuffer` fail-open, runs GodPotato in-process or drops `nms_stage.exe`.
  - **`yk_aio.dll` & `@r3nzsec` "YK" Toolkit:** `yk_aio.dll` loads via `Assembly.Load(...).CreateInstance("G")`, registers a malicious `VirtualPathProvider` (`RegisterVirtualPathProviderInternal`) that blocks rival NemesIIS exploits unless `x-yk-key` is supplied, and drops TLS-pinned XMRig (`%TEMP%\ASPNET_Cache\iisexpress_worker.exe`). The `@r3nzsec` Dec 13 "YK" toolkit sets response `X-Yk: 97531`, executes `WScript.Shell` via `X-C`, reads Exchange `web.config` files via `X-F`, sends POST field `b` -> `Assembly.Load` -> class `G`, drops `iisexpress_worker.exe` (`2ec241bf...`) into `SystemTemp\ASPNET_Cache\` from `47.84.15.227:80` (TLS pin `f4e10816...9ceb102`, user `__YK_W__`), and recompiles C# via `csc.exe` every 1-2 minutes inside `w3wp.exe` with zero disk persistence.
  - **`sync_status.exe` (`/a.aspx`), `NEMESIIS_CORE`, & `WebGrease.Ext.dll`:** `sync_status.exe` lives only in `w3wp.exe` memory (`X-K` / `X-Op` headers), `NEMESIIS_CORE` loads as a native IIS module (`X-Auth-Version: 2`, `C:\ProgramData\xmllite\config.dat`), and HoneyLabs documented `WebGrease.Ext.dll` (`ad90a97c...`) dropped in web app `bin\` as a malicious `.NET` HTTP module executing HTTP parameter `c` via `cmd.exe` whenever header `X-S: k7d2x` is present.
  - **EtherHiding Ethereum RPC C2 & Cobalt Strike Malleable C2:** SophosLabs, Darktrace, and N-able observed second-stage Python implants querying public Ethereum RPC providers (`eth.drpc.org`, `eth.merkle.io`, `rpc.flashbots.net`, `rpc.mevblocker.io`) for C2 configuration stored on smart contract `0xe2204a0869ace9db931fb79730ae9fa867a67de8` (wallet `0x9273d0f83E040300d0AF2CCd6e36d80626ee844e`; hunted with process-scoping in `kql/04` Query `4.10`). Bitdefender and Rapid7 documented in-memory Cobalt Strike 4.4 beacon `Travel.dll` using Malleable C2 URIs `/Swagger/Display/ver2/` and `/Swagger/Define/ver2/` on `38.33.137.165:21053`.
  - **`TdAgent` / `TDGate` & `IISniperBOF`:** Rust `nw2.exe` `MEMRUN` process hollowing (`127.0.0.1:18445` / `:19443` MoneroOcean bridge, `WinNetCacheSvc`) and Cobalt Strike `IISniperBOF` (`X-C`/`X-S` headers, `VirtualAlloc(RWX)` + `CreateThread` inside `w3wp.exe`).
- **Ransomware & Miners:**
  - **`FileEncryptor20.dll` (`.sorry`):** Launched via scheduled task `\Microsoft\Windows\DeviceHealth\D<10hex>` running `MSBuild.exe` on `C:\ProgramData\DeviceHealth_<10hex>\project.xml` (inline `CodeTaskFactory`), decrypting `payload.dat`, stopping SQL services, and appending `.sorry`.
  - **Mallox / Weaxor (`.rox`):** Observed escalating from `w3wp.exe -> vbc.exe -> powershell.exe` to `.rox` encryption and `RECOVERY INFORMATION.txt` in under 60 seconds.
  - **Miners & Worms:** XMRig, `winhost.exe`, `netsrv.exe`, `iisexpress_worker.exe`, `wx.exe`, `Chrome-2.exe` ("Chrome 1.9.6" XMRig + WinRing0 driver `11bd2c9f...` + Go SSH/Postgres/Docker/ActiveMQ worm), and Rust Stratum relays (`svchost.exe --bypass`).

---

## 6. .NET Machine Key Architecture, Theft & Mandatory Remediation Order

### 6.1 Storage Hierarchy

1. **Explicit `<machineKey>` (`allowDefinition="MachineToApplication"`):** Because `<machineKey>` is scoped `MachineToApplication` in `.NET` `machine.config`, it lives in `.NET Framework` root `machine.config` / `web.config` (2.0 & 4.0, 32-bit & 64-bit), site/app `web.config` (`<location>` blocks), or an external `<machineKey configSource="..."/>` file (resolved relative to the config file). It does **not** live inside `applicationHost.config`; use `applicationHost.config` (and `redirection.config`) to enumerate sites, Application Pools, identities, and physical paths, then inspect each application's `web.config`. Keys may be plaintext or encrypted via `RsaProtectedConfigurationProvider` (`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\` containers) or DPAPI. **Important:** Encryption at rest protects against unprivileged disk reads, **not** against code running inside `w3wp.exe`, which must decrypt the config at runtime.
2. **Default `AutoGenerate` Keys (`AutoGenKeyV4` / `AutoGenKeys`):** When `<machineKey>` is omitted or set to `AutoGenerate,IsolateApps`, `HttpRuntime.SetAutogenKeys()` populates `HttpRuntime.s_autogenKeys` via `webengine4.dll` and persists DPAPI-protected blobs in:
   - `HKCU\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeyV4` (`HKEY_USERS\<SID>\...`, or `2.0.50727.0\AutoGenKey`) when a user/service profile is loaded. (Note: a script running as `SYSTEM` must enumerate `HKEY_USERS\<SID>`, not its own `HKCU`.)
   - `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\{SID}\AutoGenKeyV4` (and `Wow6432Node` for 32-bit pools) for IIS Virtual Accounts (`IIS AppPool\<Name>`, `S-1-5-82-...`) or unloaded profiles.
   - `HKLM\SECURITY\Policy\Secrets\L$ASP.NETAutoGenKeysV44.0.30319.0` (LSA Secret) for `LocalSystem` AppPools (requires `SYSTEM`; scripts must never print raw key bytes).
   - At runtime on .NET 4.5+, `MachineKeyMasterKeyProvider` derives app-specific keys via SP800-108 KDF (`"IsolateApps: " + AppDomainAppVirtualPath` or `"IsolateByAppId: " + AppDomainAppId`).

### 6.2 Theft Vectors, Post-Patch Persistence & Telemetry Limits

Attackers steal keys via: (a) `CVE-2026-105519` or `IIS2Bleed` (`web.config` leaks), (b) post-RCE CLI harvesting (`findstr`, `reg query AutoGenKeys`, `appcmd`, `aspnet_regiis`), or (c) in-memory .NET reflection (`MachineKeyMasterKeyProvider.GetValidationKey` / `GetEncryptionKey`, `HttpRuntime.s_autogenKeys`, or `m15.dll`).

**Why stolen keys bypass patching & nuance on ViewState/Cookies:**
- Patching and rebooting do **not** change `web.config` keys or `AutoGenKeyV4` registry blobs.
- A stolen `validationKey` alone allows forging ViewState MACs (`ysoserial.net -p ViewState`) when ViewState encryption is off; a stolen `decryptionKey` is also required when `viewStateEncryptionMode="Always"`. Check whether `Page.ViewStateUserKey` is enforced (which raises the bar) or whether `enableViewStateMac="false"` / `AspNetEnforceViewStateMac` weakens checks.
- Rotating `machineKey` invalidates ViewState MACs and FormsAuth tickets tied to it, **but** OWIN/ASP.NET Identity cookies may use separate keys, and `StateServer` / `SQLServer` session state survives AppPool recycles (stolen `ASP.NET_SessionId` cookies can remain valid).
- **Telemetry limits:** Defender XDR `DeviceRegistryEvents` and `DeviceFileEvents` log modifications/creations/deletes, **not** read operations (registry/file read auditing requires pre-configured Security `4663` SACLs). In-memory theft (`m15.dll`, `yk_aio.dll`) leaves zero child process, zero disk file, and zero registry read events. Likewise, Application Event `1316` (`4009`) may truncate `PersistedState` or be absent if health monitoring is off, and a matching `MachineKeys.csv` entry proves known-bad exposure while absence from the CSV does not prove safety.

### 6.3 Mandatory 9-Step Remediation Sequence

Execute in this exact order on any host with `Probable` or `Positive` RCE/compromise:
1. **Isolate at the network layer** while keeping the host powered and `w3wp.exe` running (do **not** run `iisreset`, recycle AppPools, `kill`, `remediate`, or reboot yet).
2. **Capture volatile state & `w3wp.exe` memory FIRST:** Record active connections/processes/modules/handles, capture a full `w3wp.exe` memory dump, and preserve the `Temporary ASP.NET Files` tree before `numRecompilesBeforeAppRestart` or containment destroys in-memory implants (`m15.dll`, `NmsLoader`, `yk_aio.dll`, `sync_status.exe`).
3. **Acquire logs & configs:** Run the focused collectors under `scripts/acquire/` (`Export-EventLogsCsv.ps1`, `Export-IISAndHttpErrLogs.ps1`, `Export-AspNetConfigsAndCompiled.ps1`) or `Collect-EvidenceBundle.ps1` to collect IIS W3C, `HTTPERR`, Application/System/Security/PowerShell/Defender event logs, `applicationHost.config` / `redirection.config` / `web.config` / `machine.config` / `configSource` metadata, and registry `AutoGenKeys` status.
4. **Preserve evidence integrity:** Keep the acquisition zip and memory dump with SHA-256 hashes and chain-of-custody records; never upload secret-bearing `web.config` or memory dumps to unapproved external services.
5. **Eradicate & Apply BOTH Patches:** Remove webshells, persistence tasks/services/WMI/Run keys, and rogue accounts; clear `Temporary ASP.NET Files` *after* acquisition; then install **both** the Dec 8 `.NET Framework` update (`CVE-2026-142748`) and the Dec 10 OOB Windows update (`CVE-2026-105519` / `CVE-2026-145705`).
6. **Perform a full OS reboot** (`iisreset` and AppPool recycles are insufficient).
7. **Rotate Machine Keys & Secrets AFTER patch + reboot:**
   - **Explicit `web.config` / `machine.config` / `configSource` keys:** Generate fresh random 64-byte `HMACSHA256` `validationKey` and 32-byte `AES` `decryptionKey` (Microsoft `Generate-MachineKey`). Inventory all config layers (`<location>`, parent `web.config`, `configSource`), re-encrypt Protected Configuration sections if used, and **rotate all web-farm nodes simultaneously** so no unrotated node keeps accepting the stolen key.
   - **Auto-generated keys (`AutoGenKeyV4`):** Removing `<machineKey>` does **not** rotate registry keys. Create a new IIS Application Pool using a **new virtual account (`IIS AppPool\<NewPool>`) or new service account** (note: if two pools share the same domain/service account with `LoadUserProfile=true`, they share the same `HKCU\...\AutoGenKeyV4`, so a new pool with the same identity does NOT rotate the key!). For Exchange and SharePoint, follow Microsoft's product-specific key/certificate rotation procedures.
   - **Secondary secrets & expected `1316` spike:** Also rotate exposed AppPool credentials, connection strings, certificates, and cloud/API keys, and invalidate `StateServer`/`SQLServer` or OWIN sessions. Expect a temporary spike in Application Event `1316` (`4009`) right after key rotation as stale browser ViewState/cookies fail validation; do not confuse that expected post-rotation spike with new exploitation.
8. **Rebuild if `SYSTEM` / privileged persistence occurred:** If evidence shows `SYSTEM` escalation, `GodPotato`/`PrintSpoofer`, rogue services, scheduled tasks, WMI persistence, or surviving in-memory implants, key rotation alone cannot evict a privileged attacker who can re-read the new keys; rebuild from known-good media.
9. **Re-enable service** only after rebuild or a clean post-rotation triage scan confirming patch state, reboot, and key rotation.

---

## 7. Running the Suite & Lifting Host Isolation

### 7.1 PowerShell Scripts (Defender Live Response & CrowdStrike Falcon RTR)

Every script in `scripts/triage/` and `scripts/acquire/` is standalone, single-file, PowerShell 5.1+ compatible, non-interactive, and handles missing paths or `AccessDenied` ACLs without throwing terminal errors or touching sensitive hives (`HKLM\SECURITY` when non-SYSTEM, `lsass.exe`). Upload and run only the exact check or collector you need in Live Response / RTR.

**Standalone Triage Scripts (`scripts/triage/`):**
- `Check-PatchAndReboot.ps1`: OS build/UBR, `.NET` + Dec 10 OOB KBs, `System.Web.dll` & `http.sys` versions, pending reboot, stale `w3wp.exe`, mitigation switches.
- `Check-EventLogs.ps1`: Targeted Dec 8+ Application (`1316/1309/1315/1000`), System/WAS (`5011/5002/5009/7045`), Security (`4688/4663`), PowerShell (`4104` non-self-triggering).
- `Check-IISLogs.ps1`: IIS W3C + `HTTPERR` traversal, `(X(`, `%uXXXX`, CP1252 mojibake, `CVE-2026-105519` desync, IIS2Bleed `404->206`, disabled logging check.
- `Check-NetworkAndC2.ps1`: Active outbound TCP, DNS cache, `166` categorized C2/actor/scanner IPs, `52` C2/miner domains, running exe SHA-256 (`192` hashes), optional `-ScanPaths`.
- `Check-TempAndDrops.ps1`: `Windows\Temp`, `SystemTemp`, AppPool `%TEMP%`, `ProgramData`, `Users\Public`, `System32\svchost.<5chars>.exe` + `192` SHA-256 hashes.
- `Check-CompiledAspNet.ps1`: `Temporary ASP.NET Files` `.compiled` XML parser, Dec 8+/orphan counts, `App_Web_*.dll` correlation + SHA-256, optional `-CsvOutPath`.
- `Check-WebrootsAndDlls.ps1`: Timestomp-safe webroot webshell scan + Authenticode-corroborated Dec 8+ DLLs + live `w3wp.exe` modules + `192` SHA-256 hashes.
- `Check-MachineKeyAndPostEx.ps1`: Redacted `<machineKey>` / `AutoGenKeys` audit, `w3wp.exe` descendants, WinWatchdog BYOVD drivers, rogue local accounts, persistence, Defender exclusions.
- `scripts/Run-AllTriageChecks.ps1`: Optional local convenience runner that invokes all 8 checks in sequence.
- Common parameters across triage scripts: `-SinceDate` (default `'2026-12-08T00:00:00Z'`; use `'2026-12-04T00:00:00Z'` for extended probing), `-JsonOutPath` (optional), `-AdditionalWebRoots` / `-AdditionalLogDirs`, `-MaxRuntimeSeconds`, `-QuietBanner`.

**Standalone Evidence Acquisition Scripts (`scripts/acquire/`):**
- `Export-EventLogsCsv.ps1`: Targeted Dec 8+ Event Logs -> secret-scrubbed, formula-safe UTF-8 CSVs + `.zip` + `.sha256`.
- `Export-IISAndHttpErrLogs.ps1`: Active IIS W3C + `HTTPERR` logs (`FileShare.ReadWrite` safe) + `.zip` + `.sha256`.
- `Export-AspNetConfigsAndCompiled.ps1`: Secret-redacted IIS/ASP.NET configs (`applicationHost.config`, `web.config`, `machine.config`, `configSource`, withholding malformed XML) + `CompiledFilesInventory.csv` + `.zip` + `.sha256`.
- `Collect-EvidenceBundle.ps1`: Compact combined collector packaging all of the above + flagged artifacts + `FileHashes.csv` into one `.zip` + `.sha256` sidecar.
- Key parameters:
  - `-SinceDate` (default `'2026-12-08T00:00:00Z'`)
  - `-OutputRoot` (default `"$env:SystemRoot\Temp\NemesIIS_IR"`, i.e., `C:\Windows\Temp\NemesIIS_IR`), `-ZipPath` (optional; rejected if placed inside the temporary staging subfolder; auto-suffixes `_1.zip`, `_2.zip`, ... on collision unless `-Force` is passed)
  - `-MaxZipSizeMB` (default `200`, minimum clamp `10` MB via `[Math]::Max(10, $MaxZipSizeMB)`): acts as a **staging payload budget** capping copied IIS/`HTTPERR` logs and flagged artifacts (not a hard cap on the compressed final `.zip`, so `triage\TriageSummary.*`, redacted configs / `ConfigAudit.json`, `CompiledFilesInventory.csv`, and `manifest/*` still land cleanly even if the payload budget stops additional log/artifact copies)
  - `-Force` (overwrites an existing file at `-ZipPath` instead of appending `_1`, `_2`, ... collision suffixes)
  - `-AdditionalLogDirs`, `-AdditionalWebRoots` (comma-separated string or array for SCCM/WSUS/custom IIS sites)
  - `-IncludeSecurityLog` (best-effort Security `4688`/`4663`/`4657`; degrades cleanly if `AccessDenied`)
  - `-SkipEventLogs` (skips Windows event-log CSV collection for log-only or rapid acquisitions)
  - `-KeepStagingDir` (default deletes staging folder after creating the `.zip`)
- **Zip Contents & Integrity Guarantees:**
  - `triage\TriageSummary.txt` & `triage\TriageSummary.json`
  - `eventlogs\*.csv` (UTF-8 CSVs for `Application`, `System`, `IIS-Configuration/Operational`, PowerShell logs, and `Security` if requested; 0-event channels log cleanly to `manifest\CollectionStatus.csv`; `Protect-EventMessageSecrets` scrubs keys/passwords and truncates >512-char EID 4104 script blocks with a SHA-256 suffix)
  - `iis_logs\...` & `httperr\...` (copied via `FileShare.ReadWrite` so active logs succeed; `Copy-FileSharedSafe` deletes partial destination files if a mid-stream copy fails so truncated files never enter `FileHashes.csv`)
  - `config\...` (`applicationHost.config`, `redirection.config`, and site/Framework/external `configSource` copies processed by `Protect-ConfigSecretText` to redact single- and double-quoted `<machineKey>` attributes, `connectionStrings`, and sensitive `appSettings` values regardless of `key`/`value` attribute order, plus `ConfigAudit.json` fingerprinting `web.config` and `configSource` keys without exporting raw `machineKey` secret values. On unparseable/malformed XML containing any secret indicator, Acquire withholds the raw file (`Status: WithheldMalformedXmlSecret`, `StagedRedactedCopy: [WITHHELD-UNPARSEABLE-XML-METADATA-ONLY]`) rather than risking partial leakage; treat `eventlogs\*.csv` and memory dumps as sensitive case evidence prior to external sharing)
  - `temp_aspnet\CompiledFilesInventory.csv` (parsed `.compiled` XML inventory with `hash`/`filehash` attributes, linked `App_Web_*.dll` SHA-256s, and `<filedep>` disk existence status)
  - `suspicious_artifacts\...` (flagged `.compiled`, `preStartInitList.web`, linked `App_Web_*.dll`, flagged Temp/webroot files)
  - `manifest\AcquireManifest.json`, `CollectionStatus.csv` (including `SkippedSizeCap` rows whenever 10 MB `Read-TextFileShared` or 5 MB `Read-FileBytesShared` limits skip oversized configs/`.compiled` files), `FileHashes.csv`, `CollectionErrors.csv`
  - **CSV Formula Neutralization & Final Archive Sidecar:** `Write-Utf8Csv` neutralizes spreadsheet formula injection (prefixing `'` on string cells beginning with `=`, `+`, `@`, tab, CR, or non-numeric `-`) across all exported CSVs. After zip creation, Acquire computes and prints `ZipSha256` and `ZipSha256Sidecar` to stdout, writes a companion **`<ZipPath>.sha256`** sidecar file alongside the archive, and records `ZipSha256Sidecar` inside `manifest\AcquireManifest.json`.

### 7.2 Interpreting Triage Ratings & Isolation Decision Gate

Every one of the 8 checks (`01-PatchAndReboot`, `02-EventLogs`, `03-IISAndHttpErrLogs`, `04-NetworkAndIoCs`, `05-WindowsTempAndDropDirs`, `06-TempAspNetFiles`, `07-SuspiciousDllsAndWebroots`, `08-MachineKeyAndPostEx`) reports:
- **`Status`**:
  - `Clear`: No compromise indicators (or patched/rebooted in Check 01). In Check 08, a clean host with a strong explicit `<machineKey>` (and no exploit indicators in Checks 02/03/06/07) rates `Clear` (preventing false positives) while surfacing explicit `<machineKey>` presence (`MachineKeyExposure` hygiene notice in `Why`) so responders know rotation is still required if prior exposure occurred.
  - `Probable`: Strong anomaly or unpatched/pending-reboot exposure (`01`), ViewState `1316`/`4009` burst or `>4KB` payload (`02`), `CVE-2026-105519` or IIS2Bleed `404->206` pattern (`03`), unsigned Dec 8+ script/DLL in `Temp`/webroot `bin\` (`05`/`07`), or weak ViewState/cipher settings (`enableViewStateMac="false"`, `MD5`/`SHA1`/`DES`/`3DES`) or explicit `<machineKey>` paired with exploit indicators (`08`).
  - `Positive`: High-confidence compromise evidence (NemesIIS `.compiled` XML breakout in `06`, matching `200`/`500` NemesIIS exploit URI in `03`, verified malware SHA-256 or C2 IP in `04`, known IoC drop/webshell in `05`/`07`, `w3wp.exe` spawning suspicious shells or PowerShell key-reflection in `02`/`08`).
- **`Coverage`**: `Verified`, `Partial`, `Absent`, or `AccessDenied`. **Remember:** `Clear` with `Coverage: Absent` means no evidence was found in available data, **not** proof that the server is clean if IIS or `HTTPERR` logs were cleared or disabled.

**Decision Gate Before Lifting Isolation:**
- **`Positive` on any check, or `Probable` on Checks 02-08:** **Keep Isolated.** Dump `w3wp.exe` memory (if running) -> Run `scripts/acquire/Collect-EvidenceBundle.ps1` (or targeted `Export-*.ps1`) -> Investigate and eradicate -> Patch (.NET + OOB OS) + Reboot -> Rotate Machine Keys -> Re-run triage.
- **`Probable` ONLY on `01-PatchAndReboot` (all Checks 02-08 `Clear` with `Verified` coverage):** Host shows no active compromise indicators in inspected telemetry, but is unpatched or awaiting OS reboot. Patch and reboot before returning to internet-facing service.
- **All checks `Clear`:** Check `Coverage` for any `Absent` / `AccessDenied` channels (and corroborate with Defender XDR KQL and WAF/LB logs) before lifting isolation.

### 7.3 Post-Triage Remediation & Mitigation Tooling (Strictly Separated)

To guarantee that forensic triage and evidence acquisition never alter system state or registry/config timestamps before capture, mutating remediation utilities are strictly isolated under `scripts/remediation/` from the read-only `scripts/triage/` and `scripts/acquire/` tools. Both remediation scripts use `ConfirmImpact = 'High'`: preview changes safely with `-WhatIf`, and pass **`-Force`** when running unattended via `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...`, Defender Live Response, or CrowdStrike Falcon RTR (note: Windows PowerShell 5.1 `-File` invocation rejects `-Confirm:$false` with a `System.String` to `SwitchParameter` conversion error and hangs on prompts if confirmation is not suppressed, whereas `[switch]$Force` sets `$ConfirmPreference = 'None'` cleanly in both `-File` CLI and Live Response / RTR sessions):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\New-AspNetMachineKey.ps1 -WebConfigPath "C:\inetpub\wwwroot\web.config" -Force
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\remediation\Set-AspNetNemesIISMitigation.ps1 -ApplyRegistrySwitch -WebConfigPath "C:\inetpub\wwwroot\web.config" -DisableUrlLinePragmas -AddAppSettingsSwitch -Force
```

- **`scripts/remediation/New-AspNetMachineKey.ps1`:** Incorporates Microsoft's Link #29 `Generate-MachineKey` function (AES-256 `decryptionKey` + 64-byte `HMACSHA256` `validationKey`) with `-WhatIf`-guarded explicit `<machineKey>` deployment/rotation into target `web.config` or external `configSource` files (creating backups, preserving attributes, and printing only `[REDACTED-SHA256:...]` fingerprints by default). Run **only after** Steps 1-6 (memory/evidence capture, patching, and full OS reboot). Never pass raw-XML output flags (`-EmitXml` / `-AllowSecretOutput`) in audited RTR/Live Response logs unless strictly required for manual farm deployment, and avoid weak legacy algorithms (`MD5`, `SHA1`, `DES`, `3DES`, guarded via `-AllowWeakAlgorithms` / explicit warning) for post-compromise rotation.
- **`scripts/remediation/Set-AspNetNemesIISMitigation.ps1`:** `-WhatIf`-safe helper applying interim `CVE-2026-142748` hardening (`Switch.System.IO.UseLegacyPathHandling=false` across 64-bit/32-bit registry views and `appSettings`/`runtime` config using the corrected dot-separated switch name rather than Link #29's `[IO]` blog typo, plus `<compilation urlLinePragmas="false" />`, while safely handling or refusing `configSource`-delegated sections rather than mutating empty section references) when immediate patching is blocked. Never use as a substitute for patching.
- **`mitigations/web.config.mitigation-snippets.xml`:** Ready-to-review XML reference snippets for `<httpRuntime targetFramework="4.8" />` (`.NET 4.x` only, matching installed framework version), `<runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />`, `<appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" />`, and `<compilation urlLinePragmas="false" />` (noting that `configSource`-delegated sections must be edited in their external target file).

### 7.4 Hunting with the Defender XDR KQL Library (`kql/`)

Run the six `kql/*.kql` files (`50` queries total: `40` Custom Detection-ready, `10` Hunting-only) in **Microsoft Defender XDR > Hunting > Advanced hunting**:
- `00_quick_simple_hunts.kql`: Start here (`16` simplified Level 1-3 queries with zero `let` variables and zero joins for rapid triage across `w3wp.exe` spawns, `vbc.exe`, `.compiled` drops, MachineKey CLI, known drop filenames including `WebGrease.Ext.dll`/`Travel.dll`/`grs.exe`/`win_upd.aspx`, and AV detections including `SuspVbBreakOut`).
- `01_iis_exploitation_and_w3wp_spawns.kql`: TVM exposure (`CVE-2026-142748`, `CVE-2026-105519`, `CVE-2026-145705`), MDE + Defender for Cloud alert titles (`Potential ASP.NET path-handling abuse detected`, etc.), Defender AV `AntivirusDetection` rules (`Exploit:Script/SuspVbBreakOut.A` included), `w3wp.exe -> vbc.exe` 10s correlation, recon/callback commands, and `w3wp.exe` crash indicators.
- `02_aspnet_temp_and_drop_directories.kql`: `Temporary ASP.NET Files` creation (`App_Web_*.dll`, `.compiled`, `.vb`), NemesIIS-named `default.aspx.<8hex>.compiled` / `App_Web_default.aspx.<8hex>.dll` artifacts (Query 2.5, Dec 8+ gate), `Windows\Temp` markers, webroot drops, `ProgramData` (`WinHost`, `netsvc`, `DeviceHealth_*`), and `Users\Public`. **Tuning note (`E-05`):** Allowlist known legitimate custom `<compilation tempDirectory="...">` paths before escalating `preStartInitList.web` creations outside `Temporary ASP.NET Files` in Query `2.1`.
- `03_machine_key_access_and_abuse.kql`: `w3wp.exe` 3-level child/grandchild/great-grandchild CLI key harvesting (omitting raw command lines in joined hunting output), non-IIS `AutoGenKeys` registry writes, config/RSA key tampering, post-patch ViewState RCE, `m15.dll`/Temp DLL image loads, and `DeviceEvents` AMSI reflection (`ActionType in~ ("AmsiScriptContent", "AmsiScriptDetection", "ScriptContent")`; note `DeviceCustomScriptEvents` is an official Azure Monitor / Sentinel custom collection table outside the MDE Advanced Hunting schema, and AMSI `ActionType` availability on `DeviceEvents` is tenant-dependent and should be verified via an in-portal schema probe).
- `04_post_exploitation_and_persistence.kql`: Cloud IMDS probes, LOLBin downloaders, `GodPotato`/`MSBuild.exe` `.sorry`/`.rox` ransomware, persistence tasks (`DeviceHealth\D<id>` and `DeviceHealth_<hex>`), Run keys, Defender exclusions, `ClrUnbackedModuleLoaded` / AMSI script indicators, ARTEX post-exploitation (`HashiCorp`, `Export-ExchangeCertificate`, `Get-AuthConfig`, `Services.wssecurity`, `Install-TransportAgent`, `redis-cli`, `xp_cmdshell`), EtherHiding Ethereum RPC C2 (`Query 4.10`, process-scoped), and portable Notepad++ plugin backdoor DLL side-loading (`Query 4.11`). **Tuning note (`E-06`):** Exclude authorized Exchange administrators during planned certificate rotation or transport-agent maintenance windows in Query `4.9`.
- `05_ioc_hunting_hashes_ips_filenames.kql`: Consolidated Wave 1-3 IoC hunts maintained in 1:1 parity with `intel/*.csv`: `278` unique endpoint SHA-256 hashes (Q5.1/Q5.2), `65` SHA-1 payload hashes (Q5.5), `515` unique categorized IPv4s + `2` CIDR ranges (`244` `C2AndStagingIPs`, `13` FieldEffect/SOCRadar Medium, `258` `HistoricalScannerIPs` including Cloudflare AS13335 WARP/CDN `104.28.248.88`), `92` boundary-anchored C2/staging/pool domain & URL regex branches (Q5.3/Q5.6; the `4` public Ethereum RPC endpoints live process-scoped in Q4.10), `5` verified Arctic Wolf `TdAgent` JA3 reference hashes, and high-signal CLI/filename/wire markers (Q5.4).

*(Schema note: Standard MDE Advanced Hunting tables do not ingest IIS W3C logs or Windows Security `4663` SACL read events; those two gaps are covered directly by `scripts/triage/Check-IISLogs.ps1`, `scripts/triage/Check-EventLogs.ps1`, and `scripts/acquire/`.)*

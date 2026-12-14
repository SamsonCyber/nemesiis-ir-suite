# Threat Intelligence & Detection Sources

The unified source directory and operator-ready IoC data library now live under [`intel/`](../intel/README.md) to prevent duplicate drift:

- **[`intel/SOURCES.md`](../intel/SOURCES.md)** - Complete clickable directory of all 30 primary reference links, vendor advisories, GitHub IoC/KQL/Sigma/YARA repositories, Gists, `#NemIIS` X threads, and ASP.NET MachineKey references.
- **[`intel/README.md`](../intel/README.md)** - Operator guide for importing the IoC CSVs into Microsoft Defender XDR Custom Indicators, SIEM watchlists, and offline triage.
- **[`intel/iocs_sha256.csv`](../intel/iocs_sha256.csv)** - 192 verified endpoint SHA-256 hashes (100% parity with `kql/05` and `scripts/triage/`).
- **[`intel/iocs_network.csv`](../intel/iocs_network.csv)** - 166 categorized IPs + 52 C2/staging/pool domains & URL paths (100% parity with `kql/05` and `scripts/triage/`).
- **[`intel/iocs_artifacts.csv`](../intel/iocs_artifacts.csv)** - 184 drop paths, webshells, HTTP headers, User-Agents, registry keys, AppContext switches, scheduled tasks, local rogue accounts, JA3/TLS/imphash fingerprints, and Defender XDR/Cloud/AV alert names.

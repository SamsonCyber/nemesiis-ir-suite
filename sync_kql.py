#!/usr/bin/env python3
"""Wave 5 KQL sync: append the 13 new SHA-256 entries (12 LevelBlue + data.js parity)
to both IocSha256 dynamic lists in kql/05, the 2 ESET SHA-1s to IocSha1, and new
IP/domain/URL entries to the Q5.3 lists. Idempotent by hash presence."""
import io, re, sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

path = "kql/05_ioc_hunting_hashes_ips_filenames.kql"
body = open(path, encoding="utf-8-sig").read()

# ---- IocSha256 additions (both copies: annotated first, plain second) ----
sha_add = [
    ("838cb370182a70ef4e9d118224a400481eb12374643043ff0545a20704f5a078", "hcs.exe (DCOMPotato | LevelBlue (Link 32))"),
    ("0cfb895c23131d48dfa79fc7f08219785ce9d23cfcd05d7373cbfd7d5c1a6975", "app_web.dll (NemesIIS-ModuleBackdoor | LevelBlue (Link 32))"),
    ("772d781f5ece480ff0eaf3cfd4cda53e068c852a1e1be0f401519ab5b7c0d4b4", "phase2.ps1 (NemesIIS-PostEx | LevelBlue (Link 32))"),
    ("67efd79e09dd699ffadb84627ed4441425167b6427e4aa9b31e4250ffde7812d", "sync.ps1 (NemesIIS-PostEx | LevelBlue (Link 32))"),
    ("14fde1b09e02dc2855a4f8e94ca76ee12c3be73628dff02b49209759a4508813", "admin.png (Potato-PrivEsc | LevelBlue (Link 32))"),
    ("d9f305c22d7e20373a1b8e92a21684a31118c01935349b9922b6a6abb9158653", "data.js (Potato-PrivEsc | LevelBlue (Link 32) / Huntress (Link 2))"),
    ("001ba35a3184e2e7db516600abea476463b529232d1c5d8409210a0e59bc6c43", "gswin64c.exe (GhostScript-Exploit | LevelBlue (Link 32))"),
    ("ae79487397b2ef5494845ffc7565ba6e7a2808a90870a4476df502dc2b607ee7", "gsdll64.dll (GhostScript-Exploit | LevelBlue (Link 32))"),
    ("de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728", "EdgeComponentStaging .py (NemesIIS-PythonBackdoor | LevelBlue (Link 32))"),
    ("802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9", "1.ps1 (NemesIIS-PythonBackdoor | LevelBlue (Link 32))"),
    ("e5eb1d4501f71542be0e3b44df69d5c71b3e605e9bcad5a19daa1a39615e749a", "agent.js (MinerMonitor | LevelBlue (Link 32))"),
    ("f405a2ba7d58055eb7ee0ae8f355d90df9fae52f358392f56efe317ec6569895", "miner-agent.zip (MinerMonitor | LevelBlue (Link 32))"),
    ("8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4", "mm-install .ps1 (MinerMonitor | LevelBlue (Link 32))"),
    ("b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a", "install-1.bat (MinerMonitor | LevelBlue (Link 32))"),
    ("9ec09a8c86c5a77e306abd1000bdfd3297e6b4efe54b7f24d21a0736da102d49", "nashorn-rs (Nashorn-ReverseShell | LevelBlue (Link 32))"),
]

# First list: annotated form "hash", // comment  -> insert after last annotated entry
# Second list: plain "hash", -> insert after last plain entry
# Find list starts
lines = body.split("\n")
out = []
i = 0
annot_added = plain_added = sha1_added = 0
while i < len(lines):
    ln = lines[i]
    out.append(ln)
    if "let IocSha256 = dynamic([" in ln:
        # scan ahead to closing "]);" collecting until then
        j = i + 1
        block = []
        while j < len(lines) and not lines[j].strip().startswith("]);"):
            block.append(lines[j])
            j += 1
        annotated = any("//" in b for b in block)
        if annotated:
            for h, c in sha_add:
                if h not in "\n".join(block):
                    out.append(f'    "{h}", // {c}')
                    annot_added += 1
        else:
            for h, c in sha_add:
                if h not in "\n".join(block):
                    out.append(f'    "{h}",')
                    plain_added += 1
        i = j
        continue
    if "let IocSha1 = dynamic([" in ln:
        j = i + 1
        block = []
        while j < len(lines) and not lines[j].strip().startswith("]);"):
            block.append(lines[j])
            j += 1
        sha1_add = [
            ("dc7354f29d4c16dd1311f0fe6cca734d297c321b", "sihosts.exe (NemesIIS-Autohunt | ESET (Link 31))"),
            ("9f958b7bc46e3f8cbf64a56523d261524f4f1d6e", "iis.exe (NemesIIS-Autohunt | ESET (Link 31))"),
        ]
        blob = "\n".join(block)
        for h, c in sha1_add:
            if h not in blob:
                out.append(f'    "{h}", // {c}')
                sha1_added += 1
        i = j
        continue
    i += 1

body = "\n".join(out)

# ---- Q5.3 IP lists: C2AndStagingIPs additions ----
new_ips = ["45.77.21.127", "113.20.3.196"]
anchor_ip = '"182.255.88.100",'
# find within C2AndStagingIPs list
m = re.search(r'(let C2AndStagingIPs = dynamic\(\[.*?)(\n\]\);)', body, re.S)
assert m, "C2AndStagingIPs block not found"
blocktxt = m.group(1)
add_lines = "\n" + "\n".join(f'    "{ip}", // LevelBlue (Link 32)' for ip in new_ips if f'"{ip}"' not in blocktxt)
body = body[:m.start(1) + len(blocktxt)] + add_lines + body[m.start(1) + len(blocktxt):]

# ---- Q5.3 DomainPattern additions (ESET Autohunt hosts) ----
dom_anchor = "gulf\\.moneroocean\\.stream"
new_doms = ["i\\.jiancai008\\.com", "i\\.zhzy999\\.net", "x\\.trustx\\.cc", "ftp\\.jiancai008\\.com", "microsoftupdateonline\\.com", "proxy2\\.plexmex1bcd\\.tech"]
if dom_anchor in body:
    # append to the alternation just before the closing ")(/|:|\?|$)"
    m2 = re.search(r'(let DomainPattern = @"(?i)\(\^\|://\|\\\.\)\()(.*?)(\)\(/\|:\|\\\?\|\$\)";)', body, re.S)
    assert m2, "DomainPattern regex not parsed"
    inner = m2.group(2)
    add = ""
    for d in new_doms:
        if d.replace("\\\\", "\\") not in inner:
            add += "|" + d
    body = body[:m2.start(2) + len(inner)] + add + body[m2.start(2) + len(inner):]

with open(path, "w", encoding="utf-8", newline="\r\n") as f:
    f.write(body)
print(f"annotated sha256 +{annot_added}, plain sha256 +{plain_added}, sha1 +{sha1_added}, ips +{len(new_ips)}, domains +{len(new_doms)}")

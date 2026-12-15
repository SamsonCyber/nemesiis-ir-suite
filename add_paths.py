import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
p = "kql/05_ioc_hunting_hashes_ips_filenames.kql"
b = open(p, encoding="utf-8-sig").read()
bs = chr(92)
# actual tail of the alternation (from the earlier full read):
# ...|tmpfiles.org/dl/1796873175.f5a36d93456cb897/wOAVIM9jldrX/f2\.ps1|pastebin\.com/raw/eEebS72f|<wave5 additions>)(/|:|\?|$)";
tail = 'eEebS72f|i' + bs + bs + '.jiancai008' + bs + bs + '.com|i' + bs + bs + '.zhzy999' + bs + bs + '.net|x' + bs + bs + '.trustx' + bs + bs + '.cc|ftp' + bs + bs + '.jiancai008' + bs + bs + '.com|microsoftupdateonline' + bs + bs + '.com'
i = b.find(tail)
assert i != -1, "wave5 tail not found"
# find the closing of the alternation after this point
close = b.find(')(/|:|' + bs + bs + '?|$)";', i)
assert close != -1
add = (
    'kaquanhao' + bs + bs + '.oss-cn-hongkong' + bs + bs + '.aliyuncs' + bs + bs + '.com/svchost' + bs + bs + '.exe|'
    'pub-9156483da38d45109355f96a7ae12cc1' + bs + bs + '.r2' + bs + bs + '.dev/agent-windows' + bs + bs + '.exe|'
    'pub-9156483da38d45109355f96a7ae12cc1' + bs + bs + '.r2' + bs + bs + '.dev/agent-windows-stable|'
    'un' + bs + bs + '.info' + bs + bs + '.np/users/app_protected_files/af8edbbd-f352-4266-b02d-8c58c5c2206b/profile/20261294730111' + bs + bs + '.aspx'
)
insert_at = close
b = b[:insert_at] + '|' + add + b[insert_at:]
open(p, "w", encoding="utf-8", newline="\r\n").write(b)
print("DomainPattern: +4 paths inserted before alternation close")

# verify
import re
dp = re.search(r'let DomainPattern = @"([^"]+)";', b).group(1)
for frag in ['svchost' + bs + '.exe', 'agent-windows', 'af8edbbd-f352-4266', '20261294730111']:
    print(('HAVE ' if frag in dp else 'MISS ') + frag)

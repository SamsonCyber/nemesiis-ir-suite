import io, sys, re
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
p = "kql/05_ioc_hunting_hashes_ips_filenames.kql"
b = open(p, encoding="utf-8-sig").read()
bs = chr(92)
close_anchor = 'proxy2' + bs + bs + '.plexmex1bcd' + bs + bs + '.tech)(/|:|' + bs + bs + '?|$)";'
i = b.find(close_anchor)
assert i != -1, "close anchor not found"
add = (
    'kaquanhao' + bs + bs + '.oss-cn-hongkong' + bs + bs + '.aliyuncs' + bs + bs + '.com/svchost' + bs + bs + '.exe|'
    'pub-9156483da38d45109355f96a7ae12cc1' + bs + bs + '.r2' + bs + bs + '.dev/agent-windows' + bs + bs + '.exe|'
    'pub-9156483da38d45109355f96a7ae12cc1' + bs + bs + '.r2' + bs + bs + '.dev/agent-windows-stable|'
    'un' + bs + bs + '.info' + bs + bs + '.np/users/app_protected_files/af8edbbd-f352-4266-b02d-8c58c5c2206b/profile/20261294730111' + bs + bs + '.aspx'
)
head = 'proxy2' + bs + bs + '.plexmex1bcd' + bs + bs + '.tech|'
b = b.replace(close_anchor, head + add + ')(/|:|' + bs + bs + '?|$)";', 1)
open(p, "w", encoding="utf-8", newline="\r\n").write(b)
print("DomainPattern: +4 paths")
dp = re.search(r'let DomainPattern = @"([^"]+)";', b).group(1)
for frag in ['svchost' + bs + '.exe', 'agent-windows', 'af8edbbd-f352-4266', '20261294730111']:
    print(('HAVE ' if frag in dp else 'MISS ') + frag)

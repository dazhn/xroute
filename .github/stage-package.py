"""Stage only tracked package files. Restore Git permissions on Windows checkouts."""
import json
import re
import subprocess
import sys
from pathlib import Path

source = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve()
records = subprocess.check_output(
    ["git", "-c", f"safe.directory={source.as_posix()}", "ls-files", "--stage", "-z", "--", "root", "htdocs"],
    cwd=source,
)
seen = set()
for entry in records.decode().split("\0"):
    if not entry:
        continue
    meta, path = entry.split("\t", 1)
    mode, _, stage = meta.split()
    src = source / path
    if stage != "0" or mode not in ("100644", "100755") or src.is_symlink():
        raise SystemExit(f"Unexpected package entry: {path}")
    if path.startswith(("root/etc/xroute/resources/", "root/etc/xroute/certs/", "root/etc/xroute/ruleset/")):
        raise SystemExit(f"Runtime data cannot be shipped: {path}")
    tree, rest = path.split("/", 1)
    dest = target / ("www" if tree == "htdocs" else "") / rest
    data = src.read_bytes().replace(b"\r\n", b"\n")
    if path.endswith(".json"):
        json.loads(data)
    if path == "root/etc/config/xroute":
        if re.search(rb"(?m)^\s*config\s+['\"]?(node|lan_host|routing_node)\b", data):
            raise SystemExit("Local device or node data found in the factory configuration")
        if b"option first_install '1'" not in data or b"config xroute 'config'\n\toption enabled '0'" not in data:
            raise SystemExit("Factory configuration must start disabled")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    dest.chmod(0o600 if path == "root/etc/config/xroute" else int(mode[-3:], 8))
    seen.add(path)

for required in ("root/etc/config/xroute", "root/etc/init.d/xroute", "root/etc/uci-defaults/luci-xroute",
                 "root/usr/share/rpcd/ucode/luci.xroute", "htdocs/luci-static/resources/view/xroute/home.js"):
    if required not in seen:
        raise SystemExit(f"Missing required package entry: {required}")
print(f"Staged {len(seen)} tracked files")

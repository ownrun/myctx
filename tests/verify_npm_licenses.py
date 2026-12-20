import json, re, sys

DENY = re.compile(r"\b(A?GPL|LGPL|SSPL|CPAL|EUPL|OSL)\b", re.IGNORECASE)
lock = json.load(open("server/myctx-console/ui/package-lock.json", encoding="utf-8"))
bad = []
for path, info in lock.get("packages", {}).items():
    if not path:
        continue
    lic = info.get("license") or "UNLICENSED"
    if lic == "UNLICENSED" or DENY.search(lic):
        bad.append(f"{path}: {lic}")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print("UI npm licenses OK (no copyleft/unlicensed packages).")

from pathlib import Path
import subprocess
import sys
import unicodedata

SKIP_EXT = (".png", ".ico", ".lock")
SKIP_EXACT = {
    "server/myctx-console/ui/package-lock.json",
}

errors = []
for path in subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0"):
    if not path or not Path(path).exists():
        continue
    if path.endswith(SKIP_EXT) or path in SKIP_EXACT or "/dist/" in path:
        continue
    text = open(path, encoding="utf-8").read()
    for lineno, line in enumerate(text.splitlines(), 1):
        for col, ch in enumerate(line, 1):
            code = ord(ch)
            if ch in "\r\t" or 0x20 <= code <= 0x7E or unicodedata.category(ch).startswith("L"):
                continue
            errors.append(
                f"{path}:{lineno}:{col}: U+{code:04X} ({unicodedata.name(ch, 'UNKNOWN')})"
            )

if errors:
    print("\n".join(errors[:100]), file=sys.stderr)
    if len(errors) > 100:
        print(f"... and {len(errors) - 100} more", file=sys.stderr)
    sys.exit(1)
print("No non-typeable characters found.")

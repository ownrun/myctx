"""Check printable characters and npm licenses."""
import json
from pathlib import Path
import subprocess
import sys
import unicodedata


def check_characters(path, text, errors):
    for lineno, line in enumerate(text.splitlines(), 1):
        for col, ch in enumerate(line, 1):
            code = ord(ch)
            if ch in "\r\t" or 0x20 <= code <= 0x7E or unicodedata.category(ch).startswith("L"):
                continue
            errors.append(
                f"{path}:{lineno}:{col}: U+{code:04X} ({unicodedata.name(ch, 'UNKNOWN')})"
            )


def check_sources():
    errors = []
    for path in subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0"):
        if not path or not Path(path).exists() or path.endswith((".png", ".ico", ".lock")):
            continue
        if "/dist/" in path or path == "server/myctx-console/ui/package-lock.json":
            continue
        text = Path(path).read_text(encoding="utf-8")
        check_characters(path, text, errors)
    return errors


def check_licenses(packages):
    import tomllib

    allowed = tomllib.loads(Path("deny.toml").read_text())["licenses"]["allow"]
    if not any(packages):
        return ["Empty npm lockfile"]
    # Existing Lightning CSS build tooling and its platform binaries use MPL-2.0.
    css = "node_modules/lightningcss"
    native = packages.get(css, {}).get("optionalDependencies", {})
    exceptions = {css} | {"node_modules/" + name for name in native if name.startswith("lightningcss-")}
    errors = []
    for path, info in packages.items():
        license_id = info.get("license") or "UNLICENSED"
        if not path or license_id in allowed:
            continue
        if path in exceptions and license_id == "MPL-2.0":
            continue
        errors.append(f"{path}: license needs review ({license_id})")
    return errors


if __name__ == "__main__":
    if sys.argv[1:] == ["--npm"]:
        lock = Path("server/myctx-console/ui/package-lock.json")
        errors = check_licenses(json.loads(lock.read_text())["packages"])
    elif not sys.argv[1:]:
        errors = check_sources()
    else:
        sys.exit("Usage: python3 scripts/check.py [--npm]")
    if errors:
        sys.exit("\n".join(errors[:100]))
    print("npm license checks passed." if sys.argv[1:] else "Printable characters OK.")

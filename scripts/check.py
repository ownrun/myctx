"""Repository conventions that stable rustfmt and Cargo do not cover."""
import json
from pathlib import Path
import subprocess
import sys
import unicodedata


def check_imports(path, lines, errors):
    i = 0
    while i < len(lines) and (lines[i].startswith("//!") or lines[i].startswith("#![") or lines[i].strip() == ""):
        i += 1
    if i >= len(lines) or not lines[i].startswith("use "):
        return
    previous = None
    in_use = False
    prev_blank = False
    while i < len(lines):
        line = lines[i]
        if in_use:
            if line.rstrip().endswith(";"):
                in_use = False
            i += 1
            continue
        if line.startswith("use "):
            if line.startswith(("use std::", "use core::", "use alloc::")):
                g = 0
            elif line.startswith(("use crate::", "use super::", "use self::")):
                g = 2
            else:
                g = 1
            if previous is not None:
                if g < previous:
                    errors.append(f"{path}:{i+1}: import group out of order (expected std -> external -> crate)")
                elif g != previous and not prev_blank:
                    errors.append(f"{path}:{i+1}: missing blank line between import groups")
                elif g == previous and prev_blank:
                    errors.append(f"{path}:{i+1}: unexpected blank line within import group")
            previous = g
            prev_blank = False
            if not line.rstrip().endswith(";"):
                in_use = True
            i += 1
        elif line.strip() == "":
            prev_blank = True
            i += 1
        else:
            break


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
        if path.endswith(".rs"):
            check_imports(path, text.splitlines(), errors)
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
    print("npm license checks passed." if sys.argv[1:] else "Import groups and printable characters OK.")

"""Protect SQLx migration checksums against the base and stable Git tags."""
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release


def migrations(ref, *, allow_legacy=False, cwd=None):
    tree = subprocess.check_output(
        ["git", "ls-tree", "-r", "--full-tree", ref, "--", "postgres/migrations", "migrations"],
        text=True, cwd=cwd,
    )
    files = {}
    for line in tree.splitlines():
        entry, path = line.split("\t", 1)
        # Earlier tags and base commits stored the same files at the repository root.
        if path.startswith("migrations/"):
            if not allow_legacy:
                raise SystemExit(f"Move {path} to postgres/migrations/")
            path = "postgres/" + path
        if not allow_legacy and not re.fullmatch(r"postgres/migrations/[0-9]+_[a-z0-9_]+\.(up|down)\.sql", path):
            raise SystemExit(f"Invalid migration path: {path}")
        if path.endswith(".up.sql"):
            if path in files:
                raise SystemExit(f"Duplicate migration path: {path}")
            files[path] = entry.split()[2]
    return files


def check_history(old, current):
    changed = sorted(path for path, digest in old.items() if current.get(path) != digest)
    if changed:
        raise SystemExit("Add a new migration instead of changing migration history: " + ", ".join(changed))
    last = max((int(Path(p).name.split("_")[0]) for p in old), default=-1)
    for path in current.keys() - old.keys():
        if int(Path(path).name.split("_")[0]) <= last:
            raise SystemExit(f"New migration must follow version {last}: {path}")


if __name__ == "__main__":
    tag = release.stable_tag(subprocess.check_output(["git", "tag"], text=True).splitlines())
    current = migrations("HEAD")
    for ref in {os.environ.get("BASE_SHA"), os.environ.get("CI_BASE_SHA"), tag}:
        if ref and ref != "0" * 40:
            check_history(migrations(ref, allow_legacy=True), current)

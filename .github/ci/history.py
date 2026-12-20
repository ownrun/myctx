"""Protect SQLx migration checksums against the base and stable Git tags."""
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release


def migrations(ref):
    tree = subprocess.check_output(["git", "ls-tree", "-r", ref, "--", "migrations"], text=True)
    return {line.split("\t")[1]: line.split("\t")[0].split()[2]
            for line in tree.splitlines() if line.endswith(".up.sql")}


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
    for ref in dict.fromkeys((os.environ.get("BASE_SHA"), os.environ.get("CI_BASE_SHA"), tag)):
        if ref and ref != "0" * 40:
            check_history(migrations(ref), current)

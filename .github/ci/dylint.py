"""Run Dylint for native and wasm code, then reject loops that start on added lines."""
import os
import re
import subprocess
import sys

NATIVE = ["--workspace", "--", "--all-targets"]
WASM = ["-p", "myctx-wire", "-p", "myctx-text", "-p", "myctx-http-client", "-p", "myctx-ui", "-p", "myctx-web",
        "--", "--target", "wasm32-unknown-unknown"]


def run(args):
    # Color codes would hide the warnings from the pattern below.
    process = subprocess.Popen(
        ["cargo", "dylint", "--all", *args, "--locked", "--message-format", "short"],
        env=dict(os.environ, CARGO_TERM_COLOR="never"), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    output = []
    for line in process.stdout:
        print(line, end="", flush=True)
        output.append(line)
    if process.wait():
        raise SystemExit(process.returncode)
    return "".join(output)


def loops(report):
    return {(path, int(line)) for path, line in
            re.findall(r"^(.+?):(\d+):\d+: warning: prefer iterator or stream combinators", report, re.M)}


def added_lines(base, cwd=None):
    diff = subprocess.check_output(
        ["git", "-c", "core.quotePath=false", "diff", "--merge-base", "--no-color", "--no-ext-diff",
         "--find-renames", "--unified=0", "--dst-prefix=b/", base, "--", "*.rs"],
        text=True, cwd=cwd,
    )
    added = set()
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line.removeprefix("+++ b/").rstrip("\t")
        elif hunk := re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line):
            start, count = int(hunk[1]), int(hunk[2] or 1)
            added.update((path, number) for number in range(start, start + count))
    return added


def new_loops(report, base, cwd=None):
    found = loops(report)
    # A new lint version could reword the message, which would otherwise pass unnoticed.
    if not found:
        raise SystemExit("Dylint reported no loops. Update the message in dylint.py, or if none are left, "
                         "replace the loop check with DYLINT_RUSTFLAGS=-Fprefer-functional-iteration.")
    return sorted(found & added_lines(base, cwd))


if __name__ == "__main__":
    new = new_loops(run(NATIVE) + run(WASM), os.environ.get("BASE_SHA") or "origin/main")
    for path, line in new:
        print(f"{path}:{line}: use iterator or stream combinators instead of a new loop")
    sys.exit(bool(new))

"""Group selected suites into runner jobs and verify their results."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release

SINGLE = {"format", "rust", "dependencies", "webapp", "console", "mcp", "package", "pdf"}
GROUPS = {"postgres": {"sql", "e2e"}, "demo": {"agent", "browser", "preview"}}
SUITES = SINGLE.union(*GROUPS.values())


def plan(matches):
    if "changed" not in matches or "full" in matches:
        return SUITES
    if "server" in matches:
        matches = matches | {"rust", "sql", "e2e"}
    return matches & SUITES


def flags(suites):
    run = {suite: suite in suites for suite in SUITES}
    # Packaging already renders the preview.
    run["preview"] = run["preview"] and not run["package"]
    for job, members in GROUPS.items():
        run[job] = any(run[suite] for suite in members)
    return run


def check(needs):
    checks = needs["checks"]
    if checks["result"] != "success":
        raise SystemExit("CI planning failed")
    outputs = checks["outputs"]
    run = json.loads(outputs["run"])
    if (outputs.get("candidate") not in ("true", "false") or run.keys() != SUITES | GROUPS.keys()
            or not all(isinstance(value, bool) for value in run.values())):
        raise SystemExit("Invalid CI plan")
    candidate = outputs["candidate"] == "true"
    if candidate and run != flags(SUITES):
        raise SystemExit("Release bundles require all suites")
    expected = {job: "success" if run[job] else "skipped" for job in SINGLE | GROUPS.keys()}
    actual = {job: info["result"] for job, info in needs.items() if job != "checks"}
    if actual != expected:
        raise SystemExit(f"Expected {expected}, got {actual}")
    return candidate


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        candidate = check(json.loads(os.environ["NEEDS"]))
        summary = ("Release bundle verified. Dispatch Release while this commit is current on main."
                   if candidate else "Verification only. A release requires full main CI on an untagged version.")
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text(summary + "\n")
    else:
        suites = plan(set(json.loads(os.environ["MATCHED_FILTERS"] or "[]")))
        candidate = release.ci_preflight(os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"], suites == SUITES)
        print(f"run={json.dumps(flags(suites))}")
        print(f"candidate={str(candidate).lower()}")

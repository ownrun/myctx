"""Plan CI from paths-filter JSON and check that the plan ran."""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release

JOBS = {"format", "rust", "dependencies", "webapp", "console", "mcp", "postgres", "package", "demo", "pdf"}
LIVE = {"sql", "api", "operations", "components"}
SUITES = (JOBS - {"postgres"}) | LIVE | {"preview", "agent"}
SERVER = {"rust"} | LIVE


def baseline():
    # A rerun can finish out of order. Follow main's history, excluding HEAD itself.
    try:
        runs = release.api("actions/workflows/ci.yml/runs?branch=main&event=push&status=success")
        passed = {run["head_sha"] for run in runs["workflow_runs"]
                  if run["head_repository"]["full_name"] == os.environ["GITHUB_REPOSITORY"]}
        ancestors = subprocess.check_output(
            ["git", "rev-list", "--first-parent", "--skip=1", "--max-count=100", "HEAD"], text=True
        )
        return next((sha for sha in ancestors.splitlines() if sha in passed), "")
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        print(f"Cannot determine CI baseline, running all suites: {error}", file=sys.stderr)
        return ""


def plan(event, filters):
    # paths-filter reports filter names only. No filenames cross the workflow boundary.
    if event not in ("pull_request", "push") or not filters:
        return SUITES
    matches = set(json.loads(filters))
    if "changed" not in matches or "full" in matches:
        return SUITES
    suites = matches & SUITES
    if matches & {"server", "embedded"}:
        suites.update(SERVER)
    if "manifest" in matches:
        suites.update(SERVER | {"format", "dependencies", "package", "webapp"})
    if matches & (LIVE - {"sql"}):
        suites.add("rust")
    return suites


def check(needs):
    flags = needs["checks"]["outputs"]
    if needs["checks"]["result"] != "success" or any(
        flags.get(key) not in ("true", "false") for key in SUITES | {"candidate"}
    ):
        raise SystemExit("Checks did not produce a complete CI plan")
    requested = {key for key in SUITES if flags[key] == "true"}
    if requested & LIVE:
        requested.add("postgres")
    if "agent" in requested or ("preview" in requested and "package" not in requested):
        requested.add("demo")
    if flags["candidate"] == "true" and not SUITES <= requested:
        raise SystemExit("Release bundles require all suites")

    rows = ["| Job | Expected | Actual |", "| --- | --- | --- |"]
    failed = []
    for job in sorted(JOBS):
        expected = "success" if job in requested else "skipped"
        actual = needs[job]["result"]
        rows.append(f"| {job} | {expected} | {actual} |")
        if actual != expected:
            failed.append(job)
    if failed:
        rows.append("\nFailed or unexpected jobs - " + ", ".join(failed))
    elif flags["candidate"] == "true":
        rows.append("\nRelease bundle verified. Dispatch Release while this commit is current on main.")
    else:
        rows.append("\nVerification only. A release requires full main CI on an untagged version.")
    summary = "\n".join(rows)
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text(summary + "\n")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--baseline"]:
        print(f"base={baseline()}")
    elif sys.argv[1:] == ["--check"]:
        check(json.loads(os.environ["NEEDS"]))
    else:
        event = os.environ["GITHUB_EVENT_NAME"]
        requested = plan(event, os.environ.get("MATCHED_FILTERS"))
        for suite in sorted(SUITES):
            print(f"{suite}={str(suite in requested).lower()}")
        candidate = release.ci_preflight(event, os.environ["GITHUB_REF"], requested == SUITES)
        print(f"candidate={str(candidate).lower()}")

"""Plan CI from paths-filter JSON and check that the plan ran."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release

JOBS = {"format", "rust", "dependencies", "webapp", "mcp", "postgres", "package", "demo", "pdf"}
LIVE = {"sql", "api", "operations", "components"}
SUITES = (JOBS - {"postgres"}) | LIVE | {"preview", "agent"}
SERVER = {"rust"} | LIVE


def plan(filters):
    # paths-filter reports filter names only. No filenames cross the workflow boundary.
    matches = set(json.loads(filters or "[]"))
    if "changed" not in matches:
        return SUITES
    if "full" in matches:
        # Main always builds the release images. Pull requests do so only for packaging files.
        return SUITES - ({"package"} - matches)
    suites = matches & SUITES
    if "server" in matches:
        suites.update(SERVER)
    if "manifest" in matches:
        suites.update(SERVER | {"format", "dependencies", "webapp"})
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
    if sys.argv[1:] == ["--check"]:
        check(json.loads(os.environ["NEEDS"]))
    else:
        event = os.environ["GITHUB_EVENT_NAME"]
        requested = plan(os.environ.get("MATCHED_FILTERS"))
        for suite in sorted(SUITES):
            print(f"{suite}={str(suite in requested).lower()}")
        # A version bump skips packaging in a pull request but still needs its release notes checked.
        full = requested | {"package"} == SUITES
        candidate = release.ci_preflight(event, os.environ["GITHUB_REF"], full)
        print(f"candidate={str(candidate).lower()}")

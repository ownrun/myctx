"""Plan CI from paths-filter JSON and check that the plan ran."""
import json
import os
from pathlib import Path
import subprocess
import sys

JOBS = {"format", "rust", "dependencies", "webapp", "console", "postgres", "package", "demo", "pdf"}
SUITES = (JOBS - {"postgres"}) | {"sql", "e2e"}
SERVER = {"rust", "sql", "e2e"}
RAUTHY = "examples/integrations/rauthy-external-as/"
UI = "server/myctx-console/ui/"


def classify(paths):
    if not paths:
        return SUITES
    suites = set()
    for path in paths:
        if path in ("rustfmt.toml", "scripts/fmt.sh"):
            suites.add("format")
            continue
        if path.endswith((".rs", "/Cargo.toml")):
            suites.add("format")
        if path.startswith(UI):
            suites.add("console")
            if path.startswith(UI + "dist/"):
                suites.update(SERVER)
            if path in (UI + "package.json", UI + "package-lock.json"):
                suites.update({"dependencies", "package"})
        elif path.lower().endswith(".md") or path.startswith("docs/assets/") or path in (
            "LICENSE", "scripts/docs.py"
        ):
            continue
        elif path in ("Cargo.toml", "Cargo.lock", ".dockerignore", ".github/actionlint.yaml",
                      ".github/workflows/ci.yml", "scripts/check.py") or path.startswith(".github/ci/"):
            return SUITES
        elif path.endswith("/Cargo.toml"):
            suites.update(SERVER | {"dependencies", "package", "webapp"})
        elif path.startswith("webapp/"):
            suites.add("webapp")
        elif path.startswith("domain/"):
            suites.update(SERVER | {"webapp"})
        elif path.startswith("tests/") and (path.endswith(".sql") or path in (
            "tests/verify_migrations.sh", "tests/verify_cli.sh"
        )):
            suites.add("sql")
        elif path.startswith("server/myctx-e2e/"):
            suites.update({"rust", "e2e"})
        elif path.startswith("migrations/") or path == "server/myctx/sql/roles.sql":
            suites.update(SERVER | {"demo", "package"})
        elif path.startswith("examples/integrations/pdf/"):
            suites.add("pdf")
        elif path.startswith(("examples/demo/", RAUTHY)) or path == ".github/workflows/demo.yml":
            suites.add("demo")
            if path == "examples/demo/home-policy.pdf":
                suites.add("pdf")
            if path in ("examples/demo/demo.toml", RAUTHY + "myctx.toml") or path.startswith(RAUTHY + "bootstrap/"):
                suites.add("rust")
        elif path == "deny.toml":
            suites.add("dependencies")
        elif path in (".github/docker/scan-providers.sh", ".github/workflows/providers.yml"):
            continue  # Workflow and shell lint here, live monitoring in providers.yml.
        elif path.startswith((".github/docker/", ".github/actions/setup-grype/",
                              "examples/integrations/docker/", "examples/integrations/caddy/")) or path in (
            "server.json", "tests/verify_compose.sh", ".github/workflows/package.yml",
            ".github/workflows/release.yml", ".github/release.py"
        ):
            suites.add("package")
        else:
            suites.update(SERVER)
            if path == "examples/config/config.toml":
                suites.update({"package", "demo"})
    return suites


def plan(event, files):
    # Missing inputs, forced pushes and empty diffs must run the full suite.
    if event not in ("pull_request", "push") or not files:
        return SUITES
    return classify(json.loads(files))


def candidate(event, ref, suites):
    if event not in ("push", "workflow_dispatch") or ref != "refs/heads/main" or suites != SUITES:
        return False
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import release

    tag = release.version()
    if subprocess.check_output(["git", "tag", "--list", tag]):
        return False
    release.notes(tag, os.environ["GITHUB_REPOSITORY"], Path("CHANGELOG.md").read_text())
    return True


def check(needs):
    flags = needs["checks"]["outputs"]
    if needs["checks"]["result"] != "success" or any(
        flags.get(key) not in ("true", "false") for key in SUITES | {"candidate"}
    ):
        raise SystemExit("Checks did not produce a complete CI plan")
    requested = {key for key in SUITES if flags[key] == "true"}
    if requested & {"sql", "e2e"}:
        requested.add("postgres")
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
        requested = plan(event, os.environ.get("CHANGED_FILES"))
        for suite in sorted(SUITES):
            print(f"{suite}={str(suite in requested).lower()}")
        print(f"candidate={str(candidate(event, os.environ['GITHUB_REF'], requested)).lower()}")

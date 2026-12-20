"""Plan CI from a NUL-delimited git diff and check that the plan ran."""
import json
import os
import subprocess
import sys

JOBS = {"backend", "ui", "package", "demo", "providers"}
DEMO = ("examples/demo/", "examples/integrations/rauthy-external-as/")


def classify(paths):
    if not paths:
        return JOBS
    jobs = set()
    for path in paths:
        if path.startswith("server/myctx-console/ui/"):
            jobs.update(["backend", "ui"])
        elif path.endswith((".md", ".MD")) or path.startswith("docs/assets/") or path in (
            "LICENSE", "tests/verify_docs.py"
        ):
            continue
        elif path.startswith(DEMO) or path == ".github/workflows/demo.yml":
            jobs.add("demo")
            if path in ("examples/demo/compose.yaml", DEMO[1] + "Dockerfile.rauthy"):
                jobs.add("providers")
        elif path == ".github/docker/scan-providers.sh":
            jobs.add("providers")
        elif path in ("tests/ci_changes.py", ".github/actionlint.yaml", ".github/workflows/ci.yml") or path.startswith(
            ".github/actions/setup-grype/"
        ):
            jobs.update(JOBS)
        elif path.startswith((".github/docker/", ".github/actions/build-release-binary/",
                              "examples/integrations/docker/", "examples/integrations/caddy/")) or path in (
            ".dockerignore", "tests/verify_compose.sh", ".github/workflows/package.yml",
            ".github/workflows/release.yml", ".github/release.py"
        ):
            jobs.add("package")
        else:
            jobs.add("backend")
            if path in ("Cargo.toml", "Cargo.lock", "examples/config/config.toml") or path.endswith("/Cargo.toml"):
                jobs.add("package")
            if path == "Cargo.toml":
                jobs.add("ui")
            if path.startswith("migrations/") or path == "server/myctx/sql/roles.sql":
                jobs.add("demo")
    return jobs


def plan(event):
    if event == "schedule":
        return {"package", "providers", "demo"}
    if event == "pull_request":
        refs = ["origin/" + os.environ["GITHUB_BASE_REF"] + "...HEAD"]
    elif event == "push":
        before = os.environ.get("BEFORE_SHA")
        if not before or subprocess.run(["git", "cat-file", "-e", before + "^{commit}"]).returncode:
            return JOBS
        refs = [before, "HEAD"]
    else:
        return JOBS
    # Classify both sides of a move, including code moved into docs.
    diff = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", *refs])
    return classify([os.fsdecode(p) for p in diff.split(b"\0") if p])


def check(needs):
    flags = needs["lint"]["outputs"]
    if needs["lint"]["result"] != "success" or any(flags.get(job) not in ("true", "false") for job in JOBS):
        raise SystemExit("Lint did not produce a complete CI plan")
    for job in sorted(JOBS):
        expected = "success" if flags[job] == "true" else "skipped"
        actual = needs[job]["result"]
        print(f"{job} expected {expected}, got {actual}")
        if actual != expected:
            raise SystemExit(f"Unexpected result for {job}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check(json.loads(os.environ["NEEDS"]))
    else:
        requested = plan(os.environ["GITHUB_EVENT_NAME"])
        for job in sorted(JOBS):
            print(f"{job}={str(job in requested).lower()}")

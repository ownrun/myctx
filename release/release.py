"""Promote a verified main CI bundle. Never replace a published tag or asset."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ASSETS = {
    "myctx-linux-x86_64", "myctx-linux-arm64",
    "myctx-image-linux-amd64.tar.gz", "myctx-image-linux-arm64.tar.gz",
    "myctx-demo.html", "SHA256SUMS",
}


def version(manifest=None):
    import tomllib

    manifest = manifest if manifest is not None else Path("Cargo.toml").read_text()
    tag = "v" + tomllib.loads(manifest)["workspace"]["package"]["version"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", tag) or len(tag) > 128:
        raise SystemExit(f"Invalid release image tag {tag}")
    return tag


def notes(tag, repo, changelog):
    header = re.search(rf"^## {re.escape(tag)}$", changelog, re.M)
    if not header:
        raise SystemExit(f"Missing CHANGELOG.md entry for {tag}")
    section = re.split(r"^## ", changelog[header.end():], maxsplit=1, flags=re.M)[0].strip()
    if not section:
        raise SystemExit(f"Empty CHANGELOG.md entry for {tag}")
    root = f"https://github.com/{repo}"
    section = section.replace("](docs/", f"]({root}/blob/{tag}/docs/")
    return (f"{section}\n\n[Install]({root}/blob/{tag}/docs/setup.md) | "
            f"[Verify downloads]({root}/blob/{tag}/SECURITY.md#verify-a-linux-binary) | "
            f"[Offline demo]({root}/releases/download/{tag}/myctx-demo.html)\n")


def registry_metadata(tag):
    data = json.loads(Path("server.json").read_text())
    data["version"] = tag.removeprefix("v")
    return data


def validate_release(tag, repo, sha, tags):
    guard_tags(tag, sha, tags)
    notes(tag, repo, Path("CHANGELOG.md").read_text())


def ci_preflight(event, ref, full):
    # A PR checks release inputs, but only a complete main run can produce a bundle.
    if not full:
        return False
    tag = version()
    tags = subprocess.check_output(["git", "tag"], text=True).splitlines()
    if event == "pull_request":
        base = os.environ["BASE_SHA"]
        previous = version(subprocess.check_output(["git", "show", f"{base}:Cargo.toml"], text=True))
        if tag == previous and tag in tags:
            return False
    elif event not in ("push", "workflow_dispatch") or ref != "refs/heads/main" or tag in tags:
        return False
    validate_release(tag, os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"], tags)
    return event != "pull_request"


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", "repos/{owner}/{repo}/" + path]))


def select_run(runs, repo, sha):
    for run in runs:
        if (run["event"] in ("push", "workflow_dispatch") and run["head_branch"] == "main"
                and run["head_sha"] == sha and run["head_repository"]["full_name"] == repo):
            if run["conclusion"] != "success":
                raise SystemExit("Wait for successful main CI for this commit")
            return run["id"]
    raise SystemExit("No main CI run for this commit")


def preflight(tag, repo, sha):
    if os.environ["GITHUB_REF"] != "refs/heads/main" or api("branches/main")["commit"]["sha"] != sha:
        raise SystemExit("Dispatch Release on the current main commit")
    validate_release(tag, repo, sha, subprocess.check_output(["git", "tag"], text=True).splitlines())
    runs = api(f"actions/workflows/ci.yml/runs?branch=main&head_sha={sha}")["workflow_runs"]
    run_id = select_run(runs, repo, sha)
    artifacts = api(f"actions/runs/{run_id}/artifacts")["artifacts"]
    matches = [a for a in artifacts if a["name"] == f"release-{sha}" and not a["expired"]]
    if len(matches) != 1:
        raise SystemExit("No current bundle. Run CI manually on main, then dispatch Release.")
    print(f"run={run_id}")
    print(f"artifact={matches[0]['id']}")
    print(f"image=ghcr.io/{repo.lower()}")
    print(f"tag={tag}")


def stable_tags(tags):
    versions = [tag for tag in tags if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag)]
    return sorted(versions, key=lambda tag: tuple(map(int, tag[1:].split("."))), reverse=True)


def stable_tag(tags):
    return next(iter(stable_tags(tags)), "")


def releases():
    pages = json.loads(subprocess.check_output([
        "gh", "api", "--paginate", "--slurp", "repos/{owner}/{repo}/releases?per_page=100"
    ]))
    return [r for page in pages for r in page]


def upgrade_assets(binary):
    # Exercise a direct upgrade and a skipped release, when available.
    published = {r["tag_name"]: r for r in releases() if not r["draft"] and not r["prerelease"]}
    versions = stable_tags(published)
    if not versions:
        return []
    latest = api("releases/latest")["tag_name"]
    if latest not in versions:
        raise SystemExit("Expected a published stable release")
    assets = []
    for tag in versions[versions.index(latest):][:2]:
        digest = next((a.get("digest") for a in published[tag]["assets"] if a["name"] == binary), None)
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
            raise SystemExit(f"Missing {binary} or invalid digest for {tag}")
        assets.append((tag, digest))
    return assets


def guard_tags(tag, sha, tags):
    if tag in tags:
        target = subprocess.check_output(["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"], text=True).strip()
        if target != sha:
            raise SystemExit(f"{tag} belongs to another commit")
    if "-" not in tag:
        latest = stable_tag([tag, *tags])
        if latest != tag:
            raise SystemExit(f"Refusing to roll latest back from {latest}")


def release_state(tag, sha):
    matches = [r for r in releases() if r["tag_name"] == tag]
    if len(matches) > 1 or (matches and matches[0]["target_commitish"] != sha):
        raise SystemExit(f"Conflicting release for {tag}")
    return matches[0] if matches else None


def missing_assets(release, digests):
    missing = set(digests)
    for asset in release["assets"]:
        name = asset["name"]
        if name not in missing or asset["digest"] != digests[name]:
            raise SystemExit(f"Refusing to replace mismatched asset {name}")
        missing.remove(name)
    if missing and not release["draft"]:
        raise SystemExit("Published release is incomplete")
    return missing


def wait_for_release(tag, sha, attempts=10, delay=1.0):
    for attempt in range(attempts):
        release = release_state(tag, sha)
        if release is not None:
            return release
        if attempt + 1 < attempts:
            time.sleep(delay)
    raise SystemExit(f"Draft release for {tag} did not appear")


def stage(tag, sha, digests):
    release = release_state(tag, sha)
    if not release:
        subprocess.run(["gh", "release", "create", tag, "--draft", "--title", tag,
                        "--target", sha, "--notes", f"Staging {sha}"], check=True)
        release = wait_for_release(tag, sha)
    missing = missing_assets(release, digests)
    if missing:
        subprocess.run(["gh", "release", "upload", tag, *["dist/" + n for n in sorted(missing)]], check=True)
        for attempt in range(10):
            if not missing_assets(wait_for_release(tag, sha), digests):
                return
            if attempt + 1 < 10:
                time.sleep(1.0)
        raise SystemExit("Incomplete release upload")


def publish(tag, repo, sha, digests):
    release = release_state(tag, sha)
    if not release or missing_assets(release, digests):
        raise SystemExit("Missing staged release assets")
    image = os.environ["IMAGE"] + "@" + os.environ["DIGEST"]
    if not release["draft"]:
        if image not in release["body"]:
            raise SystemExit("Published image digest differs")
        return
    body = notes(tag, repo, Path("CHANGELOG.md").read_text()) + f"\nContainer image `{image}`\n"
    args = ["gh", "release", "edit", tag, "--draft=false", "--notes-file", "-"]
    if "-" in tag:
        args += ["--prerelease", "--latest=false"]
    else:
        args += ["--latest"]
    subprocess.run(args, input=body, text=True, check=True)


def main(command):
    if command == "candidate":
        full = os.environ["FULL"] == "true"
        candidate = ci_preflight(os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"], full)
        print(f"candidate={str(candidate).lower()}")
        return
    if command == "upgrade":
        for tag, digest in upgrade_assets(sys.argv[2]):
            print(tag, digest)
        return
    tag = version()
    if command == "version":
        print(tag)
        return
    if command == "metadata":
        print(json.dumps(registry_metadata(tag), indent=2))
        return
    repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    if command == "preflight":
        preflight(tag, repo, sha)
        return
    guard_tags(tag, sha, subprocess.check_output(["git", "tag"], text=True).splitlines())
    dist = Path("dist")
    if {p.name for p in dist.iterdir()} != ASSETS:
        raise SystemExit("Unexpected release bundle contents")
    digests = {n: "sha256:" + hashlib.sha256((dist / n).read_bytes()).hexdigest() for n in ASSETS}
    if command == "stage":
        stage(tag, sha, digests)
    elif command == "publish":
        publish(tag, repo, sha, digests)
    else:
        raise SystemExit("Unknown release operation")


if __name__ == "__main__":
    main(sys.argv[1])

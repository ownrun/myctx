"""Check and publish a release. Never replace a published version."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib


def run(*command):
    return subprocess.check_output(command, text=True).strip()


def version(manifest):
    tag = "v" + tomllib.loads(manifest)["workspace"]["package"]["version"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[A-Za-z0-9.-]+)?", tag):
        raise SystemExit(f"Invalid release tag {tag}")
    return tag


def notes(tag, repo, changelog):
    section = re.search(rf"^## {re.escape(tag)}\n(.*?)(?=^## |\Z)", changelog, re.M | re.S)
    if not section or not section[1].strip():
        raise SystemExit(f"Missing or empty CHANGELOG.md entry for {tag}")
    root = f"https://github.com/{repo}"
    text = section[1].strip().replace("](docs/", f"]({root}/blob/{tag}/docs/")
    return (f"{text}\n\n[Install]({root}/blob/{tag}/docs/server-installation.md) | "
            f"[Verify downloads]({root}/blob/{tag}/SECURITY.md#verify-a-linux-binary) | "
            f"[Offline demo]({root}/releases/download/{tag}/myctx-demo.html)\n")


def check_tag(tag, sha, tags):
    if tag in tags and run("git", "rev-parse", f"refs/tags/{tag}^{{commit}}") != sha:
        raise SystemExit(f"{tag} belongs to another commit")
    stable = [t for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    newest = max([tag, *stable], key=lambda t: [int(n) for n in re.findall(r"\d+", t)[:3]])
    if "-" not in tag and newest != tag:
        raise SystemExit(f"{newest} is already released and newer than {tag}")


def candidate(tag, tags, check):
    """Can this CI run produce a release? A pull request only checks what a release needs."""
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
        if tag not in tags or tag != version(run("git", "show", os.environ["BASE_SHA"] + ":Cargo.toml")):
            check()
        return False
    if (tag in tags or os.environ["GITHUB_REF"] != "refs/heads/main"
            or os.environ["GITHUB_EVENT_NAME"] not in ("push", "workflow_dispatch")):
        return False
    check()
    return True


def ci_run(sha):
    """The CI run on main whose files are released."""
    if (os.environ["GITHUB_REF"] != "refs/heads/main"
            or run("gh", "api", "repos/{owner}/{repo}/commits/main", "--jq", ".sha") != sha):
        raise SystemExit("Start Release on the current main commit")
    runs = json.loads(run("gh", "run", "list", "--workflow", "ci.yml", "--branch", "main",
                          "--commit", sha, "--json", "databaseId,event,conclusion"))
    # A pull request from a fork can also have a branch named main.
    runs = [r for r in runs if r["event"] in ("push", "workflow_dispatch")]
    if not runs or runs[0]["conclusion"] != "success":
        raise SystemExit("Wait for successful main CI for this commit")
    return runs[0]["databaseId"]


def draft(tag, sha, body):
    """Create the draft with all files. A retry replaces the draft of an earlier attempt."""
    releases = json.loads(run("gh", "release", "list", "--limit", "1000", "--json", "tagName,isDraft"))
    found = [r for r in releases if r["tagName"] == tag]
    if any(not r["isDraft"] for r in found):
        return
    if found:
        if run("gh", "release", "view", tag, "--json", "targetCommitish", "--jq", ".targetCommitish") != sha:
            raise SystemExit(f"The draft of {tag} belongs to another commit")
        run("gh", "release", "delete", tag, "--yes")
    run("gh", "release", "create", tag, "--draft", f"--prerelease={str('-' in tag).lower()}", "--title", tag,
        "--target", sha, "--notes", body, *sorted(str(p) for p in Path("dist").iterdir()))


def main(command):
    tag = version(Path("Cargo.toml").read_text())
    if command == "version":
        print(tag)
        return
    sha, tags = os.environ["GITHUB_SHA"], run("git", "tag").splitlines()

    def check():
        check_tag(tag, sha, tags)
        return notes(tag, os.environ["GITHUB_REPOSITORY"], Path("CHANGELOG.md").read_text())

    if command == "candidate":
        print(str(candidate(tag, tags, check)).lower())
    elif command == "preflight":
        check()
        print(f"tag={tag}\nrun={ci_run(sha)}")
    elif command == "draft":
        draft(tag, sha, f"{check()}\nContainer image `{os.environ['IMAGE']}@{os.environ['DIGEST']}`\n")
    else:
        raise SystemExit("Unknown command")


if __name__ == "__main__":
    main(sys.argv[1])

"""Regression tests for CI routing, packaging work and release retries."""
import gzip
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import ci_changes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github"))
import release


class Routing(unittest.TestCase):
    def test_paths(self):
        server = ci_changes.SERVER
        for path, expected in [
            ("docs/setup.md", set()),
            ("server/myctx/assets/icon.svg", server),
            ("server/myctx-console/ui/src/App.svelte", {"console"}),
            ("server/myctx-console/ui/dist/index.html", server | {"console"}),
            ("server/myctx-console/ui/package-lock.json", {"console", "dependencies", "package"}),
            ("examples/demo/compose.yaml", {"demo"}),
            ("examples/demo/demo.toml", {"demo", "rust"}),
            ("examples/integrations/rauthy-external-as/myctx.toml", {"demo", "rust"}),
            ("examples/integrations/rauthy-external-as/bootstrap/scopes.json", {"demo", "rust"}),
            ("examples/integrations/pdf/extract.py", {"pdf"}),
            (".github/workflows/demo.yml", {"demo"}),
            (".dockerignore", ci_changes.SUITES),
            ("examples/integrations/docker/Dockerfile", {"package"}),
            ("examples/integrations/docker/init-db.sh", {"package"}),
            ("examples/demo/Dockerfile", {"demo"}),
            ("migrations/new.up.sql", server | {"demo", "package"}),
            ("tests/permissions.sql", {"sql"}),
            ("server/myctx-e2e/tests/e2e_pg18.rs", {"rust", "e2e"}),
            ("tests/verify_migrations.sh", {"sql"}),
            ("webapp/style.css", {"webapp"}),
            ("webapp/Trunk.toml", {"webapp"}),
            ("domain/myctx-types/src/lib.rs", server | {"webapp"}),
            ("Cargo.toml", ci_changes.SUITES),
            ("webapp/Cargo.toml", server | {"dependencies", "package", "webapp"}),
        ]:
            with self.subTest(path=path):
                self.assertEqual(ci_changes.classify([path]), expected)

    def test_fallback_and_rename(self):
        self.assertEqual(ci_changes.classify([]), ci_changes.SUITES)
        self.assertEqual(ci_changes.plan("workflow_dispatch"), ci_changes.SUITES)
        self.assertEqual(ci_changes.classify(["server/old.rs", "docs/new.md"]), ci_changes.SERVER)

    @patch("release.notes")
    @patch("release.version", return_value="v1.0.0")
    @patch("subprocess.check_output", return_value=b"")
    @patch.dict(os.environ, GITHUB_REPOSITORY="example/myctx")
    def test_only_full_untagged_main_builds_are_candidates(self, tags, _version, _notes):
        main = "refs/heads/main"
        for event in ("push", "workflow_dispatch"):
            self.assertTrue(ci_changes.candidate(event, main, ci_changes.SUITES))
            self.assertFalse(ci_changes.candidate(event, main, {"package"}))
            self.assertFalse(ci_changes.candidate(event, "refs/heads/other", ci_changes.SUITES))
        for event in ("schedule", "pull_request"):
            self.assertFalse(ci_changes.candidate(event, main, ci_changes.SUITES))
        tags.return_value = b"v1.0.0"
        self.assertFalse(ci_changes.candidate("push", main, ci_changes.SUITES))

    @patch("builtins.print")
    @patch.dict(os.environ, GITHUB_STEP_SUMMARY=os.devnull)
    def test_skipped_required_job(self, _print):
        flags = {suite: "false" for suite in ci_changes.SUITES | {"candidate"}}
        needs = {job: {"result": "skipped"} for job in ci_changes.JOBS}
        needs["checks"] = {"result": "success", "outputs": flags}
        ci_changes.check(needs)
        for suite in ci_changes.SUITES:
            with self.subTest(suite=suite):
                flags[suite] = "true"
                job = "postgres" if suite in ("sql", "e2e") else suite
                with self.assertRaises(SystemExit):
                    ci_changes.check(needs)
                needs[job]["result"] = "success"
                ci_changes.check(needs)
                needs[job]["result"] = "skipped"
                flags[suite] = "false"
        flags["candidate"] = "true"
        with self.assertRaises(SystemExit):
            ci_changes.check(needs)


class Packaging(unittest.TestCase):
    def test_one_build_per_platform(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = "buildx build"
test "$3" = "--platform"
echo "$4" >> builds
echo "$4"
""")
            docker.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:" + os.environ["PATH"],
                       GITHUB_SHA="revision", GITHUB_REPOSITORY="example/myctx")
            for arch in ("amd64", "arm64"):
                subprocess.run(["bash", ROOT / ".github/docker/package.sh", arch, "test"], cwd=root,
                               env=env, check=True)
                archive = root / "dist" / f"myctx-image-linux-{arch}.tar.gz"
                self.assertEqual(gzip.decompress(archive.read_bytes()).strip(), f"linux/{arch}".encode())
            self.assertEqual((root / "builds").read_text().splitlines(), ["linux/amd64", "linux/arm64"])

    def test_both_archives_scanned_even_after_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            for arch in ("amd64", "arm64"):
                (root / "dist" / f"myctx-image-linux-{arch}.tar.gz").write_bytes(gzip.compress(arch.encode()))
            grype = root / "grype"
            grype.write_text("""#!/usr/bin/env bash
set -eu
arch=$(cat "${1#docker-archive:}")
echo "$arch" >> scanned
test "$arch" != amd64
""")
            grype.chmod(0o755)
            result = subprocess.run(["bash", ROOT / ".github/docker/scan.sh"], cwd=root,
                                    env=dict(os.environ, GRYPE=str(grype)), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "scanned").read_text().splitlines(), ["amd64", "arm64"])


class Release(unittest.TestCase):
    def test_registry_retry_never_replaces_a_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = 'buildx imagetools'
case "$3" in
  inspect)
    if [[ -e current ]]; then
      jq -n --arg digest "$(cat current)" '{digest: $digest}'
    else
      echo "$ERROR" >&2
      exit 1
    fi ;;
  create)
    test "$4" = '--tag'
    test "$6" = "$IMAGE@$DIGEST"
    echo "$5" >> writes
    echo "$DIGEST" > current ;;
  *) exit 1 ;;
esac
""")
            docker.chmod(0o755)

            def promote(tag, digest="first", error="manifest unknown"):
                env = dict(os.environ, PATH=f"{root}:" + os.environ["PATH"],
                           IMAGE="registry.example/myctx", DIGEST=digest, ERROR=error)
                return subprocess.run(["bash", ROOT / ".github/docker/promote.sh", tag],
                                      cwd=root, env=env, capture_output=True).returncode

            self.assertNotEqual(promote("v1", error="service unavailable"), 0)
            self.assertEqual(promote("v1"), 0)
            self.assertEqual(promote("v1"), 0)
            self.assertNotEqual(promote("v1", "other"), 0)
            self.assertEqual(promote("latest", "other"), 0)
            self.assertEqual((root / "writes").read_text().splitlines(),
                             ["registry.example/myctx:v1", "registry.example/myctx:latest"])

    def test_only_matching_successful_main_run(self):
        run = dict(event="push", head_branch="main", head_sha="abc", id=7,
                   head_repository={"full_name": "example/myctx"}, conclusion="success")
        self.assertEqual(release.select_run([run], "example/myctx", "abc"), 7)
        for change in [dict(event="pull_request"), dict(head_branch="other"),
                       dict(head_sha="other"), dict(conclusion="failure"), dict(conclusion=None),
                       dict(head_repository={"full_name": "other/myctx"})]:
            with self.subTest(change=change), self.assertRaises(SystemExit):
                release.select_run([dict(run, **change)], "example/myctx", "abc")

    @patch("release.api")
    @patch.dict(os.environ, GITHUB_REF="refs/heads/main")
    def test_missing_or_expired_bundle_blocks_release(self, api):
        run = dict(event="push", head_branch="main", head_sha="abc", id=7,
                   head_repository={"full_name": "example/myctx"}, conclusion="success")
        for artifacts in [[], [dict(name="release-abc", expired=True)], [dict(name="check-abc", expired=False)]]:
            api.side_effect = [{"commit": {"sha": "abc"}}, {"workflow_runs": [run]}, {"artifacts": artifacts}]
            with patch.object(Path, "read_text", return_value="## v1.0.0\n\nNotes"), self.assertRaises(SystemExit):
                release.preflight("v1.0.0", "example/myctx", "abc")

    def test_release_notes(self):
        log = "## v1.1.0\n\n[Guide](docs/setup.md)\n\n## v1.0.0\n\nEarlier"
        body = release.notes("v1.1.0", "example/myctx", log)
        self.assertIn("/blob/v1.1.0/docs/setup.md", body)
        self.assertNotIn("Earlier", body)
        with self.assertRaises(SystemExit):
            release.notes("v2.0.0", "example/myctx", log)

    def test_tag_guards(self):
        release.guard_tags("v1.10.0", "abc", ["v1.9.0"])
        with self.assertRaises(SystemExit):
            release.guard_tags("v1.9.0", "abc", ["v1.10.0"])
        with patch("release.subprocess.check_output", return_value="other"), self.assertRaises(SystemExit):
            release.guard_tags("v1.0.0", "abc", ["v1.0.0"])

    def test_resume_only_matching_draft(self):
        draft = {"draft": True, "assets": [{"name": "one", "digest": "abc"}]}
        digests = {"one": "abc", "two": "def"}
        self.assertEqual(release.missing_assets(draft, digests), {"two"})
        with self.assertRaises(SystemExit):
            release.missing_assets(draft, {"one": "changed"})
        with self.assertRaises(SystemExit):
            release.missing_assets(dict(draft, draft=False), digests)

    @patch("release.subprocess.run")
    @patch("release.release_state")
    def test_prerelease_and_publish_retry(self, state, run):
        state.return_value = dict(draft=True, assets=[])
        with patch.dict(os.environ, IMAGE="example", DIGEST="abc"), patch.object(
            Path, "read_text", return_value="## v1.0.0-rc.1\n\nPreview"
        ):
            release.publish("v1.0.0-rc.1", "example/myctx", "abc", {})
            self.assertIn("--latest=false", run.call_args.args[0])
            self.assertIn("--prerelease", run.call_args.args[0])
            state.return_value = dict(draft=False, body=run.call_args.kwargs["input"], assets=[])
            release.publish("v1.0.0-rc.1", "example/myctx", "abc", {})
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()

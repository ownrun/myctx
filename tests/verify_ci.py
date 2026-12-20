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
        for path, expected in [
            ("docs/setup.md", set()),
            ("server/myctx/assets/icon.svg", {"backend"}),
            ("server/myctx-console/ui/src/App.svelte", {"backend", "ui"}),
            ("examples/demo/compose.yaml", {"demo", "providers"}),
            ("examples/integrations/rauthy-external-as/Dockerfile.rauthy", {"demo", "providers"}),
            (".github/workflows/demo.yml", {"demo"}),
            (".dockerignore", {"package"}),
            ("examples/integrations/docker/Dockerfile", {"package"}),
            ("examples/integrations/docker/init-db.sh", {"package"}),
            ("examples/demo/Dockerfile", {"demo"}),
            ("migrations/new.up.sql", {"backend", "demo"}),
            ("Cargo.toml", {"backend", "ui", "package"}),
            ("server/myctx/Cargo.toml", {"backend", "package"}),
            ("webapp/Cargo.toml", {"backend", "package"}),
        ]:
            with self.subTest(path=path):
                self.assertEqual(ci_changes.classify([path]), expected)

    def test_fallback_and_rename(self):
        self.assertEqual(ci_changes.classify([]), ci_changes.JOBS)
        self.assertEqual(ci_changes.plan("workflow_dispatch"), ci_changes.JOBS)
        self.assertEqual(ci_changes.classify(["server/old.rs", "docs/new.md"]), {"backend"})

    @patch("builtins.print")
    def test_skipped_required_job(self, _print):
        flags = {job: "false" for job in ci_changes.JOBS}
        needs = {job: {"result": "skipped"} for job in flags}
        needs["lint"] = {"result": "success", "outputs": flags}
        ci_changes.check(needs)
        flags["package"] = "true"
        with self.assertRaises(SystemExit):
            ci_changes.check(needs)


class Packaging(unittest.TestCase):
    def test_one_build_per_platform(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            for suffix in ("x86_64", "arm64"):
                (root / "dist" / f"myctx-linux-{suffix}").write_text(suffix)
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = "buildx build"
test "$3" = "--platform"
echo "$4" >> builds
for arg in "$@"; do
  case "$arg" in
    type=docker,dest=*) touch "${arg#*=docker,dest=}" ;;
  esac
done
""")
            docker.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:" + os.environ["PATH"],
                       GITHUB_SHA="revision", GITHUB_REPOSITORY="example/myctx")
            subprocess.run(["bash", ROOT / ".github/docker/package.sh", "test"], cwd=root,
                           env=env, check=True)
            self.assertCountEqual((root / "builds").read_text().splitlines(), ["linux/amd64", "linux/arm64"])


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

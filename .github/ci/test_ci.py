"""Tests for the migration, packaging and release scripts."""
import gzip
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import history

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github"))
import release


class RepositoryChecks(unittest.TestCase):
    def test_latest_stable_git_tag(self):
        tags = ["v1.9.0", "v1.10.0", "v2.0.0-rc.1", "unrelated"]
        self.assertEqual(release.stable_tag(tags), "v1.10.0")

    @patch("release.releases")
    @patch("release.api")
    def test_upgrade_uses_latest_and_one_older_published_binary(self, api, releases):
        binary, digest = "myctx-linux-arm64", "sha256:" + "1" * 64
        latest = dict(tag_name="v1.10.0", draft=False, prerelease=False,
                      assets=[dict(name=binary, digest=digest)])
        releases.return_value = [dict(latest, draft=True), dict(latest, prerelease=True)]
        self.assertEqual(release.upgrade_assets(binary), [])
        api.assert_not_called()
        api.return_value = latest
        releases.return_value = [latest]
        self.assertEqual(release.upgrade_assets(binary), [("v1.10.0", digest)])
        api.assert_called_once_with("releases/latest")
        releases.return_value += [dict(latest, tag_name=tag) for tag in
                                  ("v1.2.0", "v1.9.0", "v1.11.0-rc", "v2.0.0")]
        self.assertEqual(release.upgrade_assets(binary), [("v1.10.0", digest), ("v1.9.0", digest)])
        for assets in [[], [dict(name=binary, digest=None)], [dict(name=binary, digest="sha256:bad")]]:
            with self.subTest(assets=assets), self.assertRaises(SystemExit):
                releases.return_value = [latest, dict(latest, tag_name="v1.9.0", assets=assets)]
                release.upgrade_assets(binary)

    def test_applied_migrations_are_append_only(self):
        old = {"database/sql/migrations/2_original.up.sql": "first"}
        history.check_history(old, {**old, "database/sql/migrations/3_new.up.sql": "next"})
        for tree in [{}, {"database/sql/migrations/2_original.up.sql": "edited"},
                     {"database/sql/migrations/2_renamed.up.sql": "first"},
                     {**old, "database/sql/migrations/1_backdated.up.sql": "older"}]:
            with self.subTest(tree=tree), self.assertRaises(SystemExit):
                history.check_history(old, tree)

    def test_baseline_replaces_only_older_migrations(self):
        baseline = f"database/sql/migrations/{history.BASELINE}_baseline.up.sql"
        old = {"database/sql/migrations/2_original.up.sql": "first"}
        history.check_history(old, {baseline: "tables"})
        released = {**old, baseline: "tables"}
        history.check_history(released, {baseline: "tables"})
        for tree in [{baseline: "edited"}, {**old, "database/sql/migrations/3_new.up.sql": "next"}]:
            with self.subTest(tree=tree), self.assertRaises(SystemExit):
                history.check_history(released, tree)

    def test_migration_directory_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)

            def snapshot():
                subprocess.run(["git", "add", "-A"], cwd=root, check=True)
                return subprocess.check_output(["git", "write-tree"], cwd=root, text=True).strip()

            (root / "migrations").mkdir()
            (root / "migrations/1_example.up.sql").write_text("SELECT 1;")
            base = snapshot()
            old = history.migrations(base, allow_legacy=True, cwd=root)
            with self.assertRaisesRegex(SystemExit, "database/sql/migrations"):
                history.migrations(base, cwd=root)
            (root / "database/sql").mkdir(parents=True)
            (root / "migrations").rename(root / "database/sql/migrations")
            self.assertEqual(history.migrations(snapshot(), cwd=root), old)
            (root / "database/sql/migrations/1_example.up.sql").write_text("SELECT 2;")
            with self.assertRaisesRegex(SystemExit, "migration history"):
                history.check_history(old, history.migrations(snapshot(), cwd=root))
            (root / "database/sql/migrations/invalid.sql").touch()
            with self.assertRaisesRegex(SystemExit, "Invalid migration path"):
                history.migrations(snapshot(), cwd=root)


class Packaging(unittest.TestCase):
    def test_one_build_per_platform(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "server.json").write_text('{"name":"com.example/myctx"}')
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = "buildx build"
test "$3" = "--platform"
[[ "$*" == *"io.modelcontextprotocol.server.name=com.example/myctx"* ]]
[[ "$*" == *"--build-context web-dist=web-dist "* ]]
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
    @patch("release.version", return_value="v1.0.0")
    @patch.dict(os.environ, GITHUB_REPOSITORY="example/myctx", GITHUB_SHA="abc", BASE_SHA="base")
    def test_release_inputs(self, version):
        main = "refs/heads/main"
        with patch("subprocess.check_output", return_value=""), patch.object(
            Path, "read_text", return_value="## v1.0.0\n\nNotes"
        ):
            for event in ("push", "workflow_dispatch"):
                self.assertTrue(release.ci_preflight(event, main))
                self.assertFalse(release.ci_preflight(event, "refs/heads/other"))
            self.assertFalse(release.ci_preflight("schedule", main))
            self.assertFalse(release.ci_preflight("pull_request", main))
        with patch("subprocess.check_output", return_value="v1.0.0"):
            self.assertFalse(release.ci_preflight("push", main))

    @patch.dict(os.environ, GITHUB_REPOSITORY="example/myctx", GITHUB_SHA="abc", BASE_SHA="base")
    def test_version_bump_cannot_merge_without_notes(self):
        for log in ("## Unreleased", "## v1.1.0\n\n## v1.0.0\n\nEarlier"):
            with self.subTest(log=log), patch("release.version", side_effect=["v1.1.0", "v1.0.0"]), \
                    patch("subprocess.check_output", return_value=""), patch.object(Path, "read_text", return_value=log):
                with self.assertRaisesRegex(SystemExit, "CHANGELOG"):
                    release.ci_preflight("pull_request", "refs/pull/1/merge")

    def test_registry_uses_workspace_version(self):
        with patch.object(Path, "read_text", return_value='{"version":"old","name":"com.example/demo"}'):
            self.assertEqual(release.registry_metadata("v1.2.3"), {"version": "1.2.3", "name": "com.example/demo"})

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
    @patch("release.subprocess.check_output", return_value="")
    def test_missing_or_expired_bundle_blocks_release(self, _tags, api):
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

    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    @patch("release.release_state")
    def test_stage_retries_eventual_consistency(self, state, run, _sleep):
        digests = {"one": "sha256:1"}
        draft_empty = dict(draft=True, assets=[])
        draft_ready = dict(draft=True, assets=[{"name": "one", "digest": "sha256:1"}])
        state.side_effect = [None, None, draft_empty, draft_empty, draft_ready]
        release.stage("v0.1.1", "abc", digests)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0][:3], ["gh", "release", "create"])
        self.assertEqual(run.call_args_list[1].args[0][:3], ["gh", "release", "upload"])

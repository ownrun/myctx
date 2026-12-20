import os
from pathlib import Path
import unittest
from unittest.mock import patch

from release import release


class Release(unittest.TestCase):
    @patch("release.release.version", return_value="v1.0.0")
    @patch.dict(os.environ, GITHUB_REPOSITORY="example/myctx", GITHUB_SHA="abc", BASE_SHA="base")
    def test_release_inputs(self, version):
        main = "refs/heads/main"
        with patch("subprocess.check_output", return_value=""), patch.object(
            Path, "read_text", return_value="## v1.0.0\n\nNotes"
        ):
            for event in ("push", "workflow_dispatch"):
                self.assertTrue(release.ci_preflight(event, main, True))
                self.assertFalse(release.ci_preflight(event, main, False))
                self.assertFalse(release.ci_preflight(event, "refs/heads/other", True))
            self.assertFalse(release.ci_preflight("schedule", main, True))
            self.assertFalse(release.ci_preflight("pull_request", main, True))
        with patch("subprocess.check_output", return_value="v1.0.0"):
            self.assertFalse(release.ci_preflight("push", main, True))

    @patch.dict(os.environ, GITHUB_REPOSITORY="example/myctx", GITHUB_SHA="abc", BASE_SHA="base")
    def test_version_bump_cannot_merge_without_notes(self):
        for log in ("## Unreleased", "## v1.1.0\n\n## v1.0.0\n\nEarlier"):
            with self.subTest(log=log), patch("release.release.version", side_effect=["v1.1.0", "v1.0.0"]), \
                    patch("subprocess.check_output", return_value=""), patch.object(Path, "read_text", return_value=log):
                with self.assertRaisesRegex(SystemExit, "CHANGELOG"):
                    release.ci_preflight("pull_request", "refs/pull/1/merge", True)

    def test_registry_uses_workspace_version(self):
        with patch.object(Path, "read_text", return_value='{"version":"old","name":"com.example/demo"}'):
            self.assertEqual(release.registry_metadata("v1.2.3"), {"version": "1.2.3", "name": "com.example/demo"})

    def test_latest_stable_git_tag(self):
        tags = ["v1.9.0", "v1.10.0", "v2.0.0-rc.1", "unrelated"]
        self.assertEqual(release.stable_tag(tags), "v1.10.0")

    @patch("release.release.releases")
    @patch("release.release.api")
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

    def test_only_matching_successful_main_run(self):
        run = dict(event="push", head_branch="main", head_sha="abc", id=7,
                   head_repository={"full_name": "example/myctx"}, conclusion="success")
        self.assertEqual(release.select_run([run], "example/myctx", "abc"), 7)
        for change in [dict(event="pull_request"), dict(head_branch="other"),
                       dict(head_sha="other"), dict(conclusion="failure"), dict(conclusion=None),
                       dict(head_repository={"full_name": "other/myctx"})]:
            with self.subTest(change=change), self.assertRaises(SystemExit):
                release.select_run([dict(run, **change)], "example/myctx", "abc")

    @patch("release.release.api")
    @patch.dict(os.environ, GITHUB_REF="refs/heads/main")
    @patch("release.release.subprocess.check_output", return_value="")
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
        with patch("release.release.subprocess.check_output", return_value="other"), self.assertRaises(SystemExit):
            release.guard_tags("v1.0.0", "abc", ["v1.0.0"])

    def test_resume_only_matching_draft(self):
        draft = {"draft": True, "assets": [{"name": "one", "digest": "abc"}]}
        digests = {"one": "abc", "two": "def"}
        self.assertEqual(release.missing_assets(draft, digests), {"two"})
        with self.assertRaises(SystemExit):
            release.missing_assets(draft, {"one": "changed"})
        with self.assertRaises(SystemExit):
            release.missing_assets(dict(draft, draft=False), digests)

    @patch("release.release.subprocess.run")
    @patch("release.release.release_state")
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

    @patch("release.release.time.sleep")
    @patch("release.release.subprocess.run")
    @patch("release.release.release_state")
    def test_stage_retries_eventual_consistency(self, state, run, _sleep):
        digests = {"one": "sha256:1"}
        draft_empty = dict(draft=True, assets=[])
        draft_ready = dict(draft=True, assets=[{"name": "one", "digest": "sha256:1"}])
        state.side_effect = [None, None, draft_empty, draft_empty, draft_ready]
        release.stage("v0.1.1", "abc", digests)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0][:3], ["gh", "release", "create"])
        self.assertEqual(run.call_args_list[1].args[0][:3], ["gh", "release", "upload"])

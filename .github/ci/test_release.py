"""Tests for the release scripts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github"))
import release

MAIN = "refs/heads/main"


class Release(unittest.TestCase):
    def test_only_main_makes_a_release(self):
        for event, ref, tags, expected in [
            ("push", MAIN, [], True), ("workflow_dispatch", MAIN, [], True),
            ("push", MAIN, ["v1.0.0"], False), ("push", "refs/heads/other", [], False),
            ("schedule", MAIN, [], False),
        ]:
            with self.subTest(event=event, ref=ref, tags=tags), \
                    patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF=ref):
                self.assertEqual(release.candidate("v1.0.0", tags, lambda: None), expected)

    @patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request", BASE_SHA="base")
    def test_version_bump_cannot_merge_without_notes(self):
        base = '[workspace.package]\nversion = "1.0.0"'

        def check():
            release.notes("v1.1.0", "example/myctx", "## Unreleased\n\nNew\n\n## v1.0.0\n\nEarlier")

        with patch("release.run", return_value=base):
            with self.assertRaisesRegex(SystemExit, "CHANGELOG"):
                release.candidate("v1.1.0", ["v1.0.0"], check)
            self.assertFalse(release.candidate("v1.0.0", ["v1.0.0"], check))

    def test_release_notes(self):
        log = "## v1.1.0\n\n[Guide](docs/setup.md)\n\n### Fixes\n\n## v1.0.0\n\nEarlier\n\n## v0.9.0\n\n## v0.8.0\n"
        body = release.notes("v1.1.0", "example/myctx", log)
        self.assertIn("/blob/v1.1.0/docs/setup.md", body)
        self.assertIn("### Fixes", body)
        self.assertNotIn("Earlier", body)
        self.assertIn("Earlier", release.notes("v1.0.0", "example/myctx", log))
        for tag in ("v2.0.0", "v0.9.0", "v0.8.0"):
            with self.subTest(tag=tag), self.assertRaises(SystemExit):
                release.notes(tag, "example/myctx", log)

    def test_tag_is_new_and_the_newest(self):
        release.check_tag("v1.10.0", "abc", ["v1.9.0", "v2.0.0-rc.1", "unrelated"])
        release.check_tag("v1.9.1-rc.1", "abc", ["v1.10.0"])
        with self.assertRaises(SystemExit):
            release.check_tag("v1.9.0", "abc", ["v1.10.0"])
        with patch("release.run", return_value="other"), self.assertRaises(SystemExit):
            release.check_tag("v1.0.0", "abc", ["v1.0.0"])

    def test_release_needs_the_successful_main_run(self):
        good = dict(databaseId=7, event="push", conclusion="success")
        fork = dict(good, databaseId=8, event="pull_request")
        for ref, head, runs, expected in [
            (MAIN, "abc", [fork, good], 7), (MAIN, "abc", [fork], None), (MAIN, "abc", [], None),
            (MAIN, "abc", [dict(good, conclusion="failure"), good], None),
            (MAIN, "abc", [dict(good, conclusion="")], None),
            (MAIN, "newer", [good], None), ("refs/heads/other", "abc", [good], None),
        ]:
            with self.subTest(ref=ref, head=head, runs=runs), patch.dict(os.environ, GITHUB_REF=ref), \
                    patch("release.run", side_effect=[head, json.dumps(runs)]):
                if expected:
                    self.assertEqual(release.ci_run("abc"), expected)
                else:
                    with self.assertRaises(SystemExit):
                        release.ci_run("abc")

    def test_retry_replaces_only_its_own_draft(self):
        def commands(releases, target="abc"):
            answers = {"list": json.dumps(releases), "view": target}
            with patch("release.run", side_effect=lambda *c: answers.get(c[2], "")) as run, \
                    patch.object(Path, "iterdir", return_value=[Path("dist/one")]):
                release.draft("v1.0.0", "abc", "Notes")
            return [call.args[2] for call in run.call_args_list]

        draft = dict(tagName="v1.0.0", isDraft=True)
        self.assertEqual(commands([dict(tagName="v0.9.0", isDraft=False)]), ["list", "create"])
        self.assertEqual(commands([draft]), ["list", "view", "delete", "create"])
        self.assertEqual(commands([dict(draft, isDraft=False)]), ["list"])
        with self.assertRaises(SystemExit):
            commands([draft], target="other")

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

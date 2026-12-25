"""Regression tests for CI routing, packaging work and release retries."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import changes
import history

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github"))
import release

sys.path.insert(0, str(ROOT))
from scripts import check


def path_cases():
    server = changes.SERVER
    return [
        ("docs/setup.md", set()),
        ("rustfmt.toml", {"format"}),
        ("dylint.toml", {"format"}),
        ("scripts/fmt.sh", {"format"}),
        ("server/myctx/src/main.rs", server | {"format"}),
        ("webapp/myctx-web/src/main.rs", {"format", "webapp", "demo"}),
        ("scripts/docs.py", set()),
        ("scripts/check.py", changes.SUITES - {"package"}),
        (".github/ci/changes.py", changes.SUITES - {"package"}),
        (".github/ci/history.py", changes.SUITES - {"package"}),
        ("deny.toml", {"dependencies"}),
        ("server.json", {"mcp", "package"}),
        (".github/workflows/publish-mcp.yml", {"mcp"}),
        (".github/actions/validate-mcp/action.yml", {"mcp"}),
        (".github/ci/dependencies.sh", {"dependencies"}),
        ("CHANGELOG.md", {"mcp"}),
        ("examples/demo/preview/template.html", {"preview"}),
        ("examples/demo/stories.sql", {"demo", "preview"}),
        ("examples/demo/home-policy.pdf", {"demo", "pdf", "preview"}),
        ("postgres/tests/example file.sql", {"sql"}),
        ("server/myctx/assets/icon.svg", server),
        (".github/actions/build-web/action.yml", {"webapp", "demo"}),
        ("scripts/build-web.sh", {"webapp", "demo"}),
        ("examples/demo/compose.yaml", {"demo"}),
        ("examples/demo/demo.toml", {"demo", "rust"}),
        ("examples/integrations/rauthy-external-as/myctx.toml", {"agent", "rust"}),
        ("examples/integrations/rauthy-external-as/bootstrap/scopes.json", {"agent", "rust"}),
        ("examples/integrations/pdf/extract.py", {"pdf"}),
        (".github/workflows/demo.yml", {"preview"}),
        (".dockerignore", changes.SUITES),
        ("examples/integrations/docker/Dockerfile", {"package"}),
        ("examples/integrations/docker/init-db.sh", {"package"}),
        ("server/myctx/src/admin_cli/provision.rs", server | {"format", "package", "agent"}),
        ("examples/compose.postgres.yaml", server | {"demo", "agent", "preview", "package"}),
        ("one-click-deploy/compose.yaml", {"package"}),
        ("one-click-deploy/tests/verify_compose.sh", {"package"}),
        ("one-click-deploy/templates/render.py", {"package"}),
        ("one-click-deploy/providers/railway/railway.ts", {"package"}),
        ("one-click-deploy/README.md", set()),
        ("examples/demo/Dockerfile", {"demo", "agent"}),
        ("postgres/migrations/new.up.sql", server | {"demo", "agent", "preview", "package"}),
        (".github/docker/verify_bootstrap.sh", {"package"}),
        (".github/docker/verify_compose.sh", {"package"}),
        (".github/docker/verify_upgrade.sh", {"package"}),
        ("server/myctx/src/admin_cli/mod.rs", server | {"format", "package"}),
        ("server/myctx-config/src/files.rs", server | {"format", "package"}),
        (".github/docker/restore_pg.sh", {"rust", "operations", "package"}),
        (".github/release.py", {"mcp", "package"}),
        ("server/myctx/src/pdf.rs", server | {"format", "package"}),
        ("webapp/myctx-browser-tests/Cargo.toml", server | {"format", "dependencies", "webapp", "demo"}),
        ("webapp/myctx-browser-tests/src/lib.rs", {"format", "demo", "webapp"}),
        (".github/docker/verify_registry.sh", {"package"}),
        (".github/docker/fixtures/persistence.sql", {"package"}),
        ("examples/demo/records.sql", {"preview"}),
        ("webapp/myctx-browser-tests/tests/demo.rs", {"format", "demo"}),
        ("webapp/myctx-browser-tests/tests/wasm.rs", {"format", "webapp"}),
        ("webapp/myctx-browser-tests/tests/wasm/feed.rs", {"format", "webapp"}),
        ("postgres/migrations/invalid.md", {"sql"}),
        ("postgres/tests/permissions.sql", {"sql"}),
        ("postgres/benchmarks/search_previews.sql", set()),
        ("postgres/tests/postgres.rs", {"format", "rust", "sql"}),
        ("postgres/src/lib.rs", server | {"format"}),
        ("server/myctx-api-tests/tests/http/main.rs", {"format", "rust", "api"}),
        ("server/myctx-api-tests/src/lib.rs", {"format", "rust", "api"}),
        ("server/myctx-test-support/src/fixtures.rs", {"format", "rust", "api", "operations"}),
        ("server/myctx/tests/ops/admin.rs", {"format", "rust", "operations"}),
        ("server/myctx-store/tests/indexing/main.rs", {"format", "rust", "components"}),
        ("server/myctx-files/tests/links.rs", {"format", "rust", "components"}),
        ("server/myctx-sources/tests/drafts.rs", {"format", "rust", "components"}),
        ("webapp/myctx-web/styles/00-tokens.css", {"webapp", "demo"}),
        ("webapp/myctx-web/src/app.rs", {"format", "webapp", "demo"}),
        ("webapp/myctx-web/Trunk.toml", {"webapp", "demo"}),
        ("domain/myctx-types/src/lib.rs", server | {"format", "webapp", "demo"}),
        ("Cargo.toml", changes.SUITES - {"package"}),
        ("webapp/myctx-web/Cargo.toml", server | {"format", "dependencies", "webapp", "demo"}),
    ]


def fixtures(root):
    root.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.name=alice", "-c", "user.email=alice@example.com",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixtures", "--allow-empty"],
                   cwd=root, check=True)
    for path, _ in path_cases():
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    subprocess.run(["git", "add", "-f", "."], cwd=root, check=True)


class Routing(unittest.TestCase):
    @unittest.skipUnless("FILTER_RESULTS" in os.environ, "requires the paths-filter fixture step")
    def test_paths(self):
        outputs = json.loads(os.environ["FILTER_RESULTS"])
        groups = {key.removesuffix("_files"): json.loads(value)
                  for key, value in outputs.items() if key.endswith("_files")}
        for path, expected in path_cases():
            with self.subTest(path=path):
                matches = [key for key, files in groups.items() if path in files]
                self.assertIn("changed", matches)
                self.assertEqual(changes.plan(json.dumps(matches)), expected)

    def test_package_already_renders_preview(self):
        flags = {suite: "false" for suite in changes.SUITES | {"candidate"}}
        flags.update(package="true", preview="true")
        needs = {job: {"result": "skipped"} for job in changes.JOBS}
        needs["checks"] = {"result": "success", "outputs": flags}
        needs["package"]["result"] = "success"
        with patch("builtins.print"), patch.dict(os.environ, GITHUB_STEP_SUMMARY=os.devnull):
            changes.check(needs)
            needs["demo"]["result"] = "success"
            with self.assertRaises(SystemExit):
                changes.check(needs)

    def test_fallback_and_rename(self):
        for filters in (None, "", "[]"):
            self.assertEqual(changes.plan(filters), changes.SUITES)
        self.assertEqual(changes.plan('["changed","server","format"]'), changes.SERVER | {"format"})
        self.assertEqual(changes.plan('["changed","full"]'), changes.SUITES - {"package"})
        self.assertEqual(changes.plan('["changed","full","package"]'), changes.SUITES)

    @patch("release.version", return_value="v1.0.0")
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
            with self.subTest(log=log), patch("release.version", side_effect=["v1.1.0", "v1.0.0"]), \
                    patch("subprocess.check_output", return_value=""), patch.object(Path, "read_text", return_value=log):
                with self.assertRaisesRegex(SystemExit, "CHANGELOG"):
                    release.ci_preflight("pull_request", "refs/pull/1/merge", True)

    def test_registry_uses_workspace_version(self):
        with patch.object(Path, "read_text", return_value='{"version":"old","name":"com.example/demo"}'):
            self.assertEqual(release.registry_metadata("v1.2.3"), {"version": "1.2.3", "name": "com.example/demo"})

    @patch("builtins.print")
    @patch.dict(os.environ, GITHUB_STEP_SUMMARY=os.devnull)
    def test_skipped_required_job(self, _print):
        flags = {suite: "false" for suite in changes.SUITES | {"candidate"}}
        needs = {job: {"result": "skipped"} for job in changes.JOBS}
        needs["checks"] = {"result": "success", "outputs": flags}
        changes.check(needs)
        for suite in changes.SUITES:
            with self.subTest(suite=suite):
                flags[suite] = "true"
                job = "postgres" if suite in changes.LIVE else {
                    "preview": "demo", "agent": "demo"
                }.get(suite, suite)
                with self.assertRaises(SystemExit):
                    changes.check(needs)
                needs[job]["result"] = "success"
                changes.check(needs)
                needs[job]["result"] = "skipped"
                flags[suite] = "false"
        flags["candidate"] = "true"
        with self.assertRaises(SystemExit):
            changes.check(needs)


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
        old = {"postgres/migrations/2_original.up.sql": "first"}
        history.check_history(old, {**old, "postgres/migrations/3_new.up.sql": "next"})
        for tree in [{}, {"postgres/migrations/2_original.up.sql": "edited"},
                     {"postgres/migrations/2_renamed.up.sql": "first"},
                     {**old, "postgres/migrations/1_backdated.up.sql": "older"}]:
            with self.subTest(tree=tree), self.assertRaises(SystemExit):
                history.check_history(old, tree)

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
            with self.assertRaisesRegex(SystemExit, "postgres/migrations"):
                history.migrations(base, cwd=root)
            (root / "postgres").mkdir()
            (root / "migrations").rename(root / "postgres/migrations")
            self.assertEqual(history.migrations(snapshot(), cwd=root), old)
            (root / "postgres/migrations/1_example.up.sql").write_text("SELECT 2;")
            with self.assertRaisesRegex(SystemExit, "migration history"):
                history.check_history(old, history.migrations(snapshot(), cwd=root))
            (root / "postgres/migrations/invalid.sql").touch()
            with self.assertRaisesRegex(SystemExit, "Invalid migration path"):
                history.migrations(snapshot(), cwd=root)

    def test_character_rule(self):
        errors = []
        check.check_characters("example.md", "example\u2014text", errors)
        self.assertTrue(errors)

    def test_web_css_catches_dead_class_and_unused_var(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "webapp/myctx-web/src").mkdir(parents=True)
            (root / "webapp/myctx-web/styles").mkdir(parents=True)
            (root / "webapp/myctx-web/styles/00-tokens.css").write_text(
                ":root { --used: #111; --used-alt: #333; --prefix-only: #444; --prefix-only-soft: #555; }\n",
                encoding="utf-8",
            )
            (root / "webapp/myctx-web/styles/20-primitives.css").write_text(
                '.live-btn::before { content: "{ .not-a-class }"; color: var( --used ); background: var(--prefix-only-soft, #000); }\n'
                'a[href$=".pdf"].live-btn { border-color: var(--used-alt); }\n'
                ".toc-level-3 { padding-left: 12px; }\n"
                ".dead-class { display: none; }\n",
                encoding="utf-8",
            )
            (root / "webapp/myctx-web/src/main.rs").write_text(
                'fn render() { let _ = "live-btn"; }\n',
                encoding="utf-8",
            )
            errors = check.check_web_css(root)
            self.assertEqual(
                errors,
                [
                    "webapp/myctx-web/styles/00-tokens.css: unused CSS custom property --prefix-only",
                    "webapp/myctx-web/styles/20-primitives.css: dead CSS class selector .dead-class",
                ],
            )
            (root / "webapp/myctx-web/styles/unnumbered.css").write_text(".x {}\n", encoding="utf-8")
            _, layout_errors = check.web_style_partials(root)
            self.assertEqual(
                layout_errors,
                [
                    "webapp/myctx-web/styles/unnumbered.css: unexpected stylesheet path (expected NN-name.css directly under webapp/myctx-web/styles)",
                ],
            )

    def test_webapp_dead_exports_catches_reexport_fn_and_variant(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "webapp/myctx-ui/src").mkdir(parents=True)
            (root / "webapp/myctx-web/src").mkdir(parents=True)
            (root / "webapp/myctx-ui/src/lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests;\n"
                "pub mod icon;\n"
                "pub use crate::{\n"
                "    // keep comments out of parsed symbols\n"
                "    icon::{IconName, live_helper, unused_reexport},\n"
                "};\n",
                encoding="utf-8",
            )
            (root / "webapp/myctx-ui/src/icon.rs").write_text(
                "pub enum IconName {\n"
                "    Live(String, Payload),\n"
                "    Structured { label: String },\n"
                "    Dead,\n"
                "}\n"
                "pub fn live_helper() {}\n"
                "pub fn unused_reexport() { live_helper(); }\n"
                "pub fn dead_fn() {}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn use_dead() { super::dead_fn(); }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "webapp/myctx-web/src/main.rs").write_text(
                "fn main() { let _ = (IconName::Live, IconName::Structured { label: String::new() }); live_helper(); }\n",
                encoding="utf-8",
            )
            errors = check.check_webapp_dead_exports(root)
            self.assertEqual(
                errors,
                [
                    "webapp/myctx-ui/src/lib.rs: unused pub re-export `unused_reexport`",
                    "webapp/myctx-ui/src/icon.rs: dead pub fn `dead_fn` (unused in production code)",
                    "webapp/myctx-ui/src/icon.rs: dead pub enum variant `IconName::Dead`",
                ],
            )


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


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixtures"]:
        fixtures(Path(sys.argv[2]))
    else:
        unittest.main()

"""Exercise the real paths-filter rules and the final CI gate."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from ci import changes


def path_cases():
    server = {"rust", "sql", "e2e"}
    return [
        ("docs/setup.md", set()),
        ("rustfmt.toml", {"format"}),
        ("ci/fmt.sh", {"format"}),
        ("server/myctx/src/main.rs", server | {"format"}),
        ("webapp/myctx-web/src/main.rs", {"format", "webapp"}),
        ("docs/check.py", set()),
        ("ci/check.py", changes.SUITES),
        ("ci/changes.py", changes.SUITES),
        ("postgres/history.py", changes.SUITES),
        ("release/tests/test_packaging.py", set()),
        ("deny.toml", {"dependencies"}),
        ("server.json", {"mcp", "package"}),
        (".github/workflows/publish-mcp.yml", {"mcp"}),
        (".github/actions/validate-mcp/action.yml", {"mcp"}),
        ("ci/dependencies.sh", {"dependencies"}),
        ("CHANGELOG.md", {"mcp"}),
        ("examples/demo/preview/template.html", {"preview"}),
        ("examples/demo/stories.sql", {"browser", "preview"}),
        ("examples/demo/home-policy.pdf", {"browser", "pdf", "preview"}),
        ("postgres/tests/example file.sql", {"sql"}),
        ("server/myctx-http/ui/package.json", {"console", "dependencies", "package", "webapp", "browser"}),
        ("server/myctx/assets/icon.svg", server),
        ("server/myctx-http/ui/src/App.svelte", {"console"}),
        ("server/myctx-http/ui/dist/index.html", server | {"console", "browser"}),
        ("server/myctx-http/ui/package-lock.json", {"console", "dependencies", "package", "webapp", "browser"}),
        ("examples/demo/compose.yaml", {"browser"}),
        ("examples/demo/demo.toml", {"browser", "rust"}),
        ("examples/integrations/rauthy-external-as/myctx.toml", {"agent", "rust"}),
        ("examples/integrations/rauthy-external-as/bootstrap/scopes.json", {"agent", "rust"}),
        ("examples/integrations/pdf/extract.py", {"pdf"}),
        (".github/workflows/demo.yml", {"preview"}),
        (".dockerignore", changes.SUITES),
        ("examples/integrations/docker/Dockerfile", {"package"}),
        ("examples/integrations/docker/init-db.sh", {"package"}),
        ("server/myctx/src/admin_cli/provision.rs", server | {"format", "package", "agent"}),
        ("examples/compose.postgres.yaml", server | {"browser", "agent", "preview", "package"}),
        ("examples/demo/Dockerfile", {"browser", "agent"}),
        ("postgres/migrations/new.up.sql", server | {"browser", "agent", "preview", "package"}),
        ("release/tests/upgrade.sh", {"package"}),
        ("server/myctx/src/admin_cli/mod.rs", server | {"format", "package"}),
        ("server/myctx-config/src/files.rs", server | {"format", "package"}),
        ("postgres/restore_pg.sh", {"rust", "e2e", "package"}),
        ("server/myctx-e2e/tests/restore.sh", {"rust", "e2e"}),
        ("release/release.py", {"mcp", "package"}),
        ("server/myctx/src/pdf.rs", server | {"format", "package"}),
        (".github/actions/browser/action.yml", {"console", "browser", "webapp"}),
        ("server/myctx-http/ui/tests/browser.mjs", {"console", "browser", "webapp"}),
        ("release/tests/registry.sh", {"package"}),
        ("release/tests/fixtures/persistence.sql", {"package"}),
        ("examples/demo/records.sql", {"preview"}),
        ("server/myctx-http/ui/tests/demo.browser.mjs", {"browser"}),
        ("server/myctx-http/ui/tests/wasm.browser.mjs", {"webapp"}),
        ("postgres/tests/permissions.sql", {"sql"}),
        ("postgres/benchmarks/search_previews.sql", set()),
        ("ci/tests/test_routing.py", set()),
        ("release/docker/package.sh", {"package"}),
        ("release/docker/scan-providers.sh", set()),
        ("server/myctx-e2e/tests/e2e_pg18.rs", {"format", "rust", "e2e"}),
        ("postgres/migrations.sh", {"sql"}),
        ("server/myctx-http/ui/tests/browser.ts", {"console"}),
        ("webapp/myctx-web/style.css", {"webapp"}),
        ("webapp/myctx-web/src/app.rs", {"format", "webapp"}),
        ("webapp/myctx-web/Trunk.toml", {"webapp"}),
        ("domain/myctx-types/src/lib.rs", server | {"format", "webapp"}),
        ("Cargo.toml", changes.SUITES),
        ("webapp/myctx-web/Cargo.toml", server | {"format", "dependencies", "package", "webapp"}),
        ("server/myctx-e2e/Cargo.toml", server | {"format", "dependencies", "package", "webapp"}),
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
                matches = {key for key, files in groups.items() if path in files}
                self.assertIn("changed", matches)
                self.assertEqual(changes.plan(matches), expected)

    def test_fallback_and_rename(self):
        for matches in (set(), {"changed", "full"}):
            self.assertEqual(changes.plan(matches), changes.SUITES)
        self.assertEqual(changes.plan({"changed"}), set())
        self.assertEqual(changes.plan({"changed", "server", "format"}), {"rust", "sql", "e2e", "format"})

    def test_package_already_renders_preview(self):
        run = changes.flags({"package", "preview"})
        self.assertFalse(run["preview"])
        self.assertFalse(run["demo"])
        self.assertTrue(changes.flags({"package", "preview", "browser"})["demo"])

    def test_gate(self):
        needs = {job: {"result": "skipped"} for job in changes.SINGLE | changes.GROUPS.keys()}
        outputs = {"run": json.dumps(changes.flags(set())), "candidate": "false"}
        needs["checks"] = {"result": "success", "outputs": outputs}
        changes.check(needs)
        for suite in changes.SUITES:
            with self.subTest(suite=suite):
                outputs["run"] = json.dumps(changes.flags({suite}))
                job = {"sql": "postgres", "e2e": "postgres", "preview": "demo",
                       "agent": "demo", "browser": "demo"}.get(suite, suite)
                with self.assertRaises(SystemExit):
                    changes.check(needs)
                needs[job]["result"] = "success"
                changes.check(needs)
                needs[job]["result"] = "skipped"

    def test_release_requires_all_suites(self):
        needs = {job: {"result": "success"} for job in changes.SINGLE | changes.GROUPS.keys()}
        outputs = {"run": json.dumps(changes.flags(changes.SUITES)), "candidate": "true"}
        needs["checks"] = {"result": "success", "outputs": outputs}
        self.assertTrue(changes.check(needs))
        outputs["run"] = json.dumps(changes.flags(changes.SUITES - {"sql"}))
        with self.assertRaisesRegex(SystemExit, "all suites"):
            changes.check(needs)

    def test_invalid_plan(self):
        outputs = {"candidate": "false"}
        needs = {"checks": {"result": "success", "outputs": outputs}}
        for run in ({}, dict(changes.flags(set()), sql="false")):
            outputs["run"] = json.dumps(run)
            with self.assertRaisesRegex(SystemExit, "Invalid CI plan"):
                changes.check(needs)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixtures"]:
        fixtures(Path(sys.argv[2]))
    else:
        unittest.main()

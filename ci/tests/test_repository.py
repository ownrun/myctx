from contextlib import chdir
from pathlib import Path
import subprocess
import tempfile
import unittest

from ci import check
from postgres import history

ROOT = Path(__file__).resolve().parents[2]


class RepositoryChecks(unittest.TestCase):
    def test_migration_move_preserves_history(self):
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            subprocess.run(["git", "init", "-q"], check=True)

            def snapshot():
                subprocess.run(["git", "add", "-A"], check=True)
                return subprocess.check_output(["git", "write-tree"], text=True).strip()

            Path("migrations").mkdir()
            Path("migrations/1_example.up.sql").write_text("SELECT 1;")
            base = snapshot()
            old = history.migrations(base, allow_legacy=True)
            with self.assertRaisesRegex(SystemExit, "postgres/migrations"):
                history.migrations(base)
            Path("postgres").mkdir()
            Path("migrations").rename("postgres/migrations")
            self.assertEqual(history.migrations(snapshot()), old)
            Path("postgres/migrations/1_example.up.sql").write_text("SELECT 2;")
            with self.assertRaisesRegex(SystemExit, "migration history"):
                history.check_history(old, history.migrations(snapshot()))

    def test_applied_migrations_are_append_only(self):
        old = {"postgres/migrations/2_original.up.sql": "first"}
        history.check_history(old, {**old, "postgres/migrations/3_new.up.sql": "next"})
        for tree in [{}, {"postgres/migrations/2_original.up.sql": "edited"},
                     {"postgres/migrations/2_renamed.up.sql": "first"},
                     {**old, "postgres/migrations/1_backdated.up.sql": "older"}]:
            with self.subTest(tree=tree), self.assertRaises(SystemExit):
                history.check_history(old, tree)

    def test_pair_check_needs_no_database_and_rejects_orphans(self):
        with tempfile.TemporaryDirectory() as directory:
            migration = Path(directory, "postgres/migrations")
            migration.mkdir(parents=True)

            def verify():
                return subprocess.run(["bash", ROOT / "postgres/migrations.sh", "--pairs-only"],
                                      cwd=directory, capture_output=True).returncode

            self.assertNotEqual(verify(), 0)
            up = migration / "1_example.up.sql"
            down = migration / "1_example.down.sql"
            up.touch()
            self.assertNotEqual(verify(), 0)
            down.touch()
            self.assertEqual(verify(), 0)
            (migration / "invalid.sql").touch()
            self.assertNotEqual(verify(), 0)
            (migration / "invalid.sql").unlink()
            up.unlink()
            self.assertNotEqual(verify(), 0)

    def test_license_check_covers_uninstalled_platform_packages(self):
        for license_id in ("MIT", "GPL-3.0-only", "MPL-2.0", None):
            with self.subTest(license_id=license_id):
                info = {"os": ["win32"], "optional": True, "license": license_id}
                errors = check.check_licenses({"node_modules/sample": info})
                self.assertEqual(bool(errors), license_id != "MIT")

    def test_character_rule(self):
        errors = []
        check.check_characters("example.md", "example\u2014text", errors)
        self.assertTrue(errors)

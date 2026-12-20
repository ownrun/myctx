from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import history

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import check


class RepositoryChecks(unittest.TestCase):
    def test_applied_migrations_are_append_only(self):
        old = {"migrations/2_original.up.sql": "first"}
        history.check_history(old, {**old, "migrations/3_new.up.sql": "next"})
        for tree in [{}, {"migrations/2_original.up.sql": "edited"},
                     {"migrations/2_renamed.up.sql": "first"},
                     {**old, "migrations/1_backdated.up.sql": "older"}]:
            with self.subTest(tree=tree), self.assertRaises(SystemExit):
                history.check_history(old, tree)

    def test_pair_check_needs_no_database_and_rejects_orphans(self):
        with tempfile.TemporaryDirectory() as directory:
            migration = Path(directory, "migrations")
            migration.mkdir()

            def verify():
                return subprocess.run(["bash", ROOT / "tests/verify_migrations.sh", "--pairs-only"],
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

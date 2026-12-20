"""Check the standalone download path and platform metadata without Docker."""
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

STACK = Path(__file__).resolve().parents[2] / "examples/integrations/one-click"


class OneClick(unittest.TestCase):
    def test_download_without_checkout(self):
        def download(url, **kwargs):
            prefix = "https://raw.githubusercontent.com/ownrun/myctx/review/examples/integrations/one-click/"
            self.assertTrue(url.startswith(prefix))
            return io.BytesIO((STACK / url.removeprefix(prefix)).read_bytes())

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "install.py"
            script.write_bytes((STACK / script.name).read_bytes())
            target = Path(tmp) / "instance"
            args = [str(script), "ctx.example.com", "--login", "auth.example.com",
                    "--email", "alice@example.com", "--prepare-only", "--ref", "review",
                    "--directory", str(target)]
            previous = os.umask(0o022)
            try:
                with patch.object(sys, "argv", args), patch.dict(os.environ, clear=True), \
                        patch("urllib.request.urlopen", side_effect=download):
                    runpy.run_path(str(script), run_name="__main__")
            finally:
                os.umask(previous)
            self.assertEqual((target / ".env").stat().st_mode & 0o777, 0o600)
            self.assertEqual({p.name for p in target.iterdir()},
                             {".env", "compose.yaml", "https.yaml", "rauthy.yaml"})
            env = dict(line.split("=", 1) for line in (target / ".env").read_text().splitlines())
            self.assertEqual(env["OIDC_ISSUER"], "https://auth.example.com/auth/v1")
            self.assertEqual(len({env[name] for name in env if name.endswith("_PASSWORD")}), 4)

    def test_catalog(self):
        folder = STACK / "dokploy/blueprints/myctx"
        meta = json.loads((folder / "meta.json").read_text())
        self.assertEqual(meta["id"], folder.name)
        self.assertTrue((folder / meta["logo"]).is_file())
        config = tomllib.loads((folder / "template.toml").read_text())["config"]
        self.assertEqual(config["domains"][0]["serviceName"], "myctx")
        self.assertEqual(config["domains"][0]["port"], 8090)
        for name in config["env"]:
            self.assertIn("${" + name + ":", (folder / "docker-compose.yml").read_text())
        json.loads((STACK / "hetzner/apps/hetzner/myctx/metadata.json").read_text())
        tomllib.loads((STACK / "railway/inline.toml").read_text())

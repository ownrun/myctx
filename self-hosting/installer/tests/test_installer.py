"""Check the standalone download path and platform metadata without Docker."""
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

STACK = Path(__file__).resolve().parents[1]


class Installer(unittest.TestCase):
    def test_image_check_precedes_database_start(self):
        start = runpy.run_path(str(STACK / "install.py"))["start"]
        image = "ghcr.io/ownrun/myctx:latest"
        config = json.dumps({"services": {"myctx": {"image": image}}}).encode()
        for supported in (False, True):
            help_text = b"MYCTX_CONFIG_TOML" if supported else b"Usage: myctx serve"
            with self.subTest(supported=supported), patch("subprocess.run") as run, \
                    patch("subprocess.check_output", side_effect=[config, help_text]) as output:
                if supported:
                    start(STACK)
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0][:3], ["docker", "compose", "up"])
                else:
                    with self.assertRaisesRegex(ValueError, "No services started"):
                        start(STACK)
                    run.assert_not_called()
                output.assert_called_with(
                    ["docker", "run", "--rm", "--network", "none", "--pull", "always", image, "serve", "--help"]
                )

    def test_download_without_checkout(self):
        bootstrap = (STACK / "cloud-init.yaml").read_text()
        self.assertIn("https://raw.githubusercontent.com/ownrun/myctx/$ref/self-hosting/installer/install.py", bootstrap)
        self.assertIn('--ref "$ref"', bootstrap)

        def download(url, **kwargs):
            prefix = "https://raw.githubusercontent.com/ownrun/myctx/review/self-hosting/installer/"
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
                             {".env", "compose.yaml", "https.yaml", "compose.rauthy.yaml"})
            env = dict(line.split("=", 1) for line in (target / ".env").read_text().splitlines())
            self.assertEqual(env["MYCTX_CREATE_DATABASE_KEY"], "1")
            self.assertEqual(env["OIDC_ISSUER"], "https://auth.example.com/auth/v1")
            self.assertEqual(len({env[name] for name in env if name.endswith("_PASSWORD")}), 4)
            repeated = subprocess.run([sys.executable, *args], capture_output=True, text=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertIn("already exists", repeated.stderr)

    def test_new_installations_use_the_last_release(self):
        installer = runpy.run_path(str(STACK / "install.py"))
        tag = installer["RELEASE"]
        version = tomllib.loads((STACK.parents[1] / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        if "-" not in version:  # A prerelease is not for new installations.
            self.assertEqual(tag, "v" + version)
        self.assertIn(f"    ref={tag}\n", (STACK / "cloud-init.yaml").read_text())
        self.assertIn(f"/blob/{tag}/self-hosting/installer/README.md", (STACK / "README.md").read_text())

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "install.py"
            script.write_bytes((STACK / script.name).read_bytes())
            for ref, pinned in (([], True), (["--ref", "review"], False)):
                target = Path(tmp) / f"instance-{pinned}"
                args = [str(script), "ctx.example.com", "--issuer", "https://id.example.com", "--client", "myctx",
                        "--external-proxy", "--prepare-only", *ref, "--directory", str(target)]
                with self.subTest(ref=ref), patch.object(sys, "argv", args), \
                        patch.dict(os.environ, clear=True), \
                        patch("urllib.request.urlopen", return_value=io.BytesIO(b"services: {}")) as load:
                    runpy.run_path(str(script), run_name="__main__")
                    self.assertIn(f"/{'review' if ref else tag}/", load.call_args.args[0])
                    image = f"MYCTX_IMAGE=ghcr.io/ownrun/myctx:{tag}\n"
                    self.assertEqual(image in (target / ".env").read_text(), pinned)
                    self.assertNotIn("MYCTX_CREATE_DATABASE_KEY", (target / ".env").read_text())

    def test_operator_supplies_the_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "stack"
            command = [sys.executable, str(STACK / "install.py"), "ctx.example.com",
                       "--issuer", "https://id.example.com", "--client", "myctx", "--external-proxy",
                       "--no-database-key", "--prepare-only", "--directory", str(target)]
            subprocess.run(command, env={}, check=True, capture_output=True)
            self.assertNotIn("MYCTX_CREATE_DATABASE_KEY", (target / ".env").read_text())

    def test_checkout_setup_keeps_existing_settings(self):
        root = STACK.parent
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            docker = folder / "docker"
            docker.mkdir()
            script = docker / "prepare.py"
            script.write_bytes((root / "docker/prepare.py").read_bytes())
            (folder / "caddy").mkdir()
            (folder / "caddy/Caddyfile").write_bytes((root / "caddy/Caddyfile").read_bytes())
            template = folder / "config.toml"
            template.write_bytes((root / "config.toml").read_bytes())
            command = [sys.executable, str(script), "ctx.example.com", "https://id.example.com", "myctx"]
            subprocess.run(command, env={}, check=True, capture_output=True)
            config = docker / "config.toml"
            original = config.read_text()
            self.assertEqual(tomllib.loads(original)["server"]["database_key"],
                             {"file": "/var/lib/myctx-keys/database_key"})
            self.assertIn("COMPOSE_PROJECT_NAME=myctx-", (docker / ".env").read_text())
            self.assertNotEqual(subprocess.run(command, env={}, capture_output=True).returncode, 0)
            self.assertEqual(config.read_text(), original)

            # A new installation with a key supplied by the operator.
            docker.rename(folder / "first")
            docker.mkdir()
            script.write_bytes((root / "docker/prepare.py").read_bytes())
            template.write_text(template.read_text().replace(
                "\n[server]\n", '\n[server]\ndatabase_key = { file = "/private/custom" }\n', 1
            ))
            self.assertNotEqual(subprocess.run(command, env={}, capture_output=True).returncode, 0)
            self.assertFalse(config.exists())
            subprocess.run([*command, "--no-database-key"], env={}, check=True, capture_output=True)
            self.assertEqual(tomllib.loads(config.read_text())["server"]["database_key"],
                             {"file": "/private/custom"})

    def test_catalog(self):
        folder = STACK / "providers/dokploy/blueprints/myctx"
        meta = json.loads((folder / "meta.json").read_text())
        self.assertEqual(meta["id"], folder.name)
        config = tomllib.loads((folder / "template.toml").read_text())["config"]
        self.assertEqual(config["domains"][0]["serviceName"], "myctx")
        self.assertEqual(config["domains"][0]["port"], 8090)
        for name in config["env"]:
            self.assertIn("${" + name + ":", (folder / "docker-compose.yml").read_text())
        tomllib.loads((STACK / "providers/railway/inline.toml").read_text())

    def test_export_catalogs(self):
        icon = (STACK.parents[1] / "crates/myctx-web-server/assets/icon.svg").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "catalogs"
            command = [sys.executable, str(STACK / "templates/render.py"), "--export", str(output)]
            subprocess.run(command, check=True, cwd=tmp)
            blueprint = output / "dokploy/blueprints/myctx"
            logo = json.loads((blueprint / "meta.json").read_text())["logo"]
            self.assertEqual((blueprint / logo).read_bytes(), icon)
            self.assertEqual({p.name for p in blueprint.iterdir()},
                             {"docker-compose.yml", "meta.json", "template.toml", logo})
            coolify = output / "coolify"
            template = (coolify / "templates/compose/myctx.yaml").read_text()
            self.assertIn("# logo: svgs/myctx.svg", template)
            self.assertEqual((coolify / "svgs/myctx.svg").read_bytes(), icon)
            self.assertEqual(sum(p.is_file() for p in output.rglob("*")), 6)
            repeated = subprocess.run(command, capture_output=True, text=True, cwd=tmp)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertIn("already exists", repeated.stderr)

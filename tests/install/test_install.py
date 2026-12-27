"""Install myctx with the Compose files that people use. Needs Docker and the image in MYCTX_IMAGE."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = (ROOT / ".github/release/persistence.sql").read_bytes()
# Check the health more often during startup, and use a free port of this machine.
FAST_START = """\
services:
  postgres:
    healthcheck: &startup {start_period: 10s, start_interval: 1s}
  myctx:
    healthcheck: *startup
    ports: !override ["127.0.0.1::8090"]
"""


class Stack(unittest.TestCase):
    """A folder and a Compose project for each test."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name).resolve()
        # Settings of the caller must not reach the project.
        self.env = {name: value for name, value in os.environ.items() if not name.startswith("COMPOSE_")}
        self.env["COMPOSE_PROJECT_NAME"] = "myctx-test-" + os.urandom(6).hex()

    def sh(self, *args, stdin=b"", **env):
        """Run a command in the folder and return what it prints."""
        result = subprocess.run(args, cwd=self.dir, env=self.env | env, input=stdin, stdout=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, f"{args} failed: {result.stdout.decode(errors='replace')}")
        return result.stdout

    def compose(self, *args, **options):
        return self.sh("docker", "compose", *args, **options)

    def up(self, *services):
        try:
            self.compose("up", "-d", "--wait", "--wait-timeout", "120", *services)
        except AssertionError:
            print(self.compose("logs", "--tail", "20").decode())
            raise

    def get(self, path):
        address = self.compose("port", "myctx", "8090").decode().strip()
        return self.sh("curl", "-fsS", "--retry", "10", "--retry-delay", "1", "--retry-all-errors",
                       "--max-time", "5", f"http://{address}{path}")


class Manual(Stack):
    """The installation of docs/setup.md, in examples/integrations/docker."""

    def setUp(self):
        super().setUp()
        files = subprocess.check_output(
            ["git", "ls-files", "-z", "examples", "database/sql/setup.sql"], cwd=ROOT, text=True)
        for name in files.split("\0")[:-1]:
            target = self.dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, target)
        self.dir /= "examples/integrations/docker"
        self.sh("python3", "prepare.py", "ctx.example.com", "https://id.example.com", "myctx-console")

    def test_needs_a_chosen_image(self):
        # Without one, Compose could start a newer release on an existing database.
        result = subprocess.run(["docker", "compose", "config", "-q"], cwd=self.dir,
                                env=self.env | {"MYCTX_IMAGE": ""}, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MYCTX_IMAGE", result.stderr)

    def test_optional_files_are_valid(self):
        self.compose("-f", "docker-compose.yml", "-f", "compose.embeddings.yaml", "-f", "compose.s3.yaml",
                     "config", "-q", MYCTX_EMBEDDING_URL="https://encoder.example.com",
                     MYCTX_EMBEDDING_MODEL="demo", MYCTX_EMBEDDING_DIMENSIONS="384")

    def test_data_survives_a_restart(self):
        (self.dir / "docker-compose.override.yml").write_text(FAST_START)
        self.addCleanup(self.compose, "down", "-v", "--remove-orphans")
        psql = ["exec", "-T", "postgres", "psql", "-XAt", "-U", "postgres", "-d", "context"]
        admin = ["run", "--rm", "--pull", "never", "admin", "db"]
        self.up("postgres")
        self.compose(*admin, "migrate")
        self.compose(*admin, "check")
        # Semantic search is available, but off.
        self.assertEqual(self.compose(*psql, "-c", "SELECT installed_version IS NULL FROM"
                                      " pg_available_extensions WHERE name = 'vector'"), b"t\n")
        self.up("--pull", "never", "myctx")
        self.get("/healthz")

        self.compose(*psql, "-v", "seed=true", stdin=FIXTURE)
        (self.dir / "saved").write_text("Spare poles")
        self.compose("cp", "saved", "myctx:/var/lib/myctx/saved")

        self.compose("down")
        self.up("--pull", "never", "myctx", "worker")
        self.compose(*admin, "check")
        self.get("/healthz")
        self.compose(*psql, "-v", "seed=false", stdin=FIXTURE)
        # The worker uses the storage folder of the server, and its user can work there.
        self.compose("cp", "worker:/var/lib/myctx/saved", "found")
        self.assertEqual((self.dir / "found").read_text(), "Spare poles")
        self.compose("exec", "-T", "worker", "/usr/local/bin/myctx", "local-qualify", "--store", "local")


class OneClick(Stack):
    """The installation of one-click-deploy/."""

    def install(self, *args):
        self.sh(sys.executable, str(ROOT / "one-click-deploy/install.py"), "ctx.example.com", *args,
                "--prepare-only", "--directory", "installed")
        self.dir /= "installed"

    def settings(self):
        """What the installer wrote to .env."""
        return dict(line.split("=", 1) for line in (self.dir / ".env").read_text().splitlines())

    def setUp(self):
        super().setUp()
        # The installer refuses to run with these. The tests set them afterwards.
        self.image = self.env.pop("MYCTX_IMAGE")
        self.project = self.env.pop("COMPOSE_PROJECT_NAME")

    def test_compose_files_are_valid(self):
        self.install("--issuer", "https://id.example.com", "--client", "myctx-console", "--external-proxy")
        env = self.settings()
        del env["COMPOSE_FILE"]
        coolify = {"SERVICE_URL_MYCTX_8090": env["PUBLIC_URL"],
                   "SERVICE_PASSWORD_64_POSTGRES": env["POSTGRES_PASSWORD"],
                   "SERVICE_PASSWORD_64_OWNER": env["CONTEXT_OWNER_PASSWORD"],
                   "SERVICE_PASSWORD_64_RUNTIME": env["MYCTX_MCP_PASSWORD"]}
        providers = ROOT / "one-click-deploy/providers"
        for file, settings in {
            self.dir / "compose.yaml": env,
            providers / "dokploy/blueprints/myctx/docker-compose.yml": env,
            providers / "coolify/myctx.yaml": env | coolify,
        }.items():
            with self.subTest(file=file.name):
                self.compose("-f", str(file), "config", "-q", **settings)

    def test_https_and_sign_in_service_start_again(self):
        self.install("--login", "auth.example.com", "--email", "alice@example.com")
        self.env |= {"MYCTX_IMAGE": self.image, "COMPOSE_PROJECT_NAME": self.project,
                     "COMPOSE_FILE": self.settings()["COMPOSE_FILE"] + ":ports.yaml"}
        # Caddy signs its own certificates here.
        site = "        {$$PUBLIC_URL} {\n"
        https = (self.dir / "https.yaml").read_text()
        self.assertEqual(https.count(site), 1)
        (self.dir / "https.yaml").write_text(
            https.replace(site, "        {\n            local_certs\n        }\n" + site))
        (self.dir / "ports.yaml").write_text(
            FAST_START + '  caddy:\n    ports: !override ["127.0.0.1::443"]\n')

        services = json.loads(self.compose("config", "--format", "json"))["services"]
        app = services["myctx"]
        self.assertEqual([app["image"], services["bootstrap"]["image"]], [self.image] * 2)
        # The server does not get the passwords of the database owner and administrator.
        self.assertEqual(set(app["environment"]), {"MYCTX_DB_URL", "MYCTX_CONFIG_TOML"})
        self.assertTrue(app["environment"]["MYCTX_DB_URL"].startswith("postgresql://myctx_mcp:"))
        config = tomllib.loads(app["environment"]["MYCTX_CONFIG_TOML"])
        self.assertEqual(config["server"]["public_base_url"], "https://ctx.example.com")
        self.assertEqual(config["auth"]["provider"]["issuer"], "https://auth.example.com/auth/v1")
        self.assertFalse(services["postgres"].get("ports"))
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertIn("image", service)
                self.assertNotIn("build", service)
                self.assertNotIn("bind", [volume["type"] for volume in service.get("volumes", [])])

        self.addCleanup(self.compose, "down", "-v")
        self.check_running()
        # install.py looks for this name before it starts an image.
        self.assertIn(b"MYCTX_CONFIG_TOML", self.compose("exec", "-T", "myctx", "myctx", "serve", "--help"))
        self.compose("down")
        self.check_running()

    def check_running(self):
        self.up()
        self.get("/readyz")
        edge = self.compose("port", "caddy", "443").decode().strip()
        (self.dir / "root.crt").write_bytes(
            self.compose("exec", "-T", "caddy", "timeout", "30", "sh", "-c",
                         "cd /data/caddy/pki/authorities/local; until cat root.crt; do sleep 1; done"))
        curl = ["curl", "--cacert", "root.crt", "--connect-to", f"::{edge}", "--max-time", "5", "-sS"]
        discovery = json.loads(self.sh(*curl, "-f", "--retry", "20", "--retry-delay", "1", "--retry-all-errors",
                                       "https://auth.example.com/auth/v1/.well-known/openid-configuration"))
        self.assertEqual(discovery["issuer"].rstrip("/"), "https://auth.example.com/auth/v1")
        self.sh(*curl, "-f", "https://ctx.example.com/healthz")
        status = self.sh(*curl, "-w", "%{http_code}", "-o", "/dev/null", "https://ctx.example.com/readyz")
        self.assertEqual(status, b"404")

#!/usr/bin/env python3
"""Prepare an isolated stack, then start it with Docker Compose."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from urllib.request import urlopen

BASE = "https://raw.githubusercontent.com/ownrun/myctx"
# The files of `main` can have settings that no published image knows. .github/release/README.md says when this changes.
RELEASE = "v0.2.0"
PASSWORDS = ("POSTGRES_PASSWORD", "CONTEXT_OWNER_PASSWORD", "MYCTX_MCP_PASSWORD")


def hostname(value):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(value) > 253 or not re.fullmatch(rf"{label}(?:[.]{label})+", value):
        raise argparse.ArgumentTypeError("expected a lower-case DNS hostname")
    return value


def start(directory):
    compose = ["docker", "compose"]
    # Check the selected image without mounting volumes or passing it credentials.
    config = subprocess.check_output([*compose, "config", "--format", "json"], cwd=directory)
    image = json.loads(config)["services"]["myctx"]["image"]
    help_text = subprocess.check_output(
        ["docker", "run", "--rm", "--network", "none", "--pull", "always", image, "serve", "--help"]
    )
    if b"MYCTX_CONFIG_TOML" not in help_text:
        raise ValueError(
            f"{image} lacks inline configuration support. No services started. "
            f"Set MYCTX_IMAGE in {directory}/.env to a compatible release and run docker compose up -d --wait there."
        )
    subprocess.run([*compose, "up", "-d", "--wait", "--wait-timeout", "180"], cwd=directory, check=True)


def prepare(args):
    files = ["compose.yaml"]
    if not args.external_proxy:
        files.append("https.yaml")
    env = {"PUBLIC_URL": "https://" + args.host}
    if args.login:
        if args.external_proxy or args.login == args.host or args.client or not args.email:
            raise ValueError("bundled mode needs a distinct login host, --email and built-in HTTPS")
        if not re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+", args.email):
            raise ValueError("invalid administrator email")
        files.append("compose.rauthy.yaml")
        env.update(
            RAUTHY_HOST=args.login,
            RAUTHY_ADMIN_EMAIL=args.email,
            RAUTHY_ADMIN_PASSWORD=secrets.token_urlsafe(32),
            RAUTHY_KEY=base64.b64encode(secrets.token_bytes(32)).decode(),
            RAUTHY_RAFT=secrets.token_hex(32),
            RAUTHY_API=secrets.token_hex(32),
            OIDC_ISSUER=f"https://{args.login}/auth/v1",
            OIDC_CLIENT_ID="myctx-console",
        )
    else:
        if args.email or not args.client or not re.fullmatch(r"[A-Za-z0-9._:-]+", args.client):
            raise ValueError("supply --client with the public client ID")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~/-]*)?", args.issuer):
            raise ValueError("expected an HTTPS issuer without credentials, query or fragment")
        env.update(OIDC_ISSUER=args.issuer, OIDC_CLIENT_ID=args.client)
    env.update({name: secrets.token_hex(32) for name in PASSWORDS})
    env["COMPOSE_FILE"] = ":".join(files)
    reserved = {"COMPOSE_PROJECT_NAME", "MYCTX_IMAGE", "RAUTHY_HOST", "MYCTX_CREATE_DATABASE_KEY"}
    if (set(env) | reserved) & os.environ.keys():
        raise ValueError("unset exported stack variables before running the installer")

    directory = args.directory.absolute()
    if os.path.lexists(directory):
        raise ValueError(f"{directory} already exists. Use docker compose there to resume.")
    # A new directory with the same basename must not adopt existing volumes.
    env["COMPOSE_PROJECT_NAME"] = "myctx-" + secrets.token_hex(6)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
        for name in files:
            local = Path(__file__).resolve().with_name(name)
            if local.is_file():
                data = local.read_bytes()
            else:
                if args.ref == RELEASE:
                    env["MYCTX_IMAGE"] = f"ghcr.io/ownrun/myctx:{RELEASE}"
                url = f"{BASE}/{args.ref}/self-hosting/installer/{name}"
                with urlopen(url, timeout=30) as response:
                    data = response.read()
            # Leave older release files and operator-provided settings alone.
            if name == "compose.yaml" and not args.no_database_key and b"MYCTX_CREATE_DATABASE_KEY:+" in data:
                env["MYCTX_CREATE_DATABASE_KEY"] = "1"
            (Path(tmp) / name).write_bytes(data)
        (Path(tmp) / ".env").write_text("".join(f"{key}={value}\n" for key, value in env.items()))
        Path(tmp).rename(directory)
    print(f"Prepared {directory}. Protect and back up .env.", flush=True)
    if not args.prepare_only:
        start(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=hostname)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--login", type=hostname, help="dedicated hostname for bundled Rauthy")
    mode.add_argument("--issuer", help="existing HTTPS issuer")
    parser.add_argument("--email", help="bundled administrator email")
    parser.add_argument("--client", help="existing OIDC public client ID")
    parser.add_argument("--directory", type=Path, default=Path("myctx"))
    parser.add_argument("--external-proxy", action="store_true", help="omit Caddy with existing OIDC")
    parser.add_argument("--no-database-key", action="store_true", help="leave the database key to the operator")
    parser.add_argument("--prepare-only", action="store_true", help="write files without starting Docker")
    parser.add_argument("--ref", default=RELEASE, help="Git ref for missing sibling Compose files (default: %(default)s)")
    try:
        prepare(parser.parse_args())
    except ValueError as error:
        parser.error(str(error))

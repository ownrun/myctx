"""Prepare a new single-host Compose installation with a public OIDC client."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit


def write_new(path, text, mode):
    with path.open("x", encoding="utf-8") as out:
        out.write(text)
    path.chmod(mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="public DNS name, without https://")
    parser.add_argument("issuer", help="exact HTTPS issuer from the identity provider")
    parser.add_argument("client_id", help="public OIDC client ID")
    parser.add_argument("--no-database-key", action="store_true", help="leave the database key to the operator")
    args = parser.parse_args()
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    if not re.fullmatch(rf"{label}(?:[.]{label})+", args.host):
        parser.error("expected a hostname such as ctx.example.com")
    issuer = urlsplit(args.issuer)
    if (
        issuer.scheme != "https"
        or not issuer.hostname
        or issuer.username is not None
        or issuer.query
        or issuer.fragment
        or any(c.isspace() for c in args.issuer)
    ):
        parser.error("expected an HTTPS issuer without credentials, query or fragment")
    if not args.client_id.strip():
        parser.error("provide the client ID from the OIDC registration")

    for name in ("COMPOSE_PROJECT_NAME", "POSTGRES_PASSWORD", "CONTEXT_OWNER_PASSWORD", "MYCTX_MCP_PASSWORD"):
        if name in os.environ:
            parser.error(f"unset {name} so Compose uses the generated .env value")

    os.chdir(Path(__file__).resolve().parent)
    for name in (".env", "secrets", "Caddyfile", "config.toml"):
        if os.path.lexists(name):
            parser.error(f"{name} already exists. Use this helper only on a fresh install.")

    admin, owner, runtime = (secrets.token_hex(32) for _ in range(3))
    config = Path("../config.toml").read_text(encoding="utf-8")
    for key, value in {
        "db_url": f"postgresql://myctx_runtime:{runtime}@postgres:5432/context",
        "bind_addr": "0.0.0.0:8090",
        "public_base_url": f"https://{args.host}",
        "issuer": args.issuer,
        "client_id": args.client_id,
    }.items():
        config, count = re.subn(
            rf"^{key} = .*", lambda _: f"{key} = {json.dumps(value, ensure_ascii=False)}",
            config, flags=re.MULTILINE,
        )
        if count != 1:
            parser.error(f"expected one {key} in the configuration template")
    if not args.no_database_key:
        if re.search(r"^\s*(?:server\.)?database_key\b", config, re.MULTILINE):
            parser.error("the template already sets database_key. Use --no-database-key to keep it.")
        config, count = re.subn(
            r"^\[server\]$", '[server]\ndatabase_key = { file = "/var/lib/myctx-keys/database_key" }',
            config, flags=re.MULTILINE,
        )
        if count != 1:
            parser.error("expected one [server] in the configuration template")
    proxy = Path("../caddy/Caddyfile").read_text(encoding="utf-8")
    os.umask(0o077)
    # Compose bind-mounts each file individually. Only the operator can enter
    # this directory on the host. The non-root container must read its mount.
    Path("secrets").mkdir(mode=0o700)
    write_new(Path("secrets/owner_url"), f"postgresql://myctx_owner:{owner}@postgres:5432/context\n", 0o444)
    write_new(Path(".env"), (
        f"COMPOSE_PROJECT_NAME=myctx-{secrets.token_hex(6)}\n"
        f"POSTGRES_PASSWORD={admin}\n"
        f"CONTEXT_OWNER_PASSWORD={owner}\n"
        f"MYCTX_MCP_PASSWORD={runtime}\n"
    ), 0o600)
    # It has a password. The group of this file can be one of many people until the operator changes it.
    write_new(Path("config.toml"), config, 0o600)
    write_new(Path("Caddyfile"), proxy.replace("ctx.example.com", args.host), 0o644)
    print(
        f"Prepared https://{args.host}. Let the server read its settings:\n"
        "  sudo chgrp 65532 config.toml && sudo chmod 640 config.toml\n"
        "Then set MYCTX_IMAGE in .env and run docker compose config -q."
    )


if __name__ == "__main__":
    main()

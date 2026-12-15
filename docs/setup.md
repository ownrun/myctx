# Install lifecontext

For one Linux server, use **Docker Compose** for lifecontext and PostgreSQL, and **Caddy** on the host for HTTPS. You'll need a domain and an existing OpenID Connect (OIDC) provider. Just exploring? [Run the local demo](../examples/demo/README.md) with sample accounts and a built-in local sign-in page.

![DNS resolves the hostname. Caddy handles HTTPS and forwards to lifecontext. The application connects to the identity provider for sign-in and stores records in a private PostgreSQL database.](assets/setup.svg)

1. [Prepare the host and DNS](#prepare-the-host-and-dns).
2. [Register sign-in](#register-the-oidc-client).
3. [Start the database and app](#docker-compose) or use [systemd](#linux-with-systemd).
4. [Enable HTTPS](#enable-https) and [sign in](#first-sign-in).

## Prepare the host and DNS

Start from a checkout of the release you plan to run. Replace `ctx.example.com` throughout. For a server already in use, see [operations](operations.md).

| Path | Install on the host | What it provides |
| --- | --- | --- |
| [Compose](#docker-compose) | [Docker Engine with Compose](https://docs.docker.com/engine/install/), [Caddy](https://caddyserver.com/docs/install), Python 3 and curl | Compose runs the app and PostgreSQL 18. The setup helper writes the configuration. |
| [NixOS](#nixos-host) | Import the host example below | NixOS installs Docker, Caddy and the setup tools. Use the same Compose stack. |
| [systemd](#linux-with-systemd) | Caddy, curl, the release binary and PostgreSQL 18 with `pg_trgm` and `unaccent` | The app and database run as host services. |

At your DNS provider, create an **A** record for `ctx` pointing to the server's public IPv4 address. Add **AAAA** only if the same server accepts IPv6. Check the returned addresses with `getent ahosts ctx.example.com`.

Allow inbound TCP **80** and **443** through the host and cloud firewalls. Forward those ports to Caddy if the host sits behind a router. Keep the app port and database private. Caddy [obtains and renews the certificate](https://caddyserver.com/docs/automatic-https) when the site is configured.

### NixOS host

Copy [host.nix](../examples/integrations/nixos/host.nix) and the [Caddyfile](../examples/integrations/caddy/Caddyfile) into your NixOS configuration as `nixos/host.nix` and `caddy/Caddyfile`. Set `host` in the module and add `./nixos/host.nix` to your existing `imports` list. Review the firewall and Caddy changes, then apply with `sudo nixos-rebuild switch`.

The module starts Caddy and Docker. Keep the app checkout and generated secrets outside your Nix configuration. Run the Compose steps as an operator with Docker access.

## Register the OIDC client

In your identity provider, register a public client. See the [Pocket ID walkthrough](../examples/integrations/pocket-id/README.md) or [Rauthy template](../examples/integrations/rauthy/client.json).

| Field | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Flow | Authorization code with PKCE S256 |
| Scopes | `openid profile email` |

The provider must support discovery and sign ID tokens with EdDSA, ES256 or RS256. Copy the **issuer URL** and **client ID**. The issuer belongs to your sign-in provider, for example `https://id.example.com`.

## Docker Compose

### Generate the local files

Run from the repository root. Substitute the hostname, issuer and public client ID in that order. Use this only for a fresh install. Check for existing Compose volumes with `docker volume ls` first. For an existing instance, use [operations](operations.md).

```sh
cd examples/integrations/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com lifecontext-mcp
docker compose config -q
```

[prepare.py](../examples/integrations/docker/prepare.py) writes `config.toml`, a Caddy site, a private `.env` and separate connection files under `secrets/`. It refuses to overwrite existing files. Keep these files together. The [database initializer](../examples/integrations/docker/init-db.sh) sets passwords only on the first start of an empty database.

The [stack](../examples/integrations/docker/docker-compose.yml) defaults to the latest release. To pin it, set `LIFECONTEXT_IMAGE=ghcr.io/ykhrustalev/lifecontext:<release-tag>` in `.env` using your checkout's release tag. If the image is unavailable, build from the checkout instead.

```sh
# Optional local build, from examples/integrations/docker
docker build -f Dockerfile -t lifecontext:local ../../..
echo 'LIFECONTEXT_IMAGE=lifecontext:local' >> .env
```

### Start PostgreSQL and lifecontext

Run each command after the previous one succeeds. Replace `alice` with your first administrator's username. Save the printed invitation privately.

```sh
docker compose up -d --wait postgres
docker compose run --rm admin migrate
docker compose run --rm admin check
docker compose run --rm admin bootstrap --username alice --public-base-url https://ctx.example.com
docker compose up -d --wait lifecontext
curl -fsS http://127.0.0.1:8090/readyz
```

Only the one-off `admin` container mounts the database owner connection. The running app uses `lifecontext_mcp`. PostgreSQL data lives in the `pgdata` volume. The signing key and local files live in `lifecontext_state`. Continue to [HTTPS](#enable-https).

## Linux with systemd

Install the [verified release binary](../SECURITY.md#verify-a-linux-binary) as `/usr/local/bin/lifecontext` with mode `0755`. Install PostgreSQL 18 and its extension packages. The commands below assume local peer authentication on `/run/postgresql`. Create matching system accounts if they do not exist.

```sh
sudo useradd --system --user-group --no-create-home context
sudo useradd --system --user-group --no-create-home lifecontext_mcp
```

### Prepare PostgreSQL

Run the following once on a fresh cluster. The `postgres` administrator creates the database, extensions, and [cluster roles](../crates/lifecontext/sql/roles.sql). The `context` owner runs migrations.

```sh
sudo -u postgres createdb context
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL
lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 -c 'ALTER DATABASE context OWNER TO context'
```

For a [restore](operations.md#restore-a-backup), return to the restore instructions here. For a new installation, apply and check the schema.

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext check
```

### Start the service

From the repository root, install the configuration and [systemd unit](../examples/integrations/systemd/lifecontext.service). Set `server.public_base_url` to your HTTPS address and fill in `issuer` and `client_id` under `[auth.oidc]`. Keep the loopback bind address. For a confidential client, pass the client secret through `LIFECONTEXT_OIDC_CLIENT_SECRET_FILE`.

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/lifecontext/config.toml
sudoedit /etc/lifecontext/config.toml
sudo install -m 0644 examples/integrations/systemd/lifecontext.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext bootstrap --username alice --public-base-url https://ctx.example.com
sudo systemctl enable --now lifecontext.service
```

## Enable HTTPS

Use the generated `Caddyfile` in the Compose directory. For systemd, copy the [example](../examples/integrations/caddy/Caddyfile) and replace `ctx.example.com`. For the NixOS module, skip directly to the checks below.

On a fresh host with the packaged Caddy service, run these commands from the directory containing your site file. If Caddy already serves other sites, merge this site into the existing configuration instead of replacing it.

```sh
caddy validate --config Caddyfile
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

Caddy forwards the whole site to `127.0.0.1:8090`, including the console, OAuth callbacks, file transfers and `/mcp`. Keep invitation links, file links and callback parameters out of access logs.

| Check | Expected | If it fails |
| --- | --- | --- |
| On the host, `curl -fsS http://127.0.0.1:8090/readyz` | HTTP 200 | Check the app logs, database and writable state directory. |
| From another network, `curl -fsS https://ctx.example.com/healthz` | HTTP 200 with a trusted certificate | Check DNS, ports and `journalctl -u caddy`. A 502 usually means Caddy cannot reach the app. |
| Open `https://ctx.example.com/readyz` | HTTP 404 | The readiness check should stay local. Check the proxy rules. |

## First sign-in

Open the `/invite/` link printed by `bootstrap` and sign in with the intended administrator identity. See `lifecontext bootstrap --help` for the invitation lifetime. If it expires before any identity is linked, repeat the bootstrap command for the same user with `--force-invite`.

Confirm that the console opens at your HTTPS address and **Settings > People** is visible with the default configuration. Then [check the service](operations.md#check-the-service), [schedule backups](operations.md#back-up-the-instance), and [connect a client](agent-setup.md).

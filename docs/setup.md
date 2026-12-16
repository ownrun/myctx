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

`lifecontext` delegates MCP OAuth 2.1 and Web Console sign-in to an external MCP-capable Authorization Server / OIDC provider. See the [Rauthy external-AS stack](../examples/integrations/rauthy-external-as/README.md), [Rauthy client template](../examples/integrations/rauthy/client.json), or [Pocket ID notes](../examples/integrations/pocket-id/README.md).

| Field | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Flow | Authorization code with PKCE S256 |
| Scopes | `openid profile email groups` |

The provider must support discovery, sign tokens with EdDSA, ES256 or RS256, and for `/mcp` support RFC 8707 `resource` -> `aud` binding, MCP client registration (CIMD and/or DCR), and custom scopes (`context:read`, `context:write`, etc.). Copy the **issuer URL** and **client ID** (for example `https://auth.example.com/auth/v1`).

## Docker Compose

### Generate the local files

Run from the repository root. Substitute the hostname, issuer and public client ID in that order. Use this only for a fresh install. Check for existing Compose volumes with `docker volume ls` first. For an existing instance, use [operations](operations.md).

```sh
cd examples/integrations/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com lifecontext-console
docker compose config -q
```

[prepare.py](../examples/integrations/docker/prepare.py) writes `config.toml`, a Caddy site, a private `.env` and separate connection files under `secrets/`. It refuses to overwrite existing files. Keep these files together. The template uses `registration = "group"`. Check the configured group claim, allowed group, provider label and requested scopes against your issuer before signing in. The [database initializer](../examples/integrations/docker/init-db.sh) sets passwords only on the first start of an empty database.

The [stack](../examples/integrations/docker/docker-compose.yml) defaults to the latest release. To pin it, set `LIFECONTEXT_IMAGE=ghcr.io/ykhrustalev/lifecontext:<release-tag>` in `.env` using your checkout's release tag. Public GHCR images support anonymous pulls. If the registry is unavailable, use the matching [release](https://github.com/ykhrustalev/lifecontext/releases) archive or build locally.

For an archive, choose `amd64` or `arm64` to match the Linux host. From `examples/integrations/docker` in a tagged checkout, run the following commands with curl, Docker and GitHub CLI. Keep only one `LIFECONTEXT_IMAGE` setting in `.env`.

```sh
tag=$(git describe --tags --exact-match)
arch=amd64
archive="lifecontext-image-linux-$arch.tar.gz"
curl -fLO "https://github.com/ykhrustalev/lifecontext/releases/download/$tag/$archive" &&
  gh attestation verify "$archive" --repo ykhrustalev/lifecontext &&
  docker load --input "$archive" &&
  echo "LIFECONTEXT_IMAGE=lifecontext:$tag" >> .env
```

Downloading a public archive and loading it locally need no registry account. The separate [provenance check](../SECURITY.md#verify-a-linux-binary) may require GitHub CLI authentication.

```sh
# Optional local build, from examples/integrations/docker
docker build -f Dockerfile -t lifecontext:local ../../..
echo 'LIFECONTEXT_IMAGE=lifecontext:local' >> .env
```

The default stack supports [multilingual keyword search](operations.md#choose-search-languages) without an encoder. For a new installation with a self-hosted encoder, follow [Compose with semantic search](#compose-with-semantic-search) before starting PostgreSQL.

### Start PostgreSQL and lifecontext

Run each command after the previous one succeeds.

```sh
docker compose up -d --wait postgres
docker compose run --rm admin migrate
docker compose run --rm admin check
docker compose up -d --wait lifecontext
curl -fsS http://127.0.0.1:8090/readyz
```

Only the one-off `admin` container mounts the database owner connection. The running app uses `lifecontext_mcp`. PostgreSQL data lives in the `pgdata` volume and local uploaded files live in `lifecontext_state`. Continue to [HTTPS](#enable-https).

### Compose with semantic search

For a **new database only**, the [optional overlay](../examples/integrations/docker/compose.embeddings.yaml) selects a PostgreSQL image with pgvector and passes the encoder settings to the app. For an existing database, [back up first](operations.md#back-up-the-instance) and install pgvector for your current PostgreSQL build. Keep your existing volume and image configuration until you have tested the upgrade on a restore.

After running `prepare.py`, uncomment the `[embeddings]` section and its mode in the generated `config.toml`. On Linux, append `COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml` and the [self-hosted provider settings](operations.md#choose-one-provider) to the generated `.env`. Keep `COMPOSE_FILE` set for later commands.

Loopback points to the app container itself. Use an HTTPS endpoint reachable from that container. For bearer authentication, uncomment the token path and both secret sections in the overlay. Check file ownership and permissions inside the container. For Cloudflare, replace the self-hosted variables in the overlay with the settings from the same provider guide and mount its token the same way.

Run `docker compose config -q`, then follow [normal startup](#start-postgresql-and-lifecontext). The overlay [enables pgvector](../examples/integrations/docker/enable-vector.sql) during database initialization. After first sign-in, use the [Compose admin container](operations.md#run-administration-commands) to [manage enrollment](operations.md#manage-enrollment).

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
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
ALTER DATABASE context OWNER TO context;
ALTER ROLE context SET search_path = public;
SQL
```

For a [restore](operations.md#restore-a-backup), return to the restore instructions here. For a new installation, apply and check the schema.

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext check
```

### Start the service

From the repository root, install the configuration and [systemd unit](../examples/integrations/systemd/lifecontext.service). Set `server.public_base_url` to your HTTPS address and configure `[auth.provider]` (or `[[auth.providers]]`) and `[auth.external_as]`. Keep the loopback bind address. For a confidential client, set `client_auth` and `client_secret_env` (passing the secret via env or `*_FILE`, never in TOML).

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/lifecontext/config.toml
sudoedit /etc/lifecontext/config.toml
sudo install -m 0644 examples/integrations/systemd/lifecontext.service /etc/systemd/system/
sudo systemctl daemon-reload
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

When upgrading an existing proxy, compare its upload routes with the [Caddy template](../examples/integrations/caddy/Caddyfile). A previously generated site file stays unchanged. If an upload returns HTTP 413, check the proxy limit for that route and the server file limit. Allow room for multipart framing at the proxy.

| Check | Expected | If it fails |
| --- | --- | --- |
| On the host, `curl -fsS http://127.0.0.1:8090/readyz` | HTTP 200 | Check the app logs, database and writable state directory. |
| From another network, `curl -fsS https://ctx.example.com/healthz` | HTTP 200 with a trusted certificate | Check DNS, ports and `journalctl -u caddy`. A 502 usually means Caddy cannot reach the app. |
| Open `https://ctx.example.com/readyz` | HTTP 404 | The readiness check should stay local. Check the proxy rules. |

## First sign-in

- With `registration = "group"` (recommended for self-hosted IdPs such as Rauthy) or `registration = "anyone"`, open your HTTPS address and sign in with an eligible identity provider account. `lifecontext` auto-provisions a flat peer user on the first Web Console login or `/mcp` call.
- With `registration = "invite_only"`, pre-create the user and print a one-time `/invite/` link offline using `lifecontext users add` and `lifecontext users invite` (see `lifecontext users --help`), then open the link to bind your identity.

Confirm that the console opens at your HTTPS address and **Settings > Account** shows your linked identity and active browser session. Then [check the service](operations.md#check-the-service), [schedule backups](operations.md#back-up-the-instance), and [connect a client](agent-setup.md).

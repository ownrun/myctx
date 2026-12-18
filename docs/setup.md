# Install myctx

[Component map](README.md) | [Deployment examples](../examples/README.md#choose-a-deployment) | [Operations](operations.md)

Recommended: **Docker Compose** (`myctx` and PostgreSQL 18) behind host **Caddy**, plus a domain name and an OpenID Connect (OIDC) provider.

<!-- contents -->
**Contents**

- [1. Prepare the host and DNS](#1-prepare-the-host-and-dns)
  - [1.1 NixOS host](#11-nixos-host)
- [2. Register the OIDC client](#2-register-the-oidc-client)
- [3. Docker Compose](#3-docker-compose)
  - [3.1 Generate the local files](#31-generate-the-local-files)
  - [3.2 Choose an image](#32-choose-an-image)
  - [3.3 Choose optional Compose overlays](#33-choose-optional-compose-overlays)
  - [3.4 Start PostgreSQL and myctx](#34-start-postgresql-and-myctx)
- [4. Enable HTTPS](#4-enable-https)
- [5. First sign-in](#5-first-sign-in)
- [6. Linux with systemd](#6-linux-with-systemd)
  - [6.1 Prepare PostgreSQL](#61-prepare-postgresql)
  - [6.2 Start the service](#62-start-the-service)
- [7. Optional features](#7-optional-features)
<!-- /contents -->

![DNS points to Caddy, which proxies HTTPS to myctx, backed by the identity provider and private PostgreSQL.](assets/setup.svg)

<a name="prepare-the-host-and-dns"></a>

## 1. Prepare the host and DNS

Work from a release checkout and replace `ctx.example.com` throughout. Compose hosts need [Docker Engine with Compose](https://docs.docker.com/engine/install/), [Caddy](https://caddyserver.com/docs/install), Python 3, and curl.

- DNS: an **A** record for `ctx` to the server's public IPv4 (**AAAA** only for IPv6). Verify with `getent ahosts ctx.example.com`.
- Firewall: allow inbound TCP **80** and **443** to Caddy; keep `127.0.0.1:8090` and PostgreSQL private.

<a name="nixos-host"></a>

### 1.1 NixOS host

Copy [`host.nix`](../examples/integrations/nixos/host.nix) and [`Caddyfile`](../examples/integrations/caddy/Caddyfile) into your NixOS configuration as `nixos/host.nix` and `caddy/Caddyfile`, set `host`, import `./nixos/host.nix`, and run `sudo nixos-rebuild switch`. Keep the checkout and generated secrets out of that configuration and the Nix store.

<a name="register-the-oidc-client"></a>

## 2. Register the OIDC client

Background: [Decision 0002](decisions/0002-external-authorization.md). Examples: [Rauthy external-AS stack](../examples/integrations/rauthy-external-as/README.md), [Rauthy client template](../examples/integrations/rauthy/client.json), [Pocket ID notes](../examples/integrations/pocket-id/README.md).

Register a Web Console client with redirect URI `https://ctx.example.com/oauth/callback`, authorization code flow with [PKCE S256](https://www.rfc-editor.org/rfc/rfc7636.html) and scopes `openid profile email groups`. The provider needs OIDC discovery and EdDSA, ES256, or RS256 signing.

For MCP, check that your provider supports [resource indicators (RFC 8707)](https://www.rfc-editor.org/rfc/rfc8707.html) and either client ID metadata documents (CIMD) or [dynamic client registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591.html). Browser sign-in alone does not test these features.

myctx publishes [protected resource metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728.html) at `/.well-known/oauth-protected-resource/mcp` so agents can discover the authorization server. The token audience must include the exact MCP URL, such as `https://ctx.example.com/mcp`. With `registration = "group"`, add your first user to the allowed group and check that the access token includes that group.

Scopes in `[auth.external_as]` ([`examples/config/config.toml`](../examples/config/config.toml)):

- **Custom scopes (recommended):** define `context:read`, `context:write`, `vault:read`, `vault:write`, and `sharing:write` at the provider for per-client grants.
- **Stock OIDC provider:** set `scopes_supported` and `required_scopes` to standard scopes (such as `["openid", "email", "groups"]`) and `default_scopes` to the canonical scopes to grant. `default_scopes` [applies only](../crates/myctx-oauth/src/broker/oidc.rs) to tokens without canonical scopes, so it never escalates a restricted client.

<a name="docker-compose"></a>

## 3. Docker Compose

<a name="generate-the-local-files"></a>

### 3.1 Generate the local files

On a **fresh install** (check `docker volume ls`), from the repository root, with your hostname, issuer URL, and client ID:

```sh
cd examples/integrations/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com myctx-console
docker compose config -q
```

[`prepare.py`](../examples/integrations/docker/prepare.py) writes `config.toml`, `Caddyfile`, a private `.env`, and `secrets/` without overwriting. Review `registration`, `groups_claim`, `allowed_groups`, and `[auth.external_as]` scopes before first start. [`init-db.sh`](../examples/integrations/docker/init-db.sh) sets role passwords only on an empty database.

<a name="choose-an-image"></a>

### 3.2 Choose an image

The [Compose stack](../examples/integrations/docker/docker-compose.yml) uses the latest GHCR image by default. If no myctx image is available, build from source below. To pin, set one `MYCTX_IMAGE=ghcr.io/ykhrustalev/myctx:<release-tag>` line in `.env`.

Without GHCR, load a [verified](../SECURITY.md#verify-a-linux-binary) release archive (`amd64` or `arm64`) from a tagged checkout:

```sh
tag=$(git describe --tags --exact-match)
arch=amd64
archive="myctx-image-linux-$arch.tar.gz"
curl -fLO "https://github.com/ykhrustalev/myctx/releases/download/$tag/$archive" &&
  gh attestation verify "$archive" --repo ykhrustalev/myctx &&
  docker load --input "$archive" &&
  echo "MYCTX_IMAGE=myctx:$tag" >> .env
```

If the release lacks attestations, build locally from a reviewed checkout.

```sh
docker build -f Dockerfile -t myctx:local ../../.. &&
  echo 'MYCTX_IMAGE=myctx:local' >> .env
```

<a name="compose-overlays"></a>

### 3.3 Choose optional Compose overlays

To start with [semantic search](operations/search.md#compose-with-semantic-search), [PDF OCR](operations/search.md#index-pdf-text-and-scans), or [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores), list the overlays in **one** `COMPOSE_FILE` line in `.env` before initializing the database:

```sh
COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml:compose.s3.yaml
```

Keep it across upgrades and run `docker compose config -q` after edits.

<a name="start-postgresql-and-myctx"></a>

### 3.4 Start PostgreSQL and myctx

With encrypted S3, complete [qualification and key initialization](operations/storage.md#operate-encrypted-s3-blob-stores) before starting `myctx`. Run in order:

```sh
docker compose up -d --wait postgres
docker compose run --rm admin migrate
docker compose run --rm admin check
docker compose up -d --wait myctx
curl -fsS http://127.0.0.1:8090/readyz
```

Only the one-off `admin` container mounts `secrets/owner_url`; the service runs as unprivileged `lifecontext_mcp`.

<a name="enable-https"></a>

## 4. Enable HTTPS

Use the generated `Caddyfile` (systemd: [`examples/integrations/caddy/Caddyfile`](../examples/integrations/caddy/Caddyfile) with your hostname). If Caddy already serves other sites, merge the site block instead. NixOS: skip to the checks.

```sh
caddy validate --config Caddyfile
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

Keep invite, file, and OAuth callback URLs out of access logs.

- From another network, `curl -fsS https://ctx.example.com/healthz` returns 200 over valid TLS; otherwise see `journalctl -u caddy`.
- Public `https://ctx.example.com/readyz` returns 404: readiness stays loopback-only.

<a name="first-sign-in"></a>

## 5. First sign-in

With `registration = "group"` or `"anyone"`, signing in at `https://ctx.example.com` creates your account. With `"invite_only"`, the database owner first runs `myctx users add` and `myctx users invite` (see `myctx users --help`); open the `/invite/` link.

Confirm your identity in **Settings > Account** and [check the service](operations.md#check-the-service). Then [upload and find a fictional document](using.md#first-document) or [connect an assistant](agent-setup.md). Before moving real files, [back up and test a restore](operations/backup-and-restore.md#back-up-the-instance).

<a name="linux-with-systemd"></a>

## 6. Linux with systemd

Install the [verified release binary](../SECURITY.md#verify-a-linux-binary) at `/usr/local/bin/myctx` (`0755`) and PostgreSQL 18 with `pg_trgm` and `unaccent`, using peer authentication on `/run/postgresql`:

```sh
sudo useradd --system --user-group --no-create-home context
sudo useradd --system --user-group --no-create-home lifecontext_mcp
```

<a name="prepare-postgresql"></a>

### 6.1 Prepare PostgreSQL

On a fresh cluster ([roles](../crates/myctx/sql/roles.sql)):

```sh
sudo -u postgres createdb context
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL
myctx roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
ALTER DATABASE context OWNER TO context;
ALTER ROLE context SET search_path = public;
SQL
```

[Restoring a backup](operations/backup-and-restore.md#restore-a-backup)? Return to that runbook now. Otherwise:

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx check
```

<a name="start-the-service"></a>

### 6.2 Start the service

Install [`examples/config/config.toml`](../examples/config/config.toml) and the [systemd unit](../examples/integrations/systemd/myctx.service). Set `server.public_base_url`, `[auth.provider]` (or `[[auth.providers]]`), and `[auth.external_as]`; confidential clients add `client_auth` and `client_secret_env`.

Put secrets in `/etc/myctx/env` (mode `0600`, never in TOML) as variables or `*_FILE` paths, and uncomment `EnvironmentFile=-/etc/myctx/env` in the unit.

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/myctx/config.toml
sudoedit /etc/myctx/config.toml
sudo install -m 0644 examples/integrations/systemd/myctx.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now myctx.service
```

Then [enable HTTPS](#enable-https) and [sign in](#first-sign-in).

<a name="optional-features"></a>
<a name="embeddings-and-semantic-search"></a>
<a name="compose-with-semantic-search"></a>
<a name="enroll-and-verify"></a>
<a name="encrypted-s3-storage"></a>
<a name="verify-file-storage"></a>

## 7. Optional features

- Configure [search, PDF text, and OCR](operations/search.md) or [semantic search](operations/search.md#optional-semantic-search).
- Set [server and per-user quotas](operations/quotas.md) for records, attachments, and embedding requests.
- Enable [storage encryption](operations/storage.md).
- Connect [IMAP and Paperless-ngx](operations.md#enable-imap-or-paperless-ngx).

# Install myctx

[Component map](README.md) | [Deployment examples](../examples/README.md#choose-a-deployment) | [Operations](operations.md)

Run myctx and PostgreSQL 18 with [Docker Compose](#docker-compose) or [systemd](#linux-with-systemd). You need a domain name, an OpenID Connect (OIDC) provider and an HTTPS reverse proxy. You can keep your existing proxy.

Keyword search works out of the box. For [semantic search with embeddings](#embeddings-and-semantic-search), choose an encoder and prepare PostgreSQL before the first startup.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Prepare the host and DNS](#1-prepare-the-host-and-dns) | [1.1 NixOS host](#11-nixos-host) |
| [2. Register the OIDC client](#2-register-the-oidc-client) |  |
| [3. Docker Compose](#3-docker-compose) | [3.1 Generate the local files](#31-generate-the-local-files) &middot; [3.2 Choose an image](#32-choose-an-image) &middot; [3.3 Choose optional Compose overlays](#33-choose-optional-compose-overlays) &middot; [3.4 Start PostgreSQL and myctx](#34-start-postgresql-and-myctx) |
| [4. Enable HTTPS](#4-enable-https) | [4.1 Reverse proxy requirements](#41-reverse-proxy-requirements) &middot; [4.2 Optional Caddy example](#42-optional-caddy-example) &middot; [4.3 Verify the public endpoint](#43-verify-the-public-endpoint) |
| [5. First sign-in](#5-first-sign-in) |  |
| [6. Linux with systemd](#6-linux-with-systemd) | [6.1 Prepare PostgreSQL](#61-prepare-postgresql) &middot; [6.2 Start the service](#62-start-the-service) |
| [7. Optional features](#7-optional-features) | [7.1 Embeddings and semantic search](#71-embeddings-and-semantic-search) &middot; [7.2 Compose with semantic search](#72-compose-with-semantic-search) &middot; [7.3 systemd with semantic search](#73-systemd-with-semantic-search) &middot; [7.4 Enroll and verify](#74-enroll-and-verify) &middot; [7.5 Storage and other features](#75-storage-and-other-features) |
<!-- /contents -->

![DNS points to an HTTPS reverse proxy in front of myctx. The app uses an identity provider and private PostgreSQL. For semantic search, an optional embedding service converts text and queries into vectors that myctx compares using pgvector.](assets/setup.svg)

<a name="prepare-the-host-and-dns"></a>

## 1. Prepare the host and DNS

Work from a release checkout and replace `ctx.example.com` throughout. Compose hosts need [Docker Engine with Compose](https://docs.docker.com/engine/install/), Python 3 and curl.

- Point the hostname at the proxy. Publish an **AAAA** record only if the proxy accepts IPv6. Check the addresses with `getent ahosts ctx.example.com`.
- Allow inbound TCP **443** at the proxy. Open **80** only if needed for certificate issuance or HTTP redirects. Keep myctx and PostgreSQL private.
- For a native Linux service, [prepare systemd](#linux-with-systemd) after [registering the OIDC client](#register-the-oidc-client).

<a name="nixos-host"></a>

### 1.1 NixOS host

Copy [`host.nix`](../examples/integrations/nixos/host.nix) into your NixOS configuration as `nixos/host.nix`. For its built-in Caddy example, copy the [`Caddyfile`](../examples/integrations/caddy/Caddyfile) to `caddy/Caddyfile` and set `host`. With another proxy, omit the `services.caddy` and `let ... in` blocks and adjust the firewall as above.

Import `./nixos/host.nix` and run `sudo nixos-rebuild switch`. Keep the checkout and generated secrets out of that configuration and the Nix store.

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

[`prepare.py`](../examples/integrations/docker/prepare.py) writes `config.toml`, a private `.env`, `secrets/` and a sample `Caddyfile` without overwriting. Ignore the sample if you use another proxy. Review `registration`, `groups_claim`, `allowed_groups`, and `[auth.external_as]` scopes before first start. [`init-db.sh`](../examples/integrations/docker/init-db.sh) sets role passwords only on an empty database.

<a name="choose-an-image"></a>

### 3.2 Choose an image

The [Compose stack](../examples/integrations/docker/docker-compose.yml) uses the `latest` GHCR tag by default. [Prereleases](../.github/workflows/release.yml) have their own tags. To use one or pin a stable release, set `MYCTX_IMAGE=ghcr.io/ykhrustalev/myctx:<release-tag>` in `.env` with the tag matching your checkout. If no image is available, build from source below.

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

Before starting PostgreSQL, complete the setup for any features you want. Follow [embeddings](#embeddings-and-semantic-search), [PDF OCR](operations/search.md#index-pdf-text-and-scans) or [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores). Combine your overlays in **one** `COMPOSE_FILE` line in `.env`. This example enables embeddings and S3.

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

Use any HTTPS reverse proxy that supports streaming, such as nginx, Traefik, HAProxy or Caddy. Configure it for the origin in `server.public_base_url` (here `https://ctx.example.com`) and arrange certificate renewal.

### 4.1 Reverse proxy requirements

- Serve myctx at the domain root. Forward requests to `http://127.0.0.1:8090` from the same host. A proxy in another container or on another host needs a private route to myctx. Its own loopback points back to the proxy.
- Block `/readyz` and `/readyz/*` at the public edge. Forward the rest, including `/.well-known/`, `/oauth/` and `/mcp`, preserving the host, method, path and query string.
- Pass through `Authorization`, `Origin`, cookies, MCP headers and response headers including `Set-Cookie` and `WWW-Authenticate`. Let clients receive the original 401 challenge. Disable shared caching.
- For `/mcp`, allow GET, POST and DELETE. Disable response buffering and allow long-lived event streams. For uploads, allow the configured file size plus multipart overhead. The [example proxy rules](../examples/integrations/caddy/Caddyfile) show which routes need larger limits.
- Omit or redact sensitive URLs in all proxy and load balancer logs. File, upload, invite and draft links (`/f/`, `/u/`, `/invite/`, `/api/draft/`) can contain tokens. The `/oauth/callback` query can contain a sign-in code.

### 4.2 Optional Caddy example

If you chose [Caddy](https://caddyserver.com/docs/install), use the generated `Caddyfile` or edit the [template](../examples/integrations/caddy/Caddyfile) with your hostname. With the NixOS example, skip to verification. On a shared host, merge the site block into the existing configuration. Run the following only on a dedicated host, from the directory containing the file.

```sh
caddy validate --config Caddyfile
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

### 4.3 Verify the public endpoint

From another network, check TLS, discovery and the readiness restriction through your proxy.

```sh
curl -fsS https://ctx.example.com/healthz
curl -fsS https://ctx.example.com/.well-known/oauth-protected-resource/mcp
curl -sS -D - -o /dev/null https://ctx.example.com/mcp
curl -sS -o /dev/null -w '%{http_code}\n' https://ctx.example.com/readyz
```

- Health returns 200. Discovery includes `"resource": "https://ctx.example.com/mcp"`. If discovery returns 503, run `myctx doctor` in the service environment to check OIDC issuer connectivity.
- An unauthenticated MCP request returns 401 with a `WWW-Authenticate` header pointing to the discovery document.
- Public readiness is blocked (404 in the example). The private [startup check](#start-postgresql-and-myctx) still succeeds.

<a name="first-sign-in"></a>

## 5. First sign-in

With `registration = "group"` or `"anyone"`, signing in at `https://ctx.example.com` creates your account. With `"invite_only"`, the database owner first runs `myctx users add` and `myctx users invite` (see `myctx users --help`); open the `/invite/` link.

Confirm your identity in **Settings > Account** and [check the service](operations.md#check-the-service). If you configured embeddings, [enroll your account and verify indexing](#enroll-and-verify). Then [upload and find a fictional document](using.md#first-document) or [connect an assistant](agent-setup.md). Before moving real files, [back up and test a restore](operations/backup-and-restore.md#back-up-the-instance).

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

For semantic search, [install pgvector](#systemd-embeddings) before migrating.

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
sudoedit /etc/systemd/system/myctx.service
```

For embeddings, [configure the provider and search mode](#embeddings-and-semantic-search) before starting the service.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now myctx.service
```

Then [enable HTTPS](#enable-https) and [sign in](#first-sign-in).

<a name="optional-features"></a>

## 7. Optional features

<a name="embeddings-and-semantic-search"></a>

### 7.1 Embeddings and semantic search

Semantic search needs pgvector, one embedding provider and explicit enrollment. For a working local encoder example, see the [demo](../examples/demo/compose.yaml). The production Compose overlay supplies pgvector only.

In the [configuration](../examples/config/config.toml), uncomment both `[embeddings]` and `mode = "fallback"`. This calls the encoder for queries when keyword search misses. Use `"hybrid"` to combine both kinds of results. Leave the section commented for keyword search alone.

**Choose one provider.** For an OpenAI-compatible encoder, set the full endpoint, the served model name and its exact output width. The server must accept batches and return indexed floating-point vectors. Replace these example values with yours.

```sh
MYCTX_EMBEDDING_URL=https://encoder.example.com/v1/embeddings
MYCTX_EMBEDDING_MODEL=all-MiniLM-L6-v2
MYCTX_EMBEDDING_DIMENSIONS=384
```

Use HTTPS without credentials, query or fragment. HTTP works only on loopback. In Compose, `127.0.0.1` belongs to the app container unless it shares a network namespace with the encoder. For bearer authentication, set `MYCTX_EMBEDDING_TOKEN_FILE` to the absolute token path inside the service.

For [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/platform/data-usage/), replace the entire provider block with the following. Use your account ID and an account-scoped token.

```sh
MYCTX_CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef
MYCTX_WORKERS_AI_TOKEN_FILE=/etc/myctx/encoder_token
```

When a token is required, store it in a file owned by the service user with mode `0400` or `0600`. Keep the token value out of TOML and Compose configuration.

<a name="compose-with-semantic-search"></a>

### 7.2 Compose with semantic search

If you already have data, [back up and test the upgrade](operations/search.md#compose-with-semantic-search) before changing the live deployment. Use the startup commands in that runbook after steps 1-3.

1. In `examples/integrations/docker`, edit the generated `config.toml` as above. Set `COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml` in `.env`, [combining overlays](#compose-overlays) if needed.
2. For an OpenAI-compatible encoder, append the three provider settings above to `.env`. For Workers AI, replace the three provider entries under `services.myctx.environment` in [the overlay](../examples/integrations/docker/compose.embeddings.yaml) with the two Workers AI settings in YAML form (`KEY: "value"`).
3. If using a token, put it in `secrets/encoder_token`. Uncomment both `secrets:` blocks and their contents in the overlay. For OpenAI-compatible authentication also uncomment `MYCTX_EMBEDDING_TOKEN_FILE`. File mounts can retain host permissions. Set ownership for the non-root user in the image, accounting for any UID mapping.
4. For a fresh database, run `docker compose config -q` and [start PostgreSQL and myctx](#start-postgresql-and-myctx). On an empty volume PostgreSQL runs [`enable-vector.sql`](../examples/integrations/docker/enable-vector.sql) automatically.

Check that the query returns `vector` and the service passes its configuration checks.

```sh
docker compose exec -T postgres psql -U postgres -d context -c "SELECT to_regtype('public.vector');"
docker compose run --rm myctx doctor
```

<a name="systemd-embeddings"></a>

### 7.3 systemd with semantic search

Install pgvector for your PostgreSQL version. From the checkout root, enable it in the application database as the PostgreSQL administrator.

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < examples/integrations/docker/enable-vector.sql
```

On a fresh installation, continue with [database migrations](#prepare-postgresql). When [installing the service](#start-the-service), set the mode in `/etc/myctx/config.toml`, put the selected provider variables in `/etc/myctx/env` and enable `EnvironmentFile` in the unit. Make any token file readable by `lifecontext_mcp`.

<a name="enroll-and-verify"></a>

### 7.4 Enroll and verify

After [sign-in](#first-sign-in), choose who can use embeddings. Nobody is enrolled automatically. The encoder receives eligible queries, record titles and passages, including archived and imported content. Vault secrets and attachments are excluded. Before enrolling, tag sensitive records `no-embed` and consider an [embedding budget](operations/quotas.md#set-limits).

Replace `alice` with your username. For shared content, also enroll the circle and its participating users. Skip the circle command for personal use.

```sh
docker compose run --rm admin embeddings enable --user alice
docker compose run --rm admin embeddings enable --circle family
docker compose run --rm admin embeddings
```

With systemd, run the same commands as the database owner using [the owner URL](#prepare-postgresql). This example enrolls one user.

```sh
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx embeddings enable --user alice
```

Save a fictional record such as "The bicycle is locked beside the station." Wait for the worker to index it and [check passage counts](operations/search.md#check-indexing). Try a paraphrase such as "parked bike" that has no keyword or alias match. `doctor` does not call the encoder. See [manage enrollment](operations/search.md#manage-enrollment) to withdraw access or purge stored vectors.

<a name="encrypted-s3-storage"></a>
<a name="verify-file-storage"></a>

### 7.5 Storage and other features

- Configure [PDF text and OCR](operations/search.md#index-pdf-text-and-scans).
- Set [server and per-user quotas](operations/quotas.md) for records, attachments, and embedding requests.
- Enable [storage encryption](operations/storage.md).
- Connect [IMAP and Paperless-ngx](operations.md#enable-imap-or-paperless-ngx).

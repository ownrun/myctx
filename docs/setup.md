# Setup & Operations

Essentials for running `lifecontext` on stock **PostgreSQL 18** with any standard **OIDC provider**.

## Prerequisites

- PostgreSQL 18 (`pg_trgm` and `unaccent`).
- Any OIDC provider supporting Discovery, `authorization_code` + PKCE `S256`, and `EdDSA`/`ES256`/`RS256` ID tokens.
- The `lifecontext` binary (GitHub Releases) or [examples/integrations/docker/Dockerfile](../examples/integrations/docker/Dockerfile).

## Docker Compose

Use [examples/integrations/docker/docker-compose.yml](../examples/integrations/docker/docker-compose.yml) to launch `postgres:18` + `lifecontext` from one stack.

## Linux Host (`systemd`)

### 1. Database & Migrations

Create the database, extensions, and database roles as `postgres`, then migrate as `context`:

```bash
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
CREATE DATABASE context;
\c context
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS unaccent;
SQL
lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 -c "ALTER DATABASE context OWNER TO context;"

export DATABASE_URL="postgresql:///context?user=context&host=/run/postgresql"
lifecontext migrate && lifecontext check
```

Running as OS user `lifecontext_mcp` uses passwordless `peer` auth; for TCP or managed Postgres, set passwords on `context` and `lifecontext_mcp`.

### 2. OIDC, Config & Proxy

- Register an OIDC client: redirect URI `https://ctx.example.com/oauth/callback`, `authorization_code` + PKCE `S256`, scopes `openid profile email` (see [examples/README.md](../examples/README.md) for provider templates).
- Copy [examples/config/config.toml](../examples/config/config.toml) to `/etc/lifecontext/config.toml` and set `public_base_url` + `[auth.oidc]`.
- Install [examples/integrations/systemd/lifecontext.service](../examples/integrations/systemd/lifecontext.service) and [examples/integrations/caddy/Caddyfile](../examples/integrations/caddy/Caddyfile). The JWT signing key auto-generates on first boot; pass optional secret files via env or `LoadCredential`, never in TOML.

### 3. Bootstrap & Start

```bash
lifecontext bootstrap --username alice --display-name "Alice" --public-base-url https://ctx.example.com
sudo systemctl enable --now lifecontext.service
sudo -u lifecontext_mcp LIFECONTEXT_DB_URL="postgresql:///context?host=/run/postgresql" lifecontext doctor
```

Open the printed `/invite/<token>` link before it expires to bind your OIDC login.

## Day-2 Operations

- **Users:** Manage in Web Console `Settings -> People` (or offline via `lifecontext users --help`; optional `auto_provision = true` in `config.toml`).
- **AI clients:** See [docs/agent-setup.md](agent-setup.md).
- **Backups & GC:** Schedule [examples/integrations/restic/backup.sh](../examples/integrations/restic/backup.sh) and `lifecontext gc-blobs` (as `context`) on separate timers; restore via Step 1 (without `migrate`), `sudo -u postgres pg_restore -d context --no-owner --role=context context.dump`, and `lifecontext check`.
- **Optional connectors:** Set `[sources] enabled = true` with `LIFECONTEXT_SOURCES_KEY_FILE` (see [examples/config/config.toml](../examples/config/config.toml); back up off-DB) and manage IMAP/Paperless accounts in `Settings -> Connectors`.
- **Upgrades & revocation:** Apply `lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1`, run `lifecontext migrate`, restart `lifecontext.service`, and verify with `lifecontext doctor` (`mcp.toml` / `LIFECONTEXT_MCP_CONFIG` still load as deprecated fallbacks; inspect rollbacks with `lifecontext revert --dry-run`). Revoke sessions via `lifecontext revoke --user <name>`.

## Local Dev

```bash
cp .env.example .env && cargo run -- migrate && cargo run -- check && cargo run -- serve
for f in tests/*.sql; do psql -U postgres -d context -v ON_ERROR_STOP=1 < "$f"; done
```

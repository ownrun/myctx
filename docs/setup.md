# Setup & Operations

## 1. Server Bootstrap

Requires stock **PostgreSQL 18** with built-in `pg_trgm` and `unaccent` extensions (no third-party extensions or `shared_preload_libraries`).

1. **Create owner role, database, and extensions** (as superuser `postgres`):
   ```sql
   CREATE ROLE context LOGIN PASSWORD '<strong-password>';
   CREATE DATABASE context OWNER context;
   \c context
   CREATE EXTENSION pg_trgm;
   CREATE EXTENSION unaccent;
   ```

2. **Apply the migration** (as `context`):
   ```bash
   cp .env.example .env    # set DATABASE_URL for the context role
   cargo migrate
   cargo db-check
   ```

3. **Create spaces and user roles** (as `postgres`):
   Edit placeholder names and passwords in [roles.sql](roles.sql), then apply:
   ```bash
   psql -d context -f docs/roles.sql
   ```

## 2. Adding Spaces & Users Later

Add a new space (e.g. `parents` or `kid1`) with zero migrations:

```sql
CREATE ROLE space_parents NOLOGIN;
GRANT space_parents TO alice, bob;
```

Add a restricted user **without** vault access (sees `family` items only, blocked from `vault.*` tables and vault audit entries):

```sql
CREATE ROLE kid1 LOGIN PASSWORD '<strong-password>';
CREATE ROLE space_kid1 NOLOGIN;
GRANT space_family, space_kid1 TO kid1;

ALTER ROLE kid1 SET search_path = context, public;
ALTER ROLE kid1 SET statement_timeout = '10s';
GRANT CONNECT ON DATABASE context TO kid1;
GRANT USAGE ON SCHEMA context TO kid1;
GRANT SELECT, INSERT, UPDATE ON context.items TO kid1;
GRANT SELECT ON
  context.audit_log, context.active_items, context.catalog,
  context.expiring_soon, context.recent_changes, context.item_versions
TO kid1;
```

## 3. Connect an AI Agent

Always connect agents under a per-user role (`alice`, `bob`) - **never** `postgres` or `context`.

### Option A: `psql` CLI (recommended)

1. Install `psql`:
   ```bash
   # macOS
   brew install libpq && brew link --force libpq
   # Debian / Ubuntu
   sudo apt-get install -y postgresql-client
   ```
2. Save password in `~/.pgpass` and export `LIFECONTEXT_URL` in `~/.zshrc` or `~/.bashrc`:
   ```bash
   printf '%s:5432:context:alice:%s\n' '<db-host>' '<alice-password>' >> ~/.pgpass
   chmod 600 ~/.pgpass
   export LIFECONTEXT_URL="postgresql://alice@<db-host>:5432/context?sslmode=require"
   ```
3. Add a pointer to [AGENTS.md](../AGENTS.md) in your global agent instructions (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, or Cursor rules):
   ```markdown
   ## lifecontext DB
   - Query via: `psql "$LIFECONTEXT_URL" -x`
   - Follow `/path/to/lifecontext/AGENTS.md`.
   ```

### Option B: PostgreSQL MCP Server

Point any Postgres MCP server at `LIFECONTEXT_URL` (the per-user role) and include [AGENTS.md](../AGENTS.md) in your agent's instructions.

### Verify

Ask your agent: *"Who am I in lifecontext and what's in my catalog?"*
It should run `SELECT * FROM context.whoami();` and `SELECT * FROM context.catalog;`.

## 4. Maintenance, Backups & Tests

### Maintenance CLI (defined in `.cargo/config.toml`)
```bash
cargo db-check          # Verify connection, PG version, tables, and views
cargo migrate-status    # List applied and pending sqlx migrations
cargo migrate           # Apply pending migrations
```

### Backups
Everything (docs, audit history, secrets, inline scans) lives in one database, so standard encrypted `pg_dump` gives an atomic backup:
```bash
pg_dump -Fc -d context -f lifecontext.dump
```

### Transactional SQL Test Suite
Every test file runs inside `BEGIN ... ROLLBACK` (leaves zero rows or roles behind) and runs automatically in CI against stock `postgres:18`:
```bash
for f in tests/*.sql docs/smoke_test.sql; do
  psql -d context -v ON_ERROR_STOP=1 < "$f"
done
```

## 5. Remote MCP Server (Mobile & Web Clients)

To query `lifecontext` and view/attach scans from **Claude iOS/Web** and **Grok iOS/Web** while keeping PostgreSQL `:5432` and Rauthy (`https://id.ts.example.com`) strictly on Tailscale, deploy `crates/lifecontext-mcp` behind a public VPS Caddy reverse proxy (`https://ctx.example.com` -> Tailscale -> homelab `:8090`). Full architecture and security details live in [RFC 0001](rfc/0001-remote-mcp-server.md).

### Deployment Templates ([deploy/](../deploy/README.md))
- [deploy/config/mcp.minimal.toml.example](../deploy/config/mcp.minimal.toml.example) & [deploy/config/mcp.full.toml.example](../deploy/config/mcp.full.toml.example) - minimal quickstart and full annotated reference server configs (`[server]`, `[auth]`, `[files]`, `[sources]`); user `rauthy_sub` -> `db_role` mappings live in PostgreSQL `mcp.users`.
- [deploy/config/mcp.env.example](../deploy/config/mcp.env.example) - runtime secret environment variables (`LIFECONTEXT_DB_URL`, signing key, optional sources key).
- [deploy/proxy/caddy-local.Caddyfile.example](../deploy/proxy/caddy-local.Caddyfile.example) & [deploy/proxy/caddy-vps-tailscale.Caddyfile.example](../deploy/proxy/caddy-vps-tailscale.Caddyfile.example) - single-host and split-edge VPS/Tailscale Caddy blocks (`96MB` upload cap, HSTS, `/readyz` blocked with `404`).
- [deploy/idp/rauthy-client.json.example](../deploy/idp/rauthy-client.json.example) - declarative public PKCE `S256` + `EdDSA` OIDC client for Rauthy.
- [deploy/systemd/lifecontext-mcp.service.example](../deploy/systemd/lifecontext-mcp.service.example) & [deploy/Dockerfile](../deploy/Dockerfile) - hardened `systemd` unit and distroless container image.
- [deploy/scripts/backup.sh](../deploy/scripts/backup.sh) - zero-lock nightly `pg_dumpall` + `pg_dump -Fc` + `restic` backup over `blob_dir/sha256` (never run concurrently with `gc-blobs`).

### Quick Operational Commands
```bash
# Generate the 0600 Ed25519 JWT signing key (keep off Postgres, e.g. in sops)
openssl genpkey -algorithm ED25519 -out /etc/lifecontext/oauth_ed25519.pem
chmod 600 /etc/lifecontext/oauth_ed25519.pem

# Optional: generate the 0600 AES-256-GCM master key for per-user IMAP email sources
# Back this key up off-DB (e.g. in sops/vault); losing it breaks decryption of stored IMAP credentials!
openssl rand -hex 32 > /etc/lifecontext/sources_key
chmod 600 /etc/lifecontext/sources_key
# Set LIFECONTEXT_SOURCES_KEY_FILE=/etc/lifecontext/sources_key in /etc/lifecontext/mcp.env
# and set `[sources] enabled = true` in /etc/lifecontext/mcp.toml.

# On existing databases upgrading to email sources, run migrations and apply the `ingest` grants:
cargo migrate
psql -d context -c "GRANT USAGE ON SCHEMA ingest TO lifecontext_mcp; GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp; GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp; GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;"

# Web Console (DB Content Preview, Auth, and optional email sources - requires Tailscale for Rauthy passkey login):
#   https://ctx.example.com

# Run pre-flight diagnostics (config, Ed25519/sources key perms, PG fail-closed RLS + ingest, blob_dir, Rauthy JWKS)
cargo mcp doctor        # or: lifecontext-mcp doctor

# Run locally / build release binary
cargo mcp serve
cargo build --release -p lifecontext-mcp

# Trigger a one-shot email sources sync (optionally scoped to one user or source UUID)
lifecontext-mcp sync-sources
lifecontext-mcp sync-sources --user alice

# Map or instantly disable a user in PostgreSQL `mcp.users` (no server restart needed)
psql -d context -c "INSERT INTO mcp.users (rauthy_sub, db_role) VALUES ('<rauthy-sub-uuid>', 'alice');"
psql -d context -c "UPDATE mcp.users SET enabled = FALSE WHERE db_role = 'alice';"

# Revoke a user's mobile refresh tokens (or use `REVOKE alice FROM lifecontext_mcp;` for DB-level cutoff)
lifecontext-mcp revoke --user alice

# Offline orphan blob GC (MUST connect as DB owner `context`, never `lifecontext_mcp`)
DATABASE_URL="postgresql://context:<pw>@127.0.0.1:5432/context" lifecontext-mcp gc-blobs
```

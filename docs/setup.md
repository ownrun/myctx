# Setup & Operations

This guide covers deploying `lifecontext` from scratch in ~5 minutes using stock **PostgreSQL 18**, the unified **`lifecontext`** binary (or Docker image), and any standard **OIDC identity provider** (Pocket ID, Authentik, Keycloak, Authelia, Rauthy, and others).

---

## 1. Choose a Deployment Path

- **Docker Compose (fastest):** Follow [deploy/compose/docker-compose.yml.example](../deploy/compose/docker-compose.yml.example) -- it mounts [docs/roles.sql](roles.sql) into `postgres:18`, builds [deploy/Dockerfile](../deploy/Dockerfile), and runs `migrate` + `bootstrap` from the same container image.
- **Single-Host Linux + `systemd` (zero DB passwords):** Follow Sections 2-6 below using Unix-socket `peer` auth.

---

## 2. PostgreSQL 18 Bootstrap (4 Static Roles)

`lifecontext` requires stock **PostgreSQL 18** with built-in `pg_trgm` and `unaccent` extensions (no third-party extensions or `shared_preload_libraries`). Users live in SQL tables (`context.users`), so you only ever create **4 static non-superuser cluster roles** (`context`, `lifecontext_mcp`, `lifecontext_user`, `lifecontext_vault`) once per cluster.

1. **Create the database, static roles, and extensions** (as superuser `postgres` or a managed-PG `CREATEROLE` admin):
   ```bash
   sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
   CREATE DATABASE context;
   \c context
   \i docs/roles.sql
   ALTER DATABASE context OWNER TO context;
   CREATE EXTENSION IF NOT EXISTS pg_trgm;
   CREATE EXTENSION IF NOT EXISTS unaccent;
   SQL
   ```
   *(For TCP/Docker/managed PG where `peer` auth is unavailable, also set strong random passwords on `context` and `lifecontext_mcp` via `ALTER ROLE ... PASSWORD '...'`.)*

2. **Optional `pg_ident.conf` for passwordless single-host `peer` auth:**
   If you run the `systemd` unit as OS user `lifecontext_mcp` (default in [deploy/systemd/lifecontext.service.example](../deploy/systemd/lifecontext.service.example)), plain `peer` auth works directly with `LIFECONTEXT_DB_URL=postgresql:///context?host=/run/postgresql`. If you prefer custom OS usernames (e.g. `lifecontext` and `lifecontext-admin`), copy the mappings from [deploy/systemd/pg_ident.conf.example](../deploy/systemd/pg_ident.conf.example).

3. **Apply schema migrations and verify** (as DB owner `context`, NEVER `lifecontext_mcp`):
   ```bash
   export DATABASE_URL="postgresql:///context?user=context&host=/run/postgresql"
   lifecontext migrate
   lifecontext check
   ```
   *(The single `lifecontext` binary serves both runtime commands (`serve`, `doctor`, `healthcheck`, `revoke`) and offline operator commands (`migrate`, `status`, `check`, `bootstrap`, `users`, `gc-blobs`). In Docker images, `lifecontext-mcp` is retained as a compatibility symlink to `lifecontext`.)*

---

## 3. Configure Your OIDC Provider & Server

1. **Register an OIDC client** in your identity provider with:
   - Redirect URI: `https://ctx.example.com/oauth/callback`
   - Grant type: `authorization_code` with PKCE `S256`
   - Scopes: `openid`, `profile`, `email`
   - ID token signing algorithm: `EdDSA`, `ES256`, or `RS256`

   Ready-to-adapt templates live under [deploy/idp/](../deploy/README.md):
   - [pocket-id.json.example](../deploy/idp/pocket-id.json.example)
   - [authentik-provider.json.example](../deploy/idp/authentik-provider.json.example)
   - [keycloak-client.json.example](../deploy/idp/keycloak-client.json.example)
   - [authelia-client.yml.example](../deploy/idp/authelia-client.yml.example)
   - [rauthy-client.json.example](../deploy/idp/rauthy-client.json.example)

2. **Create `/etc/lifecontext/config.toml` and `/etc/lifecontext/lifecontext.env`:**
   - Start from [deploy/config/config.minimal.toml.example](../deploy/config/config.minimal.toml.example) (or [deploy/config/config.full.toml.example](../deploy/config/config.full.toml.example) for all knobs, or [deploy/config/multi-provider.toml.example](../deploy/config/multi-provider.toml.example) for multiple OIDC providers) and set `server.public_base_url` + `[auth.oidc]` (or `[[auth.oidc.providers]]`).
   - Copy [deploy/config/lifecontext.env.example](../deploy/config/lifecontext.env.example) to `/etc/lifecontext/lifecontext.env` (`chmod 0600`, owned by `lifecontext_mcp`) and set `LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml`.
   - **Legacy config fallback:** `LIFECONTEXT_MCP_CONFIG` and `/etc/lifecontext/mcp.toml` remain supported as deprecated fallbacks (with a startup warning) when `LIFECONTEXT_CONFIG` and `/etc/lifecontext/config.toml` are not set.
   - **JWT signing key:** No manual `openssl` step is required. When `LIFECONTEXT_OAUTH_SIGNING_KEY(_FILE)` is omitted, `lifecontext serve` auto-generates a `0600` PKCS#8 Ed25519 key at `<server.state_dir>/oauth_ed25519.pem` on first boot.
   - **Confidential OIDC clients (Authentik, Keycloak, Authelia, Google):** Put each client secret in a `0600` file and set `LIFECONTEXT_OIDC_CLIENT_SECRET_FILE` (single provider) or `LIFECONTEXT_OIDC_CLIENT_SECRET_<UPPER_ID>_FILE` (multi-provider) in `lifecontext.env` (never in TOML).
   - **Multiple OIDC providers (`[[auth.oidc.providers]]`):** When more than one provider is configured, `/oauth/authorize`, `/login`, and `/invite/<token>` present a provider chooser (or accept `?provider=<id>`), and the Web Console fetches `GET /api/auth/providers` to render one sign-in button per provider. Server-side OAuth `state` binds each flow strictly to its chosen `provider_id` (RFC 9207 mix-up protection). Existing users can link a second provider anytime by redeeming a re-link `/invite/<token>` link.

3. **Put HTTPS in front of `:8090`:**
   Use [deploy/proxy/caddy-local.Caddyfile.example](../deploy/proxy/caddy-local.Caddyfile.example) for a single host or [deploy/proxy/caddy-vps-tailscale.Caddyfile.example](../deploy/proxy/caddy-vps-tailscale.Caddyfile.example) for a public VPS -> Tailscale -> homelab split edge. If you enable proxy access logs, always redact `/f/*`, `/u/*`, `/invite/*`, and `/oauth/callback?code=...`.

---

## 4. Bootstrap Day-1 Admin & Start the Server

1. **Create the first admin user and one-time invite link** (offline, as DB owner `context`):
   ```bash
   lifecontext bootstrap \
     --database-url "postgresql:///context?user=context&host=/run/postgresql" \
     --username alice \
     --display-name "Alice" \
     --public-base-url https://ctx.example.com
   ```
   This creates `alice` (`is_admin = TRUE`, `can_access_vault = TRUE`) and prints a single-use URL (`https://ctx.example.com/invite/<token>`, default 15-minute TTL).

2. **Start `lifecontext.service` and run diagnostics:**
   ```bash
   sudo systemctl enable --now lifecontext.service
   sudo -u lifecontext_mcp sh -c 'set -a && . /etc/lifecontext/lifecontext.env && set +a && lifecontext doctor'
   ```
   `doctor` runs a read-only 5-point check: config & key permissions, PostgreSQL 4-role + empty-GUC fail-closed RLS, `blob_dir`, OIDC Discovery & JWKS reachability, and OAuth broker wiring.

3. **Claim your admin account:**
   Open the printed `/invite/<token>` link in your browser, confirm the prompt, and sign in with your OIDC provider. Your `(issuer, subject)` identity is bound to `alice` and you land signed into the Web Console (`https://ctx.example.com`).

---

## 5. Onboard Family Members & Manage Users

### Web Console (`Settings -> People`)

Signed-in admins see **`Settings -> People`** (enabled by default via `[admin] web_ui_enabled = true`):

- **Add & Invite Person:** Choose a lowercase `username` slug (e.g. `bob`, `kid1`), optional display name, `Vault access` toggle (OFF by default for kids/restricted users), `Admin` toggle, optional starter circles you own (e.g. `family`), and invite TTL (`1h`, `24h`, `7d`). Each account is keyed by an immutable UUIDv7 `user_id`, so usernames can be renamed later without invalidating sessions, ACLs, or encrypted sources. Send the one-time `/invite/<tok>` link out-of-band; the invitee clicks it, signs into your OIDC provider, and is immediately onboarded with zero SQL or `sub` copy-pasting.
- **Instant capability & revocation controls:** Rename a user, toggle `Vault access` (`<1ms` effect), disable/re-enable an account, click **"Sign out everywhere"** (bumps `tokens_valid_after` and revokes active refresh tokens persistently across restarts), issue a fresh re-link invite, or unlink an old OIDC identity when migrating IdPs.
- **Iron Admin protection:** No admin can demote, disable, rename, or unlink a co-admin, and the last enabled admin can never be demoted or disabled.

### Optional Per-Provider Auto-Registration (JIT Provisioning)

By default (`auto_provision = false`), unknown OIDC identities are denied with HTTP 403 until an admin invites them via `/invite/<token>`. On trusted providers (for example a private family IdP or a Google Workspace domain), you can opt in per provider:

- `auto_provision = true`: creates a new non-admin user (`is_admin = false` always) on first verified login, deriving a sanitized unique username slug (appending `_2`, `_3`, ... on collision).
- `allowed_email_domains` / `allowed_emails`: restrict auto-registration to specific domains or exact addresses (leave both empty only on closed private IdPs).
- `require_email_verified = true` (default): rejects ID tokens without `email_verified = true`.
- `auto_provision_vault = false` (default): controls whether newly provisioned users receive `can_access_vault`.
- `auto_provision_circles = ["family"]`: active starter circles newly provisioned users automatically join with `write` role.
- **Disabled accounts always fail closed:** If an already-linked `(issuer, subject)` belongs to a disabled user, login is rejected with HTTP 403 and never creates a duplicate account.

### Offline CLI Administration (Optional / High-Paranoia Mode)

Set `[admin] web_ui_enabled = false` in `config.toml` to hide `/api/admin/*` completely and manage users solely via the offline `context` owner CLI:

```bash
export DATABASE_URL="postgresql:///context?user=context&host=/run/postgresql"

lifecontext users list
lifecontext users add bob --display-name "Bob" --vault
lifecontext users invite bob --circle family --ttl-hours 24 --public-base-url https://ctx.example.com
lifecontext users update kid1 --vault false
lifecontext users update bob --rename robert
lifecontext users revoke-sessions bob    # or --all
lifecontext users disable bob
lifecontext users enable bob
```

---

## 6. Connect AI Clients (`/mcp`)

All AI clients connect over HTTPS **Streamable HTTP MCP** at `https://ctx.example.com/mcp` using OAuth 2.1 + PKCE + Dynamic Client Registration (zero local DB passwords or `psql` required).

### Claude Code
```bash
claude mcp add --transport http lifecontext https://ctx.example.com/mcp
```
Run `/mcp` in Claude Code to complete the one-time browser OIDC login.

### Codex CLI
```bash
codex mcp add lifecontext --url https://ctx.example.com/mcp
```

### Claude iOS / Web, Grok iOS / Web, ChatGPT, Gemini & Antigravity
Add a custom remote MCP connector pointing at:
```text
https://ctx.example.com/mcp
```
Built-in `auth.allowed_origins` and DCR allowlists cover these clients out of the box; sign in through your OIDC provider when prompted.

### Agent Instructions & Smoke Check
The server automatically sends concise usage instructions during MCP `initialize`, and [AGENTS.md](../AGENTS.md) provides the full MCP agent guide. Verify your connection by asking your assistant:

> *"Orient yourself in lifecontext and tell me what spaces, circles, and tags I have."*

---

## 7. Operations, Backups & Optional Features

### Single-DB Atomic Backups
Because users, OIDC identities, invites, circles, items, secrets, files, and audit logs all live inside the `context` database, a single `pg_dump -Fc` plus `restic` over `<blob_dir>/sha256` is a complete, zero-lock backup ([deploy/scripts/backup.sh](../deploy/scripts/backup.sh)):

```bash
# Restore onto a fresh PostgreSQL 18 host:
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
CREATE DATABASE context;
\c context
\i docs/roles.sql
ALTER DATABASE context OWNER TO context;
SQL
sudo -u postgres pg_restore -d context --no-owner --role=context context.dump
```

Schedule [deploy/scripts/backup.sh](../deploy/scripts/backup.sh) and offline orphan blob cleanup (`lifecontext gc-blobs`, run as `context`) on separate timers so they never overlap.

### Optional Per-User IMAP Email Sources
1. Generate an off-DB 32-byte AES-256-GCM master key (never auto-generated; back it up in your secret store!):
   ```bash
   openssl rand -hex 32 > /etc/lifecontext/sources_key && chmod 600 /etc/lifecontext/sources_key
   ```
2. Set `LIFECONTEXT_SOURCES_KEY_FILE=/etc/lifecontext/sources_key` in `/etc/lifecontext/lifecontext.env` and `[sources] enabled = true` in `/etc/lifecontext/config.toml`.
3. Users add/manage their own IMAP accounts in Web Console **`Settings -> Connectors`** (or operators can provision via `lifecontext upsert-source --password-stdin` and trigger syncs via `lifecontext sync-sources`).

### Revoking Sessions
```bash
# Using the runtime proxy config (`/etc/lifecontext/lifecontext.env` + `/etc/lifecontext/config.toml`):
sudo -u lifecontext_mcp sh -c 'set -a && . /etc/lifecontext/lifecontext.env && set +a && lifecontext revoke --user alice'
sudo -u lifecontext_mcp sh -c 'set -a && . /etc/lifecontext/lifecontext.env && set +a && lifecontext revoke --all'
```

### Upgrading from v2026.12.15
1. **Apply static roles** (idempotent, as superuser `postgres`):
   ```bash
   sudo -u postgres psql -d context -v ON_ERROR_STOP=1 -f docs/roles.sql
   ```
2. **Run schema migrations** (as DB owner `context`):
   ```bash
   export DATABASE_URL="postgresql:///context?user=context&host=/run/postgresql"
   lifecontext migrate
   ```
   Migration 12 backfills existing users into `context.users` with immutable UUIDv7 `id`s and `is_admin = FALSE`, migrates ACL/session/source ownership to `user_id` (preserving legacy `ingest.sources.aad_owner` values verbatim for zero-reencryption credential continuity), and records existing OIDC subjects under a `'__legacy__'` placeholder issuer.
3. **Promote your first administrator** (do not run `bootstrap` for an already-backfilled user):
   ```bash
   lifecontext users update <username> --admin true
   ```
4. **Update `/etc/lifecontext/config.toml`** (existing `/etc/lifecontext/mcp.toml` and `LIFECONTEXT_MCP_CONFIG` still load as deprecated fallbacks) to `[auth.oidc]` (`issuer`, `client_id`, and optional `internal_url` / `forward_public_host`), then restart `lifecontext.service`:
   ```bash
   sudo systemctl restart lifecontext.service
   ```
   On startup after OIDC Discovery, `lifecontext serve` automatically binds `'__legacy__'` identities to your canonical OIDC `issuer`.
5. **Verify the upgraded deployment:**
   ```bash
   sudo -u lifecontext_mcp sh -c 'set -a && . /etc/lifecontext/lifecontext.env && set +a && lifecontext doctor'
   ```

### Local Development & SQL Test Suite
Contributors running from a source checkout can use the Cargo aliases in `.cargo/config.toml`:
```bash
cp .env.example .env            # point DATABASE_URL at local `context` owner role
cargo migrate                   # apply pending sqlx migrations
cargo db-check                  # verify schema and static 4-role setup
cargo doctor                    # run 5-point server diagnostics
cargo serve                     # run server locally

# Run transactional SQL test suites (each wraps in BEGIN ... ROLLBACK):
for f in tests/*.sql docs/smoke_test.sql; do
  psql -d context -v ON_ERROR_STOP=1 < "$f"
done
```

# RFC 0003: SQL-Managed Users, Generic OIDC Discovery, Passwordless Deploy, and Self-Service Admin UI

- **RFC:** 0003
- **Status:** Implemented (see [RFC 0007](0007-external-as-and-scoped-auth.md))
- **Date:** 2026-12-14
- **Applies to:** `lifecontext` (PostgreSQL 18 migration `20261214000003_sql_users_and_admin.sql`, [roles.sql](../../crates/lifecontext/sql/roles.sql), the workspace crates, Svelte Console UI, `deploy/`, CI, and user-facing docs)
- **Supersedes:** Per-user PostgreSQL login roles, `mcp.users`, hardcoded Rauthy OIDC endpoints, and direct per-user `psql` access from RFC 0001 and `migrations/20261213000003_mcp_users.sql` (while preserving 100% of RFC 0002 circles/item ACLs, `context.items.space`, `context.whoami()`, `context.item_links`, tamper-proof audit logs, and existing live data)
- **Implementation Note:** The shipped Migration 12 (`20261214000003_sql_users_and_admin.sql`) uses immutable `user_id` (`UUIDv7`) primary/foreign keys and the `lifecontext.user_id` GUC with renameable usernames and zero-reencryption `ingest.sources.aad_owner`; see **Section 10** for the final contract where earlier draft prose references `lifecontext.user`.

---

## 1. Motivation & Design Goals

RFC 0002 eliminated superuser DDL for shared circles (`context.circles`, `context.circle_members`, `context.item_members`, `context.item_circles`). However, user accounts themselves still depend on cluster-global PostgreSQL roles (`CREATE ROLE alice ...`), a single-IdP `mcp.users(rauthy_sub, db_role)` mapping table, and hardcoded Rauthy OIDC paths. In real self-hosted operation, this creates five structural problems:

1. **Cluster-global per-user DDL and password sprawl:** Adding a household member or toggling vault access requires superuser SQL (`docs/roles.sql:7-66,113-114`), discovering the user's OIDC `sub` out-of-band, and editing `mcp.users` via `psql`. Backups must run `pg_dumpall --roles-only` alongside `pg_dump -Fc` (`deploy/scripts/backup.sh:42-46`), breaking atomic single-DB restores and managed PostgreSQL compatibility (RDS, Cloud SQL, Neon, CloudNativePG).
2. **Hardcoded Rauthy lock-in:** Despite `deploy/README.md:25,33` claiming generic OIDC support, the broker hardcodes Rauthy paths (`{issuer}/oidc/authorize`, `/auth/v1/oidc/certs`, `/auth/v1/oidc/token` in `crates/lifecontext-oauth/src/broker.rs:606,843,886,1005-1006,1669,1837`), `Algorithm::EdDSA` only (`broker.rs:916,930`), public PKCE without optional `client_secret` (`broker.rs:1849-1855`), and `mcp.users.rauthy_sub` with no `issuer` column (`migrations/20261213000003_mcp_users.sql:6`).
3. **Split CLIs and missing container migrations:** `crates/lifecontext/src/main.rs` only runs `migrate`/`status`/`check`, while `deploy/Dockerfile:30-35` only builds and ships `lifecontext-mcp` -- container users cannot run migrations from the shipped image.
4. **No self-service onboarding or admin UI:** Unmapped OIDC users hit a dead-end `"User is not authorized for lifecontext."` (`broker.rs:1922-1931`), and the Web Console (`crates/lifecontext-console/src/routes.rs:157-293`, `ui/src/App.svelte:2454-2521`) has no user management, invite flow, or persistent "sign out everywhere" kill-switch (current `revoked_web_sessions` in `broker.rs:299,780-800` is in-memory only).
5. **Documentation drift:** `README.md`, `docs/architecture.md`, and `docs/setup.md` still describe direct `psql` end-user workflows and obsolete `space_*` roles.

### Goals

- **Zero per-user PostgreSQL roles or passwords:** Exactly 4 static non-superuser cluster roles forever (`context`, `lifecontext_mcp`, `lifecontext_user`, `lifecontext_vault`), authenticated passwordlessly via Unix-socket `peer` auth on single-host `systemd` (with mTLS and `*_FILE` SCRAM fallback for containers/managed PG).
- **Zero regression in PostgreSQL defense-in-depth:** Retain ZERO `USAGE` on `context` AND `vault` schemas for `lifecontext_mcp`, fail-closed PostgreSQL 18 RLS on every `context.*` and `vault.*` table, plan-time `42501` denial on `vault.*` for non-vault users, tamper-proof append-only `context.audit_log` and `vault.secret_versions`, and Iron Ownership + Iron Admin rules enforced in the database.
- **Portable open-source OIDC:** Standard OIDC Discovery (`/.well-known/openid-configuration`), `EdDSA`/`ES256`/`RS256` JWKS verification, optional confidential `client_secret`, and `(issuer, subject)` identity binding decoupled from immutable `user_id` (UUIDv7) with renameable lowercase `username` slugs.
- **Single-DB backups & 5-minute self-hosting:** `pg_dump -Fc -d context` becomes a 100% self-contained snapshot of all users, identities, invites, circles, items, secrets, and files; auto-generated `0600` Ed25519 JWT signing key on first boot; Docker Compose + IdP templates; single production binary with `migrate`, `bootstrap`, and `users` subcommands; Web Console `Settings -> People` admin UI with double-CSRF-protected `/invite/<tok>` onboarding.

### Explicit Non-Goals

- **Direct per-user `psql` access** is intentionally retired. All end-user and AI-agent access goes through HTTPS `/mcp` (Streamable HTTP MCP + OAuth 2.1 + PKCE + DCR) and the Web Console. Operator break-glass remains local `peer`-authenticated `psql` as the offline `context` owner role.
- **Stdio MCP transport** is intentionally NOT added; local CLI agents (Claude Code, Codex) already connect natively over Streamable HTTP MCP with zero local DB credentials.
- **Ultra-restricted 1-role managed Postgres hosts** (e.g. tiers where a second non-owner role cannot be created) are unsupported by design because separating `context` (table/trigger owner) from runtime roles is required for RLS enforcement and tamper-proof audit logs.
- **Ungated "first visitor becomes admin"** on a public HTTP URL is explicitly rejected; Day-1 admin bootstrap always requires an operator-issued CLI invite token (`lifecontext-mcp bootstrap`) or explicit CLI user creation.

---

## 2. Architectural Decision & Security Model

### 2.1 Chosen Architecture: Hardened Option A2 + Belt-and-Suspenders RLS

Users move from cluster-global `pg_roles` into SQL tables (`context.users`, `mcp.user_identities`, `mcp.user_invites`). Every user-scoped database transaction runs inside `DbPools::with_user_tx`, which atomically verifies `mcp.users_ro.enabled = TRUE` and sets TWO transaction-local (`is_local = true`) parameters in a single round-trip:

1. `set_config('role', CASE WHEN u.can_access_vault THEN 'lifecontext_vault' ELSE 'lifecontext_user' END, true)` -- selects one of two static `NOLOGIN` capability roles.
2. `set_config('lifecontext.user_id', u.user_id::text, true)` -- drives fail-closed PostgreSQL RLS (`context.acting_user_id()` / `context.acting_user()`), row ownership, audit attribution, and `SECURITY DEFINER` admin/ACL helpers.

```mermaid
flowchart LR
    Client["Browser / MCP Client"] -->|OIDC / Bearer JWT / Session Cookie| App["lifecontext-mcp serve"]
    App -->|Unix socket peer / mTLS / SCRAM| Proxy["PG Role: lifecontext_mcp\n(LOGIN NOINHERIT NOBYPASSRLS\nZERO context/vault USAGE)"]
    Proxy -->|main_pool: mcp.* incl. mcp.users_ro + ingest.*| SysTables["mcp.* / ingest.*"]
    Proxy -->|with_user_tx: can_access_vault = FALSE| UserRole["PG Role: lifecontext_user\n(NOLOGIN; context.* only; 0 vault grants)"]
    Proxy -->|with_user_tx: can_access_vault = TRUE| VaultRole["PG Role: lifecontext_vault\n(NOLOGIN; inherits lifecontext_user + vault.*)"]
    UserRole -->|lifecontext.user_id GUC| RLS["Fail-Closed PG 18 RLS\n+ Iron Ownership / Iron Admin"]
    VaultRole -->|lifecontext.user_id GUC| RLS
    Owner["Offline CLI: migrate / gc-blobs / bootstrap / users"] -->|peer auth| ContextRole["PG Role: context\n(Schema/Table/Trigger Owner)"]
```

### 2.2 Why 2 Static Capability Roles + Belt-and-Suspenders RLS Wins

| Threat / Property | Hardened A2 (Chosen: 4 static roles + GUC RLS + Vault RLS) | Single App Role (3 static roles, GUC RLS only) | Per-User `NOLOGIN` PG Roles | Pure App-Layer Auth (No RLS) |
| --- | --- | --- | --- | --- |
| App query bug / IDOR / history-cutoff bug | Blocked by PG RLS & triggers | Blocked by PG RLS & triggers | Blocked by PG RLS & triggers | Critical cross-user leak |
| Accidental query on `main_pool()` | Hard `42501` (`lifecontext_mcp` has 0 `context`/`vault` schema `USAGE`) | Hard `42501` | Hard `42501` | Critical leak |
| Non-vault user touches `vault.*` (or future `vault` table missing RLS) | Plan-time `42501` (`lifecontext_user` has 0 `vault` grants) AND RLS `my_can_access_vault()` | Relies solely on RLS | Plan-time `42501` | App check only |
| Existing 46 Rust `has_schema_privilege` / `has_table_privilege` vault checks | Keep working verbatim in Phase 1 | Break immediately (must rewrite all 46 sites at once) | Keep working | Break |
| Full process RCE: tamper-proof `audit_log` & `secret_versions`, no hard `DELETE` | Preserved (`context` is offline owner) | Preserved | Preserved (worse if `CREATEROLE` granted) | Weak |
| Runtime user add / disable / vault toggle / Console People UI | Zero DDL, `<1ms`, `SECURITY DEFINER` RPCs | Zero DDL | Requires `CREATEROLE` or SSH CLI | Zero DDL |
| Single-DB `pg_dump -Fc` & managed PG (RDS/CNPG/Neon) | 100% self-contained | 100% self-contained | Needs `pg_dumpall --roles-only` + `CREATEROLE` | Self-contained |

### 2.3 Security Invariants Preserved & Hardened

1. **Zero schema `USAGE` firewall on `lifecontext_mcp`:** `lifecontext_mcp` retains **ZERO `USAGE` on BOTH schema `context` AND schema `vault`** (preserving `crates/lifecontext-core/src/db.rs:257-261` and `tests/04_mcp_proxy_role.sql:91-93` 100% intact). User authentication metadata is exposed to `lifecontext_mcp` exclusively via a `context`-owned read-only view `mcp.users_ro` (default `security_invoker = false`, `SELECT` ONLY). Even if a future `context.*` function forgets `REVOKE FROM PUBLIC`, `lifecontext_mcp` cannot invoke it on `main_pool()`.
2. **Fail-closed empty/invalid GUC:** After transaction rollback or `RESET ALL`, PostgreSQL returns empty string `''` (not `NULL`) for a custom GUC (`lifecontext.user_id`). `context.acting_user_id()` parses `current_setting('lifecontext.user_id', true)` into a `UUID` (returning `NULL` on empty/malformed UUID) and NEVER falls back to `current_user` or `session_user`. `context.acting_user()` resolves `acting_user_id()` to `username` only when `enabled = TRUE`. When unset, invalid, or disabled, `context.user_directory` and every RLS `SELECT` return 0 rows and every non-owner write fails closed (`42501`).
3. **Keep BOTH `RESET ROLE` and `RESET ALL` in pool `after_release`:** In PostgreSQL, `RESET ALL` does NOT reset `ROLE`. `crates/lifecontext-core/src/db.rs:87-117` MUST retain both statements (never `DISCARD ALL`, which breaks `sqlx` prepared statement caching).
4. **`SELECT`-only identity & invite tables for `lifecontext_mcp`:** `lifecontext_mcp` holds `SELECT` ONLY (zero `INSERT`/`UPDATE`/`DELETE`) on `mcp.users_ro`, `mcp.user_identities`, and `mcp.user_invites`. All runtime user/invite/identity mutations pass through narrow, audited, `context`-owned `SECURITY DEFINER` RPCs (`context.admin_*`, `context.revoke_user_sessions`, `mcp.redeem_invite`, `mcp.touch_identity_login`, `mcp.bind_legacy_issuer`, `mcp.provision_oidc_user`).
5. **Immutable `user_id` (UUIDv7) with safe `username` renames:** `context.users.id UUID PRIMARY KEY DEFAULT uuidv7()` is strictly immutable (`23514`/`user_id_immutable`), while `username` can be renamed cleanly via `context.admin_update_user(..., p_new_username => ...)` or `lifecontext-mcp users update --rename` without invalidating active JWTs/sessions, breaking `item_members`/`circle_members`/`user_identities`/`refresh_tokens`, or re-encrypting `ingest.sources` (see Section 10). Offboarding uses `enabled = FALSE`.
6. **Race-free bidirectional `users <-> circles` namespace isolation:** Both `trg_users_before_write` and `trg_circles_before_write` are `SECURITY DEFINER` and acquire a shared per-name transaction advisory lock (`pg_advisory_xact_lock(hashtextextended(name, 7101))`) before checking cross-table collisions, eliminating `READ COMMITTED` TOCTOU races.
7. **Persistent `<1ms` revocation ("sign out everywhere"):** `context.users.tokens_valid_after TIMESTAMPTZ` (stored truncated to second precision via `date_trunc('second', now())`) is checked against JWT `iat` (`claims.iat <= tokens_valid_after.timestamp()`) on every Bearer JWT and web session cookie verification (closing the in-memory-only `revoked_web_sessions` restart gap at `broker.rs:299,780-800`), alongside atomic `mcp.refresh_tokens` revocation and live `enabled = TRUE` checks across all 5 surfaces (`/mcp`, Console, OAuth refresh, `/f/*` & `/u/*`, and background IMAP sync).

---

## 3. Database Schema, Migration & Roles (Phase 1 DB Contract)

### 3.1 `sqlx` Immutability Rule & Migration Ordering

- **CRITICAL RULE:** NEVER modify any of the 10 existing applied migrations (`migrations/20261213000001_init.sql` through `migrations/20261214000001_email_triage.sql`). Editing applied files breaks `_sqlx_migrations` SHA-384 checksums on existing deployments.
- All schema, backfill, trigger, RLS, RPC, and grant changes land in one new transactional migration:
  - **`migrations/20261214000003_sql_users_and_admin.sql`**
- **Bootstrap ordering (`roles.sql -> migrate` standard; `migrate -> roles.sql` also supported):**
  - `docs/roles.sql` creates ONLY the 4 static cluster roles, role memberships, dynamic `CONNECT` on `current_database()`, and proxy session defaults (zero references to `context.*` tables). Run `docs/roles.sql` BEFORE `lifecontext migrate` on fresh clusters (including `docker-entrypoint-initdb.d/`, managed PG, and CI).
  - Migration `20261214000003` defines `context.grant_static_roles()` (`SECURITY DEFINER`, owned by `context`, `REVOKE ALL FROM PUBLIC`) and calls it at the end of the migration whenever `lifecontext_mcp`, `lifecontext_user`, and `lifecontext_vault` exist in `pg_roles`.
  - `docs/roles.sql` ends with a conditional block checking BOTH `to_regprocedure('context.grant_static_roles()') IS NOT NULL` AND `has_function_privilege('context.grant_static_roles()', 'EXECUTE')`: when run by superuser `postgres` or `context` after `migrate`, it applies all object grants immediately; if run after `migrate` by a non-superuser managed-PG `CREATEROLE` admin, it emits a `NOTICE` instructing the operator to run `SELECT context.grant_static_roles();` as `context` (or run `docs/roles.sql` before `migrate` as recommended).

### 3.2 Static 4-Role Cluster Bootstrap (`docs/roles.sql`) & Migration-Owned Object Grants

`docs/roles.sql` shrinks from 120 lines of per-user DDL to a static, idempotent 4-role cluster bootstrap (zero per-user roles, zero `space_*` roles, zero starter circle inserts, works on any database name):

```sql
-- Static 4-role cluster bootstrap for lifecontext (PostgreSQL 18).
-- Run once per cluster as a role with CREATEROLE (e.g. postgres or managed PG admin)
-- connected to the target database (default: context).
-- Recommended order: run this file BEFORE `lifecontext migrate`.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'context') THEN
    CREATE ROLE context LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    CREATE ROLE lifecontext_user NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    CREATE ROLE lifecontext_vault NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    CREATE ROLE lifecontext_mcp
      LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS CONNECTION LIMIT 20;
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO lifecontext_mcp', current_database());
END $$;

-- Capability inheritance: lifecontext_vault inherits lifecontext_user (cannot SET role downward).
GRANT lifecontext_user TO lifecontext_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Runtime proxy can SET LOCAL ROLE to either capability role, with NOINHERIT.
GRANT lifecontext_user  TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT lifecontext_vault TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Public schema hardening
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Session defaults on proxy role (ALTER ROLE SET does not fire on SET LOCAL ROLE)
ALTER ROLE lifecontext_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE lifecontext_mcp SET statement_timeout = '10s';
ALTER ROLE lifecontext_mcp SET lock_timeout = '2s';
ALTER ROLE lifecontext_mcp SET idle_in_transaction_session_timeout = '30s';

-- Apply object grants immediately if migrations already ran and caller can execute grant_static_roles()
DO $$
BEGIN
  IF to_regprocedure('context.grant_static_roles()') IS NOT NULL THEN
    IF pg_catalog.has_function_privilege('context.grant_static_roles()', 'EXECUTE') THEN
      PERFORM context.grant_static_roles();
    ELSE
      RAISE NOTICE 'Run SELECT context.grant_static_roles(); as role context to apply object grants.';
    END IF;
  END IF;
END $$;
```

**Managed PostgreSQL note (PG 16+):** Because `context.grant_static_roles()` executes inside migrations as table owner `context`, no superuser is required for object grants on RDS, Cloud SQL, Azure, Neon, or CloudNativePG.

#### Default-Privilege Hardening & Object Grants Applied by `context.grant_static_roles()`

Migration `20261214000003` explicitly hardens `PUBLIC` function execute defaults:

```sql
REVOKE ALL ON FUNCTION
  context.acting_role(),
  context.acting_user(),
  context.whoami(),
  context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER)
FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA context REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA vault   REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE context IN SCHEMA mcp     REVOKE ALL ON FUNCTIONS FROM PUBLIC;
```

| Target Role | Exact Object Privileges | Explicitly Denied (Verified by `boot_self_check`) |
| --- | --- | --- |
| `lifecontext_mcp` | `USAGE` on `mcp`, `ingest`; `SELECT` ONLY on `mcp.users_ro`, `mcp.user_identities`, `mcp.user_invites`; `SELECT, INSERT, UPDATE, DELETE` on `mcp.refresh_tokens`, `mcp.oauth_clients`, `ingest.sources`, `ingest.imap_cursors`; `SELECT, INSERT` on `ingest.audit_log`; `SELECT, INSERT, DELETE` on `ingest.email_triage`; `EXECUTE` on `mcp.bind_legacy_issuer(TEXT)`, `mcp.touch_identity_login(TEXT, TEXT, TEXT)`, `mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT)` | ZERO `USAGE` on `context` AND ZERO `USAGE` on `vault`; ZERO write grants on `mcp.users_ro`, `mcp.user_identities`, `mcp.user_invites`; ZERO `UPDATE`/`DELETE` on `ingest.audit_log`; ZERO `UPDATE` on `ingest.email_triage` |
| `lifecontext_user` | `USAGE` on `context`; `SELECT, INSERT, UPDATE` on `context.items`, `context.circles`; `SELECT, INSERT, UPDATE, DELETE` on `context.circle_members`, `context.item_members`, `context.item_circles`, `context.item_links`; `SELECT` ONLY on `context.audit_log`, `context.active_items`, `context.catalog`, `context.expiring_soon`, `context.recent_changes`, `context.item_versions`; `EXECUTE` on caller-scoped `context.*` functions (`acting_user`, `acting_role`, `my_can_access_vault`, `my_is_admin`, `user_exists`, `whoami`, `my_circles`, `search`, `role_rank`, `my_circle_*`, `my_item_*`, `my_secret_from_version`, `item_current_space`), `context.revoke_user_sessions(TEXT)`, and `context.admin_*` RPCs | ZERO `USAGE` on `vault`, `mcp`, `ingest`; ZERO direct table grants on `context.users`; ZERO `DELETE` on `context.items`, `context.circles`, `context.audit_log`; ZERO `EXECUTE` on internal `context._*_for_role` or `mcp.*` functions |
| `lifecontext_vault` | Inherits all `lifecontext_user` grants via `WITH INHERIT TRUE, SET FALSE`, PLUS: `USAGE` on `vault`; `SELECT, INSERT, UPDATE` on `vault.secrets`, `vault.files`; `SELECT` ONLY on `vault.active_files`, `vault.secret_versions`; `EXECUTE` on `vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[])` | ZERO `USAGE` on `mcp`, `ingest`; ZERO direct table grants on `context.users`; ZERO `DELETE` on `vault.secrets`, `vault.files`, `vault.secret_versions` |

### 3.3 New Tables, `mcp.users_ro` View & `mcp.refresh_tokens` Evolution

#### `context.users` & Read-Only Proxy View `mcp.users_ro`

```sql
CREATE TABLE context.users (
  username           TEXT PRIMARY KEY CHECK (
                       username ~ '^[a-z][a-z0-9_]*$'
                       AND char_length(username) <= 63
                       AND username NOT LIKE 'space_%'
                       AND username NOT LIKE 'pg_%'
                       AND username NOT IN (
                         'postgres', 'context', 'lifecontext_mcp',
                         'lifecontext_user', 'lifecontext_vault', 'public'
                       )
                     ),
  display_name       TEXT NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 120),
  can_access_vault   BOOLEAN NOT NULL DEFAULT FALSE,
  is_admin           BOOLEAN NOT NULL DEFAULT FALSE,
  enabled            BOOLEAN NOT NULL DEFAULT TRUE,
  tokens_valid_after TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_context_users_enabled ON context.users (username) WHERE enabled;
CREATE INDEX idx_context_users_admins  ON context.users (username) WHERE is_admin AND enabled;

REVOKE ALL ON TABLE context.users FROM PUBLIC;

-- Read-only view owned by `context` (default security_invoker = false) so `lifecontext_mcp`
-- can read auth/capability metadata in 1 RTT with ZERO USAGE on schema `context`.
CREATE OR REPLACE VIEW mcp.users_ro AS
SELECT
  username,
  display_name,
  can_access_vault,
  is_admin,
  enabled,
  tokens_valid_after
FROM context.users;

REVOKE ALL ON TABLE mcp.users_ro FROM PUBLIC;
```

- `tokens_valid_after` is nullable (`NULL` = no cutoff) so it maps directly to `Option<DateTime<Utc>>` in Rust/`sqlx` without PostgreSQL `'-infinity'` decode errors.

#### `mcp.user_identities`

```sql
CREATE TABLE mcp.user_identities (
  issuer        TEXT NOT NULL CHECK (btrim(issuer) <> '' AND issuer = btrim(issuer)),
  subject       TEXT NOT NULL CHECK (btrim(subject) <> '' AND subject = btrim(subject)),
  username      TEXT NOT NULL REFERENCES context.users(username) ON DELETE RESTRICT,
  email         TEXT NOT NULL DEFAULT '' CHECK (char_length(email) <= 320),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ,
  PRIMARY KEY (issuer, subject)
);

CREATE INDEX idx_mcp_user_identities_username ON mcp.user_identities (username);

REVOKE ALL ON TABLE mcp.user_identities FROM PUBLIC;
```

- Supports N external identities per `username` (enabling zero-downtime IdP migration without touching items, circles, ACLs, audit logs, or `ingest.sources` AES-256-GCM AAD).
- Login lookup strictly matches `(issuer, subject)`. Never auto-link by email or `preferred_username`.

#### `mcp.user_invites`

```sql
CREATE TABLE mcp.user_invites (
  token_hash      BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  id              UUID NOT NULL UNIQUE DEFAULT uuidv7(),
  username        TEXT NOT NULL REFERENCES context.users(username) ON DELETE RESTRICT,
  created_by      TEXT NOT NULL CHECK (btrim(created_by) <> ''),
  starter_circles TEXT[] NOT NULL DEFAULT '{}',
  expires_at      TIMESTAMPTZ NOT NULL,
  redeemed_at     TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (redeemed_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX idx_mcp_user_invites_username
  ON mcp.user_invites (username)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

CREATE INDEX idx_mcp_user_invites_expires
  ON mcp.user_invites (expires_at)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;

REVOKE ALL ON TABLE mcp.user_invites FROM PUBLIC;
```

- `token_hash` is the 32-byte SHA-256 digest of a 256-bit random URL-safe token (`generate_random_token()`). The raw token is returned once on creation and never stored.
- `id UUID` is the opaque public handle returned to the Admin UI for revoking pending invites (`DELETE /api/admin/invites/{id}`) without ever exposing `token_hash`.

#### `mcp.refresh_tokens` Evolution

```sql
ALTER TABLE mcp.refresh_tokens RENAME COLUMN rauthy_sub TO oidc_subject;
ALTER TABLE mcp.refresh_tokens RENAME COLUMN db_role    TO username;
ALTER TABLE mcp.refresh_tokens
  ADD COLUMN oidc_issuer TEXT NOT NULL DEFAULT '__legacy__'
  CHECK (btrim(oidc_issuer) <> '' AND oidc_issuer = btrim(oidc_issuer));

-- After backfill of context.users (and pruning any malformed legacy rows not matching valid username format):
ALTER TABLE mcp.refresh_tokens
  ADD CONSTRAINT refresh_tokens_username_fkey
  FOREIGN KEY (username) REFERENCES context.users(username) ON DELETE RESTRICT;
```

- PostgreSQL automatically updates `idx_mcp_refresh_active_role` to reference the renamed `username` column (optionally rename via `ALTER INDEX mcp.idx_mcp_refresh_active_role RENAME TO idx_mcp_refresh_active_user;`).

### 3.4 Deterministic Backfill, Legacy Issuer Binding, FK Re-Pointing & Dropping `mcp.users`

Inside `migrations/20261214000003_sql_users_and_admin.sql` (BEFORE attaching `trg_audit_users` so backfill does not spam `context.audit_log`, and AFTER creating `context.users`, `mcp.user_identities`, `mcp.user_invites`):

1. **Backfill `context.users` from `mcp.users` (primary source):**
   ```sql
   INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled, created_at, updated_at)
   SELECT
     u.db_role,
     '',
     COALESCE((
       SELECT pg_catalog.has_schema_privilege(r.oid, 'vault', 'USAGE')
       FROM pg_catalog.pg_roles r
       WHERE r.rolname = u.db_role
     ), FALSE),
     FALSE,
     u.enabled,
     u.created_at,
     u.updated_at
   FROM mcp.users u
   WHERE u.db_role ~ '^[a-z][a-z0-9_]*$'
     AND char_length(u.db_role) <= 63
     AND u.db_role NOT LIKE 'space_%'
     AND u.db_role NOT LIKE 'pg_%'
     AND u.db_role NOT IN ('postgres', 'context', 'lifecontext_mcp', 'lifecontext_user', 'lifecontext_vault', 'public')
     AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = u.db_role)
   ON CONFLICT (username) DO NOTHING;
   ```
   - **Fail-closed admin promotion:** Backfill leaves `is_admin = FALSE` on all migrated rows so no user is unexpectedly escalated to admin during a schema migration. Existing deployments explicitly promote their operator account via `lifecontext-mcp users update <username> --admin true` (as `context` owner).
2. **Backfill any remaining valid pre-existing users from `pg_roles`, ACL tables, and `ingest.*`:**
   - Every candidate username MUST pass the exact `context.users` format & reserved-name filter (`candidate ~ '^[a-z][a-z0-9_]*$' AND char_length(candidate) <= 63 AND candidate NOT LIKE 'space_%' AND candidate NOT LIKE 'pg_%' AND candidate NOT IN ('postgres', 'context', 'lifecontext_mcp', 'lifecontext_user', 'lifecontext_vault', 'public') AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = candidate)`), preventing `23514` crashes on clusters containing non-matching roles (e.g. uppercase or hyphenated names) or legacy malformed rows:
     - Active non-superuser `pg_roles` with `has_schema_privilege(oid, 'context', 'USAGE')` -> `enabled = TRUE`, `can_access_vault = has_schema_privilege(oid, 'vault', 'USAGE')`.
     - Historical references from `context.circle_members.member`, `context.item_members.member`, `ingest.sources.owner_role`, `ingest.email_triage.owner_role`, and `mcp.refresh_tokens.username` -> `enabled = FALSE`, `can_access_vault = FALSE` (satisfies FKs without granting login).
   - Delete any malformed `mcp.refresh_tokens` rows whose `username` does not exist in `context.users` before adding `refresh_tokens_username_fkey`.
3. **Backfill `mcp.user_identities` with `'__legacy__'` issuer sentinel:**
   ```sql
   INSERT INTO mcp.user_identities (issuer, subject, username, email, created_at)
   SELECT '__legacy__', u.rauthy_sub, u.db_role, '', u.created_at
   FROM mcp.users u
   JOIN context.users cu ON cu.username = u.db_role
   ON CONFLICT (issuer, subject) DO NOTHING;
   ```
   - **Why `'__legacy__'`?** `sqlx` migrations run purely inside PostgreSQL and cannot read `mcp.toml` to learn the OIDC issuer URL. On first `lifecontext-mcp serve` boot AFTER OIDC Discovery succeeds and validates `doc.issuer == config.auth.oidc.issuer_trimmed()`, `serve` calls `mcp.bind_legacy_issuer(canonical_issuer)` to atomically replace `'__legacy__'` in `mcp.user_identities.issuer` and `mcp.refresh_tokens.oidc_issuer`. (`doctor` stays strictly read-only and NEVER calls `bind_legacy_issuer`, preventing a config typo from permanently overwriting `'__legacy__'`.)
4. **Re-point FKs on `ingest.sources` and `ingest.email_triage` (BEFORE dropping `mcp.users`):**
   ```sql
   ALTER TABLE ingest.sources DROP CONSTRAINT IF EXISTS sources_owner_role_fkey;
   ALTER TABLE ingest.sources
     ADD CONSTRAINT sources_owner_role_fkey
     FOREIGN KEY (owner_role) REFERENCES context.users(username) ON DELETE RESTRICT;

   ALTER TABLE ingest.email_triage DROP CONSTRAINT IF EXISTS email_triage_owner_role_fkey;
   ALTER TABLE ingest.email_triage
     ADD CONSTRAINT email_triage_owner_role_fkey
     FOREIGN KEY (owner_role) REFERENCES context.users(username) ON DELETE RESTRICT;
   ```
   - **NEVER `ON UPDATE CASCADE`:** `crates/lifecontext-sources/src/crypto.rs:255-268` binds `owner_role` into AES-256-GCM AAD.
5. **Drop `mcp.users` cleanly:**
   ```sql
   DROP TABLE mcp.users;
   ```
   - Eliminates dual sources of truth and avoids a second cleanup migration. (Upgrades follow standard single-node / Compose procedure: stop server -> apply `roles.sql` + `migrate` -> start new binary.)

### 3.5 Identity & Capability Helpers

All helper functions are `STABLE` (NEVER `IMMUTABLE`, which would break transaction-local GUC evaluation across statements in a session):

```sql
-- Canonical acting human username from transaction-local GUC. Fail-closed NULL when unset.
CREATE OR REPLACE FUNCTION context.acting_user()
RETURNS TEXT
LANGUAGE sql STABLE
SET search_path = pg_catalog AS $$
  SELECT NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.user', true), '')), '');
$$;

-- Backwards-compatible alias used by 20+ existing RFC 0002 triggers/helpers and tools.rs:4057.
CREATE OR REPLACE FUNCTION context.acting_role()
RETURNS TEXT
LANGUAGE sql STABLE
SET search_path = pg_catalog, context AS $$
  SELECT context.acting_user();
$$;

-- Belt-and-suspenders SQL vault capability flag (paired with PG role lifecontext_vault).
CREATE OR REPLACE FUNCTION context.my_can_access_vault()
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT u.can_access_vault
    FROM context.users u
    WHERE u.username = context.acting_user()
      AND u.enabled = TRUE
  ), FALSE);
$$;

-- Caller admin predicate (for RLS on user/invite/identity audit entries & admin RPC guards).
CREATE OR REPLACE FUNCTION context.my_is_admin()
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT u.is_admin
    FROM context.users u
    WHERE u.username = context.acting_user()
      AND u.enabled = TRUE
  ), FALSE);
$$;

-- Existence check for circle/item member invitations without granting SELECT on context.users.
CREATE OR REPLACE FUNCTION context.user_exists(p_username TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.username = lower(btrim(COALESCE(p_username, '')))
  );
$$;

-- Preserves exact (db_user, allowed_spaces, can_access_vault) return shape for `orient` & clients.
CREATE OR REPLACE FUNCTION context.whoami()
RETURNS TABLE (
  db_user          TEXT,
  allowed_spaces   TEXT[],
  can_access_vault BOOLEAN
)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
  SELECT
    x.u_name,
    CASE
      WHEN x.u_name IS NULL THEN '{}'::TEXT[]
      ELSE COALESCE(ARRAY(
        SELECT s FROM (
          SELECT x.u_name AS s
          UNION
          SELECT cm.circle AS s
          FROM context.circle_members cm
          JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
          WHERE cm.member = x.u_name
        ) u
        ORDER BY s
      ), ARRAY[x.u_name])
    END,
    context.my_can_access_vault()
    AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
  FROM (SELECT context.acting_user() AS u_name) x;
$$;
```

`REVOKE ALL ON FUNCTION ... FROM PUBLIC;` is applied to every helper above before `context.grant_static_roles()` grants `EXECUTE` to `lifecontext_user`.

### 3.6 Complete Inventory of Column Defaults, Triggers, Vault Guards & Audit Constraints

#### Uniform Fail-Closed Actor Resolution Pattern (All BEFORE-Write & Audit Triggers)

Every BEFORE-write trigger and every `trg_audit_*` trigger resolves the actor consistently so that (a) runtime roles (`lifecontext_user`, `lifecontext_vault`, `lifecontext_mcp`) ALWAYS fail closed with `42501` when `lifecontext.user` is unset, while (b) offline break-glass writes directly as `postgres` or `context` NEVER crash with `23502 NOT NULL`:

```sql
v_actor   TEXT := context.acting_user();
v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);

IF v_actor IS NULL THEN
  IF v_pg_role IN ('postgres', 'context') THEN
    v_actor := v_pg_role;  -- or COALESCE(NULLIF(btrim(NEW.<actor_col>), ''), v_pg_role) where explicit owner attribution is allowed
  ELSE
    RAISE EXCEPTION 'permission denied: lifecontext.user is not set'
      USING ERRCODE = '42501';
  END IF;
END IF;
```

1. **All 9 `DEFAULT current_user` columns -> `DEFAULT context.acting_user()`:**
   - `context.items.created_by`, `context.items.updated_by` (`01:57-58`)
   - `vault.secrets.updated_by` (`01:102`)
   - `vault.files.created_by` (`01:117`)
   - `context.circles.created_by` (`07:35`)
   - `context.circle_members.invited_by` (`07:55`)
   - `context.item_members.added_by` (`07:73`)
   - `context.item_circles.added_by` (`07:86`)
   - `context.item_links.created_by` (`09:13`)
2. **Reserved-name `CHECK` constraints updated** on `context.circles(name)`, `context.circle_members(member)`, and `context.item_members(member)` to also reject `'lifecontext_user'`, `'lifecontext_vault'`, and `LIKE 'pg_%'`.
3. **All BEFORE-write triggers updated with the Uniform Fail-Closed Actor Resolution Pattern:**
   - `context.trg_vault_secrets_before_write()` (`05:65-86`, was `current_user`)
   - `context.trg_vault_files_before_write()` (`01:252-300`, was `current_user`)
   - `context.trg_items_before_write()` (`07:1055-1135`, preserves `v_pg_role NOT IN ('postgres', 'context')` owner-move/archive guard)
   - `context.trg_item_members_before_write()` (`07:796-883`, replaces `pg_roles` check at `07:808` with `EXISTS (SELECT 1 FROM context.users WHERE username = NEW.member)`)
   - `context.trg_item_circles_before_write()` (`07:890-945`)
   - `context.trg_item_links_before_write()` (`09:27-49`)
   - `context.trg_circle_members_before_write()` (`07:665-751`, replaces `pg_roles` check at `07:692` with `EXISTS (SELECT 1 FROM context.users WHERE username = NEW.member)`)
   - `context.trg_circles_before_write()` (`07:606-637`): **MUST become `SECURITY DEFINER SET search_path = pg_catalog, context`** (`REVOKE ALL FROM PUBLIC`) because `lifecontext_user` has ZERO grants on `context.users`. On `INSERT`, acquires `PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.name, 7101));` BEFORE checking `IF EXISTS (SELECT 1 FROM context.users WHERE username = NEW.name)` (`23514`, `DETAIL = 'circle_name_reserved'`). Also updates owner-attribution check (`07:620`) to test `v_pg_role NOT IN ('postgres', 'context')` (not `current_user`, which is `'context'` inside `SECURITY DEFINER`).
   - `context.trg_circles_after_insert_owner()` (`07:644-658`): add `'lifecontext_user'`, `'lifecontext_vault'` to the reserved-name skip list.
4. **All 4 existing audit triggers updated with the Uniform Fail-Closed Actor Resolution Pattern:**
   - `context.trg_audit_items()` (`07:1138-1240`)
   - `context.trg_audit_vault()` (`05:91-176`)
   - `context.trg_audit_acl()` (`07:1254-1340`)
   - `context.trg_audit_item_links()` (`09:55-121`)
5. **2 new triggers on `context.users`:**
   - `context.trg_users_before_write()` (`BEFORE INSERT OR UPDATE`, **`SECURITY DEFINER SET search_path = pg_catalog, context`**, `REVOKE ALL FROM PUBLIC`):
     - On `INSERT`: normalizes `NEW.username := lower(btrim(NEW.username))` and `NEW.display_name := btrim(COALESCE(NEW.display_name, ''))`. Acquires `PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.username, 7101));` BEFORE checking `IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username)` (`23514`, `DETAIL = 'username_conflicts_with_circle'`). Stamps `created_at`/`updated_at`.
     - On `UPDATE`: rejects `NEW.username IS DISTINCT FROM OLD.username` (`23514`, `DETAIL = 'username_immutable'`); preserves `OLD.created_at`; trims `NEW.display_name`; bumps `updated_at := now()` on meaningful change.
   - `context.trg_audit_users()` (`AFTER INSERT OR UPDATE`, `SECURITY DEFINER SET search_path = pg_catalog, context`, `REVOKE ALL FROM PUBLIC`):
     - Writes every user create/update into tamper-proof `context.audit_log` with `table_name = 'context.users'`, `item_id = NULL`, `space = NEW.username`, `changed_by = COALESCE(context.acting_user(), v_pg_role)`, `old_data` (diff on `UPDATE`), `new_data` (non-secret snapshot `{username, display_name, can_access_vault, is_admin, enabled, tokens_valid_after}`).
6. **Non-secret audit trail for invites & identity links (zero PII/tokens):**
   - `context.admin_create_invite`, `context.admin_revoke_invite`, `mcp.redeem_invite`, and `context.admin_unlink_identity` insert append-only rows into `context.audit_log`:
     - `table_name = 'mcp.user_invites'`, `item_id = NULL`, `space = username`, `new_data = {invite_id, starter_circles, expires_at, status}` (NEVER `token_hash` or raw token!).
     - `table_name = 'mcp.user_identities'`, `item_id = NULL`, `space = username`, `action = 'INSERT' | 'DELETE'`, `new_data`/`old_data = {issuer, subject}` (NEVER `email`!).
7. **`context.audit_log` constraints & `context.recent_changes` view (PRESERVING `context.item_links` from migration `09`):**
   - Expand `audit_log_table_name_check` to include ALL 8 existing names (`context.items`, `vault.secrets`, `vault.files`, `context.circles`, `context.circle_members`, `context.item_members`, `context.item_circles`, **`context.item_links`**) PLUS `'context.users'`, `'mcp.user_invites'`, and `'mcp.user_identities'`.
   - Expand `audit_log_item_id_table_check` so `table_name IN ('context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities')` requires `item_id IS NULL` (and all other tables require `item_id IS NOT NULL`).
   - Update `context.recent_changes` `item_title` expression:
     ```sql
     COALESCE(
       i.title,
       a.new_data->>'title',
       a.old_data->>'title',
       CASE
         WHEN a.table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN 'user:' || a.space
         ELSE 'circle:' || a.space
       END
     ) AS item_title
     ```
8. **2 `SECURITY DEFINER` vault guards from migration `08` updated:**
   Inside `SECURITY DEFINER` functions owned by `context`, `current_user` is always `'context'`. Both resolve:
   ```sql
   v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
   v_caller  TEXT := context.acting_user();
   ```
   - `context.trg_guard_vault_space_move()` (`08:14-32`): if `NEW.space IS DISTINCT FROM OLD.space` and `v_pg_role NOT IN ('postgres', 'context')`, require BOTH `pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')` AND `context.my_can_access_vault()`; otherwise block with `42501` if any `vault.secrets` or `vault.files` row exists for `OLD.id`.
   - `vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[])` (`08:44-122`): require `v_caller IS NOT NULL`, `pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')`, `context.my_can_access_vault()`, AND `context._item_access_for_role(p_item_id, v_caller) >= 1` (preserving exact `(version, space)` verification and `p_keys` bounds).

### 3.7 Complete RLS Policy Matrix

All policies below are dropped and recreated in `20261214000003_sql_users_and_admin.sql`:

| Table | Policy | Exact Predicate Change |
| --- | --- | --- |
| `context.items` | `rls_items_select` | `context.my_item_access(id) >= 1 OR (NOT acl_ready AND created_by = context.acting_user())` |
| `context.items` | `rls_items_insert` | `created_by = context.acting_user() AND (space = context.acting_user() OR context.my_circle_access(space) >= 2)` |
| `context.items` | `rls_items_update` | `USING (context.my_item_access(id) >= 2)` / `WITH CHECK (context.my_item_access(id) >= 2 AND (space = context.acting_user() OR context.my_circle_access(space) >= 2 OR space = context.item_current_space(id)))` |
| `context.circles` | `rls_circles_select` | `context.my_circle_member_exists(name) OR (NOT acl_ready AND created_by = context.acting_user())` |
| `context.circles` | `rls_circles_insert` | `WITH CHECK (created_by = context.acting_user())` |
| `context.circle_members` | `rls_circle_members_update` | `(context.my_circle_access(circle) = 3 AND role <> 'owner') OR (member = context.acting_user() AND role = 'owner' AND context.my_circle_access(circle) = 3)` |
| `context.circle_members` | `rls_circle_members_delete` | `(context.my_circle_access(circle) = 3 AND role <> 'owner') OR member = context.acting_user()` |
| `context.item_members` | `rls_item_members_update` | `(context.my_item_access(item_id) = 3 AND role <> 'owner') OR (member = context.acting_user() AND role = 'owner' AND context.my_item_access(item_id) = 3)` |
| `context.item_members` | `rls_item_members_delete` | `(context.my_item_access(item_id) = 3 AND role <> 'owner') OR member = context.acting_user()` |
| `vault.secrets` | `rls_vault_secrets_{select,insert,update}` | Belt-and-suspenders `context.my_can_access_vault() AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AND context.my_item_access(item_id) >= {1\|2}` |
| `vault.files` | `rls_vault_files_{select,insert,update}` | Belt-and-suspenders `context.my_can_access_vault() AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AND context.my_item_access(item_id) >= {1\|2}` |
| `vault.secret_versions` | `rls_vault_secret_versions_select` | `context.my_can_access_vault() AND pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AND context.my_item_access(item_id) >= 1 AND version >= context.my_secret_from_version(item_id)` |
| `context.audit_log` | `rls_audit_log_select` | Preserve ALL branches from migration `09:186-248` (including full two-sided `context.item_links` visibility); add `context.my_can_access_vault() AND` to `vault.secrets` & `vault.files`; add `WHEN table_name IN ('context.users', 'mcp.user_invites', 'mcp.user_identities') THEN context.my_is_admin() OR space = context.acting_user()` |

(`context.item_circles`, `context.item_links`, `rls_circles_update`, `rls_circle_members_{select,insert}`, and `rls_item_members_{select,insert}` already use pure `context.my_*` helpers and need no rewrite.)

### 3.8 `SECURITY DEFINER` Admin & Invite RPCs + Iron Admin Rules

All 10 RPCs are owned by `context`, declared `SECURITY DEFINER SET search_path = pg_catalog, context, mcp`, and have `REVOKE ALL FROM PUBLIC`.

#### Iron Admin Rules (DB-Enforced Inside `context.admin_*`)

1. **Active admin caller required:** Every `context.admin_*` RPC derives the caller exclusively from `v_caller := context.acting_user()` (never from a parameter) and asserts `context.my_is_admin() = TRUE` (else `ERRCODE = '42501'`, `DETAIL = 'admin_access_required'`).
2. **No peer-admin demotion, disable, or identity unlink:** An admin CANNOT set `is_admin = FALSE`, set `enabled = FALSE`, or unlink an OIDC identity on another admin (`target.is_admin = TRUE AND target.username <> v_caller` -> `ERRCODE = '42501'`, `DETAIL = 'cannot_modify_co_admin'`). An admin may only self-demote or self-disable.
3. **Last enabled admin protected (deadlock-free serialization):** Every admin-set mutation (`context.admin_create_user`, `context.admin_update_user`, `context.admin_unlink_identity`, and CLI `users update`/`disable`) acquires ONE shared transaction-scoped advisory lock **`PERFORM pg_catalog.pg_advisory_xact_lock(7102::BIGINT);`** BEFORE inspecting `context.users` rows. If an update would leave `COUNT(*) FILTER (WHERE is_admin AND enabled) = 0`, raise `ERRCODE = '23514'`, `DETAIL = 'last_admin_protected'`.
4. **Circle ownership boundary on starter circles:** `context.admin_create_invite` verifies that for every circle `c` in `p_starter_circles`, `c` is active (`archived_at IS NULL`) AND the calling admin holds `context.my_circle_access(c) = 3` (owner). Being a system admin NEVER lets an admin sneak users into someone else's private circle.

#### Exact RPC Signatures (7 `context.*` + 3 `mcp.*` = 10 RPCs)

**Granted `EXECUTE` to `lifecontext_user` (inherited by `lifecontext_vault`; invoked strictly inside `with_user_tx`):**

```sql
-- 1. List all users with linked identities and active pending invites (never exposes token_hash)
context.admin_list_users()
RETURNS TABLE (
  username           TEXT,
  display_name       TEXT,
  can_access_vault   BOOLEAN,
  is_admin           BOOLEAN,
  enabled            BOOLEAN,
  tokens_valid_after TIMESTAMPTZ,
  created_at         TIMESTAMPTZ,
  updated_at         TIMESTAMPTZ,
  identities         JSONB,  -- [{issuer, subject, email, created_at, last_login_at}]
  active_invites     JSONB   -- [{id, created_by, starter_circles, expires_at, created_at}]
)

-- 2. Create a user account with enabled = TRUE and 0 linked identities (cannot log in until an
--    invite is redeemed or an identity is linked, while eligible to redeem invites and be pre-added to circles).
context.admin_create_user(
  p_username         TEXT,
  p_display_name     TEXT DEFAULT '',
  p_can_access_vault BOOLEAN DEFAULT FALSE,
  p_is_admin         BOOLEAN DEFAULT FALSE
)
RETURNS context.users

-- 3. Update display_name, can_access_vault, is_admin, and/or enabled (NULL = keep existing).
--    Acquires pg_advisory_xact_lock(7102) before checking Iron Admin Rules.
--    Transitioning enabled TRUE -> FALSE atomically sets tokens_valid_after = date_trunc('second', now()),
--    revokes active mcp.refresh_tokens, and revokes pending mcp.user_invites for p_username.
context.admin_update_user(
  p_username         TEXT,
  p_display_name     TEXT DEFAULT NULL,
  p_can_access_vault BOOLEAN DEFAULT NULL,
  p_is_admin         BOOLEAN DEFAULT NULL,
  p_enabled          BOOLEAN DEFAULT NULL
)
RETURNS context.users

-- 4. Sign out everywhere (persistent across restarts): callable by an admin on any user, OR by any user on self.
--    Sets tokens_valid_after = date_trunc('second', now()) and revokes all active mcp.refresh_tokens.
context.revoke_user_sessions(p_username TEXT)
RETURNS BIGINT  -- count of revoked refresh token rows

-- 5. Create single-use invite (token_hash = 32-byte SHA-256).
--    Verifies target user exists & enabled = TRUE, bounds p_ttl_seconds to 60..=604800 (default 86400),
--    caps <= 5 active invites/user and <= 100 global, verifies admin owns every active starter circle,
--    and writes a non-secret audit row to context.audit_log (table_name = 'mcp.user_invites').
context.admin_create_invite(
  p_token_hash      BYTEA,
  p_username        TEXT,
  p_starter_circles TEXT[] DEFAULT '{}',
  p_ttl_seconds     INTEGER DEFAULT 86400
)
RETURNS TABLE (
  invite_id       UUID,
  username        TEXT,
  starter_circles TEXT[],
  expires_at      TIMESTAMPTZ
)

-- 6. Revoke a pending invite by opaque invite_id (writes non-secret audit row).
context.admin_revoke_invite(p_invite_id UUID)
RETURNS BOOLEAN

-- 7. Unlink an external OIDC identity (acquires advisory lock 7102, enforces no peer-admin unlink,
--    revokes matching mcp.refresh_tokens, and writes non-secret audit row).
context.admin_unlink_identity(
  p_username TEXT,
  p_issuer   TEXT,
  p_subject  TEXT
)
RETURNS BOOLEAN
```

**Granted `EXECUTE` ONLY to `lifecontext_mcp` (invoked on `main_pool()`):**

```sql
-- 8. One-time upgrade helper: replaces '__legacy__' issuer sentinel on first verified `serve` boot.
--    Rejects empty, '__legacy__', or non-http(s) p_issuer (ERRCODE = '22023'). Permanent no-op once bound.
mcp.bind_legacy_issuer(p_issuer TEXT)
RETURNS BIGINT

-- 9. Refresh last_login_at (and non-empty email, truncated via left(btrim(p_email), 320)) on an existing identity row.
mcp.touch_identity_login(
  p_issuer  TEXT,
  p_subject TEXT,
  p_email   TEXT DEFAULT NULL
)
RETURNS VOID

-- 10. Atomic single-use invite redemption (FOR UPDATE on invite + target user).
--     - Rejects missing/expired/redeemed/revoked invite (23514 invite_invalid_or_expired) or disabled user (42501 user_disabled).
--     - If (p_issuer, p_subject) is already bound to a DIFFERENT username, raises 23505 (identity_already_linked)
--       rolling back the transaction so the invite is NOT consumed.
--     - If (p_issuer, p_subject) is unbound OR already bound to invite.username (re-invite), upserts mcp.user_identities
--       (truncating email via left(btrim(COALESCE(p_email, '')), 320)), marks redeemed_at = now(), and writes non-secret audit rows.
--     - For starter_circles: sorts distinct circles ORDER BY c ASC (RFC 0002 canonical lock order), temporarily sets
--       transaction-local set_config('lifecontext.user', invite.created_by, true) so trg_circle_members_before_write
--       and trg_audit_acl record exact attribution without 23502, inserts (c, invite.username, 'write', invite.created_by)
--       with ON CONFLICT (circle, member) DO NOTHING (never downgrades existing circle owners!) for each active circle
--       where invite.created_by = 'context' OR _circle_access_for_role(c, invite.created_by) = 3, then resets
--       set_config('lifecontext.user', '', true) before returning.
mcp.redeem_invite(
  p_token_hash BYTEA,
  p_issuer     TEXT,
  p_subject    TEXT,
  p_email      TEXT DEFAULT ''
)
RETURNS TABLE (
  username         TEXT,
  display_name     TEXT,
  can_access_vault BOOLEAN,
  is_admin         BOOLEAN
)
```

*(Note: invite pre-checks on `GET /invite/{token}` and `POST /invite/accept` do NOT need a `SECURITY DEFINER` function because `lifecontext_mcp` already holds `SELECT` on `mcp.user_invites` and `mcp.users_ro`.)*

Exact SQLSTATE + `DETAIL` error codes raised by RPCs (mapped in `crates/lifecontext-core/src/error.rs`):

| Condition | SQLSTATE | `DETAIL` |
| --- | --- | --- |
| Non-admin calls `context.admin_*` | `42501` | `admin_access_required` |
| Admin attempts to demote/disable/unlink co-admin | `42501` | `cannot_modify_co_admin` |
| Would leave zero enabled admins | `23514` | `last_admin_protected` |
| `username` collides with existing circle | `23514` | `username_conflicts_with_circle` |
| Attempt to mutate `username` | `23514` | `username_immutable` |
| Starter circle missing, archived, or not owned by admin | `42501` | `owner_access_required` |
| Invite missing, expired, redeemed, or revoked | `23514` | `invite_invalid_or_expired` |
| Invite target user is disabled | `42501` | `user_disabled` |
| Invite cap exceeded (`>5` per user or `>100` global) | `23514` | `invite_limit_exceeded` |
| `(issuer, subject)` already bound to a different user | `23505` | `identity_already_linked` |

---

## 4. Runtime, Core & Unified CLI Contracts (Phase 1 Rust/CLI Contract)

### 4.1 Core Types (`crates/lifecontext-core/src/config.rs`, `db.rs`, `error.rs`)

- **`DbRole` (`crates/lifecontext-core/src/config.rs:14-68`):**
  - Extend `FORBIDDEN_ROLES` to `&["postgres", "context", "lifecontext_mcp", "lifecontext_user", "lifecontext_vault", "public"]` and reject `trimmed.starts_with("pg_")` alongside `trimmed.starts_with("space_")`.
  - Keep `pub struct DbRole(String)` (with `pub type Username = DbRole;`) in Phase 1 so existing call sites stay clean and minimal.
- **New DB user/identity types in `crates/lifecontext-core/src/db.rs`:**
  ```rust
  /// Validated user record loaded from `mcp.users_ro`.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct DbUser {
      pub username: DbRole,
      pub display_name: String,
      pub can_access_vault: bool,
      pub is_admin: bool,
      pub enabled: bool,
      pub tokens_valid_after: Option<chrono::DateTime<chrono::Utc>>,
  }

  /// Validated external OIDC identity joined with `mcp.users_ro`.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct UserIdentity {
      pub issuer: String,
      pub subject: String,
      pub email: String,
      pub user: DbUser,
  }
  ```
  - Replace `McpUser` with `DbUser` / `UserIdentity` across `db.rs`, `broker.rs`, `doctor.rs`, `routes.rs`, and tests.
  - Query methods on `DbPools` (all querying `mcp.users_ro`, NEVER `context.users`):
    - `lookup_identity(&self, issuer: &str, subject: &str) -> Result<Option<UserIdentity>, AppError>`
    - `lookup_user_by_username(&self, username: &str) -> Result<Option<DbUser>, AppError>`
    - `lookup_user_identity(&self, username: &str, issuer: &str, subject: &str) -> Result<Option<UserIdentity>, AppError>`
    - `list_enabled_users(&self) -> Result<Vec<DbUser>, AppError>`
    - `bind_legacy_issuer(&self, issuer: &str) -> Result<u64, AppError>` (called ONLY by `serve` after Discovery validates `issuer`)
- **Exact `tokens_valid_after` vs JWT `iat` comparison semantics (`crates/lifecontext-oauth/src/broker.rs`):**
  - DB stores `tokens_valid_after = date_trunc('second', now())` (whole-second precision matching integer JWT `iat`).
  - Verification (`verify_access_token` and `verify_web_session_token`): if `let Some(cutoff) = identity.user.tokens_valid_after` and `claims.iat <= cutoff.timestamp()`, reject immediately (`"session token invalidated by tokens_valid_after"`).
  - Minting (after fresh OIDC login or valid refresh rotation): compute `let now = Utc::now().timestamp();` and if `let Some(cutoff) = user.tokens_valid_after`, set `iat = now.max(cutoff.timestamp() + 1)` (at most +1s ahead of wall clock, well inside `JWT_CLOCK_SKEW_SECS = 60`). Guarantees BOTH zero same-second revocation bypass AND zero 1-second false rejections on immediate re-login!
- **Error mappings (`crates/lifecontext-core/src/error.rs`):**
  - Map all new SQLSTATE `DETAIL` values from Section 3.8 into explicit `AppError` / `McpErrorCode` variants.

### 4.2 `DbPools`: `run_user_tx`, O(1) `boot_self_check`, and `verify_ingest_schema`

#### Atomic 1-RTT `run_user_tx` (`crates/lifecontext-core/src/db.rs:577-637`)

```sql
SELECT
  pg_catalog.set_config(
    'role',
    CASE WHEN u.can_access_vault THEN 'lifecontext_vault' ELSE 'lifecontext_user' END,
    true
  ),
  pg_catalog.set_config('lifecontext.user', u.username, true),
  pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
  pg_catalog.set_config('statement_timeout', $2, true),
  pg_catalog.set_config('lock_timeout', '2s', true),
  pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
  pg_catalog.set_config('lifecontext.actor', $3, true),
  pg_catalog.set_config('lifecontext.reason', COALESCE($4, ''), true)
FROM mcp.users_ro u
WHERE u.username = $1 AND u.enabled = TRUE
LIMIT 1
```

- Single round-trip, identical latency to before, zero `USAGE` on schema `context`.
- If `0` rows returned (disabled or nonexistent user), rollback immediately and return `AppError::Forbidden("User account is disabled or not registered.")`.
- `after_release` keeps BOTH `RESET ROLE` and `RESET ALL` (discarding the connection on error).

#### O(1) Fail-Closed `boot_self_check` (`crates/lifecontext-core/src/db.rs:222-446`)

Replaces the `O(N)` per-user `pg_roles` loop with a constant-time 4-stage verification:

1. **Proxy role (`lifecontext_mcp`):**
   - `current_user == 'lifecontext_mcp'`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOINHERIT`.
   - `USAGE` on `mcp`, **ZERO `USAGE` on `context`**, **ZERO `USAGE` on `vault`**.
   - `SELECT` ONLY (no `INSERT`/`UPDATE`/`DELETE`) on `mcp.users_ro`, `mcp.user_identities`, `mcp.user_invites`.
   - `SELECT/INSERT/UPDATE/DELETE` on `mcp.refresh_tokens` and `mcp.oauth_clients`.
2. **Static capability roles (`lifecontext_user` and `lifecontext_vault`):**
   - Both exist in `pg_roles`, both are `NOSUPERUSER`, `NOBYPASSRLS`, `NOLOGIN`, both are `SET`-grantable by `lifecontext_mcp` (`pg_has_role(current_user, oid, 'SET') = TRUE`).
   - Neither has `USAGE` on `mcp` or `ingest`.
   - `lifecontext_user` has `USAGE` on `context`, **ZERO `USAGE` on `vault`**, ZERO direct table grants on `context.users`, `SELECT/INSERT/UPDATE` (no `DELETE`) on `context.items`/`context.circles`, `SELECT/INSERT/UPDATE/DELETE` on ACL/link tables, `SELECT` ONLY on `context.audit_log`.
   - `lifecontext_vault` has `USAGE` on `context` AND `vault`, ZERO direct table grants on `context.users`, `SELECT/INSERT/UPDATE` (no `DELETE`) on `vault.secrets`/`vault.files`, `SELECT` ONLY on `vault.secret_versions`.
3. **Empty-GUC fail-closed probe (rolled-back `READ ONLY` + `READ WRITE` transaction):**
   - Switch `SET LOCAL ROLE lifecontext_user` WITHOUT setting `lifecontext.user` (and also verify after setting then clearing `lifecontext.user` to `''`):
     - `SELECT context.acting_user()` MUST return `NULL`.
     - `SELECT db_user, can_access_vault FROM context.whoami()` MUST return `(NULL, FALSE)`.
     - `SELECT count(*) FROM context.items`, `context.circles`, and `context.audit_log` MUST each return `0`.
   - Repeat `SET LOCAL ROLE lifecontext_vault` with empty GUC:
     - `SELECT context.my_can_access_vault()` MUST return `FALSE`.
     - `SELECT count(*) FROM vault.secrets`, `vault.files`, and `vault.secret_versions` MUST each return `0`.
   - In a rolled-back `READ WRITE` probe as `lifecontext_user` with empty GUC, `INSERT INTO context.circles (name) VALUES ('__lc_probe_empty_guc')` MUST fail with SQLSTATE `42501` or `23502`.
4. **Enabled user count check:**
   - Call `list_enabled_users()`; if empty, log a clear `tracing::warn!` advising the operator to run `lifecontext-mcp bootstrap --username <name>`.

#### `verify_ingest_schema` (`crates/lifecontext-core/src/db.rs:450-556`)

- Replace the per-user loop (`db.rs:538-553`) with an O(1) check that NEITHER `lifecontext_user` NOR `lifecontext_vault` (nor `PUBLIC`) has `USAGE` on schema `ingest`. Signature simplifies to `verify_ingest_schema(&self) -> Result<()>`.

### 4.3 Verified Workspace Touchpoint Matrix (Phase 1)

| File | Lines (Verified at `e22e3d3`) | Required Phase 1 Change |
| --- | --- | --- |
| `crates/lifecontext-core/src/config.rs` | `14-68` | Add `'lifecontext_user'`, `'lifecontext_vault'`, `'public'`, and `pg_*` to `DbRole::parse` forbidden list |
| `crates/lifecontext-core/src/db.rs` | `12-20, 175-575, 577-637` | `DbUser`/`UserIdentity`, `mcp.users_ro` + `mcp.user_identities` lookups, 1-RTT `run_user_tx`, O(1) `boot_self_check` (zero `context`/`vault` `USAGE` + empty-GUC probe), O(1) `verify_ingest_schema()` |
| `crates/lifecontext-core/src/error.rs` | `128-230` | Map new admin/invite/user SQLSTATE `DETAIL` codes |
| `crates/lifecontext-oauth/src/store.rs` | `25-68, 112-268, 342-495` | Update `mcp.refresh_tokens` SQL to `username`, `oidc_issuer`, `oidc_subject`; join `mcp.users_ro` + `mcp.user_identities` during `rotate_refresh_token` (`200-221`) AND enforce `tokens_valid_after` |
| `crates/lifecontext-oauth/src/broker.rs` | `250-302, 391-425, 527-534, 802-829, 1921-1940` | Switch to `lookup_identity` / `lookup_user_identity`, enforce `tokens_valid_after` (`iat <= cutoff`) and mint clamp, call `mcp.touch_identity_login` on login, expose `bind_legacy_issuer` hook for `serve` |
| `crates/lifecontext-sources/src/store.rs` | `512-581` | Join `mcp.users_ro u ON u.username = s.owner_role AND u.enabled = TRUE` (replacing `mcp.users`) |
| `crates/lifecontext-console/src/circles.rs` | `326-343, 528, 1074, 1342, 1575, 1829` | Replace `ensure_pg_role_exists` (`pg_roles`) with `SELECT context.user_exists($1)`; replace `member = current_user` (`1342, 1829`) with `member = context.acting_user()` |
| `crates/lifecontext-mcp/src/mcp/tools.rs` | `4023-4031, 4811, 5295` | Query `mcp.users_ro` for `known_users` (`4023-4031`); replace `member = current_user` (`4811, 5295`) with `member = context.acting_user()` |
| `crates/lifecontext-files/src/routes.rs` | `179-181` | Update `is_user_enabled` to `lookup_user_by_username` |
| `crates/lifecontext-mcp/src/doctor.rs` | `167-217` | Update check `[2]` text & `verify_ingest_schema()` call for static roles + `mcp.users_ro` |
| `crates/lifecontext-mcp/src/main.rs` | `40-143, 210-460` | Update `verify_ingest_schema()` call sites, `cmd_upsert_source` (`mcp.users_ro`), `cmd_revoke` (unified with `users revoke-sessions`), embed `migrate`/`status`/`check`/`bootstrap`/`users` subcommands from `lifecontext` lib |
| `crates/lifecontext-mcp/src/server.rs` | `209-229` | Add `/invite/` -> `"/invite/[REDACTED]"` to `redact_log_path()` (lands in Phase 3A before `/invite/*` routes are mounted) |
| `tests/01..06`, `docs/smoke_test.sql`, `crates/lifecontext-mcp/tests/e2e_pg18.rs` | All SQL/E2E tests | Update harness from per-user `CREATE ROLE alice/bob/kid1` to static `lifecontext_user`/`lifecontext_vault` + `set_config('lifecontext.user', ..., true)` + `context.users` rows; add `tests/07_sql_users_and_admin.sql` covering empty-GUC fail-closed, bidirectional `users <-> circles` collision, Iron Admin rules, `mcp.users_ro` isolation, and `mcp.redeem_invite` |

*(Note: All 46 existing `has_schema_privilege(current_user, 'vault', 'USAGE')` / `has_table_privilege` queries across `tools.rs`, `content.rs`, `circles.rs`, `upload.rs`, and `sync.rs` continue working unchanged in Phase 1 because `lifecontext_user` has 0 `vault` grants and `lifecontext_vault` has `vault` grants. Simplifying them to `context.my_can_access_vault()` is an optional post-Phase-3 cleanup.)*

### 4.4 Unified Production Binary & CLI Subcommand Spec

**Build-ergonomics constraint (`Cargo.toml:11`, `.cargo/config.toml:1-5`, `crates/lifecontext-core/Cargo.toml:10`):**
`crates/lifecontext-console/src/routes.rs:48-50` embeds `include_str!("../ui/dist/...")`, and `lifecontext-core` already depends on `axum`. Meanwhile `Cargo.toml:11` keeps `default-members = ["crates/lifecontext"]` so `cargo migrate` compiles in ~2s with zero `axum`/`rmcp`/UI dependencies.

**Simple 7-crate solution (NO new 8th crate):**
1. Add **`crates/lifecontext/src/lib.rs`** (keeping `crates/lifecontext` truly free of `axum`, `rmcp`, and UI assets; dependencies: `anyhow`, `base64`, `chrono`, `clap`, `dotenvy`, `rand`, `sha2`, `sqlx` with `migrate`/`macros`/`postgres`/`chrono`/`uuid`, `tokio`, `uuid`) exporting `MIGRATOR` (`sqlx::migrate!("../../migrations")`) and reusable `migrate`, `status`, `check`, `bootstrap`, and `users` CLI handlers.
2. **`crates/lifecontext/src/main.rs`** (fast-compile dev CLI, remains in `default-members` and `.cargo/config.toml`) stays a thin wrapper calling `lifecontext::run_cli()`.
3. **`crates/lifecontext-mcp`** adds `lifecontext = { path = "../lifecontext" }` and embeds `migrate`, `status`, `check`, `bootstrap`, and `users` alongside `serve`, `gc-blobs`, `revoke`, `healthcheck`, `doctor`, `sync-sources`, and `upsert-source`.
4. **`deploy/Dockerfile`:**
   - Builds `lifecontext-mcp` as `/usr/local/bin/lifecontext-mcp` AND creates symlink `/usr/local/bin/lifecontext -> /usr/local/bin/lifecontext-mcp` in the `builder` stage, copied into `gcr.io/distroless/cc-debian12:nonroot`.
   - Pre-creates `/var/lib/lifecontext`, `/var/lib/lifecontext/blobs`, `/var/lib/lifecontext/blobs/sha256`, and `/var/lib/lifecontext/blobs/.tmp` in the `builder` stage with `chown 65532:65532` and `chmod 0700` and copies them (`COPY --from=builder --chown=65532:65532 /var/lib/lifecontext /var/lib/lifecontext`) into `distroless:nonroot` so Docker named volumes initialize owned by UID/GID `65532` (`0700`) instead of `root:root`.

#### Exact CLI Subcommand Matrix

All offline owner subcommands (`migrate`, `status`, `check`, `bootstrap`, `users *`, `gc-blobs`) accept `--database-url <URL>` (env: `DATABASE_URL`, or `DATABASE_URL_FILE`). `bootstrap` and `users *` verify `current_user IN ('context', 'postgres')` (fail-closed if accidentally pointed at `lifecontext_mcp`).

| Command | Arguments & Defaults | Behavior |
| --- | --- | --- |
| `lifecontext-mcp migrate` | `--database-url` (`DATABASE_URL`) | Runs embedded `sqlx` migrations (`MIGRATOR.run`), then prints status |
| `lifecontext-mcp status` | `--database-url` (`DATABASE_URL`) | Lists applied/pending/failed migrations |
| `lifecontext-mcp check` | `--database-url` (`DATABASE_URL`) | Prints PG user, DB, version, tables/views, and static role check |
| `lifecontext-mcp bootstrap` | `--username <slug>` (required), `--display-name <str>` (default `""`), `--vault` (default `true`), `--ttl-minutes <u32>` (default `15`, max `1440`), `--public-base-url <url>` (optional; else prints relative `/invite/<tok>`) | Creates the initial admin user (`is_admin = TRUE`, `can_access_vault = --vault`, `enabled = TRUE`) ONLY if no enabled admin exists yet (unless `--force-invite` is passed for an existing admin with zero identities), creates a single-use invite with `created_by = 'context'`, and prints the one-time `/invite/<tok>` URL to stdout (never logged) |
| `lifecontext-mcp users list` | `--json` (optional) | Lists all rows from `context.users` with linked identity count and pending invite count |
| `lifecontext-mcp users add` | `<username>`, `--display-name <str>`, `--vault` (default `false`), `--admin` (default `false`), `--oidc-issuer <url> --oidc-sub <sub_id>` (optional direct bind) | Inserts into `context.users` (and optional `mcp.user_identities`) in one transaction |
| `lifecontext-mcp users update` | `<username>`, `--display-name <str>`, `--vault <true\|false>`, `--admin <true\|false>` | Acquires `pg_advisory_xact_lock(7102)` and updates fields while enforcing last-enabled-admin protection |
| `lifecontext-mcp users disable` | `<username>` | Acquires `pg_advisory_xact_lock(7102)`, enforces last-enabled-admin protection, sets `enabled = FALSE`, `tokens_valid_after = date_trunc('second', now())`, revokes active refresh tokens & pending invites |
| `lifecontext-mcp users enable` | `<username>` | Sets `enabled = TRUE` |
| `lifecontext-mcp users revoke-sessions` | `<username>` (or `--all`) | Sets `tokens_valid_after = date_trunc('second', now())` and revokes all active `mcp.refresh_tokens` (unified with `lifecontext-mcp revoke --user <name> \| --all`) |
| `lifecontext-mcp users invite` | `<username>`, `--circle <name>` (repeatable), `--ttl-hours <u32>` (default `24`, max `168`), `--public-base-url <url>` | Inserts a hashed invite (`created_by = 'context'`) into `mcp.user_invites` and prints the one-time `/invite/<tok>` URL |

---

## 5. Generic OIDC Discovery, Passwordless Deploy & Docs (Phase 2 Contract)

### 5.1 `[auth.oidc]` Configuration Schema & Backwards-Compat Aliases

In `crates/lifecontext-core/src/config.rs`, introduce `OidcConfig` under `[auth.oidc]` while keeping deprecated `[auth].rauthy_*` aliases so existing `mcp.toml` files keep booting without breakage:

```toml
[auth]
# Optional broker token TTLs, DCR, and CORS settings (unchanged)
access_token_ttl_secs = 900
refresh_token_ttl_secs = 2592000

[auth.oidc]
# Canonical public OIDC issuer URL (Discovery starts from <issuer>/.well-known/openid-configuration).
issuer = "https://id.example.com"
# Optional private/loopback URL for server-to-IdP calls (discovery, JWKS, token exchange).
# Rewrites ONLY (scheme, host, port) while preserving path prefixes (e.g. /auth/v1, /realms/home).
# internal_url = "http://127.0.0.1:8085"
# Optional: forward Host + X-Forwarded-Proto/For from `issuer` onto `internal_url` (needed by Rauthy PROXY_MODE=true).
# Defaults to false for [auth.oidc], automatically true when using legacy [auth].rauthy_* aliases.
# forward_public_host = false
client_id = "lifecontext-mcp"
# Optional IdP display label rendered on the Console sign-in button (e.g. "Pocket ID", "Authentik", "Passkey").
# Defaults to "SSO".
display_name = "SSO"
```

**Secrets (strictly env / `*_FILE`, NEVER in TOML):**
- Optional `LIFECONTEXT_OIDC_CLIENT_SECRET` / `LIFECONTEXT_OIDC_CLIENT_SECRET_FILE`: when set, the broker authenticates as a confidential OIDC client (still always sending PKCE `S256`).
- Validation rule: if BOTH `[auth.oidc]` AND any legacy `[auth].rauthy_*` field (`rauthy_public_issuer`, `rauthy_internal_url`, `rauthy_client_id`) are set, `Config::load` fails fast with an explicit error. If legacy fields are used alone, `Config::load` normalizes them into `AuthConfig::oidc` (with `forward_public_host = true`) and logs one `tracing::warn!` deprecation notice.

### 5.2 OIDC Discovery, SSRF Defenses, Multi-Algorithm JWKS & Issuer/Subject Binding

1. **Discovery URL & Path-Prefix Handling (`OidcDiscoveryCache` in `crates/lifecontext-oauth/src/broker.rs`):**
   - Start from `<config.auth.oidc.issuer_trimmed()>/.well-known/openid-configuration` (preserving any path prefix such as Rauthy's `/auth/v1`, Keycloak's `/realms/family`, or Authentik's `/application/o/lifecontext`).
   - When `internal_url` is configured, rewrite ONLY the `(scheme, host, port)` of the discovery URL to `internal_url`'s `(scheme, host, port)` (if legacy `rauthy_internal_url` also specifies a path matching the issuer's path prefix, deduplicate rather than doubling `/auth/v1/auth/v1`).
   - Cache discovery metadata for 1h (with 60s error/refresh cooldown).
   - Validate `doc.issuer.trim_end_matches('/') == config.auth.oidc.issuer_trimmed()` (OIDC Discovery Section 4.3).
   - Extract `authorization_endpoint` (kept on public URL for browser redirects), `token_endpoint`, `jwks_uri`, and optional `token_endpoint_auth_methods_supported`.
2. **SSRF, Redirect & Response-Size Defenses:**
   - The `reqwest::Client` for Discovery, JWKS, and token exchange MUST use **`reqwest::redirect::Policy::none()`** (blocks redirect-based SSRF to cloud metadata or internal services).
   - Enforce a **`<= 256 KiB`** response body cap before JSON parsing (reject oversized `Content-Length` and cap streamed bytes).
   - Validate `issuer`, `authorization_endpoint`, `token_endpoint`, and `jwks_uri`:
     - Public `issuer` and `authorization_endpoint` MUST be `https://` (allow `http://` ONLY on loopback `127.0.0.1`/`localhost`/`::1` for local tests).
     - Discovered `token_endpoint` and `jwks_uri` MUST be `https://` (or loopback `http://` in tests) and MUST NOT target link-local IP literals (`169.254.0.0/16`, `fe80::/10`) when `internal_url` is unset.
     - Apply `internal_url` `(scheme, host, port)` rewriting AND `forward_public_host` headers (`Host`, `X-Forwarded-Proto`, `X-Forwarded-For`) ONLY when the discovered endpoint shares the exact same `(scheme, host, port)` origin as `config.auth.oidc.issuer` (never forward public `Host` to an arbitrary third-party origin).
3. **Multi-Algorithm JWKS & Claims Hardening:**
   - Fetch JWKS from discovered `jwks_uri` (cached with `JWKS_CACHE_TTL`, 60s unknown-`kid` refresh cooldown, same no-redirect + `<= 256 KiB` cap).
   - Allowlist asymmetric algorithms ONLY: **`Algorithm::EdDSA`, `Algorithm::ES256`, `Algorithm::RS256`**. Reject `none`, `HS256`, `HS384`, `HS512`, and all other algorithms before key lookup.
   - Match JWK by `kid`. Reject JWK if `public_key_use` is set and `!= PublicKeyUse::Signature` (blocks `"enc"` keys). Reject JWK if `jwk.alg` is set and `!= header.alg`. Verify JWK key parameters match `header.alg` (`OKP`+`Ed25519` for `EdDSA`, `EC`+`P-256` for `ES256`, `RSA` for `RS256`).
   - Pass ONLY the single verified `header.alg` to `Validation::new(alg)`.
   - Verify `iss`, `aud` contains `client_id`, `exp`, `nbf`, constant-time `nonce`, AND per OIDC Core Section 3.1.3.7: if `aud` is multi-valued (`len > 1`), require `azp == Some(client_id)`.
   - Extract `sub` (required) and optional `email` (informational only; truncated to `<= 320` chars; NEVER used for account matching).
4. **Token Endpoint Client Auth:**
   - Always send `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier` (PKCE `S256`).
   - If `oidc_client_secret` is configured: send HTTP Basic (`client_secret_basic`, RFC 6749 Section 2.3.1) when supported or unspecified by Discovery, else `client_secret_post` in the form body.
   - If no client secret is configured: send public PKCE (`client_id` in form body).
5. **`doctor` check `[4]` (`crates/lifecontext-mcp/src/doctor.rs:278-294`):**
   - Renamed from `"Rauthy JWKS reachability"` to `"OIDC Discovery & JWKS reachability"`.
   - Probes Discovery, validates issuer match, fetches discovered `jwks_uri`, and verifies at least 1 supported signature key (`EdDSA`/`ES256`/`RS256`) exists.

### 5.3 Auto-Generated `0600` Ed25519 JWT Signing Key on First Boot

- Add optional `server.state_dir: PathBuf` (default: `/var/lib/lifecontext`, overridable via `LIFECONTEXT_STATE_DIR`).
- **Config loading order (`crates/lifecontext-core/src/config.rs:397-404`):** Parse `mcp.toml` BEFORE resolving `RuntimeSecrets` so `server.state_dir` is known, and expose `Config::load_from_env_with_keygen(allow_autogenerate: bool)`:
  - Precedence:
    1. `LIFECONTEXT_OAUTH_SIGNING_KEY_FILE` (explicit file; NEVER touches `state_dir`).
    2. `LIFECONTEXT_OAUTH_SIGNING_KEY` (inline env var; NEVER touches `state_dir`).
    3. Auto-managed default path: `<state_dir>/oauth_ed25519.pem`.
  - **`serve` (`allow_autogenerate = true`):** If neither env var is set and `<state_dir>/oauth_ed25519.pem` does not exist, ensure `<state_dir>` exists (`0700`), generate a fresh Ed25519 PKCS#8 PEM key, create atomically with `OpenOptions::new().write(true).create_new(true).mode(0o600)`, write + `sync_all()` (handling `ErrorKind::AlreadyExists` by re-reading cleanly). On `EROFS`/`EACCES` (e.g. `read_only: true` containers without a writable `state_dir`), fail with an actionable message instructing the operator to mount a writable `state_dir` or supply `LIFECONTEXT_OAUTH_SIGNING_KEY_FILE`.
  - **`doctor` (`allow_autogenerate = false`):** Strictly read-only! Never writes to disk; reports clearly if `<state_dir>/oauth_ed25519.pem` has not been generated yet.
  - If `<state_dir>/oauth_ed25519.pem` already exists, verify `0600`/`0400` permissions and load it.
- Note: `LIFECONTEXT_SOURCES_KEY` is STILL never auto-generated when `[sources] enabled = true` because losing it permanently breaks decryption of stored IMAP credentials.

### 5.4 Passwordless PostgreSQL Connectivity

1. **Single-host `systemd` (Recommended: Zero DB Passwords via Unix Socket `peer` Auth):**
   - `LIFECONTEXT_DB_URL=postgresql:///context?user=lifecontext_mcp&host=/run/postgresql` (no password anywhere on disk).
   - PostgreSQL `pg_ident.conf` maps OS user `lifecontext-mcp` (hyphen, `deploy/systemd/lifecontext-mcp.service.example:8`) -> PG role `lifecontext_mcp` (underscore), and operator/maintenance OS user -> PG role `context`:
     ```text
     # /etc/postgresql/18/main/pg_ident.conf
     lifecontext   lifecontext-mcp   lifecontext_mcp
     lifecontext   lifecontext-admin context
     ```
     ```text
     # /etc/postgresql/18/main/pg_hba.conf
     local   context   lifecontext_mcp   peer map=lifecontext
     local   context   context           peer map=lifecontext
     ```
   - Even under full RCE, OS user `lifecontext-mcp` CANNOT authenticate to PostgreSQL as `context`.
   - **Required systemd unit update (`deploy/systemd/lifecontext-mcp.service.example`):**
     - `AF_UNIX` is already enabled (`line 38`).
     - Update `line 39` to `ReadWritePaths=/var/lib/lifecontext /run/postgresql` because `ProtectSystem=strict` (`line 26`) mounts `/run/postgresql` read-only and Linux `connect(2)` on Unix sockets checks write permission.
2. **Cross-host TCP / Kubernetes (mTLS Client Certs):** Document `sslmode=verify-full&sslcert=...&sslkey=...&sslrootcert=...` with `cert clientcert=verify-full` in `pg_hba.conf` (natively supported by `sqlx` `tls-rustls-ring-webpki`).
3. **Docker Compose & Managed PG (SCRAM-SHA-256 via `*_FILE`):** Keep `LIFECONTEXT_DB_URL_FILE` (Docker secrets / systemd `LoadCredential`) fully supported for non-peer environments.

### 5.5 Deploy Templates & Single-DB Backups

1. **New `deploy/compose/docker-compose.yml.example`:**
   - Ready-to-run stack: `postgres:18` (mounting `docs/roles.sql` + an init script into `/docker-entrypoint-initdb.d/`), `lifecontext` (using `deploy/Dockerfile`, `LIFECONTEXT_DB_URL_FILE` via Docker secret, persistent `/var/lib/lifecontext` volume initialized with UID/GID `65532:65532` `0700` for blobs + auto-generated Ed25519 key), and clear instructions for `docker compose run --rm lifecontext migrate` + `bootstrap`.
2. **IdP Templates (`deploy/idp/`):**
   - Keep `rauthy-client.json.example`; add concise client setup guides for `pocket-id.md`, `authentik.md`, `keycloak.md`, and `authelia.md`.
3. **Single-DB `deploy/scripts/backup.sh`:**
   - Remove `pg_dumpall --roles-only` (`lines 40-43`). `pg_dump -Fc -d "${PGDATABASE}"` captures 100% of users, identities, invites, circles, items, secrets, files, and audit logs in one atomic MVCC snapshot.
   - Note that static cluster roles are recreated on a fresh host by running `docs/roles.sql` before `pg_restore`.
4. **Caddy (`deploy/proxy/*.Caddyfile.example`):**
   - Add `/invite/*` URI redaction guidance alongside `/f/*` and `/u/*` so single-use invite tokens never land in reverse-proxy access logs.

### 5.6 Documentation Alignment

- **`README.md`:** Reposition accurately as a self-hosted personal & family context vault (Remote MCP Server + Web Console + PostgreSQL 18 RLS + OIDC SSO). Remove obsolete `"no API server, no app CLI"` / `"4 tables"` / `space_*` / `psql` end-user pitches; feature 5-minute Docker Compose & systemd quickstarts.
- **`docs/architecture.md`:** Document the 4-role architecture, `mcp.users_ro` schema firewall, GUC-driven fail-closed RLS, RFC 0002 circles/item ownership, `item_links`, `vault.*`, `mcp.*`, `ingest.*`, OIDC broker, and Web Console.
- **`docs/setup.md`:** Delete obsolete `space_*` DDL (`29-54`) and per-user `psql`/`~/.pgpass` setup (`56-89`). Replace with: (1) static `docs/roles.sql` + `lifecontext migrate`, (2) passwordless peer auth / Docker Compose, (3) OIDC provider setup, (4) `lifecontext bootstrap` Day-1 admin claim, (5) onboarding family members via Web Console `Settings -> People`.
- **`AGENTS.md`:** Rewrite for MCP-native usage (synced with `SERVER_INSTRUCTIONS`, plus `claude mcp add --transport http` and `codex mcp add --url` connection steps). Move direct-SQL contributor/development notes (`cargo migrate`, `tests/*.sql`, `psql` dev debugging) to **`docs/dev.md`**.

---

## 6. Self-Service Invite Flow & Web Console Admin UI (Phase 3 Contract)

### 6.1 `/invite/<tok>` HTTP Flow (Double-CSRF Protected & Log-Redacted)

Invites bind an external OIDC `(issuer, subject)` to a pre-created `context.users` account without any manual `sub` copy-pasting.

```mermaid
sequenceDiagram
    participant Admin as Admin (Web UI / CLI)
    participant User as Invitee Browser
    participant Server as lifecontext-mcp
    participant IdP as OIDC Provider
    participant DB as PostgreSQL 18

    Admin->>Server: POST /api/admin/invites (or CLI bootstrap/invite)
    Server->>DB: context.admin_create_invite(sha256(tok), ...)
    Server-->>Admin: One-time URL https://ctx.example.com/invite/<tok>
    Admin-->>User: Sends invite link out-of-band
    User->>Server: GET /invite/<tok>
    Server->>DB: SELECT mcp.user_invites JOIN mcp.users_ro WHERE token_hash = sha256(tok)
    Server-->>User: HTML confirmation page + Set-Cookie __Host-lc_invite_csrf (HttpOnly, SameSite=Lax, Path=/invite)
    User->>Server: POST /invite/accept (token + invite_csrf in hidden form body)
    Server->>Server: Constant-time verify invite_csrf cookie + store PendingAuthKind::InviteRedeem
    Server-->>User: 303 to IdP authorization_endpoint + Set-Cookie __Host-lc_web_login (clears invite_csrf cookie)
    User->>IdP: Authenticate (Passkey / SSO)
    IdP-->>User: 302 /oauth/callback?code=...&state=...
    User->>Server: GET /oauth/callback + Cookie __Host-lc_web_login
    Server->>Server: Constant-time check binding_nonce_hash + exchange code + verify id_token
    Server->>DB: mcp.redeem_invite(token_hash, iss, sub, email) [FOR UPDATE]
    Server-->>User: 303 / + Set-Cookie __Host-lc_session (clears login cookie)
```

**Security rules for `/invite/<tok>`:**
1. **Log redaction (`crates/lifecontext-mcp/src/server.rs:209-229`):** `redact_log_path()` MUST redact any path starting with `"/invite/"` to `"/invite/[REDACTED]"` so `TraceLayer` NEVER logs raw invite tokens. Never log raw tokens in any `tracing` span/event (log opaque `invite_id` only).
2. **`GET /invite/{token}` (bot-safe, zero side effects, double-submit CSRF cookie):**
   - Queries `mcp.user_invites JOIN mcp.users_ro` by `sha256(token)` directly on `main_pool()` (never leaks `starter_circles` or `created_by`).
   - Sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
   - Generates a fresh 256-bit `invite_csrf` token, sets `HttpOnly; Secure; SameSite=Lax; Path=/invite; Max-Age=600` cookie (`__Host-lc_invite_csrf`, or `lc_invite_csrf` on HTTP loopback tests), and renders a minimal self-contained HTML confirmation page (`"You have been invited to join lifecontext as <display_name or username>"`) with `<form method="POST" action="/invite/accept">` containing hidden `token` and `invite_csrf` fields.
3. **`POST /invite/accept` (blocks cross-site invite-accept CSRF):**
   - Verifies `invite_csrf` form field matches `__Host-lc_invite_csrf` cookie in constant time BEFORE checking/starting OIDC login (blocks a cross-site page from auto-submitting a hidden form to silently bind a victim's active IdP SSO session to an attacker-supplied invite).
   - Re-verifies invite is valid and target user is enabled, stores `PendingAuthKind::InviteRedeem { token_hash, binding_nonce_hash }` in `pending_web_auth`, clears `__Host-lc_invite_csrf`, sets `__Host-lc_web_login` (`HttpOnly; Secure; SameSite=Lax`), and redirects `303` to the discovered OIDC `authorization_endpoint` with PKCE `S256` + `nonce`.
4. **`GET /oauth/callback` (`PendingAuthKind::InviteRedeem`):**
   - Verifies `__Host-lc_web_login` in constant time BEFORE exchanging the authorization code (blocks Login CSRF theft of the invite link).
   - Exchanges the code and verifies `id_token` (`EdDSA`/`ES256`/`RS256`, `iss`, `aud`/`azp`, `exp`, `nonce`).
   - Calls `mcp.redeem_invite(token_hash, canonical_issuer, id_claims.sub, email)`.
   - On success, mints `__Host-lc_session` (respecting `tokens_valid_after` clamp) and redirects `303 /` (always fixed relative path `/`, never user-supplied redirect URL).
   - On error (`invite_invalid_or_expired`, `identity_already_linked`, `user_disabled`), clears `__Host-lc_web_login` and redirects `303 /?err=<safe_message>`. Note that on `identity_already_linked` (`23505`), PostgreSQL rolls back the transaction so the invite remains unconsumed.

### 6.2 Admin REST API (`/api/admin/*` & `/api/me` Extensions)

All `/api/admin/*` routes sit inside `auth_api` (`require_web_session_middleware` + CSRF header `X-CSRF-Token` check on every `POST`/`PUT`/`PATCH`/`DELETE`), execute inside `with_user_tx` as the authenticated caller, and enforce `is_admin = TRUE` both in Axum middleware/handler AND inside PostgreSQL `context.admin_*` RPCs.

#### `/api/me` Extension (`crates/lifecontext-console/src/routes.rs:675-691`)

Add non-breaking fields to `MeResponse::SignedIn` and `MeResponse::SignedOut`:
- `SignedOut`: add `oidc_display_name: String` (for sign-in button copy, e.g. `"Sign in with Pocket ID"` or `"Sign in"`).
- `SignedIn`: add `display_name: String`, `is_admin: bool`, `can_access_vault: bool`, `admin_ui_enabled: bool`, `oidc_display_name: String`.

#### `/api/auth` Update (`crates/lifecontext-console/src/routes.rs:663-673`)

Rename `rauthy_sub` -> `oidc_subject` and `rauthy_issuer` -> `oidc_issuer` (matching updated Svelte UI in `AuthView.svelte`).

#### Admin Endpoints

| Method & Path | Request JSON | Success Response JSON | Key Error Status & Codes |
| --- | --- | --- | --- |
| `GET /api/admin/users` | -- | `200 { "users": [AdminUserView], "owned_circles": [String] }` | `403 admin_access_required` |
| `POST /api/admin/users` | `{ "username": "kid1", "display_name": "Kid 1", "can_access_vault": false, "is_admin": false, "create_invite": true, "starter_circles": ["family"], "ttl_hours": 24 }` | `201 { "user": AdminUserView, "invite": CreatedInviteView \| null }` | `400 invalid_input`, `403 admin_access_required`, `409 username_conflicts_with_circle \| conflict` |
| `PATCH /api/admin/users/{username}` | `{ "display_name"?: "...", "can_access_vault"?: bool, "is_admin"?: bool, "enabled"?: bool }` | `200 { "user": AdminUserView }` | `403 admin_access_required \| cannot_modify_co_admin`, `404 not_found`, `409 last_admin_protected` |
| `POST /api/admin/users/{username}/revoke-sessions` | `{}` | `200 { "revoked_refresh_tokens": u64, "tokens_valid_after": "RFC3339" }` | `403 admin_access_required`, `404 not_found` |
| `POST /api/admin/users/{username}/invites` | `{ "starter_circles": ["family"], "ttl_hours": 24 }` | `201 { "invite": CreatedInviteView }` | `400 invalid_input`, `403 admin_access_required \| owner_access_required`, `409 invite_limit_exceeded` |
| `DELETE /api/admin/invites/{id}` | -- | `200 { "revoked": true }` | `403 admin_access_required`, `404 not_found` |
| `DELETE /api/admin/users/{username}/identities` | `{ "issuer": "...", "subject": "..." }` | `200 { "unlinked": true }` | `403 admin_access_required \| cannot_modify_co_admin`, `404 not_found` |

**Exact JSON Shapes:**

```json
// AdminUserView
{
  "username": "kid1",
  "display_name": "Kid 1",
  "can_access_vault": false,
  "is_admin": false,
  "enabled": true,
  "tokens_valid_after": null,
  "created_at": "2026-12-14T20:00:00Z",
  "updated_at": "2026-12-14T20:00:00Z",
  "identities": [
    {
      "issuer": "https://id.example.com",
      "subject": "sub-123",
      "email": "kid1@example.com",
      "created_at": "2026-12-14T20:05:00Z",
      "last_login_at": "2026-12-14T20:10:00Z"
    }
  ],
  "active_invites": [
    {
      "id": "019b1e...",
      "created_by": "alice",
      "starter_circles": ["family"],
      "expires_at": "2026-12-15T20:00:00Z",
      "created_at": "2026-12-14T20:00:00Z"
    }
  ]
}

// CreatedInviteView (returned ONCE on creation; invite_url never retrievable again)
{
  "id": "019b1e...",
  "username": "kid1",
  "starter_circles": ["family"],
  "expires_at": "2026-12-15T20:00:00Z",
  "invite_url": "https://ctx.example.com/invite/<raw_token>"
}
```

### 6.3 Web Console `Settings -> People` Svelte UI & Copy Cleanup

1. **Settings Rail (`crates/lifecontext-console/ui/src/App.svelte:2454-2521`):**
   - Conditionally render a **`People`** tab (`activeTab === 'people'`, icon `"users"` or `"shield"`) right under `Circles` ONLY when `me.is_admin && me.admin_ui_enabled`.
   - Update `crates/lifecontext-console/ui/src/types.ts` with `AdminUserView`, `UserIdentityView`, `PendingInviteView`, `CreatedInviteView`, and new `/api/me` + `/api/auth` fields.
2. **New Component `crates/lifecontext-console/ui/src/components/PeopleView.svelte`:**
   - **Add / Invite Person modal/drawer:** Username slug input (live `^[a-z][a-z0-9_]*$` validation), optional display name, `Vault access` toggle (default OFF), `Admin` toggle (default OFF), starter circles multi-select (strictly limited to `owned_circles`), invite TTL selector (`1h`, `24h`, `7d`). On submit, displays the one-time invite URL with a 1-click Copy button and explicit "shown once" banner.
   - **People list:** Shows each user (`display_name` + `@username`, status badges: `Active` / `Disabled`, `Admin`, `Vault`, `Pending invite` / `N linked IdPs`).
   - **Per-user actions (with `ConfirmModal` on destructive/privileged transitions):**
     - Toggle `can_access_vault` (instant `<1ms` effect).
     - Toggle `is_admin` (disabled for co-admins & last enabled admin with clear tooltip matching Iron Admin rules).
     - Disable / Re-enable account (clearly notes that disabling immediately revokes active MCP tokens, web sessions, and pending invites).
     - **"Sign out everywhere"** (`POST /api/admin/users/{username}/revoke-sessions`).
     - **Create new invite / Re-link IdP** (generates a fresh `/invite/<tok>` URL for an existing user, e.g. when migrating IdPs or replacing a lost passkey) and **Revoke pending invite** (`DELETE /api/admin/invites/{id}`).
     - **Unlink OIDC identity** (`DELETE /api/admin/users/{username}/identities`) when switching IdPs.
3. **Copy Cleanup Across Existing Svelte Files:**
   - `crates/lifecontext-console/ui/src/App.svelte:2429-2436`: Replace hardcoded `"Sign in with Passkey"` with dynamic `Sign in` / `Sign in with {oidcDisplayName}` and update footer copy from `"Per-user RLS"` to `"Row-level security"`.
   - `crates/lifecontext-console/ui/src/AuthView.svelte:109,119,424,431`: Switch `rauthy_sub`/`rauthy_issuer` -> `oidc_subject`/`oidc_issuer`; replace `"PostgreSQL role {user}"` and `"Rauthy"` references with `"Account {user}"` and `"Identity Provider"`.
   - `crates/lifecontext-console/ui/src/ConfirmModal.svelte:40-42` and `crates/lifecontext-console/ui/src/lib/` activity formatters: replace `"Signed in with Passkey"` / Rauthy strings with IdP-neutral `"Signed in"` copy.

### 6.4 Optional High-Paranoia Escape Hatch

Add optional `[admin]` config block in `mcp.toml`:

```toml
[admin]
# Set to false to disable /api/admin/* HTTP routes and hide Settings -> People in Web Console.
# Operators then manage users solely via offline CLI (`lifecontext-mcp users ...` as `context` owner).
web_ui_enabled = true
```

When `admin.web_ui_enabled = false`, `/api/admin/*` routes return `404 Not Found` and `MeResponse::SignedIn.admin_ui_enabled = false`. Operators who want DB-enforced zero runtime user mutation may additionally `REVOKE EXECUTE ON FUNCTION context.admin_create_user, context.admin_update_user, context.admin_create_invite, context.admin_revoke_invite, context.admin_unlink_identity FROM lifecontext_user;`.

---

## 7. Parallel Implementation Plan, File Ownership & Verification

To enable parallel execution across phases with zero merge conflicts, work is partitioned into 3 sequential phases (with independent slices inside each phase):

### Phase 1: DB Identity, 4 Static Roles, Runtime & Unified Binary

- **Slice 1A (DB & SQL Tests):**
  - Owns: `migrations/20261214000003_sql_users_and_admin.sql`, `docs/roles.sql`, `tests/01_rls_and_isolation.sql` .. `tests/06_item_links.sql`, `tests/07_sql_users_and_admin.sql` (new), `docs/smoke_test.sql`, `.github/workflows/ci.yml` (run static 4-role `docs/roles.sql` before `migrate` AND verify `migrate -> roles.sql` idempotency).
- **Slice 1B (Core, Runtime & E2E):**
  - Owns: `crates/lifecontext-core/`, `crates/lifecontext-oauth/src/store.rs`, `crates/lifecontext-oauth/src/broker.rs` (Phase 1 user lookup via `mcp.users_ro` + `tokens_valid_after` + `bind_legacy_issuer` hook only; no Discovery rewrite yet), `crates/lifecontext-sources/src/store.rs`, `crates/lifecontext-files/src/routes.rs`, `crates/lifecontext-console/src/circles.rs`, `crates/lifecontext-mcp/src/mcp/tools.rs`, `crates/lifecontext-mcp/src/doctor.rs`, `crates/lifecontext-mcp/tests/e2e_pg18.rs`.
- **Slice 1C (Unified CLI & Dockerfile):**
  - Owns: `Cargo.toml`, `crates/lifecontext/` (`src/lib.rs` + `src/main.rs`), `crates/lifecontext-mcp/Cargo.toml`, `crates/lifecontext-mcp/src/main.rs` (including `verify_ingest_schema()` call sites, `cmd_upsert_source`, unified `cmd_revoke`, and embedded `migrate`/`status`/`check`/`bootstrap`/`users`), `deploy/Dockerfile`.
- **Phase 1 Gate:** All SQL suites (`tests/*.sql`, `docs/smoke_test.sql`), `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and CI printable-ASCII + `cargo machete` checks pass 100%.

### Phase 2: Generic OIDC Discovery, Passwordless Deploy & Docs

- **Slice 2A (OIDC Discovery & Auto-Keygen):**
  - Owns: `crates/lifecontext-core/src/config.rs` (`[auth.oidc]` + legacy aliases + `state_dir` + `load_from_env_with_keygen`), `crates/lifecontext-oauth/src/broker.rs` (Discovery with path-prefix `internal_url` rewrite, SSRF/redirect/size guards, `EdDSA`/`ES256`/`RS256` JWKS + `azp`, optional `client_secret`), `crates/lifecontext-mcp/src/doctor.rs` (check `[4]`, read-only config load), `crates/lifecontext-mcp/src/main.rs` (`serve` auto-keygen + post-Discovery `bind_legacy_issuer`).
- **Slice 2B (Deploy Templates & Single-DB Backup):**
  - Owns: `deploy/config/*`, `deploy/systemd/lifecontext-mcp.service.example`, `deploy/compose/docker-compose.yml.example` (new), `deploy/idp/*`, `deploy/proxy/*`, `deploy/scripts/backup.sh`, `deploy/README.md`.
- **Slice 2C (Documentation Alignment):**
  - Owns: `README.md`, `docs/setup.md`, `docs/architecture.md`, `AGENTS.md`, `docs/dev.md` (new).
- **Phase 2 Gate:** Unit tests covering OIDC Discovery (including Rauthy `/auth/v1` + `internal_url`, SSRF/redirect rejection, `EdDSA`/`ES256`/`RS256` + `"enc"`/`alg`-mismatch rejection + multi-`aud` `azp`), `client_secret_basic`/`client_secret_post`, legacy `[auth]` compat, and auto-generated `0600` Ed25519 key (`serve` vs read-only `doctor`); full workspace `clippy` + `test` + CI lint green.

### Phase 3: Self-Service Invite Flow & Web Console `Settings -> People`

- **Slice 3A (Invite & Admin HTTP Backend):**
  - Owns: `crates/lifecontext-core/src/config.rs` (`[admin]` block), `crates/lifecontext-mcp/src/server.rs` (`redact_log_path` `/invite/[REDACTED]`), `crates/lifecontext-oauth/src/broker.rs` (`GET /invite/{token}`, double-CSRF `POST /invite/accept`, `PendingAuthKind::InviteRedeem` in `/oauth/callback`), `crates/lifecontext-console/src/admin.rs` (new), `crates/lifecontext-console/src/routes.rs` (mount `/api/admin/*`, extend `/api/me` and `/api/auth`).
- **Slice 3B (Svelte `PeopleView` & Copy Cleanup):**
  - Owns: `crates/lifecontext-console/ui/src/components/PeopleView.svelte` (new), `crates/lifecontext-console/ui/src/App.svelte`, `crates/lifecontext-console/ui/src/AuthView.svelte`, `crates/lifecontext-console/ui/src/ConfirmModal.svelte`, `crates/lifecontext-console/ui/src/types.ts`, `crates/lifecontext-console/ui/src/lib/`.
- **Phase 3 Gate:** `npm run check && npm run build` in `crates/lifecontext-console/ui`; PG18 E2E tests covering `/invite/<tok>` log redaction, double-CSRF protection, single-use redemption, cross-user `23505` rollback without consuming invite, starter-circle ownership & non-downgrade, Iron Admin rules (`403 cannot_modify_co_admin`, `409 last_admin_protected`), instant `can_access_vault` toggle, disable + `tokens_valid_after` persistent session cutoff, and `[admin] web_ui_enabled = false`.

---

## 8. Upgrade Checklist for Existing Live Deployments

1. **Back up** PostgreSQL (`pg_dump -Fc -d context`), `blob_dir/sha256`, and off-DB keys (`sources_key`).
2. **Stop** the running `lifecontext-mcp` service.
3. **Bootstrap static roles** (as `postgres` / `CREATEROLE` admin, connected to your target DB): run the updated `docs/roles.sql` (idempotently creates `lifecontext_user` and `lifecontext_vault` and grants `SET` membership to `lifecontext_mcp`).
4. **Run migrations** (as `context`): `lifecontext-mcp migrate` applies `20261214000003_sql_users_and_admin.sql` (backfills `context.users` and `mcp.user_identities`, creates `mcp.users_ro`, re-points `ingest.*` FKs, drops `mcp.users`, and applies all static role grants).
5. **Promote initial admin** (as `context`): `lifecontext-mcp users update <your_username> --admin true`.
6. **Start** the upgraded `lifecontext-mcp serve` binary: after OIDC Discovery verifies your configured issuer, `serve` automatically binds `'__legacy__'` identities and refresh tokens to the canonical OIDC issuer (`mcp.bind_legacy_issuer`).
7. **Optional cleanup:** Migrate `[auth]` -> `[auth.oidc]`, switch `LIFECONTEXT_DB_URL` to passwordless Unix socket `peer` auth, remove `pg_dumpall --roles-only` from backups, and drop obsolete per-user/space PG roles (`DROP ROLE alice, bob, space_family, ...`) once verified.

---

## 9. Addendum: Multi-Provider OIDC & Per-Provider JIT Auto-Provisioning

Extending the single-provider `[auth.oidc]` architecture to support multiple concurrent OIDC identity providers and opt-in per-provider Just-In-Time (JIT) user registration requires no breaking changes to existing single-provider configurations or SQL roles.

### 9.1 Multi-Provider Configuration & Secret Scoping

- Operators can configure either `[auth.oidc]` (single provider, default `id = "default"`) or `[[auth.oidc.providers]]` (ordered list with unique lowercase `id` and unique canonical `issuer`). Mixing top-level `[auth.oidc]` fields with `[[auth.oidc.providers]]` is rejected at startup.
- Per-provider confidential client secrets resolve in order: custom `client_secret_env(_FILE)` -> `LIFECONTEXT_OIDC_CLIENT_SECRET_<UPPER_ID>(_FILE)` -> (single-provider only) `LIFECONTEXT_OIDC_CLIENT_SECRET(_FILE)` -> `LIFECONTEXT_RAUTHY_CLIENT_SECRET(_FILE)`. All secret files enforce `0600`/`0400` permissions in `verify_runtime_prereqs` and `lifecontext-mcp doctor`.
- Automatic `'__legacy__'` issuer binding (`mcp.bind_legacy_issuer`) runs ONLY when `providers.len() == 1`; multi-provider deployments log a warning and never guess which provider owns legacy rows.

### 9.2 RFC 9207 Cross-Provider Mix-Up Protection & Provider Selection

- `OAuthState` maintains an isolated `OidcProviderRuntime` per provider (separate Discovery cache, JWKS cache, `client_secret`, and `OidcProviderConfig`).
- Every server-side pending login entry (`PendingOidcFlow`, keyed by cryptographic `state`) stores `provider_id`. On `/oauth/callback`, optional RFC 9207 `?iss=` parameters, token exchange (`token_endpoint` + client credentials), JWKS signature verification, `iss`, `aud`/`azp`, and `nonce` are validated strictly against that exact provider.
- Single-provider setups preserve seamless redirect UX on `/oauth/authorize`, `/login`, and `/invite/{token}`.
- Multi-provider setups:
  - Accept `?provider=<id>` on `/oauth/authorize` and `/login` (rejecting unknown IDs with HTTP 400).
  - Render a self-contained HTML provider chooser (strict CSP, `X-Frame-Options: DENY`, `no-store`, HTML-escaped) preserving all validated query parameters when `?provider=` is omitted.
  - Expose unauthenticated `GET /api/auth/providers` (`{ "providers": [{ "id", "display_name", "auto_provision" }] }`) for the Web Console sign-in screen.
  - Render one submit button (`name="provider" value="<id>"`) per provider inside the double-CSRF-protected `/invite/{token}` form so existing users can link a second OIDC provider to the same `username`.

### 9.3 Per-Provider JIT Auto-Provisioning (`mcp.provision_oidc_user`)

- Each provider independently configures `auto_provision` (default `false`), `auto_provision_vault` (default `false`), `auto_provision_circles` (default `[]`), `allowed_emails`, `allowed_email_domains`, and `require_email_verified` (default `true`).
- On non-invite `/oauth/callback`:
  1. `DbPools::lookup_identity_status(canonical_issuer, sub)` returns `Enabled(identity)`, `Disabled`, or `NotFound`.
  2. `Disabled` fails closed immediately with HTTP 403 and NEVER invokes `mcp.provision_oidc_user`.
  3. `NotFound` with `auto_provision = false` or disallowed/unverified email fails closed with HTTP 403.
  4. `NotFound` with `auto_provision = true` and allowed verified email calls `SECURITY DEFINER` RPC `mcp.provision_oidc_user(...)`, which acquires deadlock-free advisory locks (`7105` -> `7104` -> `7101`), guarantees `is_admin = FALSE`, fails closed with `42501`/`user_disabled` on concurrent disable races, allocates a collision-free username slug (`<base>`, `<base>_2`, ... across `context.users` and `context.circles`), joins active starter circles as `write`, and records the `mcp.user_identities` row atomically.

---

## 10. Addendum: Immutable `user_id` (UUIDv7) Identity & Renameable Usernames

Before shipping `migrations/20261214000003_sql_users_and_admin.sql` (Migration 12), the user identity model was upgraded from username-keyed foreign keys to an immutable PostgreSQL 18 `UUIDv7` primary key (`context.users.id UUID PRIMARY KEY DEFAULT uuidv7()`), allowing usernames to be renamed cleanly without breaking active sessions, ACLs, audit boundaries, or encrypted sources.

### 10.1 Schema, GUC & Views

- **Immutable PK & renameable slug (`context.users`):**
  - `id UUID PRIMARY KEY DEFAULT uuidv7()` is immutable (updates to `id` fail with `23514` / `user_id_immutable`).
  - `username TEXT NOT NULL UNIQUE` remains collision-checked against `context.circles.name` under advisory lock `7101`. Renaming `username` fires `trg_users_after_rename_space_sync`, updating personal `context.items.space` from old username to new username without tripping `trg_guard_vault_space_move` or redacting `item_versions`.
- **Fail-closed UUID GUC (`lifecontext.user_id`):**
  - `DbPools::run_user_tx` verifies `enabled = TRUE` in `mcp.users_ro WHERE user_id = $1` and sets `lifecontext.user_id = u.user_id::text` transaction-locally.
  - `context.acting_user_id() RETURNS UUID` returns `NULL` when unset, empty, or malformed (`22P02`). `context.acting_user()` resolves `id -> username` only when `enabled = TRUE`.
  - `context.whoami()` returns `(user_id UUID, username TEXT, allowed_spaces TEXT[], can_access_vault BOOLEAN)` (fail-closed `(NULL, NULL, '{}', FALSE)`).
  - `context.resolve_user_id(p_username TEXT) RETURNS UUID` resolves enabled usernames for ACL writes.
- **Fail-closed directory view (`context.user_directory`):**
  - `security_invoker = false`, `SELECT`-only granted to `lifecontext_user`/`lifecontext_vault`, exposing only `(id, username, display_name, enabled)` and returning 0 rows whenever `lifecontext.user_id` is unset, invalid, or disabled.
  - MCP tools and Console APIs join `context.circle_members` and `context.item_members` against `context.user_directory` on reads so responses stay human-readable with live `username` slugs.
- **UUID-keyed foreign keys & audit visibility:**
  - `context.circle_members(circle, user_id)`, `context.item_members(item_id, user_id)`, `mcp.user_identities(..., user_id)`, `mcp.user_invites(..., user_id, created_by_user_id)`, `mcp.refresh_tokens(..., user_id)`, `ingest.sources(..., owner_user_id)`, `ingest.email_triage(..., owner_user_id)`, and `ingest.audit_log(..., owner_user_id)` all reference `context.users(id)`.
  - `context.audit_log` payloads for user/invite/identity events record `'user_id'`, and `rls_audit_log_select` matches on `user_id = acting_user_id()::TEXT`; `list_user_audit_log` filters `ingest.audit_log` strictly by `owner_user_id` (rename-safe with zero username-reuse leakage).

### 10.2 Zero-Reencryption `ingest.sources.aad_owner` Migration

- `ingest.sources` renames `owner_role` to `aad_owner TEXT NOT NULL` (no FK) and adds `owner_user_id UUID NOT NULL REFERENCES context.users(id)`:
  - **Migrated legacy sources** keep their original username string verbatim in `aad_owner`, so existing AES-256-GCM ciphertexts decrypt immediately after Migration 12 and across future username renames with zero re-encryption.
  - **Newly created sources** write `aad_owner = owner_user_id::text` and pass `owner_user_id.to_string()` into `EndpointBinding` / `PaperlessEndpointBinding`.
  - `update_source_tx` preserves the row's existing `aad_owner` verbatim on every update.

### 10.3 Tokens, Admin API & CLI Rename

- Broker-issued Ed25519 Bearer JWTs (`AccessTokenClaims.sub`) and Web Console sessions (`WebSessionClaims.sub`) carry `UserId` (UUIDv7) as `sub`, keeping active tokens valid across username renames while still enforcing `enabled = TRUE` and `tokens_valid_after`.
- All 7 `context.admin_*` / `context.revoke_user_sessions` RPCs target `p_user_id UUID`; `context.admin_update_user` adds `p_new_username TEXT DEFAULT NULL` and enforces Iron Admin co-admin rename protection (`42501`/`cannot_modify_co_admin`).
- Web Console `/api/admin/users/:target` routes accept either `user_id` UUID or `username` slug, `PATCH /api/admin/users/:target` accepts optional `new_username`, `GET /api/me` returns `user_id` alongside `user`, and `Settings -> People` displays the immutable `user_id` with an editable account slug field.
- Offline CLI supports `lifecontext-mcp users update <username> --rename <new_username>` and displays `id` in `users list` / `users list --json`.
